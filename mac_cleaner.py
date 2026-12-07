#!/usr/bin/env python3
"""MacCleaner 0.2 — conservative, read-only macOS storage analyzer.

This tool inventories selected Library/Developer locations and storage metadata.
It NEVER deletes, moves, renames, or modifies scanned files. It does not infer
that a folder is orphaned merely because its app bundle is not installed.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import plistlib
import platform
import subprocess
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

VERSION = "0.2"
HOME = Path.home()
DAY = 86400

# Roots are deliberately narrow. Personal folders (Desktop, Documents,
# Downloads, Photos, Movies, Music and arbitrary project folders) are excluded.
SCAN_ROOTS: list[tuple[str, Path, str]] = [
    ("USER_APPLICATION_SUPPORT", HOME / "Library/Application Support", "PROTECTED_REVIEW"),
    ("USER_CACHES", HOME / "Library/Caches", "CACHE_REVIEW_ONLY"),
    ("USER_PREFERENCES", HOME / "Library/Preferences", "PROTECTED_REVIEW"),
    ("USER_LOGS", HOME / "Library/Logs", "LOG_REVIEW_ONLY"),
    ("USER_SAVED_STATE", HOME / "Library/Saved Application State", "PROTECTED_REVIEW"),
    ("USER_CONTAINERS", HOME / "Library/Containers", "PROTECTED_REVIEW"),
    ("USER_GROUP_CONTAINERS", HOME / "Library/Group Containers", "PROTECTED_REVIEW"),
    ("USER_HTTPSTORAGES", HOME / "Library/HTTPStorages", "CACHE_REVIEW_ONLY"),
    ("USER_WEBKIT", HOME / "Library/WebKit", "CACHE_REVIEW_ONLY"),
    ("USER_DEVELOPER", HOME / "Library/Developer", "DEVELOPER_REVIEW"),
    ("SYSTEM_APPLICATION_SUPPORT", Path("/Library/Application Support"), "PROTECTED_REVIEW"),
    ("SYSTEM_CACHES", Path("/Library/Caches"), "CACHE_REVIEW_ONLY"),
    ("SYSTEM_PREFERENCES", Path("/Library/Preferences"), "PROTECTED_REVIEW"),
    ("SYSTEM_LOGS", Path("/Library/Logs"), "LOG_REVIEW_ONLY"),
    ("SYSTEM_DEVELOPER", Path("/Library/Developer"), "DEVELOPER_REVIEW"),
]
APP_DIRS = [Path("/Applications"), HOME / "Applications", Path("/System/Applications"), Path("/System/Applications/Utilities")]

# Explicit exclusions: never inspect these data stores or OS internals.
EXCLUDED_NAMES = {
    "keychains", "keychain", "mail", "messages", "safari", "mobile documents",
    "clouddocs", "cloudstorage", "addressbook", "calendars", "photos", "health",
    "homekit", "callhistorytransactions", "knowledge", "fileprovider",
}
EXCLUDED_PREFIXES = [
    Path("/System"), Path("/private/var/db"), Path("/private/var/vm"),
    Path("/private/var/folders"), Path("/Library/Keychains"),
    HOME / "Library/Keychains", HOME / "Library/Mail", HOME / "Library/Messages",
    HOME / "Library/Photos", HOME / "Library/Mobile Documents",
]

@dataclass
class Finding:
    root_group: str
    classification: str
    path: str
    size_bytes: int
    modified: str
    age_days: int | None
    reason: str

@dataclass
class ScanError:
    path: str
    error: str


def human_size(n: int) -> str:
    value = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.2f} {unit}"
        value /= 1024
    return f"{value:.2f} TB"


def is_excluded(path: Path) -> bool:
    try:
        resolved = path.resolve(strict=False)
    except OSError:
        resolved = path
    for prefix in EXCLUDED_PREFIXES:
        try:
            if resolved == prefix or prefix in resolved.parents:
                return True
        except (OSError, RuntimeError):
            pass
    return any(part.lower() in EXCLUDED_NAMES for part in path.parts)


def app_inventory() -> list[dict]:
    apps, seen = [], set()
    for folder in APP_DIRS:
        if not folder.is_dir():
            continue
        try:
            entries = os.scandir(folder)
        except OSError:
            continue
        with entries:
            for entry in entries:
                if not entry.name.endswith(".app") or not entry.is_dir(follow_symlinks=False):
                    continue
                app_path = Path(entry.path)
                if str(app_path) in seen:
                    continue
                seen.add(str(app_path))
                bundle_id = ""
                try:
                    with (app_path / "Contents/Info.plist").open("rb") as stream:
                        bundle_id = str(plistlib.load(stream).get("CFBundleIdentifier", ""))
                except (OSError, ValueError, plistlib.InvalidFileException):
                    pass
                apps.append({"name": app_path.stem, "path": str(app_path), "bundle_id": bundle_id})
    return apps


def tree_stats(path: Path, errors: set[tuple[str, str]]) -> tuple[int, float]:
    """One-pass size + newest mtime. Never follows symlinks."""
    total, newest = 0, 0.0
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            st = current.stat(follow_symlinks=False)
            newest = max(newest, st.st_mtime)
            if current.is_symlink():
                continue
            if current.is_file():
                total += st.st_size
                continue
            if current.is_dir():
                with os.scandir(current) as it:
                    for ent in it:
                        try:
                            if ent.is_symlink():
                                continue
                            est = ent.stat(follow_symlinks=False)
                            newest = max(newest, est.st_mtime)
                            if ent.is_dir(follow_symlinks=False):
                                stack.append(Path(ent.path))
                            elif ent.is_file(follow_symlinks=False):
                                total += est.st_size
                        except OSError as exc:
                            errors.add((ent.path, str(exc)))
        except OSError as exc:
            errors.add((str(current), str(exc)))
    return total, newest


def classify(group: str, mode: str, path: Path) -> tuple[str, str]:
    name = path.name.lower()
    if is_excluded(path):
        return "EXCLUDED", "Sensitive or OS-managed location; excluded from inspection"
    if mode == "CACHE_REVIEW_ONLY":
        return "REVIEW_CACHE_ONLY", "Cache-like location; contents may include active app state; no deletion recommendation"
    if mode == "LOG_REVIEW_ONLY":
        return "REVIEW_LOG_ONLY", "Log data retained for diagnosis; age alone is not proof it is disposable"
    if mode == "DEVELOPER_REVIEW":
        if name in {"deriveddata", "modulecache.noindex", "xcbuilddata"}:
            return "REVIEW_DEVELOPER_CACHE", "Potentially rebuildable developer cache; inspect before any cleanup"
        if name in {"archives", "devices", "coresimulator", "documentationcache"}:
            return "PROTECTED_DEVELOPER_DATA", "May contain archives, simulator state, or developer assets; preserve"
        return "PROTECTED_DEVELOPER_DATA", "Developer directory may contain projects, archives, simulators, or user data; preserve"
    return "PROTECTED_APP_DATA", "Application/support/container data may contain personal data or settings; preserve"


def run_readonly_command(command: list[str], timeout: int = 20) -> dict:
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
        return {"command": " ".join(command), "returncode": proc.returncode,
                "stdout": proc.stdout[-40000:], "stderr": proc.stderr[-8000:]}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"command": " ".join(command), "error": str(exc)}


def storage_diagnostics() -> dict:
    if platform.system() != "Darwin":
        return {"note": "macOS-only diagnostics were skipped because this is not macOS."}
    return {
        "filesystem": run_readonly_command(["df", "-h", "/"]),
        "apfs": run_readonly_command(["diskutil", "apfs", "list"], timeout=30),
        "local_time_machine_snapshots": run_readonly_command(["tmutil", "listlocalsnapshots", "/"], timeout=30),
    }


def scan() -> tuple[list[Finding], list[ScanError], list[dict], list[dict]]:
    findings: list[Finding] = []
    error_set: set[tuple[str, str]] = set()
    root_summary: list[dict] = []
    for group, root, mode in SCAN_ROOTS:
        if not root.exists() or is_excluded(root):
            continue
        root_size, root_newest = tree_stats(root, error_set)
        root_summary.append({"group": group, "path": str(root), "size_bytes": root_size,
                             "size_human": human_size(root_size), "exists": True})
        try:
            with os.scandir(root) as it:
                entries = list(it)
        except OSError as exc:
            error_set.add((str(root), str(exc)))
            continue
        for ent in entries:
            candidate = Path(ent.path)
            try:
                if ent.is_symlink() or is_excluded(candidate):
                    continue
                st = ent.stat(follow_symlinks=False)
                size, newest = tree_stats(candidate, error_set) if ent.is_dir(follow_symlinks=False) else (st.st_size, st.st_mtime)
                status, reason = classify(group, mode, candidate)
                age = max(0, int((time.time() - newest) / DAY)) if newest else None
                modified = datetime.fromtimestamp(newest).astimezone().isoformat(timespec="seconds") if newest else "unknown"
                findings.append(Finding(group, status, str(candidate), size, modified, age, reason))
            except OSError as exc:
                error_set.add((str(candidate), str(exc)))
    findings.sort(key=lambda x: x.size_bytes, reverse=True)
    errors = [ScanError(path, err) for path, err in sorted(error_set)]
    return findings, errors, app_inventory(), root_summary


def write_reports(findings: list[Finding], errors: list[ScanError], apps: list[dict], roots: list[dict], diagnostics: dict, out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    jp, cp = out_dir / f"maccleaner-report-{stamp}.json", out_dir / f"maccleaner-report-{stamp}.csv"
    payload = {"tool": "MacCleaner", "version": VERSION,
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(),
        "mode": "READ_ONLY_NO_DELETION", "safety_policy": "No automatic orphan detection and no cleanup actions",
        "root_summary": roots, "findings": [asdict(x) for x in findings],
        "errors": [asdict(x) for x in errors], "installed_apps": apps,
        "storage_diagnostics": diagnostics}
    jp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    fields = list(asdict(findings[0]).keys()) if findings else list(Finding.__dataclass_fields__.keys())
    with cp.open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(asdict(x) for x in findings)
    return jp, cp


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only macOS System Data and Library storage analyzer")
    parser.add_argument("--output", default=str(Path.cwd() / "MacCleaner-Reports"), help="Report output directory")
    args = parser.parse_args()
    if platform.system() != "Darwin":
        print("WARNING: MacCleaner is designed for macOS; macOS-specific storage diagnostics will be skipped.")
    print(f"\nMacCleaner {VERSION} — READ-ONLY STORAGE ANALYSIS")
    print("No files will be deleted, moved, renamed, or modified. Do not run with sudo.\n")
    findings, errors, apps, roots = scan()
    diagnostics = storage_diagnostics()
    jp, cp = write_reports(findings, errors, apps, roots, diagnostics, Path(args.output))
    totals: dict[str, int] = {}
    counts: dict[str, int] = {}
    for item in findings:
        totals[item.classification] = totals.get(item.classification, 0) + item.size_bytes
        counts[item.classification] = counts.get(item.classification, 0) + 1
    print(f"Installed app bundles: {len(apps)} | Findings: {len(findings)} | Unique scan errors: {len(errors)}")
    print("\nLargest scanned Library/Developer roots:")
    for item in sorted(roots, key=lambda x: x["size_bytes"], reverse=True)[:12]:
        print(f"  {human_size(item['size_bytes']):>12}  {item['path']}")
    print("\nClassification totals:")
    for key in sorted(totals):
        print(f"  {key:30} {counts[key]:5} item(s)  {human_size(totals[key])}")
    print(f"\nJSON report: {jp}\nCSV report:  {cp}")
    print("\nIMPORTANT: All findings are review-only or protected. Nothing is marked safe to delete.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
