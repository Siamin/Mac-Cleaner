#!/usr/bin/env python3
"""
MacCleaner — conservative macOS storage analyzer.

Version 0.1
- Read-only scanner. It NEVER deletes, moves, renames, or modifies files.
- Scans selected macOS Library locations for:
  1) possible leftovers belonging to apps not currently installed
  2) old cache candidates
- Personal-data and ambiguous locations are excluded or marked for review.
- No sudo is required. Permission errors are recorded and skipped.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import plistlib
import re
import sys
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

VERSION = "0.1"
HOME = Path.home()
NOW = time.time()
DAY = 24 * 60 * 60

# Only these locations are considered. Personal folders such as Desktop,
# Documents, Downloads, Pictures, Movies, Music and project folders are not scanned.
USER_SCAN_ROOTS = [
    HOME / "Library" / "Application Support",
    HOME / "Library" / "Caches",
    HOME / "Library" / "Preferences",
    HOME / "Library" / "Logs",
    HOME / "Library" / "Saved Application State",
    HOME / "Library" / "Containers",
    HOME / "Library" / "Group Containers",
    HOME / "Library" / "HTTPStorages",
    HOME / "Library" / "WebKit",
]
SYSTEM_SCAN_ROOTS = [
    Path("/Library/Application Support"),
    Path("/Library/Caches"),
    Path("/Library/Preferences"),
    Path("/Library/Logs"),
    Path("/Library/LaunchAgents"),
]

APP_DIRS = [
    Path("/Applications"),
    HOME / "Applications",
    Path("/System/Applications"),
    Path("/System/Applications/Utilities"),
]

# These are sensitive or system-managed locations. They are intentionally
# excluded from scanning and are never cleanup candidates.
NEVER_SCAN_PARTS = {
    "keychains", "keychain", "mail", "messages", "safari",
    "mobile documents", "cloudstorage", "addressbook",
    "calendars", "photos", "health", "homekit",
}
NEVER_SCAN_PREFIXES = (
    Path("/System"),
    Path("/private/var/db"),
    Path("/private/var/vm"),
    Path("/private/var/folders"),
    Path("/Library/Keychains"),
    HOME / "Library" / "Keychains",
    HOME / "Library" / "Mail",
    HOME / "Library" / "Messages",
    HOME / "Library" / "Photos",
)

# Data stores and app folders that can contain user-created or irreplaceable data.
PROTECTED_NAME_PATTERNS = [
    r"(^|[._ -])(database|databases|db|backup|backups|archive|archives)([._ -]|$)",
    r"(wallet|keychain|credential|identity|profile|profiles)",
    r"(project|projects|workspace|workspaces|repository|repositories)",
    r"(virtual.?machines?|containers?.?data|volumes?)",
    r"(photos?|videos?|documents?|downloads?)",
]
PROTECTED_SUFFIXES = {
    ".sqlite", ".sqlite3", ".db", ".sql", ".backup", ".bak",
    ".photoslibrary", ".photolibrary", ".sparsebundle",
}

# Known cache folder names are only hints, never proof that contents are safe.
CACHE_HINTS = {"caches", "cache", "httpstorages", "webkit", "code cache", "gpucache"}


@dataclass
class Finding:
    category: str
    status: str
    path: str
    size_bytes: int
    modified: str
    age_days: int | None
    reason: str
    app_hint: str = ""
    bundle_id: str = ""


@dataclass
class ScanError:
    path: str
    error: str


def human_size(n: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    value = float(n)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.2f} {unit}"
        value /= 1024
    return f"{value:.2f} TB"


def is_under(path: Path, parent: Path) -> bool:
    try:
        path.resolve(strict=False).relative_to(parent.resolve(strict=False))
        return True
    except (ValueError, OSError):
        return False


def is_excluded(path: Path) -> bool:
    try:
        resolved = path.resolve(strict=False)
    except OSError:
        resolved = path
    for prefix in NEVER_SCAN_PREFIXES:
        if is_under(resolved, prefix):
            return True
    parts = {p.lower() for p in path.parts}
    return bool(parts & NEVER_SCAN_PARTS)


def app_inventory() -> list[dict]:
    """Collect installed .app bundles and their bundle identifiers."""
    found: list[dict] = []
    seen: set[str] = set()

    for app_dir in APP_DIRS:
        if not app_dir.is_dir():
            continue
        try:
            entries = list(os.scandir(app_dir))
        except OSError:
            continue

        for entry in entries:
            if not entry.name.endswith(".app") or not entry.is_dir(follow_symlinks=False):
                continue
            app_path = Path(entry.path)
            key = str(app_path)
            if key in seen:
                continue
            seen.add(key)
            bundle_id = ""
            info = app_path / "Contents" / "Info.plist"
            try:
                with info.open("rb") as f:
                    plist = plistlib.load(f)
                bundle_id = str(plist.get("CFBundleIdentifier", "")).strip()
            except (OSError, plistlib.InvalidFileException, ValueError):
                pass
            found.append({
                "name": app_path.stem,
                "path": str(app_path),
                "bundle_id": bundle_id,
            })

    return found


def normalize(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def app_matches_folder(folder_name: str, apps: list[dict]) -> list[dict]:
    """Conservative name/bundle-id matching; returns possible matches."""
    needle = normalize(folder_name)
    if len(needle) < 4:
        return []
    matches = []
    for app in apps:
        name = normalize(app["name"])
        bundle = normalize(app["bundle_id"])
        if needle == name or (len(name) >= 5 and (needle in name or name in needle)):
            matches.append(app)
        elif bundle and (needle in bundle or bundle.endswith(needle)):
            matches.append(app)
    return matches


def protected_reason(path: Path) -> str | None:
    name = path.name.lower()
    if path.suffix.lower() in PROTECTED_SUFFIXES:
        return "Potential database, backup, library, or user-data file"
    for pattern in PROTECTED_NAME_PATTERNS:
        if re.search(pattern, name, flags=re.IGNORECASE):
            return "Name suggests personal data, backup, project, or data store"
    return None


def directory_size(path: Path, errors: list[ScanError]) -> int:
    """Calculate regular-file bytes without following symlinks."""
    total = 0
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                    except (PermissionError, FileNotFoundError, OSError) as exc:
                        errors.append(ScanError(entry.path, str(exc)))
        except (PermissionError, FileNotFoundError, OSError) as exc:
            errors.append(ScanError(str(current), str(exc)))
    return total


def latest_mtime(path: Path, errors: list[ScanError]) -> float:
    """Return newest mtime in a tree; avoids treating a folder's old mtime as proof."""
    newest = 0.0
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            st = current.stat(follow_symlinks=False)
            newest = max(newest, st.st_mtime)
            if current.is_dir() and not current.is_symlink():
                with os.scandir(current) as it:
                    for entry in it:
                        try:
                            if entry.is_symlink():
                                continue
                            p = Path(entry.path)
                            est = entry.stat(follow_symlinks=False)
                            newest = max(newest, est.st_mtime)
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(p)
                        except (PermissionError, FileNotFoundError, OSError) as exc:
                            errors.append(ScanError(entry.path, str(exc)))
        except (PermissionError, FileNotFoundError, OSError) as exc:
            errors.append(ScanError(str(current), str(exc)))
    return newest


def top_level_candidates(root: Path, errors: list[ScanError]) -> Iterable[Path]:
    """Yield immediate children only; do not recursively label arbitrary subfolders as app leftovers."""
    try:
        with os.scandir(root) as it:
            for entry in it:
                if entry.is_symlink():
                    continue
                yield Path(entry.path)
    except (PermissionError, FileNotFoundError, OSError) as exc:
        errors.append(ScanError(str(root), str(exc)))


def scan_roots(include_system: bool) -> list[Path]:
    roots = list(USER_SCAN_ROOTS)
    if include_system:
        roots.extend(SYSTEM_SCAN_ROOTS)
    return roots


def scan(old_days: int, include_system: bool) -> tuple[list[Finding], list[ScanError], list[dict]]:
    apps = app_inventory()
    findings: list[Finding] = []
    errors: list[ScanError] = []
    roots = scan_roots(include_system)

    for root in roots:
        if not root.exists():
            continue
        if is_excluded(root):
            continue

        for candidate in top_level_candidates(root, errors):
            if is_excluded(candidate):
                continue

            # Do not follow symlinks; report them as skipped rather than inspect targets.
            if candidate.is_symlink():
                continue

            try:
                st = candidate.stat(follow_symlinks=False)
            except OSError as exc:
                errors.append(ScanError(str(candidate), str(exc)))
                continue

            # Protected files/directories are never classified as cleanup candidates.
            protection = protected_reason(candidate)
            if protection:
                findings.append(Finding(
                    category="protected_or_personal",
                    status="PROTECTED",
                    path=str(candidate),
                    size_bytes=st.st_size if candidate.is_file() else directory_size(candidate, errors),
                    modified=datetime.fromtimestamp(st.st_mtime).astimezone().isoformat(timespec="seconds"),
                    age_days=max(0, int((NOW - st.st_mtime) / DAY)),
                    reason=protection,
                ))
                continue

            size = st.st_size if candidate.is_file() else directory_size(candidate, errors)
            newest = latest_mtime(candidate, errors) if candidate.is_dir() else st.st_mtime
            age = max(0, int((NOW - newest) / DAY)) if newest else None
            modified = datetime.fromtimestamp(newest).astimezone().isoformat(timespec="seconds") if newest else "unknown"

            matches = app_matches_folder(candidate.name, apps)
            bundle_id = matches[0]["bundle_id"] if len(matches) == 1 else ""
            app_hint = matches[0]["name"] if len(matches) == 1 else ""

            # Cache scan: candidates are old only if every observed item is old.
            is_cache_root = root.name.lower() in CACHE_HINTS or "cache" in root.name.lower()
            if is_cache_root:
                if age is not None and age >= old_days:
                    findings.append(Finding(
                        category="cache",
                        status="REVIEW_OLD_CACHE",
                        path=str(candidate),
                        size_bytes=size,
                        modified=modified,
                        age_days=age,
                        reason=f"Old cache candidate (>= {old_days} days); age alone does not prove it is safe",
                        app_hint=app_hint,
                        bundle_id=bundle_id,
                    ))
                else:
                    findings.append(Finding(
                        category="cache",
                        status="KEEP_RECENT_OR_UNCERTAIN",
                        path=str(candidate),
                        size_bytes=size,
                        modified=modified,
                        age_days=age,
                        reason="Recent or uncertain cache; retained",
                        app_hint=app_hint,
                        bundle_id=bundle_id,
                    ))
                continue

            # Only mark as orphan when folder has a plausible app-like name and no app match.
            # Even then, status is REVIEW, never SAFE_TO_DELETE.
            looks_app_specific = (
                candidate.is_dir()
                and (
                    "." in candidate.name
                    or candidate.name.lower().endswith(("helper", "updater", "agent"))
                )
            )
            if looks_app_specific and not matches:
                findings.append(Finding(
                    category="possible_app_leftover",
                    status="REVIEW_POSSIBLE_ORPHAN",
                    path=str(candidate),
                    size_bytes=size,
                    modified=modified,
                    age_days=age,
                    reason="App-like folder with no installed-app name match; ownership must be verified",
                ))
            elif matches:
                findings.append(Finding(
                    category="installed_app_data",
                    status="KEEP_INSTALLED_APP_DATA",
                    path=str(candidate),
                    size_bytes=size,
                    modified=modified,
                    age_days=age,
                    reason="Possible data for an installed app; retained",
                    app_hint=app_hint,
                    bundle_id=bundle_id,
                ))

    return findings, errors, apps


def write_reports(findings: list[Finding], errors: list[ScanError], apps: list[dict], out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    json_path = out_dir / f"maccleaner-report-{stamp}.json"
    csv_path = out_dir / f"maccleaner-report-{stamp}.csv"

    payload = {
        "tool": "MacCleaner",
        "version": VERSION,
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(),
        "mode": "READ_ONLY_NO_DELETION",
        "findings": [asdict(x) for x in findings],
        "errors": [asdict(x) for x in errors],
        "installed_apps": apps,
    }
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    with csv_path.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=list(asdict(findings[0]).keys()) if findings else [
            "category", "status", "path", "size_bytes", "modified", "age_days", "reason", "app_hint", "bundle_id"
        ])
        writer.writeheader()
        for item in findings:
            writer.writerow(asdict(item))

    return json_path, csv_path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only macOS analyzer for possible removed-app leftovers and old caches."
    )
    parser.add_argument("--old-days", type=int, default=30, help="Mark cache trees old when newest item is at least this many days old (default: 30).")
    parser.add_argument("--include-system", action="store_true", help="Also inspect selected /Library locations. No sudo; inaccessible items are skipped.")
    parser.add_argument("--output", default=str(Path.cwd() / "MacCleaner-Reports"), help="Report output directory.")
    args = parser.parse_args()

    if args.old_days < 1:
        parser.error("--old-days must be at least 1")

    print(f"\nMacCleaner {VERSION} — READ-ONLY SCAN")
    print("No files will be deleted, moved, renamed, or modified.\n")
    print("Scanning installed applications...")
    findings, errors, apps = scan(args.old_days, args.include_system)

    json_path, csv_path = write_reports(findings, errors, apps, Path(args.output))

    totals: dict[str, int] = {}
    counts: dict[str, int] = {}
    for item in findings:
        totals[item.status] = totals.get(item.status, 0) + item.size_bytes
        counts[item.status] = counts.get(item.status, 0) + 1

    print(f"Installed app bundles found: {len(apps)}")
    print(f"Findings: {len(findings)} | Scan/access errors: {len(errors)}")
    print("\nSummary:")
    for status in sorted(totals):
        print(f"  {status:30} {counts[status]:5} item(s)  {human_size(totals[status])}")
    print(f"\nJSON report: {json_path}")
    print(f"CSV report:  {csv_path}")
    print("\nIMPORTANT: This first version is analysis-only. No item is automatically safe to delete.")
    print("Review the report before we implement a separate, carefully gated cleanup stage.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
