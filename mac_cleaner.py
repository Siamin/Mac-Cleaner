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

VERSION = "0.5"
HOME = Path.home()
DAY = 86400
MIN_DISPLAY_SIZE_BYTES = 200 * 1024 * 1024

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



def installed_app_inventory():
    """
    Build an inventory of installed macOS .app bundles.
    Read-only: reads bundle Info.plist files only.
    """
    import plistlib

    roots = [
        "/Applications",
        os.path.expanduser("~/Applications"),
        "/System/Applications",
        "/System/Applications/Utilities",
    ]

    apps = []
    seen_paths = set()

    for root in roots:
        if not os.path.isdir(root):
            continue

        for current, dirs, files in os.walk(root, followlinks=False):
            dirs[:] = [
                d for d in dirs
                if not os.path.islink(os.path.join(current, d))
            ]

            # An .app is a bundle. Do not descend into its internal folders.
            app_dirs = [d for d in dirs if d.lower().endswith(".app")]

            for app_dir in app_dirs:
                app_path = os.path.join(current, app_dir)

                if app_path in seen_paths:
                    continue
                seen_paths.add(app_path)

                plist_path = os.path.join(
                    app_path, "Contents", "Info.plist"
                )

                try:
                    with open(plist_path, "rb") as file:
                        info = plistlib.load(file)

                    apps.append({
                        "name": (
                            info.get("CFBundleDisplayName")
                            or info.get("CFBundleName")
                            or app_dir[:-4]
                        ),
                        "bundle_id": info.get("CFBundleIdentifier"),
                        "path": app_path,
                        "version": info.get("CFBundleShortVersionString"),
                    })

                except (OSError, plistlib.InvalidFileException, ValueError):
                    apps.append({
                        "name": app_dir[:-4],
                        "bundle_id": None,
                        "path": app_path,
                        "version": None,
                    })

                # Do not descend inside this app bundle.
                dirs.remove(app_dir)

    return apps


def _normalise_app_name(value):
    """Normalise names for conservative name matching."""
    return "".join(
        char.lower() for char in str(value)
        if char.isalnum()
    )


def match_installed_apps(folder_name, apps):
    """
    Match a folder against installed app names and bundle identifiers.
    Returns matching app records; does not infer that unmatched data is safe.
    """
    folder = _normalise_app_name(folder_name)
    matches = []

    for app in apps:
        app_name = _normalise_app_name(app.get("name") or "")
        bundle_id = _normalise_app_name(app.get("bundle_id") or "")

        if not folder:
            continue

        if folder == app_name or folder == bundle_id:
            matches.append(app)

    return matches


def classify_application_relation(path, apps):
    """
    Return an application-presence status for a scanned folder.
    A missing match is deliberately NOT labelled as safe to delete.
    """
    name = os.path.basename(os.path.normpath(path))
    matches = match_installed_apps(name, apps)

    if matches:
        return {
            "status": "installed_app_found",
            "label": "اپلیکیشن نصب‌شده پیدا شد",
            "matches": matches,
            "user_message": (
                "این پوشه با یک اپلیکیشن نصب‌شده مرتبط است. "
                "حذف آن فقط پس از بررسی و تأیید کاربر مجاز است."
            ),
            "deletion_recommendation": "requires_user_approval",
        }

    # macOS-owned identifiers are not treated as orphaned applications.
    if name.startswith("com.apple."):
        return {
            "status": "system_component",
            "label": "مؤلفهٔ سیستمی macOS",
            "matches": [],
            "user_message": (
                "این پوشه به یک مؤلفهٔ سیستمی اپل شباهت دارد؛ "
                "حذف آن پیشنهاد نمی‌شود."
            ),
            "deletion_recommendation": "do_not_recommend",
        }

    return {
        "status": "not_found_in_app_inventory",
        "label": "اپلیکیشن مرتبط پیدا نشد",
        "matches": [],
        "user_message": (
            "اپلیکیشن مرتبط در مسیرهای بررسی‌شده پیدا نشد. "
            "ممکن است این پوشه باقی‌ماندهٔ نصب قبلی باشد. "
            "پیش از حذف، محتوای آن را بررسی کنید؛ "
            "پیدا نشدن اپلیکیشن به معنی بی‌ارزش بودن اطلاعات نیست."
        ),
        "deletion_recommendation": "user_review_required",
    }


def build_application_mapping(findings, apps):
    """Create an application-presence report for all displayed findings."""
    mapping = []

    for finding in findings:
        relation = classify_application_relation(finding.path, apps)

        mapping.append({
            "path": finding.path,
            "size_bytes": finding.size_bytes,
            "application_check": relation,
        })

    return mapping


def print_application_mapping(mapping):
    print("\nAPPLICATION PRESENCE CHECK")
    print("=" * 100)

    for item in mapping:
        relation = item["application_check"]

        print(f"\n{human_size(item['size_bytes']):>10}  {item['path']}")
        print(f"  Status: {relation['label']}")
        print(f"  Advice: {relation['user_message']}")

        for app in relation["matches"]:
            print(
                f"  Matched app: {app['name']} "
                f"| Bundle ID: {app['bundle_id']} "
                f"| Path: {app['path']}"
            )

def deep_analyze(path: Path, top_n: int = 10) -> dict:
    """Read-only deep analysis of one finding. Never follows symlinks."""

    total_bytes = 0
    file_count = 0
    directory_count = 0
    extension_stats = {}
    child_stats = {}
    largest_files = []
    errors = []

    def get_extension(file_path: Path) -> str:
        return file_path.suffix.lower() or "[no extension]"

    try:
        root_stat = path.stat(follow_symlinks=False)

        if path.is_symlink():
            return {"path": str(path), "error": "Symbolic links are not analyzed"}

        if path.is_file():
            total_bytes = root_stat.st_size
            file_count = 1

            ext = get_extension(path)
            extension_stats[ext] = {
                "file_count": 1,
                "size_bytes": root_stat.st_size
            }

            largest_files.append({
                "name": path.name,
                "path": str(path),
                "size_bytes": root_stat.st_size,
                "size_human": human_size(root_stat.st_size)
            })

        elif path.is_dir():
            stack = [path]

            while stack:
                current = stack.pop()

                try:
                    with os.scandir(current) as entries:
                        for entry in entries:
                            candidate = Path(entry.path)

                            try:
                                if entry.is_symlink() or is_excluded(candidate):
                                    continue

                                st = entry.stat(follow_symlinks=False)

                                relative = candidate.relative_to(path)
                                child_name = relative.parts[0]

                                bucket = child_stats.setdefault(
                                    child_name,
                                    {
                                        "name": child_name,
                                        "size_bytes": 0,
                                        "file_count": 0,
                                        "directory_count": 0
                                    }
                                )

                                if entry.is_dir(follow_symlinks=False):
                                    directory_count += 1

                                    if len(relative.parts) == 1:
                                        bucket["directory_count"] += 1

                                    stack.append(candidate)

                                elif entry.is_file(follow_symlinks=False):
                                    size = st.st_size

                                    total_bytes += size
                                    file_count += 1

                                    bucket["size_bytes"] += size
                                    bucket["file_count"] += 1

                                    ext = get_extension(candidate)
                                    ext_item = extension_stats.setdefault(
                                        ext,
                                        {"file_count": 0, "size_bytes": 0}
                                    )

                                    ext_item["file_count"] += 1
                                    ext_item["size_bytes"] += size

                                    largest_files.append({
                                        "name": candidate.name,
                                        "path": str(candidate),
                                        "size_bytes": size,
                                        "size_human": human_size(size)
                                    })

                                    largest_files.sort(
                                        key=lambda x: x["size_bytes"],
                                        reverse=True
                                    )
                                    del largest_files[top_n:]

                            except OSError as exc:
                                errors.append({
                                    "path": str(candidate),
                                    "error": str(exc)
                                })

                except OSError as exc:
                    errors.append({
                        "path": str(current),
                        "error": str(exc)
                    })

    except OSError as exc:
        return {
            "path": str(path),
            "error": str(exc)
        }

    largest_children = sorted(
        child_stats.values(),
        key=lambda x: x["size_bytes"],
        reverse=True
    )[:top_n]

    for item in largest_children:
        item["size_human"] = human_size(item["size_bytes"])

    largest_extensions = sorted(
        [
            {
                "extension": ext,
                **data,
                "size_human": human_size(data["size_bytes"])
            }
            for ext, data in extension_stats.items()
        ],
        key=lambda x: x["size_bytes"],
        reverse=True
    )[:top_n]

    return {
        "path": str(path),
        "total_size_bytes": total_bytes,
        "total_size_human": human_size(total_bytes),
        "file_count": file_count,
        "directory_count": directory_count,
        "largest_children": largest_children,
        "extensions": largest_extensions,
        "largest_files": largest_files,
        "scan_error_count": len(errors),
        "scan_errors": errors[:20]
    }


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


def write_reports(
    findings: list[Finding],
    errors: list[ScanError],
    apps: list[dict],
    roots: list[dict],
    diagnostics: dict,
    out_dir: Path,
    deep_analysis: dict
) -> tuple[Path, Path]:

    out_dir.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")

    jp = out_dir / f"maccleaner-report-{stamp}.json"
    cp = out_dir / f"maccleaner-report-{stamp}.csv"

    display_findings = [
        item for item in findings
        if item.size_bytes >= MIN_DISPLAY_SIZE_BYTES
    ]

    payload = {
        "tool": "MacCleaner",
        "version": VERSION,
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(),
        "mode": "READ_ONLY_NO_DELETION",
        "safety_policy": "No automatic orphan detection and no cleanup actions",

        "minimum_display_size_bytes": MIN_DISPLAY_SIZE_BYTES,
        "findings_total_count": len(findings),
        "findings_displayed_count": len(display_findings),

        "root_summary": roots,
        "findings": [asdict(x) for x in display_findings],
        "deep_analysis": deep_analysis,

        "errors": [asdict(x) for x in errors],
        "installed_apps": apps,
        "storage_diagnostics": diagnostics
    }

    jp.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )

    fields = list(Finding.__dataclass_fields__.keys())

    with cp.open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(asdict(x) for x in display_findings)

    return jp, cp


def write_application_report(mapping, apps):
    import json
    from datetime import datetime

    report_dir = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "MacCleaner-Reports",
    )
    os.makedirs(report_dir, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    report_path = os.path.join(
        report_dir,
        f"maccleaner-app-mapping-{timestamp}.json",
    )

    report = {
        "version": VERSION,
        "generated_at": datetime.now().isoformat(),
        "mode": "READ_ONLY",
        "installed_app_count": len(apps),
        "findings": mapping,
    }

    with open(report_path, "w", encoding="utf-8") as file:
        json.dump(report, file, ensure_ascii=False, indent=2)

    print(f"\nApplication mapping report: {report_path}")

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only macOS System Data and Library storage analyzer"
    )

    parser.add_argument(
        "--output",
        default=str(Path.cwd() / "MacCleaner-Reports"),
        help="Report output directory"
    )

    args = parser.parse_args()

    if platform.system() != "Darwin":
        print(
            "WARNING: MacCleaner is designed for macOS; "
            "macOS-specific storage diagnostics will be skipped."
        )

    print(f"\nMacCleaner {VERSION} — READ-ONLY STORAGE ANALYSIS")
    print(
        "No files will be deleted, moved, renamed, or modified. "
        "Do not run with sudo.\n"
    )

    findings, errors, apps, roots = scan()
    diagnostics = storage_diagnostics()

    display_findings = [
        item for item in findings
        if item.size_bytes >= MIN_DISPLAY_SIZE_BYTES
    ]

    print(f"Analyzing {len(display_findings)} largest file findings...")

    deep_analysis = {}

    for index, item in enumerate(display_findings, start=1):
        print(
            f"  [{index}/{len(display_findings)}] "
            f"{Path(item.path).name}"
        )

        deep_analysis[item.path] = deep_analyze(Path(item.path))

    jp, cp = write_reports(
        findings,
        errors,
        apps,
        roots,
        diagnostics,
        Path(args.output),
        deep_analysis
    )

    totals: dict[str, int] = {}
    counts: dict[str, int] = {}

    write_application_report(application_mapping, installed_apps)

    for item in findings:
        totals[item.classification] = (
            totals.get(item.classification, 0) + item.size_bytes
        )
        counts[item.classification] = (
            counts.get(item.classification, 0) + 1
        )

    print(
        f"\nInstalled app bundles: {len(apps)} | "
        f"Total findings: {len(findings)} | "
        f"Displayed findings: {len(display_findings)} | "
        f"Unique scan errors: {len(errors)}"
    )

    print(
        f"\nMinimum displayed size: "
        f"{human_size(MIN_DISPLAY_SIZE_BYTES)}"
    )

    print("\nDeep Analysis Results:")

    for item in display_findings:
        result = deep_analysis[item.path]

        if "error" in result:
            print(f"\n{Path(item.path).name}: {result['error']}")
            continue

        print(f"\n{'=' * 70}")
        print(f"ITEM: {Path(item.path).name}")
        print(f"PATH: {item.path}")
        print(f"TOTAL SIZE: {result['total_size_human']}")
        print(f"FILES: {result['file_count']}")
        print(f"DIRECTORIES: {result['directory_count']}")
        print(f"ANALYSIS ERRORS: {result['scan_error_count']}")

        print("\nLargest subfolders:")

        for child in result["largest_children"][:5]:
            print(
                f"  {child['size_human']:>12}  "
                f"{child['name']} "
                f"({child['file_count']} files)"
            )

        print("\nLargest file types:")

        for ext in result["extensions"][:5]:
            print(
                f"  {ext['size_human']:>12}  "
                f"{ext['extension']} "
                f"({ext['file_count']} files)"
            )

        print("\nLargest files:")

        for file in result["largest_files"][:5]:
            print(
                f"  {file['size_human']:>12}  "
                f"{file['path']}"
            )

    print("\nClassification totals (all findings):")


    installed_apps = installed_app_inventory()

    application_mapping = build_application_mapping(
        display_findings,
        installed_apps,
    )

    print(
        f"\nInstalled app bundles detected: {len(installed_apps)}"
    )

    print_application_mapping(application_mapping)


    for key in sorted(totals):
        print(
            f"  {key:30} "
            f"{counts[key]:5} item(s)  "
            f"{human_size(totals[key])}"
        )

    print(f"\nJSON report: {jp}")
    print(f"CSV report:  {cp}")

    print(
        "\nIMPORTANT: READ-ONLY ANALYSIS. "
        "No files were deleted or modified."
    )

    return 0



if __name__ == "__main__":
    raise SystemExit(main())
