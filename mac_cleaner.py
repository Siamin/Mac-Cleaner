#!/usr/bin/env python3
"""
MacCleaner 0.6 — read-only macOS full-storage analyzer.

Scans accessible storage paths recursively from the filesystem root.
Includes user folders, applications, libraries, projects, and mounted
external volumes.

The scanner reads filesystem metadata only. It never reads file contents
for analysis and never deletes, moves, renames, or modifies scanned files.

Run without sudo.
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


# ============================================================
# CONFIGURATION
# ============================================================

VERSION = "0.6"

HOME = Path.home()
DAY = 86400

MIN_DISPLAY_SIZE_BYTES = 200 * 1024 * 1024
DEEP_ANALYSIS_TOP_N = 10

# Scan the filesystem root.
SCAN_ROOT = Path("/")

# Maximum number of largest findings to deep-analyze.
MAX_DEEP_ANALYSIS_ITEMS = 30

APP_DIRS = [
    Path("/Applications"),
    HOME / "Applications",
    Path("/System/Applications"),
    Path("/System/Applications/Utilities"),
]

# Sensitive locations are excluded from traversal.
# This protects private application databases and personal records.
EXCLUDED_NAMES = {
    "keychains",
    "keychain",
    "mail",
    "messages",
    "safari",
    "mobile documents",
    "clouddocs",
    "cloudstorage",
    "addressbook",
    "calendars",
    "photos",
    "health",
    "homekit",
    "callhistorytransactions",
    "knowledge",
    "fileprovider",
}

# macOS virtual/system-managed paths that should not be recursively scanned.
EXCLUDED_PREFIXES = [
    Path("/dev"),
    Path("/proc"),
    Path("/net"),
    Path("/Network"),

    # APFS Data is exposed through macOS firmlinks in normal paths.
    # Scanning it separately can double-count the same data.
    Path("/System/Volumes/Data"),

    # Internal APFS support volumes.
    Path("/System/Volumes/Preboot"),
    Path("/System/Volumes/Recovery"),
    Path("/System/Volumes/Update"),
    Path("/System/Volumes/VM"),
    Path("/System/Volumes/iSCPreboot"),

    # Sensitive system databases and virtual memory.
    Path("/private/var/db"),
    Path("/private/var/vm"),

    # Sensitive user data.
    HOME / "Library/Keychains",
    HOME / "Library/Mail",
    HOME / "Library/Messages",
    HOME / "Library/Photos",
    HOME / "Library/Mobile Documents",
]

# These are not treated as ordinary application data.
SYSTEM_COMPONENT_PREFIXES = (
    "com.apple.",
)


# ============================================================
# DATA MODELS
# ============================================================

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


# ============================================================
# GENERAL HELPERS
# ============================================================

def human_size(number: int | float) -> str:
    value = float(number)

    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if value < 1024 or unit == "PB":
            return f"{value:.2f} {unit}"

        value /= 1024

    return f"{value:.2f} PB"


def normalise_path(path: Path) -> Path:
    try:
        return path.resolve(strict=False)
    except (OSError, RuntimeError):
        return path


def is_excluded(path: Path) -> bool:
    """
    Return True when a path belongs to an explicitly excluded location.
    """

    try:
        resolved = normalise_path(path)
    except Exception:
        resolved = path

    for prefix in EXCLUDED_PREFIXES:
        try:
            prefix_resolved = normalise_path(prefix)

            if (
                resolved == prefix_resolved
                or prefix_resolved in resolved.parents
            ):
                return True

        except (OSError, RuntimeError):
            continue

    for part in path.parts:
        if part.lower() in EXCLUDED_NAMES:
            return True

    return False


def format_timestamp(timestamp: float) -> str:
    if not timestamp:
        return "unknown"

    try:
        return datetime.fromtimestamp(
            timestamp
        ).astimezone().isoformat(timespec="seconds")

    except (OSError, OverflowError, ValueError):
        return "unknown"


def age_in_days(timestamp: float) -> int | None:
    if not timestamp:
        return None

    return max(0, int((time.time() - timestamp) / DAY))


# ============================================================
# APPLICATION INVENTORY
# ============================================================

def installed_app_inventory() -> list[dict]:
    """
    Inventory installed .app bundles in common macOS application roots.

    This inventory is separate from the storage scan.
    """

    apps = []
    seen_paths = set()

    for root in APP_DIRS:
        if not root.is_dir():
            continue

        for current, dirs, files in os.walk(
            root,
            followlinks=False,
        ):
            dirs[:] = [
                directory
                for directory in dirs
                if not os.path.islink(
                    os.path.join(current, directory)
                )
            ]

            app_dirs = [
                directory
                for directory in dirs
                if directory.lower().endswith(".app")
            ]

            for app_dir in app_dirs:
                app_path = os.path.join(current, app_dir)

                if app_path in seen_paths:
                    continue

                seen_paths.add(app_path)

                plist_path = os.path.join(
                    app_path,
                    "Contents",
                    "Info.plist",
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
                        "bundle_id": info.get(
                            "CFBundleIdentifier"
                        ),
                        "path": app_path,
                        "version": info.get(
                            "CFBundleShortVersionString"
                        ),
                    })

                except (
                    OSError,
                    plistlib.InvalidFileException,
                    ValueError,
                ):
                    apps.append({
                        "name": app_dir[:-4],
                        "bundle_id": None,
                        "path": app_path,
                        "version": None,
                    })

                # Do not recursively scan inside an app bundle
                # during application inventory.
                dirs.remove(app_dir)

    return apps


def _normalise_app_name(value: str) -> str:
    return "".join(
        character.lower()
        for character in str(value)
        if character.isalnum()
    )


APP_ALIAS_GROUPS = [
    {
        "googlechrome",
        "chrome",
    },
    {
        "visualstudiocode",
        "code",
    },
    {
        "telegram",
        "telegramdesktop",
    },
    {
        "androidstudio",
        "androidstudio2023",
        "androidstudio2024",
        "androidstudio2025",
    },
]


def app_names_are_related(first: str, second: str) -> bool:
    first = _normalise_app_name(first)
    second = _normalise_app_name(second)

    if not first or not second:
        return False

    if first == second:
        return True

    for group in APP_ALIAS_GROUPS:
        if first in group and second in group:
            return True

    # Android Studio data folders can contain version suffixes.
    if (
        first.startswith("androidstudio")
        and second == "androidstudio"
    ):
        return True

    if (
        second.startswith("androidstudio")
        and first == "androidstudio"
    ):
        return True

    return False


def match_installed_apps(
    folder_name: str,
    apps: list[dict],
) -> list[dict]:

    matches = []

    normalized_folder = _normalise_app_name(folder_name)

    for app in apps:
        app_name = app.get("name") or ""
        bundle_id = app.get("bundle_id") or ""

        normalized_bundle_id = _normalise_app_name(bundle_id)

        if (
            app_names_are_related(folder_name, app_name)
            or normalized_bundle_id == normalized_folder
        ):
            matches.append(app)

    return matches


def classify_application_relation(
    path: str,
    apps: list[dict],
) -> dict:

    name = Path(path).name
    matches = match_installed_apps(name, apps)

    if matches:
        return {
            "status": "installed_app_found",
            "label": "Installed application found",
            "matches": matches,
            "user_message": (
                "A related application was found. "
                "This data may be used by that application. "
                "Deletion requires explicit user approval."
            ),
            "deletion_recommendation": "requires_user_approval",
        }

    if name.startswith(SYSTEM_COMPONENT_PREFIXES):
        return {
            "status": "system_component",
            "label": "Apple system component",
            "matches": [],
            "user_message": (
                "This appears to be an Apple system component. "
                "Deletion is not recommended."
            ),
            "deletion_recommendation": "do_not_recommend",
        }

    if name in {
        "CoreSimulator",
        "CommandLineTools",
        "DerivedData",
        "DocumentationCache",
        "Archives",
        "Devices",
    }:
        return {
            "status": "developer_component",
            "label": "Developer data or component",
            "matches": [],
            "user_message": (
                "This appears to be developer-related data. "
                "Inspect its contents before considering cleanup."
            ),
            "deletion_recommendation": "user_review_required",
        }

    return {
        "status": "not_found_in_app_inventory",
        "label": "No matching application found",
        "matches": [],
        "user_message": (
            "No matching application was found in the checked "
            "application inventory. This does not prove that the "
            "data is orphaned or safe to delete. Inspect it first."
        ),
        "deletion_recommendation": "user_review_required",
    }


def build_application_mapping(
    findings: list[Finding],
    apps: list[dict],
    deep_analysis: dict,
) -> list[dict]:

    mapping = []

    for finding in findings:
        relation = classify_application_relation(
            finding.path,
            apps,
        )

        subfolder_checks = []

        details = deep_analysis.get(finding.path, {})

        for child in details.get("largest_children", []):
            child_relation = classify_application_relation(
                child["name"],
                apps,
            )

            subfolder_checks.append({
                "name": child["name"],
                "size_bytes": child["size_bytes"],
                "application_check": child_relation,
            })

        mapping.append({
            "path": finding.path,
            "size_bytes": finding.size_bytes,
            "application_check": relation,
            "subfolder_checks": subfolder_checks,
        })

    return mapping


def print_application_mapping(mapping: list[dict]) -> None:
    print("\nAPPLICATION PRESENCE CHECK")
    print("=" * 100)

    for item in mapping:
        relation = item["application_check"]

        print(
            f"\n{human_size(item['size_bytes']):>10}  "
            f"{item['path']}"
        )

        print(f"  Status: {relation['label']}")
        print(f"  Advice: {relation['user_message']}")

        for app in relation["matches"]:
            print(
                f"  Matched app: {app['name']} "
                f"| Bundle ID: {app['bundle_id']} "
                f"| Path: {app['path']}"
            )

        for child in item["subfolder_checks"]:
            child_relation = child["application_check"]

            print(
                f"    [{human_size(child['size_bytes'])}] "
                f"{child['name']} -> "
                f"{child_relation['label']}"
            )


# ============================================================
# STORAGE CLASSIFICATION
# ============================================================

def classify_storage_path(path: Path) -> tuple[str, str, str]:
    """
    Classify top-level storage findings conservatively.
    """

    name = path.name.lower()

    if name == "applications":
        return (
            "PROTECTED_APPLICATIONS",
            "Installed applications and their resources; preserve",
            "SYSTEM_STORAGE",
        )

    if name == "users":
        return (
            "PROTECTED_USER_DATA",
            "User folders may contain personal files and projects; preserve",
            "USER_STORAGE",
        )

    if name == "library":
        return (
            "PROTECTED_SYSTEM_DATA",
            "System and application support data; inspect carefully",
            "SYSTEM_STORAGE",
        )

    if name == "system":
        return (
            "PROTECTED_OS_DATA",
            "macOS system files; do not recommend deletion",
            "SYSTEM_STORAGE",
        )

    if name == "volumes":
        return (
            "EXTERNAL_AND_MOUNTED_STORAGE",
            "Mounted volumes may contain personal or backup data; inspect",
            "MOUNTED_STORAGE",
        )

    if name == "private":
        return (
            "PROTECTED_SYSTEM_DATA",
            "Private system data; inspect carefully",
            "SYSTEM_STORAGE",
        )

    if name == "usr":
        return (
            "PROTECTED_OS_DATA",
            "Operating system and command-line resources; preserve",
            "SYSTEM_STORAGE",
        )

    if name == "opt":
        return (
            "APPLICATION_AND_TOOL_DATA",
            "Third-party applications and tools may be stored here",
            "SYSTEM_STORAGE",
        )

    return (
        "GENERAL_STORAGE_REVIEW",
        "Storage contents require inspection before any cleanup",
        "GENERAL_STORAGE",
    )


# ============================================================
# FULL STORAGE SCANNER
# ============================================================

def scan_full_storage() -> tuple[
    list[Finding],
    list[ScanError],
    list[dict],
]:
    """
    Recursively scan accessible paths starting at /.

    Each finding represents one immediate child of the filesystem root.
    Nested paths are included in their parent finding's total.

    Symlinks are never followed.
    Directory identities are tracked to reduce duplicate traversal.
    """

    errors: set[tuple[str, str]] = set()

    # Each first-level root gets one aggregate.
    buckets: dict[str, dict] = {}

    visited_directories: set[tuple[int, int]] = set()

    stack: list[Path] = [SCAN_ROOT]

    print("\nFULL STORAGE SCAN")
    print("=" * 100)
    print("Starting recursive metadata scan from filesystem root...")
    print("This operation may take a long time.\n")

    scanned_files = 0
    scanned_directories = 0
    skipped_symlinks = 0

    while stack:
        current = stack.pop()

        try:
            if is_excluded(current):
                continue

            current_stat = current.stat(
                follow_symlinks=False
            )

            if current.is_symlink():
                skipped_symlinks += 1
                continue

            if not current.is_dir():
                continue

            identity = (
                current_stat.st_dev,
                current_stat.st_ino,
            )

            if identity in visited_directories:
                continue

            visited_directories.add(identity)
            scanned_directories += 1

            if current == SCAN_ROOT:
                relative_parts = ()
            else:
                try:
                    relative_parts = current.relative_to(
                        SCAN_ROOT
                    ).parts
                except ValueError:
                    continue

            if relative_parts:
                bucket_name = relative_parts[0]
                bucket_path = str(SCAN_ROOT / bucket_name)

                bucket = buckets.setdefault(
                    bucket_path,
                    {
                        "path": bucket_path,
                        "size_bytes": 0,
                        "file_count": 0,
                        "directory_count": 0,
                        "newest_mtime": 0.0,
                    },
                )

                bucket["directory_count"] += 1
                bucket["newest_mtime"] = max(
                    bucket["newest_mtime"],
                    current_stat.st_mtime,
                )

            try:
                with os.scandir(current) as entries:
                    for entry in entries:
                        candidate = Path(entry.path)

                        try:
                            if entry.is_symlink():
                                skipped_symlinks += 1
                                continue

                            if is_excluded(candidate):
                                continue

                            stat_result = entry.stat(
                                follow_symlinks=False
                            )

                            if current == SCAN_ROOT:
                                bucket_name = entry.name
                                bucket_path = str(
                                    SCAN_ROOT / bucket_name
                                )

                                bucket = buckets.setdefault(
                                    bucket_path,
                                    {
                                        "path": bucket_path,
                                        "size_bytes": 0,
                                        "file_count": 0,
                                        "directory_count": 0,
                                        "newest_mtime": 0.0,
                                    },
                                )

                                bucket["newest_mtime"] = max(
                                    bucket["newest_mtime"],
                                    stat_result.st_mtime,
                                )

                            if entry.is_dir(
                                follow_symlinks=False
                            ):
                                stack.append(candidate)

                            elif entry.is_file(
                                follow_symlinks=False
                            ):
                                scanned_files += 1

                                bucket["size_bytes"] += (
                                    stat_result.st_size
                                )

                                bucket["file_count"] += 1

                                bucket["newest_mtime"] = max(
                                    bucket["newest_mtime"],
                                    stat_result.st_mtime,
                                )

                        except OSError as exc:
                            errors.add((
                                str(candidate),
                                str(exc),
                            ))

            except OSError as exc:
                errors.add((
                    str(current),
                    str(exc),
                ))

        except OSError as exc:
            errors.add((
                str(current),
                str(exc),
            ))

        if scanned_directories and scanned_directories % 10000 == 0:
            print(
                f"  Scanned directories: {scanned_directories:,} "
                f"| Files: {scanned_files:,} "
                f"| Errors: {len(errors):,}"
            )

    findings = []

    for bucket_path, data in buckets.items():
        path = Path(bucket_path)

        classification, reason, group = (
            classify_storage_path(path)
        )

        newest = data["newest_mtime"]

        findings.append(
            Finding(
                root_group=group,
                classification=classification,
                path=bucket_path,
                size_bytes=data["size_bytes"],
                modified=format_timestamp(newest),
                age_days=age_in_days(newest),
                reason=reason,
            )
        )

    findings.sort(
        key=lambda item: item.size_bytes,
        reverse=True,
    )

    root_summary = []

    for bucket_path, data in sorted(
        buckets.items(),
        key=lambda item: item[1]["size_bytes"],
        reverse=True,
    ):
        root_summary.append({
            "path": bucket_path,
            "size_bytes": data["size_bytes"],
            "size_human": human_size(
                data["size_bytes"]
            ),
            "file_count": data["file_count"],
            "directory_count": data["directory_count"],
        })

    scan_metadata = {
        "scan_root": str(SCAN_ROOT),
        "scanned_files": scanned_files,
        "scanned_directories": scanned_directories,
        "skipped_symlinks": skipped_symlinks,
        "unique_scan_errors": len(errors),
        "excluded_prefixes": [
            str(path) for path in EXCLUDED_PREFIXES
        ],
        "excluded_names": sorted(EXCLUDED_NAMES),
        "scan_policy": (
            "Read-only metadata scan; no file contents read; "
            "no symlink traversal; no deletion or modification"
        ),
    }

    print("\nFULL STORAGE SCAN COMPLETED")
    print(f"Directories scanned: {scanned_directories:,}")
    print(f"Files scanned:       {scanned_files:,}")
    print(f"Symlinks skipped:    {skipped_symlinks:,}")
    print(f"Scan errors:         {len(errors):,}")

    scan_errors = [
        ScanError(path, error)
        for path, error in sorted(errors)
    ]

    return findings, scan_errors, root_summary, scan_metadata


# ============================================================
# DEEP ANALYSIS
# ============================================================

def deep_analyze(
    path: Path,
    top_n: int = DEEP_ANALYSIS_TOP_N,
) -> dict:
    """
    Analyze one finding recursively.

    This is a second metadata pass over the selected finding.
    """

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
        root_stat = path.stat(
            follow_symlinks=False
        )

        if path.is_symlink():
            return {
                "path": str(path),
                "error": "Symbolic links are not analyzed",
            }

        if path.is_file():
            total_bytes = root_stat.st_size
            file_count = 1

            extension = get_extension(path)

            extension_stats[extension] = {
                "file_count": 1,
                "size_bytes": root_stat.st_size,
            }

            largest_files.append({
                "name": path.name,
                "path": str(path),
                "size_bytes": root_stat.st_size,
                "size_human": human_size(
                    root_stat.st_size
                ),
            })

        elif path.is_dir():
            stack = [path]
            visited = set()

            while stack:
                current = stack.pop()

                try:
                    current_stat = current.stat(
                        follow_symlinks=False
                    )

                    identity = (
                        current_stat.st_dev,
                        current_stat.st_ino,
                    )

                    if identity in visited:
                        continue

                    visited.add(identity)

                    with os.scandir(current) as entries:
                        for entry in entries:
                            candidate = Path(entry.path)

                            try:
                                if entry.is_symlink():
                                    continue

                                if is_excluded(candidate):
                                    continue

                                stat_result = entry.stat(
                                    follow_symlinks=False
                                )

                                relative = candidate.relative_to(
                                    path
                                )

                                child_name = relative.parts[0]

                                bucket = child_stats.setdefault(
                                    child_name,
                                    {
                                        "name": child_name,
                                        "size_bytes": 0,
                                        "file_count": 0,
                                        "directory_count": 0,
                                    },
                                )

                                if entry.is_dir(
                                    follow_symlinks=False
                                ):
                                    directory_count += 1

                                    if len(relative.parts) == 1:
                                        bucket["directory_count"] += 1

                                    stack.append(candidate)

                                elif entry.is_file(
                                    follow_symlinks=False
                                ):
                                    size = stat_result.st_size

                                    total_bytes += size
                                    file_count += 1

                                    bucket["size_bytes"] += size
                                    bucket["file_count"] += 1

                                    extension = get_extension(
                                        candidate
                                    )

                                    ext_item = extension_stats.setdefault(
                                        extension,
                                        {
                                            "file_count": 0,
                                            "size_bytes": 0,
                                        },
                                    )

                                    ext_item["file_count"] += 1
                                    ext_item["size_bytes"] += size

                                    largest_files.append({
                                        "name": candidate.name,
                                        "path": str(candidate),
                                        "size_bytes": size,
                                        "size_human": human_size(size),
                                    })

                                    largest_files.sort(
                                        key=lambda item: item["size_bytes"],
                                        reverse=True,
                                    )

                                    del largest_files[top_n:]

                            except OSError as exc:
                                errors.append({
                                    "path": str(candidate),
                                    "error": str(exc),
                                })

                except OSError as exc:
                    errors.append({
                        "path": str(current),
                        "error": str(exc),
                    })

    except OSError as exc:
        return {
            "path": str(path),
            "error": str(exc),
        }

    largest_children = sorted(
        child_stats.values(),
        key=lambda item: item["size_bytes"],
        reverse=True,
    )[:top_n]

    for item in largest_children:
        item["size_human"] = human_size(
            item["size_bytes"]
        )

    largest_extensions = sorted(
        [
            {
                "extension": extension,
                **data,
                "size_human": human_size(
                    data["size_bytes"]
                ),
            }
            for extension, data in extension_stats.items()
        ],
        key=lambda item: item["size_bytes"],
        reverse=True,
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
        "scan_errors": errors[:50],
    }


# ============================================================
# STORAGE DIAGNOSTICS
# ============================================================

def run_readonly_command(
    command: list[str],
    timeout: int = 30,
) -> dict:

    try:
        process = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

        return {
            "command": " ".join(command),
            "returncode": process.returncode,
            "stdout": process.stdout[-40000:],
            "stderr": process.stderr[-8000:],
        }

    except (
        OSError,
        subprocess.TimeoutExpired,
    ) as exc:

        return {
            "command": " ".join(command),
            "error": str(exc),
        }


def storage_diagnostics() -> dict:
    if platform.system() != "Darwin":
        return {
            "note": (
                "macOS-specific diagnostics were skipped "
                "because this is not macOS."
            )
        }

    return {
        "filesystem_usage": run_readonly_command(
            ["df", "-h"],
            timeout=30,
        ),
        "apfs_volumes": run_readonly_command(
            ["diskutil", "apfs", "list"],
            timeout=45,
        ),
        "mounted_filesystems": run_readonly_command(
            ["mount"],
            timeout=20,
        ),
        "local_time_machine_snapshots": run_readonly_command(
            ["tmutil", "listlocalsnapshots", "/"],
            timeout=30,
        ),
    }


# ============================================================
# REPORT GENERATION
# ============================================================

def write_reports(
    findings: list[Finding],
    errors: list[ScanError],
    apps: list[dict],
    root_summary: list[dict],
    diagnostics: dict,
    scan_metadata: dict,
    out_dir: Path,
    deep_analysis: dict,
    application_mapping: list[dict],
) -> tuple[Path, Path]:

    out_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    timestamp = datetime.now().strftime(
        "%Y%m%d-%H%M%S"
    )

    json_path = out_dir / (
        f"maccleaner-report-{timestamp}.json"
    )

    csv_path = out_dir / (
        f"maccleaner-report-{timestamp}.csv"
    )

    display_findings = [
        item
        for item in findings
        if item.size_bytes >= MIN_DISPLAY_SIZE_BYTES
    ]

    payload = {
        "tool": "MacCleaner",
        "version": VERSION,
        "generated_at": (
            datetime.now(timezone.utc)
            .astimezone()
            .isoformat()
        ),
        "mode": "READ_ONLY_NO_DELETION",
        "scan_type": "FULL_ACCESSIBLE_STORAGE",
        "safety_policy": {
            "file_deletion": False,
            "file_modification": False,
            "file_movement": False,
            "file_renaming": False,
            "file_content_reading": False,
            "symlink_following": False,
            "sudo_required": False,
            "automatic_orphan_detection": False,
        },
        "minimum_display_size_bytes": (
            MIN_DISPLAY_SIZE_BYTES
        ),
        "findings_total_count": len(findings),
        "findings_displayed_count": len(
            display_findings
        ),
        "scan_metadata": scan_metadata,
        "root_summary": root_summary,
        "findings": [
            asdict(item)
            for item in display_findings
        ],
        "deep_analysis": deep_analysis,
        "application_mapping": application_mapping,
        "errors": [
            asdict(item)
            for item in errors
        ],
        "installed_apps": apps,
        "storage_diagnostics": diagnostics,
        "report_note": (
            "Findings represent top-level filesystem groups. "
            "Do not sum nested findings as independent storage "
            "because parent and child analyses can overlap."
        ),
    }

    json_path.write_text(
        json.dumps(
            payload,
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    fields = list(
        Finding.__dataclass_fields__.keys()
    )

    with csv_path.open(
        "w",
        newline="",
        encoding="utf-8-sig",
    ) as stream:

        writer = csv.DictWriter(
            stream,
            fieldnames=fields,
        )

        writer.writeheader()

        writer.writerows(
            asdict(item)
            for item in display_findings
        )

    return json_path, csv_path


# ============================================================
# CONSOLE OUTPUT
# ============================================================

def print_deep_analysis(
    display_findings: list[Finding],
    deep_analysis: dict,
) -> None:

    print("\nDEEP ANALYSIS RESULTS")
    print("=" * 100)

    for item in display_findings:
        result = deep_analysis.get(
            item.path,
            {},
        )

        if "error" in result:
            print(
                f"\n{Path(item.path).name}: "
                f"{result['error']}"
            )
            continue

        print(f"\n{'=' * 80}")
        print(f"ITEM: {Path(item.path).name}")
        print(f"PATH: {item.path}")
        print(
            f"TOTAL SIZE: "
            f"{result['total_size_human']}"
        )
        print(
            f"FILES: "
            f"{result['file_count']:,}"
        )
        print(
            f"DIRECTORIES: "
            f"{result['directory_count']:,}"
        )
        print(
            f"ANALYSIS ERRORS: "
            f"{result['scan_error_count']:,}"
        )

        print("\nLARGEST SUBFOLDERS")

        for child in result["largest_children"][:10]:
            print(
                f"  {child['size_human']:>12}  "
                f"{child['name']} "
                f"({child['file_count']:,} files)"
            )

        print("\nLARGEST FILE TYPES")

        for extension in result["extensions"][:10]:
            print(
                f"  {extension['size_human']:>12}  "
                f"{extension['extension']} "
                f"({extension['file_count']:,} files)"
            )

        print("\nLARGEST FILES")

        for file in result["largest_files"][:10]:
            print(
                f"  {file['size_human']:>12}  "
                f"{file['path']}"
            )


# ============================================================
# MAIN
# ============================================================

def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only full-storage analyzer for macOS"
        )
    )

    parser.add_argument(
        "--output",
        default=str(
            Path.cwd() / "MacCleaner-Reports"
        ),
        help="Report output directory",
    )

    args = parser.parse_args()

    if platform.system() != "Darwin":
        print(
            "WARNING: MacCleaner is designed for macOS. "
            "Some macOS-specific diagnostics will be skipped."
        )

    print(f"\nMacCleaner {VERSION} — FULL STORAGE ANALYSIS")

    print(
        "READ-ONLY MODE: No files will be deleted, moved, "
        "renamed, or modified."
    )

    print(
        "File contents are not read. "
        "Do not run with sudo.\n"
    )

    # --------------------------------------------------------
    # 1. Application inventory
    # --------------------------------------------------------

    print("Building installed application inventory...")

    apps = installed_app_inventory()

    print(
        f"Installed application bundles: {len(apps):,}"
    )

    # --------------------------------------------------------
    # 2. Full storage scan
    # --------------------------------------------------------

    findings, errors, root_summary, scan_metadata = (
        scan_full_storage()
    )

    # --------------------------------------------------------
    # 3. Storage diagnostics
    # --------------------------------------------------------

    print("\nCollecting storage diagnostics...")

    diagnostics = storage_diagnostics()

    # --------------------------------------------------------
    # 4. Display filter
    # --------------------------------------------------------

    display_findings = [
        item
        for item in findings
        if item.size_bytes >= MIN_DISPLAY_SIZE_BYTES
    ]

    print(
        f"\nTotal top-level findings: {len(findings):,}"
    )

    print(
        f"Findings >= {human_size(MIN_DISPLAY_SIZE_BYTES)}: "
        f"{len(display_findings):,}"
    )

    # --------------------------------------------------------
    # 5. Deep analysis
    # --------------------------------------------------------

    deep_analysis = {}

    deep_items = display_findings[
        :MAX_DEEP_ANALYSIS_ITEMS
    ]

    print(
        f"\nDeep-analyzing {len(deep_items):,} "
        f"largest findings..."
    )

    for index, item in enumerate(
        deep_items,
        start=1,
    ):
        print(
            f"  [{index}/{len(deep_items)}] "
            f"{item.path}"
        )

        deep_analysis[item.path] = deep_analyze(
            Path(item.path),
            DEEP_ANALYSIS_TOP_N,
        )

    # --------------------------------------------------------
    # 6. Application mapping
    # --------------------------------------------------------

    application_mapping = build_application_mapping(
        deep_items,
        apps,
        deep_analysis,
    )

    # --------------------------------------------------------
    # 7. Reports
    # --------------------------------------------------------

    json_path, csv_path = write_reports(
        findings=findings,
        errors=errors,
        apps=apps,
        root_summary=root_summary,
        diagnostics=diagnostics,
        scan_metadata=scan_metadata,
        out_dir=Path(args.output),
        deep_analysis=deep_analysis,
        application_mapping=application_mapping,
    )

    # --------------------------------------------------------
    # 8. Summary
    # --------------------------------------------------------

    print("\nSTORAGE SUMMARY")
    print("=" * 100)

    for item in root_summary:
        print(
            f"{item['size_human']:>12}  "
            f"{item['path']}"
            f" | {item['file_count']:,} files"
            f" | {item['directory_count']:,} directories"
        )

    print_deep_analysis(
        deep_items,
        deep_analysis,
    )

    print_application_mapping(
        application_mapping
    )

    # --------------------------------------------------------
    # 9. Final statistics
    # --------------------------------------------------------

    print("\nSCAN STATISTICS")
    print("=" * 100)

    print(
        f"Directories scanned: "
        f"{scan_metadata['scanned_directories']:,}"
    )

    print(
        f"Files scanned: "
        f"{scan_metadata['scanned_files']:,}"
    )

    print(
        f"Symlinks skipped: "
        f"{scan_metadata['skipped_symlinks']:,}"
    )

    print(
        f"Unique scan errors: "
        f"{len(errors):,}"
    )

    print(
        f"Installed app bundles: "
        f"{len(apps):,}"
    )

    print(
        f"Top-level findings: "
        f"{len(findings):,}"
    )

    print(
        f"Displayed findings: "
        f"{len(display_findings):,}"
    )

    print("\nREPORTS")
    print("=" * 100)

    print(f"JSON report: {json_path}")
    print(f"CSV report:  {csv_path}")

    print(
        "\nIMPORTANT: READ-ONLY ANALYSIS. "
        "No files were deleted, moved, renamed, or modified."
    )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())