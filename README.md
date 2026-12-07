# MacCleaner 0.5 — macOS Storage Analyzer

A conservative, **read-only** Python tool to investigate macOS System Data. It is designed to identify where storage is being used before any cleanup is considered.

## Safety guarantees

- Never deletes, moves, renames, or edits scanned files.
- Never labels a folder as an orphan only because its app is not currently installed.
- Never marks any item as safe to delete.
- Does not scan Desktop, Documents, Downloads, Pictures, Movies, Music, or arbitrary project folders.
- Does not follow symbolic links and does not use `sudo`.
- Keeps Application Support, Containers, Group Containers, Preferences, and most Developer data protected/review-only.
- Reads APFS and Time Machine snapshot information using read-only macOS commands.

## Requirements

- macOS 12 or later recommended
- Python 3.10+
- No third-party Python packages

## Run

```bash
cd ~/Downloads/MacCleaner
python3 mac_cleaner.py
```

Optional report directory:

```bash
python3 mac_cleaner.py --output ~/Desktop/MacCleaner-Reports
```

Do **not** run with `sudo`. Permission errors are expected for protected macOS areas. The tool intentionally does not bypass macOS privacy protections.

## What is measured

The report includes top-level size breakdowns for selected user/system Library roots, including Application Support, Caches, Containers, Group Containers, Logs, HTTPStorages, WebKit, and Developer folders. It also records installed `.app` bundles and read-only diagnostics from `df`, `diskutil apfs list`, and `tmutil listlocalsnapshots /`.

Each finding is review-only or protected. Cache age is not treated as proof that data is disposable. Xcode Archives, simulator data, app containers, browser data, messaging data, databases, and personal content must be preserved unless separately reviewed and explicitly approved by the user.

## Reports

Two files are written to `MacCleaner-Reports`:

- JSON: full details and storage diagnostics
- CSV: findings suitable for sorting/filtering

Send the JSON report for analysis. No cleanup function exists in this version.
