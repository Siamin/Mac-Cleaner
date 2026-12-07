# MacCleaner (macOS) — Version 0.1

A conservative, read-only Python scanner for macOS.

## What this version does

1. Inventories `.app` bundles in `/Applications`, `~/Applications`, and `/System/Applications`.
2. Reads each app's `Contents/Info.plist` to collect its Bundle Identifier when available.
3. Scans selected user Library folders for large data directories.
4. Flags old cache trees for review (default: 30 days).
5. Flags some app-like folders that do not match an installed app as *possible* leftovers.
6. Protects sensitive locations and likely personal-data stores.
7. Writes JSON and CSV reports.

## What it deliberately does NOT do

- It does not delete, move, rename, or modify any file.
- It does not scan Desktop, Documents, Downloads, Pictures, Movies, Music, or project folders.
- It does not follow symbolic links.
- It does not use `sudo`.
- It does not claim that a folder is safe to delete just because its app is absent or its cache is old.

App ownership detection is inherently imperfect. A folder may belong to a helper, shared runtime, plugin, or app whose name differs from its folder. Therefore, possible leftovers are marked `REVIEW_POSSIBLE_ORPHAN`, never automatically deleted.

## Requirements

- macOS
- Python 3.10+
- No third-party Python packages required

Check Python:

```bash
python3 --version
```

## Run

Extract the ZIP, open Terminal, and go to the extracted folder:

```bash
cd ~/Downloads/MacCleaner
python3 mac_cleaner.py
```

To include selected system-wide `/Library` locations:

```bash
python3 mac_cleaner.py --include-system
```

To use a different cache age threshold, for example 60 days:

```bash
python3 mac_cleaner.py --old-days 60
```

Reports are saved to `MacCleaner-Reports` in the current directory. You can change this:

```bash
python3 mac_cleaner.py --output ~/Desktop/MacCleaner-Reports
```

## Important

Run the scanner normally as your macOS user. Do not run it with `sudo`.
The first scan may take a while. Permission errors are expected for some protected macOS locations and are recorded in the report.

Do not delete anything based only on the report. Send the JSON report back for review; the next stage can improve app ownership matching and then add an explicit, reversible Trash workflow.
