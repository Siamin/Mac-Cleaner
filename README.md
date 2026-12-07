# MacCleaner

**A Read-Only macOS Storage Analyzer**

MacCleaner is a Python-based macOS storage analysis tool designed to identify large files and directories, analyze storage usage, and provide application-related information.

It scans accessible filesystem locations, collects metadata, identifies large storage consumers, and generates detailed JSON and CSV reports.

MacCleaner is designed with a conservative, safety-first approach.

## Current Version

**0.6**

## Features

- Full accessible filesystem scanning starting from `/`.
- Analysis of user folders, applications, libraries, developer data, and mounted volumes.
- Recursive directory size calculation.
- File and directory metadata analysis.
- Identification of large storage consumers.
- Configurable minimum display size.
- Deep analysis of large directories.
- File extension statistics.
- Largest file identification.
- Installed macOS application inventory.
- Application-to-data relationship analysis.
- APFS and mounted filesystem diagnostics.
- JSON and CSV report generation.
- Scan error tracking.
- Symbolic link protection.

## Safety Policy

MacCleaner currently operates in **READ-ONLY MODE**.

It does not:

- Delete files.
- Move files.
- Rename files.
- Modify scanned files.
- Read file contents for analysis.
- Automatically identify unmatched application data as safe to delete.
- Perform cleanup operations.

Application-related data and potentially important files must be reviewed before any future cleanup operation.

An application not being found in the application inventory does not prove that its associated data is unnecessary or safe to remove.

## Storage Scanning

MacCleaner starts scanning from the filesystem root (`/`) and recursively analyzes accessible directories.

The scanner can include:

- User directories.
- Applications.
- System and user Library directories.
- Developer directories.
- Project directories.
- Mounted external storage volumes.
- Other accessible filesystem locations.

### Scan Limitations

- Protected macOS locations may not be accessible without additional permissions.
- The scanner does not use `sudo`.
- Symbolic links are not followed.
- Sensitive locations and selected macOS-managed volumes are excluded.
- `/System/Volumes/Data` is not scanned independently to avoid duplicate traversal through macOS firmlinks.
- Filesystem metadata sizes do not necessarily equal physical APFS storage consumption.
- Local Time Machine snapshots and filesystem-level storage overhead are not fully represented by ordinary file traversal.
- External volumes are included only when mounted and accessible during scanning.

## Display Threshold

By default, findings smaller than 200 MB are excluded from detailed display.

All scanned files still contribute to storage calculations.

The threshold is configured in `mac_cleaner.py`:

```python
MIN_DISPLAY_SIZE_BYTES = 200 * 1024 * 1024
```

## Requirements

- macOS
- Python 3.10 or later
- Standard Python libraries

No third-party Python packages are currently required.

## Installation

Clone or download the repository:

```bash
git clone <repository-url>
cd Mac-Cleaner
```

Run the analyzer:

```bash
python3 mac_cleaner.py
```

Do not run with `sudo`.

## Command-Line Options

Specify a custom report directory:

```bash
python3 mac_cleaner.py --output ./MacCleaner-Reports
```

## Generated Reports

MacCleaner generates two reports:

| Report | Description |
|---|---|
| JSON | Detailed scan results, deep analysis, application mapping, diagnostics, and errors |
| CSV | Filtered storage findings |

The default output directory is:

```text
MacCleaner-Reports/
```

## Project Structure

```text
Mac-Cleaner/
├── mac_cleaner.py
├── README.md
└── MacCleaner-Reports/
    ├── maccleaner-report-YYYYMMDD-HHMMSS.json
    └── maccleaner-report-YYYYMMDD-HHMMSS.csv
```

## Development Roadmap

- [x] Read-only storage analysis.
- [x] Recursive directory size calculation.
- [x] Large file and directory identification.
- [x] Deep analysis of large findings.
- [x] Installed application inventory.
- [x] JSON and CSV reporting.
- [x] Full accessible filesystem scanning.
- [ ] Improved APFS volume and firmlink accounting.
- [ ] More accurate application and data relationship detection.
- [ ] Improved file and directory categorization.
- [ ] Identification of potentially orphaned application data.
- [ ] Explainable cleanup recommendations.
- [ ] User-controlled cleanup with explicit confirmation and safety checks.

## Cleanup Philosophy

Future cleanup functionality will follow these principles:

1. Clearly disposable and reproducible temporary data may qualify for automated cleanup only when confidence is sufficiently high.
2. Data associated with installed applications requires explicit user approval.
3. Data associated with applications not found in the installed application inventory must be inspected before any deletion decision.
4. Personal files, projects, settings, and ambiguous data must never be treated as disposable by default.
5. Scanning, classification, recommendation, and deletion must remain separate operations.

## License

Specify the project's license before distributing or publishing it.
