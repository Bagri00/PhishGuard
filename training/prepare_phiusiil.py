#!/usr/bin/env python3
"""Convert the UCI PhiUSIIL archive to PhishGuard's local url,label CSV."""

from __future__ import annotations

import argparse
import csv
import io
import sys
import zipfile
from pathlib import Path

from train_model import canonical_url

ROOT = Path(__file__).resolve().parents[1]
DATASET_FILENAME = "PhiUSIIL_Phishing_URL_Dataset.csv"


def convert_dataset(archive_path: Path, output_path: Path) -> tuple[int, int, int, int]:
    with zipfile.ZipFile(archive_path) as archive:
        dataset_name = next(
            (name for name in archive.namelist() if Path(name).name == DATASET_FILENAME),
            None,
        )
        if dataset_name is None:
            raise ValueError(f"Archive does not contain {DATASET_FILENAME}")

        output_path.parent.mkdir(parents=True, exist_ok=True)
        temporary_path = output_path.with_suffix(output_path.suffix + ".tmp")
        records: dict[str, tuple[str, str]] = {}
        conflicting_urls: set[str] = set()
        duplicate_rows = 0
        source_rows = 0
        try:
            with archive.open(dataset_name) as raw_file:
                reader = csv.DictReader(io.TextIOWrapper(raw_file, encoding="utf-8-sig", newline=""))
                columns = {
                    (name or "").lstrip("\ufeff").strip().lower(): name
                    for name in reader.fieldnames or []
                }
                if "url" not in columns or "label" not in columns:
                    raise ValueError("PhiUSIIL CSV must contain URL and label columns")

                for line_number, row in enumerate(reader, start=2):
                    source_rows += 1
                    normalized_row = {
                        (key or "").lstrip("\ufeff").strip().lower(): value or ""
                        for key, value in row.items()
                    }
                    label = normalized_row.get("label", "").strip()
                    url = normalized_row.get("url", "").strip()
                    if label not in {"0", "1"}:
                        raise ValueError(f"Invalid PhiUSIIL label at row {line_number}")
                    if not url:
                        raise ValueError(f"Missing URL at row {line_number}")

                    try:
                        canonical, _, _, _, _ = canonical_url(url)
                    except ValueError as error:
                        raise ValueError(f"Invalid PhiUSIIL URL at row {line_number}: {error}") from error
                    phishing_label = "1" if label == "0" else "0"
                    if canonical in conflicting_urls:
                        continue
                    previous = records.get(canonical)
                    if previous is not None:
                        if previous[1] != phishing_label:
                            del records[canonical]
                            conflicting_urls.add(canonical)
                        else:
                            duplicate_rows += 1
                        continue
                    records[canonical] = (url, phishing_label)

            phishing_count = sum(label == "1" for _, label in records.values())
            legitimate_count = sum(label == "0" for _, label in records.values())

            if not phishing_count or not legitimate_count:
                raise ValueError("PhiUSIIL archive must contain both classes")
            with temporary_path.open("w", encoding="utf-8", newline="") as output_file:
                writer = csv.writer(output_file)
                writer.writerow(("url", "label"))
                writer.writerows(records.values())
            temporary_path.replace(output_path)
        finally:
            temporary_path.unlink(missing_ok=True)

    return phishing_count, legitimate_count, len(conflicting_urls), duplicate_rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--archive",
        type=Path,
        required=True,
        help="Path to the downloaded UCI PhiUSIIL ZIP archive",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "training" / "data" / "labeled_urls.csv",
        help="Local output CSV (ignored by Git by default)",
    )
    args = parser.parse_args()
    try:
        phishing_count, legitimate_count, conflicts, duplicates = convert_dataset(args.archive, args.output)
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        print(f"Dataset preparation failed: {error}", file=sys.stderr)
        return 1
    print(
        f"Prepared {phishing_count} phishing and {legitimate_count} legitimate URLs "
        f"in {args.output}; excluded {conflicts} canonical URLs with conflicting labels "
        f"and collapsed {duplicates} repeated rows"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
