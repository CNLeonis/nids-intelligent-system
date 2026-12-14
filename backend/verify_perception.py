"""Verify local source fingerprints and re-export 1000 records from each day.

Run from the repository root: python -m backend.verify_perception
This is a prefix compatibility check, not a new audit of all processed rows.
"""

from __future__ import annotations

import csv
import hashlib
import json
import tempfile
from itertools import islice
from pathlib import Path
from typing import Any

from backend.data_ingestion import audit_csv, export_jsonl


DAYS = ("monday", "tuesday", "wednesday", "thursday", "friday")
SAMPLE_SIZE = 1000
OUTPUT = Path("models/stage2_verification.json")


def verify_day(day: str, scratch: Path) -> dict[str, Any]:
    """Use temporary files so existing CSV, JSONL and audits remain unchanged."""
    raw = Path("data/raw/CICIDS2017_improved") / f"{day}.csv"
    historical = json.loads((Path("data/audit") / f"{day}.json").read_text(encoding="utf-8"))
    with raw.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    if digest != historical["sha256"]:
        raise ValueError(f"{day}: source fingerprint differs from the existing audit")
    sample = scratch / f"{day}.csv"
    with (
        raw.open(encoding="utf-8-sig", newline="") as source_csv,
        sample.open("w", encoding="utf-8", newline="") as destination,
    ):
        rows = csv.reader(source_csv, delimiter=historical["delimiter"])
        writer = csv.writer(destination)
        writer.writerow(next(rows))
        writer.writerows(islice(rows, SAMPLE_SIZE))
    audit = audit_csv(sample, "Label")
    output = scratch / f"{day}.jsonl"
    processing = export_jsonl(sample, output, audit, attempted_as_benign=True)
    with (
        output.open(encoding="utf-8") as generated,
        (Path("data/processed") / f"{day}.jsonl").open(encoding="utf-8") as previous,
    ):
        actual = [json.loads(line) for line in generated]
        expected = [json.loads(line) for line in islice(previous, SAMPLE_SIZE)]
    if len(actual) != SAMPLE_SIZE or actual != expected:
        raise ValueError(f"{day}: re-export differs from the prepared prefix")
    candidate_count = sum(column.role == "candidate_feature" for column in audit.columns)
    if audit.column_count != 91 or candidate_count != 83:
        raise ValueError(f"{day}: unexpected schema or feature count")
    return {
        "day": day, "source_sha256": digest, "matches_existing_audit": True,
        "historical_row_count": historical["row_count"],
        "checked_prefix_rows": len(actual), "matches_existing_processed_prefix": True,
        "columns": audit.column_count, "candidate_features": candidate_count,
        "processing": processing,
    }


def main() -> None:
    """Write verification results only after every day passes."""
    results = []
    with tempfile.TemporaryDirectory(prefix="nids_stage2_check_") as directory:
        for day in DAYS:
            result = verify_day(day, Path(directory))
            results.append(result)
            print(f"{day}: source SHA-256 and {SAMPLE_SIZE} exported records match", flush=True)
    report = {
        "scope": "Full raw CSV fingerprints compared with existing audits; first 1000 rows of each day re-audited and re-exported. This does not revalidate every processed row.",
        "days": results,
        "checked_rows_total": sum(item["checked_prefix_rows"] for item in results),
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
