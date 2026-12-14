"""Streaming CSV intake and quality audit for the NIDS project.

The audit preserves the source file. It reports structural and value-quality
signals so later preprocessing and model code can make explicit choices.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import re
import sqlite3
import tempfile
from collections import Counter
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import IO, Any, Iterator


METADATA_COLUMNS = {
    "id", "attempted_category", "attack_category", "attack_subcategory",
    "flow_id", "source_ip", "src_ip", "destination_ip", "dest_ip", "dst_ip",
    "timestamp", "source_port", "src_port", "destination_port", "dest_port",
}
LABEL_COLUMNS = {"label", "class", "attack", "target", "evaluation_label"}
NONFINITE = {
    "nan", "+nan", "-nan", "inf", "+inf", "-inf",
    "infinity", "+infinity", "-infinity",
}


class CsvIntakeError(ValueError):
    """Raised when the input cannot be read as a tabular CSV file."""


def normalize_column(name: str) -> str:
    """Create a stable identifier while retaining the source name."""
    value = name.strip().casefold()
    value = re.sub(r"[^\w]+", "_", value, flags=re.UNICODE).strip("_")
    return value


def _is_numeric(value: str) -> tuple[bool, bool]:
    candidate = value.strip()
    if not candidate:
        return False, False
    if candidate.casefold() in NONFINITE:
        return True, True
    try:
        number = float(candidate)
    except ValueError:
        return False, False
    return True, not math.isfinite(number)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _distinct_paths(paths: list[Path]) -> None:
    """Reject output aliases, including existing hard links to the source."""
    for index, path in enumerate(paths):
        for previous in paths[:index]:
            if path.resolve() == previous.resolve() or (
                path.exists() and previous.exists() and path.samefile(previous)
            ):
                raise CsvIntakeError("Source CSV, audit report and processed output must use different files")


@contextmanager
def _atomic_text_output(destination: Path) -> Iterator[IO[str]]:
    """Publish a complete file only; keep previous output on processing errors."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="", dir=destination.parent,
            prefix=f".{destination.name}.", suffix=".tmp", delete=False,
        ) as stream:
            temporary = Path(stream.name)
            yield stream.file
        temporary.replace(destination)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


@dataclass
class ColumnAudit:
    """Quality measurements and inferred role for one source column."""

    source_name: str
    normalized_name: str
    role: str
    inferred_type: str
    empty_values: int
    numeric_values: int
    non_numeric_values: int
    nonfinite_values: int


@dataclass
class CsvAudit:
    """Reproducible summary of structure and values in one CSV file."""

    source_file: str
    file_size_bytes: int
    sha256: str
    encoding: str
    delimiter: str
    row_count: int
    column_count: int
    duplicate_header_names: list[str]
    normalized_name_collisions: list[str]
    blank_header_columns: list[int]
    malformed_row_count: int
    malformed_row_examples: list[dict[str, int]]
    duplicate_row_count: int
    empty_cell_count: int
    label_column: str | None
    label_counts: dict[str, int]
    columns: list[ColumnAudit]
    notes: list[str]

    def to_dict(self) -> dict[str, Any]:
        """Convert the report to JSON-compatible nested values."""
        return asdict(self)


def audit_csv(
    file_path: str | Path, label_column: str | None = None
) -> CsvAudit:
    """Read a delimited file incrementally and return a reproducible audit."""
    path = Path(file_path)
    if not path.is_file():
        raise CsvIntakeError(f"CSV file does not exist: {path}")

    last_line_number: int | str = "?"
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as stream:
            sample = stream.read(65536)
            stream.seek(0)
            try:
                dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
                delimiter = dialect.delimiter
            except csv.Error:
                delimiter = ","
            reader = csv.reader(stream, delimiter=delimiter, strict=True)
            try:
                raw_header = next(reader)
            except StopIteration as exc:
                raise CsvIntakeError(
                    "CSV file is empty and has no header."
                ) from exc
            if not raw_header:
                raise CsvIntakeError("CSV header must contain at least one column")

            source_names = [item.strip() for item in raw_header]
            normalized_base = [normalize_column(item) for item in source_names]
            normalized_base = [
                name or f"unnamed_{i + 1}"
                for i, name in enumerate(normalized_base)
            ]
            normalized_counts = Counter(normalized_base)
            collisions = sorted(
                name
                for name, count in normalized_counts.items()
                if count > 1
            )
            normalized_seen: Counter[str] = Counter()
            normalized = []
            reserved_names = set(normalized_base)
            used_names: set[str] = set()
            for name in normalized_base:
                normalized_seen[name] += 1
                unique_name = name
                suffix = normalized_seen[name]
                if unique_name in used_names:
                    unique_name = f"{name}_{suffix}"
                    while unique_name in used_names or unique_name in reserved_names:
                        suffix += 1
                        unique_name = f"{name}_{suffix}"
                normalized.append(unique_name)
                used_names.add(unique_name)
            source_counts = Counter(source_names)
            duplicates = sorted(
                name for name, count in source_counts.items() if count > 1
            )
            blank_headers = [
                i + 1 for i, name in enumerate(source_names) if not name
            ]

            requested_label = (
                normalize_column(label_column) if label_column else None
            )
            label_index: int | None = None
            if requested_label:
                if requested_label not in normalized:
                    raise CsvIntakeError(
                        f"Configured label column '{label_column}' "
                        "was not found."
                    )
                label_index = normalized.index(requested_label)
            else:
                matches = [
                    i for i, name in enumerate(normalized)
                    if name in LABEL_COLUMNS
                ]
                if len(matches) == 1:
                    label_index = matches[0]
            actual_label = (
                source_names[label_index]
                if label_index is not None else None
            )

            empty = [0] * len(source_names)
            numeric = [0] * len(source_names)
            non_numeric = [0] * len(source_names)
            nonfinite = [0] * len(source_names)
            label_counts: Counter[str] = Counter()
            row_count = malformed = duplicate_rows = empty_cells = 0
            malformed_examples: list[dict[str, int]] = []

            # Disk deduplication avoids millions of row hashes in RAM.
            with tempfile.TemporaryDirectory(
                prefix="nids_csv_audit_"
            ) as temp_dir:
                db_path = Path(temp_dir) / "row_hashes.sqlite3"
                with closing(sqlite3.connect(db_path)) as connection:
                    connection.execute(
                        "CREATE TABLE seen (digest TEXT PRIMARY KEY)"
                    )
                    for row in reader:
                        last_line_number = reader.line_num
                        row_count += 1
                        if len(row) != len(source_names):
                            malformed += 1
                            if len(malformed_examples) < 5:
                                malformed_examples.append({
                                    "line": reader.line_num,
                                    "cells": len(row),
                                })
                        row_bytes = json.dumps(
                            row, ensure_ascii=False, separators=(",", ":")
                        ).encode("utf-8")
                        digest = hashlib.sha256(row_bytes).hexdigest()
                        before = connection.total_changes
                        connection.execute(
                            "INSERT OR IGNORE INTO seen(digest) VALUES (?)",
                            (digest,),
                        )
                        if connection.total_changes == before:
                            duplicate_rows += 1

                        if len(row) != len(source_names):
                            continue
                        for index, value in enumerate(row[:len(source_names)]):
                            value = value.strip()
                            if not value:
                                empty[index] += 1
                                empty_cells += 1
                                continue
                            is_numeric, is_nonfinite = _is_numeric(value)
                            if is_numeric:
                                numeric[index] += 1
                                if is_nonfinite:
                                    nonfinite[index] += 1
                            else:
                                non_numeric[index] += 1
                        if label_index is not None and label_index < len(row):
                            label = row[label_index].strip() or "<PUSTA>"
                            label_counts[label] += 1
    except UnicodeDecodeError as exc:
        raise CsvIntakeError(
            "The file is not valid UTF-8/UTF-8-BOM text."
        ) from exc
    except csv.Error as exc:
        raise CsvIntakeError(
            f"CSV parsing failed near line {last_line_number}: {exc}"
        ) from exc
    except OSError as exc:
        raise CsvIntakeError(f"Could not read CSV file: {exc}") from exc

    columns: list[ColumnAudit] = []
    for index, source_name in enumerate(source_names):
        normalized_name = normalized[index]
        if index == label_index:
            role = "label"
        elif normalized_base[index] in LABEL_COLUMNS:
            role = "reference_label"
        elif normalized_name in METADATA_COLUMNS:
            role = "metadata"
        else:
            role = "candidate_feature"
        if non_numeric[index] and numeric[index]:
            inferred_type = "mixed"
        elif non_numeric[index]:
            inferred_type = "categorical"
        elif numeric[index]:
            inferred_type = "numeric"
        else:
            inferred_type = "empty"
        columns.append(ColumnAudit(
            source_name,
            normalized_name,
            role,
            inferred_type,
            empty[index],
            numeric[index],
            non_numeric[index],
            nonfinite[index],
        ))

    notes = [
        "The source CSV was read without changing its contents.",
        "Column roles and inferred types are audit hints; "
        "review them before model training.",
        "IP addresses, timestamps, identifiers, and labels must not "
        "enter the feature matrix by default.",
    ]
    if label_index is None:
        notes.append(
            "No label column was selected or uniquely recognized; "
            "label counts were not calculated."
        )
    if malformed:
        notes.append(
            "Rows with a cell count different from the header are counted "
            "but excluded from per-column types, value totals and label counts. "
            "Their omission makes exported behavior windows incomplete."
        )
    return CsvAudit(
        str(path.resolve()),
        path.stat().st_size,
        _sha256(path),
        "utf-8-sig",
        delimiter,
        row_count,
        len(source_names),
        duplicates,
        collisions,
        blank_headers,
        malformed,
        malformed_examples,
        duplicate_rows,
        empty_cells,
        actual_label,
        dict(sorted(label_counts.items())),
        columns,
        notes,
    )


def export_jsonl(
    file_path: str | Path,
    output_path: str | Path,
    audit: CsvAudit,
    attempted_as_benign: bool = False,
) -> dict[str, int]:
    """Write typed JSON Lines, preserving missing values as null."""
    path = Path(file_path)
    destination = Path(output_path)
    _distinct_paths([path, destination])
    if audit.duplicate_header_names or audit.normalized_name_collisions or audit.blank_header_columns:
        raise CsvIntakeError("Ambiguous or blank column names: correct the source schema before export")
    if _sha256(path) != audit.sha256:
        raise CsvIntakeError("Source CSV changed since the audit; run the audit again")
    source_columns = audit.columns
    label_index = next(
        (
            i for i, column in enumerate(source_columns)
            if column.role == "label"
        ),
        None,
    )
    attempted_index = next(
        (
            i for i, column in enumerate(source_columns)
            if column.normalized_name == "attempted_category"
        ),
        None,
    )
    if attempted_as_benign and (
        label_index is None or attempted_index is None
    ):
        raise CsvIntakeError(
            "The Attempted-to-Benign policy requires Label and "
            "Attempted Category columns."
        )
    if attempted_as_benign and any(column.normalized_name == "evaluation_label" for column in source_columns):
        raise CsvIntakeError("Generated evaluation_label must not overwrite a source column")
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        reader = csv.reader(stream, delimiter=audit.delimiter, strict=True)
        header = next(reader, [])
        if [name.strip() for name in header] != [column.source_name for column in source_columns]:
            raise CsvIntakeError("Source header does not match the audit")
        written = skipped = nullified_nonfinite = attempted_relabelled = 0
        with _atomic_text_output(destination) as out:
            for row in reader:
                if len(row) != len(source_columns):
                    skipped += 1
                    continue
                record: dict[str, Any] = {}
                for index, column in enumerate(source_columns):
                    value = row[index].strip()
                    if not value:
                        record[column.normalized_name] = None
                    elif (
                        column.role == "candidate_feature"
                        and column.inferred_type == "numeric"
                    ):
                        try:
                            number = float(value)
                        except ValueError as exc:
                            raise CsvIntakeError(
                                "Input changed or contains a non-numeric "
                                f"value in '{column.source_name}' at line "
                                f"{reader.line_num}."
                            ) from exc
                        if math.isfinite(number):
                            record[column.normalized_name] = (
                                int(number) if number.is_integer()
                                else number
                            )
                        else:
                            record[column.normalized_name] = None
                            nullified_nonfinite += 1
                    else:
                        is_number, is_nonfinite = _is_numeric(value)
                        if (
                            is_number
                            and is_nonfinite
                            and column.role == "candidate_feature"
                        ):
                            record[column.normalized_name] = None
                            nullified_nonfinite += 1
                        else:
                            record[column.normalized_name] = value
                if attempted_as_benign:
                    assert attempted_index is not None
                    assert label_index is not None
                    attempted_value = row[attempted_index].strip()
                    try:
                        attempted_number = float(attempted_value)
                    except ValueError as exc:
                        raise CsvIntakeError(
                            "Unrecognized Attempted Category value at "
                            f"line {reader.line_num}: {attempted_value!r}"
                        ) from exc
                    if not math.isfinite(attempted_number):
                        raise CsvIntakeError(f"Nonfinite Attempted Category at line {reader.line_num}")
                    is_attempted = attempted_number != -1.0
                    label_name = source_columns[label_index].normalized_name
                    original_label = record[label_name]
                    if not original_label:
                        raise CsvIntakeError(f"Missing reference label at line {reader.line_num}")
                    record["evaluation_label"] = (
                        "BENIGN" if is_attempted else original_label
                    )
                    attempted_relabelled += int(is_attempted)
                rendered = json.dumps(
                    record, ensure_ascii=False, allow_nan=False
                )
                out.write(rendered + "\n")
                written += 1
            if _sha256(path) != audit.sha256:
                raise CsvIntakeError("Source CSV changed during export; output was not published")
    return {
        "written_rows": written,
        "skipped_malformed_rows": skipped,
        "nonfinite_values_written_as_null": nullified_nonfinite,
        "attempted_relabelled_rows": attempted_relabelled,
    }


def main() -> int:
    """Run the CSV audit and optional JSONL export from the CLI."""
    parser = argparse.ArgumentParser(
        description="Audit a NIDS input CSV without modifying it."
    )
    parser.add_argument("csv_file", type=Path, help="Path to the CSV file")
    parser.add_argument(
        "--label-column", help="Explicit ground-truth label column name"
    )
    parser.add_argument(
        "--output", type=Path,
        help="Write the JSON audit report to this path",
    )
    parser.add_argument(
        "--processed-output", type=Path,
        help="Write normalized valid-width records as JSON Lines",
    )
    parser.add_argument(
        "--attempted-as-benign", action="store_true",
        help="Add evaluation_label and map Attempted Category values "
             "other than -1 to BENIGN",
    )
    args = parser.parse_args()
    try:
        _distinct_paths([path for path in (args.csv_file, args.output, args.processed_output) if path is not None])
        audit = audit_csv(args.csv_file, args.label_column)
        report = audit.to_dict()
        if args.processed_output:
            report["processing"] = export_jsonl(
                args.csv_file,
                args.processed_output,
                audit,
                attempted_as_benign=args.attempted_as_benign,
            )
        rendered = json.dumps(report, ensure_ascii=False, indent=2)
        if args.output:
            with _atomic_text_output(args.output) as destination:
                destination.write(rendered + "\n")
        else:
            print(rendered)
    except (CsvIntakeError, OSError, csv.Error, UnicodeError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
