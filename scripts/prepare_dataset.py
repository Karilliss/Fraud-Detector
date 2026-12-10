from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any

from sklearn.model_selection import train_test_split


def _read_rows(path: Path) -> list[dict[str, Any]]:
    if path.suffix.lower() == ".jsonl":
        rows = []
        with path.open(encoding="utf-8") as source:
            for line_number, line in enumerate(source, 1):
                if line.strip():
                    value = json.loads(line)
                    if not isinstance(value, dict):
                        raise ValueError(f"JSONL line {line_number} must be an object")
                    rows.append(value)
        return rows
    with path.open(encoding="utf-8-sig", newline="") as source:
        return list(csv.DictReader(source))


def _canonical_label(value: Any, positive_label: str, negative_label: str) -> int:
    label = str(value).strip()
    if label == positive_label:
        return 1
    if label == negative_label:
        return 0
    raise ValueError(f"unrecognized label {label!r}; expected {negative_label!r} or {positive_label!r}")


def prepare_dataset(
    input_path: Path,
    output_dir: Path,
    text_columns: list[str],
    label_column: str,
    positive_label: str,
    negative_label: str,
    train_ratio: float,
    validation_ratio: float,
    seed: int,
    source: str,
    license_name: str,
) -> dict[str, Any]:
    test_ratio = 1.0 - train_ratio - validation_ratio
    if train_ratio <= 0 or validation_ratio <= 0 or test_ratio <= 0:
        raise ValueError("train and validation ratios must be positive and sum to less than 1")

    raw_rows = _read_rows(input_path)
    if not raw_rows:
        raise ValueError("dataset is empty")
    required = {label_column, *text_columns}
    missing = required - set(raw_rows[0])
    if missing:
        raise ValueError(f"dataset is missing columns: {', '.join(sorted(missing))}")

    records: list[dict[str, Any]] = []
    seen_text: dict[str, int] = {}
    dropped_empty_text = 0
    for row_number, raw in enumerate(raw_rows, 2):
        text = "\n".join(str(raw.get(column, "") or "").strip() for column in text_columns).strip()
        if not text:
            dropped_empty_text += 1
            continue
        label = _canonical_label(raw.get(label_column), positive_label, negative_label)
        key = " ".join(text.lower().split())
        if key in seen_text:
            if seen_text[key] != label:
                raise ValueError(f"duplicate text has conflicting labels near input row {row_number}")
            continue
        seen_text[key] = label
        record = {key: value for key, value in raw.items()}
        record["text"] = text
        record["label"] = label
        records.append(record)

    counts = Counter(record["label"] for record in records)
    if min(counts.get(0, 0), counts.get(1, 0)) < 3:
        raise ValueError("at least three unique examples per class are required for stratified train/validation/test splits")

    indices = list(range(len(records)))
    labels = [record["label"] for record in records]
    train_indices, remainder = train_test_split(
        indices,
        test_size=1 - train_ratio,
        random_state=seed,
        stratify=labels,
    )
    remainder_labels = [labels[index] for index in remainder]
    relative_test_ratio = test_ratio / (validation_ratio + test_ratio)
    validation_indices, test_indices = train_test_split(
        remainder,
        test_size=relative_test_ratio,
        random_state=seed,
        stratify=remainder_labels,
    )

    output_dir.mkdir(parents=True, exist_ok=True)
    splits = {"train": train_indices, "validation": validation_indices, "test": test_indices}
    balance: dict[str, dict[str, int]] = {}
    for split_name, split_indices in splits.items():
        split_rows = [records[index] for index in split_indices]
        balance[split_name] = {"legitimate": sum(row["label"] == 0 for row in split_rows), "fraud": sum(row["label"] == 1 for row in split_rows)}
        fields = sorted({key for row in split_rows for key in row})
        with (output_dir / f"{split_name}.csv").open("w", encoding="utf-8", newline="") as output:
            writer = csv.DictWriter(output, fieldnames=fields)
            writer.writeheader()
            writer.writerows(split_rows)

    digest_builder = hashlib.sha256()
    with input_path.open("rb") as source_file:
        for chunk in iter(lambda: source_file.read(1024 * 1024), b""):
            digest_builder.update(chunk)
    manifest = {
        "source": source,
        "license": license_name,
        "input_sha256": digest_builder.hexdigest(),
        "input_rows": len(raw_rows),
        "usable_unique_rows": len(records),
        "dropped_empty_text": dropped_empty_text,
        "label_column": label_column,
        "negative_label": negative_label,
        "positive_label": positive_label,
        "text_columns": text_columns,
        "split_ratios": {"train": train_ratio, "validation": validation_ratio, "test": test_ratio},
        "seed": seed,
        "class_balance": balance,
    }
    (output_dir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate, deduplicate, balance-report and stratify a labeled listing dataset.")
    parser.add_argument("--input", type=Path, required=True, help="CSV or JSONL source file")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--text-columns", nargs="+", default=["title", "description"])
    parser.add_argument("--label-column", default="label")
    parser.add_argument("--positive-label", required=True, help="Exact source label representing fraud")
    parser.add_argument("--negative-label", required=True, help="Exact source label representing legitimate listings")
    parser.add_argument("--train-ratio", type=float, required=True)
    parser.add_argument("--validation-ratio", type=float, required=True)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--source", required=True, help="Dataset citation or URL")
    parser.add_argument("--license", required=True, dest="license_name", help="Dataset license identifier")
    args = parser.parse_args()
    manifest = prepare_dataset(
        args.input, args.output_dir, args.text_columns, args.label_column,
        args.positive_label, args.negative_label, args.train_ratio,
        args.validation_ratio, args.seed, args.source, args.license_name,
    )
    print(json.dumps(manifest, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
