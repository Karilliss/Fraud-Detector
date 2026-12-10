from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path
from typing import Any


def _read_csv(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8-sig", newline="") as source:
        return list(csv.DictReader(source))


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    with path.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            if line.strip():
                row = json.loads(line)
                if not isinstance(row, dict):
                    raise ValueError(f"JSONL line {line_number} must be an object")
                rows.append(row)
    return rows


def _image_paths(row: dict[str, Any], project_root: Path) -> list[str]:
    raw_paths = row.get("image_paths") or row.get("image_paths_placeholder") or row.get("image_path") or []
    if isinstance(raw_paths, str):
        try:
            parsed_paths = json.loads(raw_paths)
        except json.JSONDecodeError:
            parsed_paths = raw_paths
        raw_paths = parsed_paths if isinstance(parsed_paths, list) else [parsed_paths]
    if not isinstance(raw_paths, list):
        raise ValueError(f"image paths for {row.get('listing_id', '<unknown>')} must be a list")

    paths = []
    for raw_path in raw_paths:
        candidate = Path(str(raw_path))
        resolved = (candidate if candidate.is_absolute() else project_root / candidate).resolve()
        try:
            relative_to_project = resolved.relative_to(project_root.resolve())
        except ValueError as exc:
            raise ValueError(f"image path must stay inside {project_root}: {raw_path}") from exc
        if not resolved.is_file():
            raise FileNotFoundError(f"image for {row.get('listing_id', '<unknown>')} does not exist: {raw_path}")
        paths.append(relative_to_project.as_posix())
    return paths


def build_training_dataset(
    verified_csv: Path,
    fraud_jsonl: Path,
    project_root: Path,
    output_path: Path,
    synthetic_marketplace_csv: Path | None = None,
) -> dict[str, Any]:
    sources = [
        ("user_verified_ads_dataset", _read_csv(verified_csv), "legitimate", False),
        ("fraud_scenarios", _read_jsonl(fraud_jsonl), "fraud", True),
    ]
    if synthetic_marketplace_csv is not None:
        sources.append(("synthetic_marketplace", _read_csv(synthetic_marketplace_csv), "", True))
    records: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    class_counts: Counter[str] = Counter()
    image_count = 0

    for source_name, rows, expected_label, is_synthetic in sources:
        for row in rows:
            listing_id = str(row.get("listing_id", "")).strip()
            if not listing_id or listing_id in seen_ids:
                raise ValueError(f"missing or duplicate listing_id: {listing_id!r}")
            seen_ids.add(listing_id)
            if expected_label and row.get("label") != expected_label:
                raise ValueError(f"{listing_id} from {source_name} must be labeled {expected_label!r}")
            if source_name == "synthetic_marketplace" and row.get("label") not in {"fraud", "legitimate"}:
                raise ValueError(f"{listing_id} from {source_name} must have a fraud or legitimate label")
            if not str(row.get("title", "")).strip() and not str(row.get("description", "")).strip():
                raise ValueError(f"{listing_id} has no title or description")

            paths = _image_paths(row, project_root)
            record = dict(row)
            record["image_paths"] = paths
            record["n_images"] = len(paths)
            record["source_dataset"] = source_name
            record["is_synthetic"] = is_synthetic
            records.append(record)
            class_counts[str(row["label"])] += 1
            image_count += len(paths)

    if not records or not class_counts["legitimate"] or not class_counts["fraud"]:
        raise ValueError("both legitimate and fraud examples are required")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="\n") as output:
        for record in records:
            output.write(json.dumps(record, ensure_ascii=False) + "\n")

    return {
        "output": str(output_path),
        "rows": len(records),
        "class_counts": dict(class_counts),
        "image_references": image_count,
        "synthetic_rows": sum(record["is_synthetic"] for record in records),
    }


def main() -> None:
    project_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Combine verified legitimate listings and synthetic fraud scenarios.")
    parser.add_argument("--verified-csv", type=Path, default=project_root / "user_verified_ads_dataset.csv")
    parser.add_argument("--fraud-jsonl", type=Path, default=project_root / "fraud_scenarios.jsonl")
    parser.add_argument("--project-root", type=Path, default=project_root)
    parser.add_argument("--synthetic-marketplace-csv", type=Path)
    parser.add_argument("--output", type=Path, default=project_root / "data/training/listings.jsonl")
    args = parser.parse_args()
    report = build_training_dataset(
        args.verified_csv,
        args.fraud_jsonl,
        args.project_root,
        args.output,
        args.synthetic_marketplace_csv,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()