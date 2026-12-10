from __future__ import annotations

import argparse
import csv
from pathlib import Path

import imagehash
from PIL import Image

from app.db.models import FraudPhotoHash
from app.db.session import SessionLocal


def import_hashes(manifest_path: Path, positive_label: str, dry_run: bool = False) -> dict[str, int]:
    inserted = 0
    duplicates = 0
    skipped_non_fraud = 0
    with manifest_path.open(encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source)
        if not {"image_path", "source", "label"}.issubset(reader.fieldnames or []):
            raise ValueError("manifest must contain image_path, source, and label columns")
        db = SessionLocal()
        try:
            for row_number, row in enumerate(reader, 2):
                if row["label"].strip() != positive_label:
                    skipped_non_fraud += 1
                    continue
                image_path = Path(row["image_path"])
                if not image_path.is_file():
                    raise FileNotFoundError(f"image path on row {row_number} does not exist")
                with Image.open(image_path) as image:
                    phash = str(imagehash.phash(image.convert("RGB")))
                if db.query(FraudPhotoHash).filter(FraudPhotoHash.phash == phash).first():
                    duplicates += 1
                    continue
                db.add(FraudPhotoHash(phash=phash, source=row["source"].strip(), active=True))
                inserted += 1
            if dry_run:
                db.rollback()
            else:
                db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
    return {
        "inserted": inserted,
        "duplicates": duplicates,
        "skipped_non_fraud": skipped_non_fraud,
        "dry_run": int(dry_run),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Import hashes of manually verified fraudulent photos.")
    parser.add_argument("--manifest", type=Path, required=True, help="CSV with image_path,source,label columns")
    parser.add_argument("--positive-label", required=True, help="Exact label value representing confirmed fraud")
    parser.add_argument("--dry-run", action="store_true", help="Compute and check hashes without committing records")
    args = parser.parse_args()
    print(import_hashes(args.manifest, args.positive_label, args.dry_run))


if __name__ == "__main__":
    main()
