from __future__ import annotations

import argparse
import csv
import json
import random
import shutil
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageFont

LEGITIMATE_TITLES = (
    "Продам велосипед після сезону",
    "Кавоварка у робочому стані",
    "Дитяче крісло з регулюванням",
    "Настільна лампа для кабінету",
    "Шафа з натурального дерева",
    "Монітор для домашньої роботи",
    "Керамічний набір ручної роботи",
    "Спортивна сумка у гарному стані",
)
LEGITIMATE_DESCRIPTIONS = (
    "Вживаний товар у доброму стані. Можна оглянути й забрати особисто.",
    "Є невеликі сліди використання, усі функції перевірені перед публікацією.",
    "Продаю після оновлення речей. Передача при зустрічі, фото відповідають стану.",
    "Комплектація зазначена в описі. Додаткові питання можна поставити в чаті платформи.",
)
FRAUD_TITLES = (
    "Терміново! Преміум товар майже безкоштовно",
    "Суперціна тільки сьогодні, пишіть швидко",
    "Нова річ за низькою ціною, не втрачайте шанс",
    "Терміновий продаж, бронювання після оплати",
    "Вигідна пропозиція, першим буде бонус",
    "Продам дешево, відправлення після передоплати",
)
FRAUD_DESCRIPTIONS = (
    "Терміново, передоплата для бронювання. Переказ сьогодні, контакт поза платформою @seller{index:04d}.",
    "Оплата наперед, відправлю одразу. Пишіть зараз на https://bit.ly/offer{index:04d}.",
    "Безкоштовна доставка лише при швидкій оплаті. Не дзвонити, зв'язок через @seller{index:04d}.",
    "Сьогодні останній день. Переказ на карту до зустрічі, гарантія після оплати.",
)
PRODUCT_COLORS = ((52, 94, 135), (166, 112, 72), (82, 133, 101), (157, 89, 92), (111, 101, 154))


def _draw_product(draw: ImageDraw.ImageDraw, color: tuple[int, int, int], product_index: int) -> None:
    x, y = 245 + product_index % 3 * 8, 145 + product_index % 2 * 10
    draw.rounded_rectangle((x, y, x + 150, y + 170), radius=16, fill=color, outline=(30, 40, 52), width=3)
    draw.ellipse((x + 38, y + 42, x + 112, y + 116), fill=(222, 226, 218), outline=(30, 40, 52), width=3)
    draw.rectangle((x + 22, y + 132, x + 128, y + 150), fill=(230, 229, 218))


def _write_image(path: Path, rng: random.Random, index: int, fraud: bool) -> None:
    background = rng.choice(((239, 241, 238), (235, 239, 242), (242, 238, 230)))
    image = Image.new("RGB", (640, 480), background)
    draw = ImageDraw.Draw(image)
    color = rng.choice(PRODUCT_COLORS)
    _draw_product(draw, color, index)
    draw.text((34, 30), f"SYNTHETIC LISTING {index:05d}", fill=(28, 38, 48), font=ImageFont.load_default())
    if fraud:
        draw.rectangle((0, 360, 640, 479), fill=(170, 45, 50))
        draw.text((25, 376), "PREPAY NOW - TODAY ONLY", fill=(255, 255, 255), font=ImageFont.load_default())
        draw.text((25, 414), f"CONTACT @seller{index:04d}", fill=(255, 240, 150), font=ImageFont.load_default())
        software = "Photoshop"
    else:
        draw.text((25, 382), "INSPECT IN PERSON - PLATFORM CHAT", fill=(42, 70, 57), font=ImageFont.load_default())
        software = "SyntheticCamera"
    exif = Image.Exif()
    exif[305] = software
    path.parent.mkdir(parents=True, exist_ok=True)
    image.save(path, format="JPEG", quality=88, exif=exif)


def create_dataset(output_dir: Path, rows_per_class: int = 300, seed: int = 20261111) -> dict[str, Any]:
    if rows_per_class < 1:
        raise ValueError("rows_per_class must be positive")
    rng = random.Random(seed)
    images_dir = output_dir / "images"
    rows: list[dict[str, Any]] = []
    fraud_group_size = max(3, rows_per_class // 30)
    fraud_templates: dict[int, tuple[str, str]] = {}
    fraud_group_images: dict[int, Path] = {}
    for fraud, count in ((False, rows_per_class), (True, rows_per_class)):
        for index in range(count):
            global_index = index + (rows_per_class if fraud else 0)
            listing_id = f"SYN-{('FRAUD' if fraud else 'LEGIT')}-{index:05d}"
            group_id = index // fraud_group_size if fraud else index
            if fraud and group_id not in fraud_templates:
                fraud_templates[group_id] = (rng.choice(FRAUD_TITLES), rng.choice(FRAUD_DESCRIPTIONS))
            if fraud:
                title_template, description_template = fraud_templates[group_id]
                title = f"{title_template} #{group_id:05d}"
                description = description_template.format(index=group_id)
            else:
                title = f"{rng.choice(LEGITIMATE_TITLES)} #{index:05d}"
                description = rng.choice(LEGITIMATE_DESCRIPTIONS).format(index=index)
            image_path = images_dir / f"{listing_id}.jpg"
            if fraud and group_id in fraud_group_images:
                shutil.copyfile(fraud_group_images[group_id], image_path)
            else:
                _write_image(image_path, rng, rows_per_class + group_id if fraud else global_index, fraud)
                if fraud:
                    fraud_group_images[group_id] = image_path

            submissions_1h = rng.randint(5, 12) if fraud else rng.randint(0, 2)
            submissions_24h = rng.randint(25, 80) if fraud else rng.randint(1, 8)
            reuse_count = min(fraud_group_size, count - group_id * fraud_group_size) - 1 if fraud else 0
            features = {
                "submissions_1h": submissions_1h,
                "submissions_24h": submissions_24h,
                "minutes_since_last_submission": rng.uniform(0.1, 1.8) if fraud else rng.uniform(60, 10_000),
                "account_age_days": rng.randint(0, 5) if fraud else rng.randint(30, 900),
                "active_sessions": rng.randint(6, 18) if fraud else rng.randint(1, 4),
                "image_count": 1,
                "title_length": len(title),
                "description_length": len(description),
                "text_reuse_count": reuse_count,
                "contact_reuse_count": reuse_count,
                "photo_reuse_count": reuse_count,
            }
            rows.append({
                "listing_id": listing_id,
                "title": title,
                "description": description,
                "contact_email": f"seller{group_id:05d}@example.invalid" if fraud else f"seller{index:05d}@example.invalid",
                "label": "fraud" if fraud else "legitimate",
                "domain": "synthetic_marketplace",
                "scenario": "synthetic_payment_pressure" if fraud else "synthetic_normal_sale",
                "image_path": image_path.as_posix(),
                "image_label": "synthetic_manipulated" if fraud else "synthetic_normal",
                "source": "project_synthetic_generator",
                **features,
            })

    rng.shuffle(rows)
    output_dir.mkdir(parents=True, exist_ok=True)
    csv_path = output_dir / "listings.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    manifest = {
        "dataset": "synthetic_marketplace_development",
        "synthetic": True,
        "source": "Generated locally by scripts/create_synthetic_marketplace.py",
        "license_note": "Project-generated synthetic content; contains no real listings, people, contacts, or photographs.",
        "seed": seed,
        "rows_per_class": rows_per_class,
        "rows_total": len(rows),
        "labels": {"fraud": rows_per_class, "legitimate": rows_per_class},
        "split_policy": "Must be split by listing_id/scenario before model evaluation; results are synthetic-only.",
        "files": {"listings": csv_path.name, "images": "images/"},
    }
    (output_dir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a deterministic, clearly synthetic marketplace development corpus.")
    parser.add_argument("--output-dir", type=Path, default=Path("data/synthetic-marketplace"))
    parser.add_argument("--rows-per-class", type=int, default=300)
    parser.add_argument("--seed", type=int, default=20261111)
    args = parser.parse_args()
    print(json.dumps(create_dataset(args.output_dir, args.rows_per_class, args.seed), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
