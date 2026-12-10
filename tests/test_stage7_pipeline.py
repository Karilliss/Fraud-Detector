import csv
import json
from pathlib import Path

from app.modules.metadata_behavior import BEHAVIOR_FEATURES
from app.modules.nlp import NLPAnalyzer
from app.modules.metadata_behavior import MetadataBehaviorAnalyzer
from scripts.create_synthetic_marketplace import create_dataset
from scripts.build_training_dataset import build_training_dataset
from scripts.prepare_dataset import prepare_dataset
from scripts.train import _choose_threshold, train
from scripts.evaluate import evaluate_behavior, evaluate_nlp


def test_prepare_dataset_deduplicates_and_creates_stratified_splits(tmp_path):
    source = tmp_path / "listings.csv"
    with source.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["title", "description", "label"])
        writer.writeheader()
        for index in range(40):
            label = "fraud" if index % 2 else "legitimate"
            writer.writerow({"title": f"Listing {index}", "description": f"Description {index} class {label}", "label": label})
        writer.writerow({"title": "", "description": "", "label": "legitimate"})

    output = tmp_path / "prepared"
    manifest = prepare_dataset(
        source,
        output,
        ["title", "description"],
        "label",
        "fraud",
        "legitimate",
        0.7,
        0.15,
        42,
        "unit-test fixture only",
        "not-a-production-dataset",
    )

    assert manifest["usable_unique_rows"] == 40
    assert manifest["dropped_empty_text"] == 1
    assert manifest["class_balance"]["train"]["fraud"] > 0
    assert manifest["class_balance"]["validation"]["legitimate"] > 0
    assert manifest["class_balance"]["test"]["fraud"] > 0
    assert (output / "manifest.json").is_file()


def test_build_training_dataset_keeps_legitimate_images_with_their_labels(tmp_path):
    image_root = tmp_path / "images"
    image_root.mkdir()
    (image_root / "legitimate.jpg").write_bytes(b"test image")
    verified_csv = tmp_path / "verified.csv"
    with verified_csv.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["listing_id", "title", "description", "label", "image_paths_placeholder"])
        writer.writeheader()
        writer.writerow({
            "listing_id": "listing_0001",
            "title": "Local item",
            "description": "Pickup available",
            "label": "legitimate",
            "image_paths_placeholder": '["images/legitimate.jpg"]',
        })
    fraud_jsonl = tmp_path / "fraud.jsonl"
    fraud_jsonl.write_text(
        '{"listing_id":"listing_0027","title":"Advance fee","description":"Pay first",'
        '"label":"fraud","image_paths":[]}\n',
        encoding="utf-8",
    )
    output_path = tmp_path / "training" / "listings.jsonl"

    report = build_training_dataset(verified_csv, fraud_jsonl, tmp_path, output_path)
    rows = [json.loads(line) for line in output_path.read_text(encoding="utf-8").splitlines()]

    assert report["class_counts"] == {"legitimate": 1, "fraud": 1}
    assert report["image_references"] == 1
    assert rows[0]["image_paths"] == ["images/legitimate.jpg"]
    assert rows[0]["is_synthetic"] is False
    assert rows[1]["image_paths"] == []
    assert rows[1]["is_synthetic"] is True


def test_build_training_dataset_includes_synthetic_images_and_behavior(tmp_path):
    verified_csv = tmp_path / "verified.csv"
    with verified_csv.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["listing_id", "title", "description", "label", "image_paths_placeholder"])
        writer.writeheader()
        writer.writerow({
            "listing_id": "listing_0001",
            "title": "Verified item",
            "description": "Pickup available",
            "label": "legitimate",
            "image_paths_placeholder": "[]",
        })
    fraud_jsonl = tmp_path / "fraud.jsonl"
    fraud_jsonl.write_text(
        '{"listing_id":"listing_0027","title":"Advance fee","description":"Pay first",'
        '"label":"fraud","image_paths":[]}\n',
        encoding="utf-8",
    )
    synthetic_image = tmp_path / "data" / "synthetic-marketplace" / "images" / "synthetic.jpg"
    synthetic_image.parent.mkdir(parents=True)
    synthetic_image.write_bytes(b"synthetic image")
    synthetic_csv = tmp_path / "data" / "synthetic-marketplace" / "listings.csv"
    fields = ["listing_id", "title", "description", "label", "image_path", *BEHAVIOR_FEATURES]
    with synthetic_csv.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerow({
            "listing_id": "SYN-LEGIT-00000",
            "title": "Synthetic item",
            "description": "Inspect before buying",
            "label": "legitimate",
            "image_path": "data/synthetic-marketplace/images/synthetic.jpg",
            **{feature: 1 for feature in BEHAVIOR_FEATURES},
        })
    output_path = tmp_path / "training" / "listings.jsonl"

    report = build_training_dataset(verified_csv, fraud_jsonl, tmp_path, output_path, synthetic_csv)
    rows = [json.loads(line) for line in output_path.read_text(encoding="utf-8").splitlines()]
    synthetic_row = rows[-1]

    assert report["class_counts"] == {"legitimate": 2, "fraud": 1}
    assert report["image_references"] == 1
    assert synthetic_row["image_paths"] == ["data/synthetic-marketplace/images/synthetic.jpg"]
    assert synthetic_row["is_synthetic"] is True
    assert all(feature in synthetic_row for feature in BEHAVIOR_FEATURES)


def test_threshold_selector_respects_validation_false_positive_limit():
    labels = [0] * 100 + [1] * 20
    probabilities = [0.01] * 95 + [0.9] * 5 + [0.8] * 20

    result = _choose_threshold(labels, probabilities, 0.05)

    assert result["false_positive_rate"] <= 0.05
    assert result["recall"] == 1.0
    assert result["threshold"] == 0.8


def test_synthetic_marketplace_generator_creates_labeled_text_images_and_behavior(tmp_path):
    output = tmp_path / "synthetic-marketplace"
    manifest = create_dataset(output, rows_per_class=4, seed=7)
    with (output / "listings.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))

    assert manifest["synthetic"] is True
    assert manifest["rows_total"] == 8
    assert {row["label"] for row in rows} == {"fraud", "legitimate"}
    assert {row["domain"] for row in rows} == {"synthetic_marketplace"}
    assert all((Path(row["image_path"])).is_file() for row in rows)
    assert all(row["source"] == "project_synthetic_generator" for row in rows)
    assert all(row["submissions_1h"] for row in rows if row["label"] == "fraud")
    fraud_rows = [row for row in rows if row["label"] == "fraud"]
    assert any(int(row["text_reuse_count"]) > 0 for row in fraud_rows)
    assert any(int(row["contact_reuse_count"]) > 0 for row in fraud_rows)
    for row in fraud_rows:
        same_text = [other for other in fraud_rows if other["title"] == row["title"] and other["description"] == row["description"]]
        same_contact = [other for other in fraud_rows if other["contact_email"] == row["contact_email"]]
        assert int(row["text_reuse_count"]) == len(same_text) - 1
        assert int(row["contact_reuse_count"]) == len(same_contact) - 1
        assert int(row["photo_reuse_count"]) == len(same_contact) - 1
        assert all(Path(other["image_path"]).read_bytes() == Path(row["image_path"]).read_bytes() for other in same_contact)


def test_train_writes_nlp_behavior_artifacts_and_test_evaluator_report(tmp_path):
    source = tmp_path / "labeled.csv"
    fields = ["title", "description", "label", *BEHAVIOR_FEATURES]
    with source.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for index in range(120):
            fraud = index % 2 == 1
            row = {
                "title": f"urgent payment listing {index}" if fraud else f"ordinary bicycle listing {index}",
                "description": f"prepayment transfer contact {index}" if fraud else f"local pickup item {index}",
                "label": int(fraud),
            }
            row.update({feature: (index % 7) if fraud else (index % 2) for feature in BEHAVIOR_FEATURES})
            writer.writerow(row)

    split_dir = tmp_path / "splits"
    prepare_dataset(
        source, split_dir, ["title", "description"], "label", "1", "0", 0.7, 0.15, 42,
        "unit-test fixture only", "not-a-production-dataset",
    )
    nlp_path = tmp_path / "models" / "nlp.joblib"
    behavior_path = tmp_path / "models" / "behavior.joblib"
    report = train(split_dir, nlp_path, behavior_path, 0.05, 42)
    with (split_dir / "test.csv").open(encoding="utf-8", newline="") as test_file:
        test_rows = list(csv.DictReader(test_file))
    evaluation = evaluate_nlp(test_rows, nlp_path)
    behavior_evaluation = evaluate_behavior(test_rows, behavior_path)
    nlp_result = NLPAnalyzer(model_path=str(nlp_path)).analyze(test_rows[0]["text"])
    behavior_result = MetadataBehaviorAnalyzer(model_path=str(behavior_path)).analyze(
        behavior={feature: float(test_rows[0][feature]) for feature in BEHAVIOR_FEATURES}
    )

    assert nlp_path.is_file()
    assert behavior_path.is_file()
    assert report["behavior_model_trained"] is True
    assert report["nlp_threshold"]["false_positive_rate"] <= 0.05
    assert report["behavior_threshold"]["false_positive_rate"] <= 0.05
    assert behavior_evaluation["decision_threshold"] == report["behavior_threshold"]["threshold"]
    assert {"precision", "recall", "f1", "accuracy", "false_positive_rate"}.issubset(evaluation)
    assert {"precision", "recall", "f1", "accuracy", "false_positive_rate"}.issubset(behavior_evaluation)
    assert nlp_result["details"]["model_loaded"] is True
    assert behavior_result["details"]["isolation_forest_loaded"] is True
    assert behavior_result["details"]["isolation_forest_threshold"] == report["behavior_threshold"]["threshold"]
