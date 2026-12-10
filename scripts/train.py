from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path
from typing import Any

import joblib
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import precision_score, recall_score
from sklearn.pipeline import Pipeline

from app.core.config import settings
from app.modules.metadata_behavior import BEHAVIOR_FEATURES
from app.modules.nlp import tokenize_text


def _read_split(path: Path) -> list[dict[str, Any]]:
    if path.suffix.lower() == ".jsonl":
        rows = []
        with path.open(encoding="utf-8") as source:
            for line_number, line in enumerate(source, 1):
                if line.strip():
                    row = json.loads(line)
                    if not isinstance(row, dict) or not {"text", "label"}.issubset(row):
                        raise ValueError(f"JSONL row {line_number} must contain text and label")
                    rows.append(row)
        return rows
    with path.open(encoding="utf-8-sig", newline="") as source:
        return list(csv.DictReader(source))


def _find_split(split_dir: Path, split_name: str) -> Path:
    for suffix in (".csv", ".jsonl"):
        candidate = split_dir / f"{split_name}{suffix}"
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(f"missing {split_name}.csv or {split_name}.jsonl in {split_dir}")


def _labels(rows: list[dict[str, Any]]) -> list[int]:
    return [int(row["label"]) for row in rows]


def _texts(rows: list[dict[str, Any]]) -> list[str]:
    return [str(row["text"]) for row in rows]


def _choose_threshold(labels: list[int], probabilities: list[float], max_false_positive_rate: float) -> dict[str, float]:
    negative_count = sum(label == 0 for label in labels)
    if negative_count == 0:
        raise ValueError("validation split must contain legitimate examples")
    candidates = sorted({0.0, 1.0, *(value + 1e-12 for value in probabilities), *probabilities})
    valid: list[tuple[tuple[float, float, float], dict[str, float]]] = []
    for threshold in candidates:
        predictions = [int(value >= threshold) for value in probabilities]
        false_positives = sum(pred == 1 and label == 0 for pred, label in zip(predictions, labels))
        fp_rate = false_positives / negative_count
        if fp_rate <= max_false_positive_rate:
            precision = precision_score(labels, predictions, zero_division=0)
            recall = recall_score(labels, predictions, zero_division=0)
            metrics = {"threshold": float(threshold), "precision": float(precision), "recall": float(recall), "false_positive_rate": float(fp_rate)}
            valid.append(((recall, precision, threshold), metrics))
    if not valid:
        raise ValueError("no validation threshold meets the false-positive limit")
    return max(valid, key=lambda item: item[0])[1]


def _behavior_matrix(rows: list[dict[str, Any]]) -> list[list[float]]:
    return [[float(row.get(feature) or 0) for feature in BEHAVIOR_FEATURES] for row in rows]


def train(split_dir: Path, model_path: Path, behavior_model_path: Path, max_false_positive_rate: float, seed: int) -> dict[str, Any]:
    train_rows = _read_split(_find_split(split_dir, "train"))
    validation_rows = _read_split(_find_split(split_dir, "validation"))
    if not train_rows or not validation_rows:
        raise ValueError("train and validation splits must be non-empty")
    train_labels = _labels(train_rows)
    if set(train_labels) != {0, 1}:
        raise ValueError("training split must contain both label classes")

    classifier = Pipeline([
        ("tfidf", TfidfVectorizer(
            tokenizer=tokenize_text,
            token_pattern=None,
            lowercase=False,
            ngram_range=(1, 2),
            min_df=1,
            max_features=100_000,
            sublinear_tf=True,
        )),
        ("classifier", LogisticRegression(class_weight="balanced", max_iter=1000, random_state=seed)),
    ])
    classifier.fit(_texts(train_rows), train_labels)
    classes = list(classifier.classes_)
    positive_index = classes.index(1)
    validation_probabilities = [float(row[positive_index]) for row in classifier.predict_proba(_texts(validation_rows))]
    threshold_metrics = _choose_threshold(_labels(validation_rows), validation_probabilities, max_false_positive_rate)

    model_path.parent.mkdir(parents=True, exist_ok=True)
    bundle = {
        "pipeline": classifier,
        "threshold": threshold_metrics["threshold"],
        "positive_label": 1,
        "negative_label": 0,
        "features": ["text"],
        "validation_metrics": threshold_metrics,
    }
    joblib.dump(bundle, model_path)

    behavior_rows = [
        row for row in train_rows
        if int(row["label"]) == 0
        and all(str(row.get(feature, "")).strip() for feature in BEHAVIOR_FEATURES)
    ]
    behavior_validation_rows = [
        row for row in validation_rows
        if all(str(row.get(feature, "")).strip() for feature in BEHAVIOR_FEATURES)
    ]
    behavior_trained = (
        len(behavior_rows) >= max(20, len(BEHAVIOR_FEATURES) * 2)
        and {int(row["label"]) for row in behavior_validation_rows} == {0, 1}
    )
    behavior_threshold_metrics = None
    if behavior_trained:
        behavior_model = IsolationForest(n_estimators=200, contamination="auto", random_state=seed, n_jobs=-1)
        behavior_model.fit(_behavior_matrix(behavior_rows))
        validation_anomaly_scores = [
            -float(value)
            for value in behavior_model.decision_function(_behavior_matrix(behavior_validation_rows))
        ]
        behavior_threshold_metrics = _choose_threshold(
            _labels(behavior_validation_rows), validation_anomaly_scores, max_false_positive_rate
        )
        behavior_model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({
            "model": behavior_model,
            "features": list(BEHAVIOR_FEATURES),
            "threshold": behavior_threshold_metrics["threshold"],
            "validation_metrics": behavior_threshold_metrics,
        }, behavior_model_path)

    counts = Counter(train_labels)
    report = {
        "train_rows": len(train_rows),
        "validation_rows": len(validation_rows),
        "train_balance": {"legitimate": counts[0], "fraud": counts[1]},
        "nlp_model_path": str(model_path),
        "nlp_threshold": threshold_metrics,
        "behavior_model_trained": behavior_trained,
        "behavior_train_rows": len(behavior_rows) if behavior_trained else 0,
        "behavior_validation_rows": len(behavior_validation_rows) if behavior_trained else 0,
        "behavior_threshold": behavior_threshold_metrics,
        "behavior_model_path": str(behavior_model_path) if behavior_trained else None,
    }
    (model_path.parent / "training_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Train the TF-IDF fraud classifier and optional Isolation Forest.")
    parser.add_argument("--split-dir", type=Path, required=True)
    parser.add_argument("--model-path", type=Path, default=Path(settings.nlp_model_path))
    parser.add_argument("--behavior-model-path", type=Path, default=Path(settings.behavior_model_path))
    parser.add_argument("--max-false-positive-rate", type=float, default=0.05)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    report = train(args.split_dir, args.model_path, args.behavior_model_path, args.max_false_positive_rate, args.seed)
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
