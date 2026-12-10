from __future__ import annotations

import argparse
import csv
import json
import math
from pathlib import Path
from typing import Any

import joblib
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score

from app.core.config import settings
from app.modules.aggregator import FraudScoreAggregator
from app.modules.metadata_behavior import BEHAVIOR_FEATURES


def _rows(path: Path) -> list[dict[str, str]]:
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


def _binary_metrics(labels: list[int], predictions: list[int]) -> dict[str, Any]:
    negatives = sum(label == 0 for label in labels)
    positives = sum(label == 1 for label in labels)
    if negatives == 0 or positives == 0:
        raise ValueError("held-out test split must contain both legitimate and fraud examples")
    false_positives = sum(actual == 0 and predicted == 1 for actual, predicted in zip(labels, predictions))
    false_positive_rate = false_positives / negatives if negatives else 0.0
    return {
        "examples": len(labels),
        "positive_examples": sum(labels),
        "negative_examples": negatives,
        "precision": float(precision_score(labels, predictions, zero_division=0)),
        "recall": float(recall_score(labels, predictions, zero_division=0)),
        "f1": float(f1_score(labels, predictions, zero_division=0)),
        "accuracy": float(accuracy_score(labels, predictions)),
        "false_positives": false_positives,
        "false_positive_rate": false_positive_rate,
        "false_positive_limit": 0.05,
        "false_positive_limit_passed": false_positive_rate <= 0.05,
    }


def evaluate_nlp(test_rows: list[dict[str, str]], model_path: Path) -> dict[str, Any]:
    artifact = joblib.load(model_path)
    pipeline = artifact["pipeline"] if isinstance(artifact, dict) else artifact
    threshold = float(artifact.get("threshold", 0.5)) if isinstance(artifact, dict) else 0.5
    labels = [int(row["label"]) for row in test_rows]
    classes = list(pipeline.classes_)
    positive_index = classes.index(1)
    probabilities = pipeline.predict_proba([row["text"] for row in test_rows])[:, positive_index]
    predictions = [int(float(probability) >= threshold) for probability in probabilities]
    return {"mode": "nlp", "decision_threshold": threshold, **_binary_metrics(labels, predictions)}


def evaluate_behavior(test_rows: list[dict[str, str]], model_path: Path) -> dict[str, Any]:
    artifact = joblib.load(model_path)
    model = artifact["model"] if isinstance(artifact, dict) else artifact
    features = artifact.get("features", list(BEHAVIOR_FEATURES)) if isinstance(artifact, dict) else list(BEHAVIOR_FEATURES)
    threshold = artifact.get("threshold") if isinstance(artifact, dict) else None
    eligible_rows: list[dict[str, str]] = []
    feature_vectors: list[list[float]] = []
    for row in test_rows:
        try:
            vector = [float(row[feature]) for feature in features]
        except (KeyError, TypeError, ValueError):
            continue
        if not all(math.isfinite(value) for value in vector):
            continue
        eligible_rows.append(row)
        feature_vectors.append(vector)
    if not eligible_rows:
        raise ValueError("test split has no rows with complete behavior features")
    labels = [int(row["label"]) for row in eligible_rows]
    if threshold is not None:
        anomaly_scores = [-float(value) for value in model.decision_function(feature_vectors)]
        predictions = [int(value >= float(threshold)) for value in anomaly_scores]
    else:
        predictions = [int(value == -1) for value in model.predict(feature_vectors)]
    return {
        "mode": "behavior",
        "algorithm": "IsolationForest",
        "behavior_features": features,
        "decision_threshold": threshold,
        "excluded_missing_behavior": len(test_rows) - len(eligible_rows),
        **_binary_metrics(labels, predictions),
    }


def evaluate_multimodal(test_rows: list[dict[str, str]]) -> dict[str, Any]:
    component_columns = ("nlp_score", "cv_score", "metadata_behavior_score")
    missing = [column for column in component_columns if column not in test_rows[0]]
    if missing:
        raise ValueError(f"multimodal test data is missing columns: {', '.join(missing)}")
    aggregator = FraudScoreAggregator()
    labels = [int(row["label"]) for row in test_rows]
    predictions: list[int] = []
    scores: list[float] = []
    for row in test_rows:
        result = aggregator.aggregate(
            float(row["nlp_score"]), float(row["cv_score"]), float(row["metadata_behavior_score"])
        )
        scores.append(result["score"])
        predictions.append(int(result["verdict"] != "SAFE"))
    return {
        "mode": "multimodal",
        "automated_verdict_rule": "verdict != SAFE means positive/fraud",
        "score_min": min(scores),
        "score_max": max(scores),
        **_binary_metrics(labels, predictions),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate held-out fraud detection data; never reports claimed accuracy without measurements.")
    parser.add_argument("--test", type=Path, required=True, help="Held-out test.csv produced by prepare_dataset.py")
    parser.add_argument("--mode", choices=("nlp", "behavior", "multimodal"), default="nlp")
    parser.add_argument("--model-path", type=Path, default=Path(settings.nlp_model_path))
    parser.add_argument("--behavior-model-path", type=Path, default=Path(settings.behavior_model_path))
    parser.add_argument("--output", type=Path, default=Path("artifacts/evaluation.json"))
    args = parser.parse_args()

    test_rows = _rows(args.test)
    if not test_rows:
        raise ValueError("test split is empty")
    if args.mode == "nlp":
        report = evaluate_nlp(test_rows, args.model_path)
    elif args.mode == "behavior":
        report = evaluate_behavior(test_rows, args.behavior_model_path)
    else:
        report = evaluate_multimodal(test_rows)
    report["accuracy_claim_93_percent_confirmed"] = report["accuracy"] >= 0.93
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if not report["false_positive_limit_passed"]:
        raise SystemExit("False Positive rate exceeds the 5% requirement")


if __name__ == "__main__":
    main()
