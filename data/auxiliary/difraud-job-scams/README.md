# Auxiliary Corpus: DIFrauD Job Scams

This is an auxiliary English job-posting corpus. It is related to scam advertisements but is **not** a marketplace/classified-product corpus, and must not be used as the project-domain held-out benchmark or to claim the specification's marketplace FP-rate/accuracy.

## Provenance

- Source: [DIFrauD on Hugging Face](https://huggingface.co/datasets/difraud/difraud), `job_scams` configuration.
- Dataset card declares the MIT license. The upstream `job_scams` split files are individually marked Safe by Hugging Face; this repository contains only those static JSONL files, not its custom loading scripts.
- The dataset card describes this subset as job-board postings sourced from the Employment Scam Aegean Dataset (EMSCAD), with 599 deceptive and 13,696 legitimate examples across the full subset.
- Citation: Boumber, D. A., Qachfar, F. Z., and Verma, R. (2024). *Domain-Agnostic Adapter Architecture for Deception Detection: Extensive Evaluations with the DIFrauD Benchmark*. LREC-COLING 2024.
- Retrieved 2026-11-11. Labels: `1` deceptive, `0` non-deceptive. Fields: `text`, `label`.

## Included Splits

| File | Rows | Legitimate (0) | Deceptive (1) | SHA-256 |
|---|---:|---:|---:|---|
| `train.jsonl` | 11,436 | 10,957 | 479 | `ed64c355d9a571e675804e0d83b9b27d29b475fd4b6b9c96f20a0874db3b322c` |
| `validation.jsonl` | 1,429 | 1,369 | 60 | `62320052a2a74034bf820b4d0cb5d097830e22cc32bc263d8cfc43bf2e3f8e87` |
| `test.jsonl` | 1,430 | 1,370 | 60 | `905790a8a762d3bd46ab0943f627cf94d7184d5876ebf358bba630f4d20d2fc0` |

A schema and basic contact-pattern audit found 0 malformed rows and 0 rows matching the simple email/phone scan. This scan is not a guarantee of anonymization. Do not treat the corpus as proof of performance on Ukrainian marketplace listings.

## Auxiliary NLP Measurement

An isolated TF-IDF + LogisticRegression artifact was trained using only these official train/validation splits and evaluated once on the official held-out test split. The artifact is stored in the Docker `models_data` volume as `auxiliary_difraud_job_scams_nlp.joblib`; it is not installed at the production NLP model path because this corpus is an English job-board domain.

Measured on 1,430 held-out examples:

| Metric | Value |
|---|---:|
| Accuracy | 93.50% |
| Precision | 36.59% |
| Recall | 75.00% |
| F1 | 49.18% |
| False Positive Rate | 5.69% |

The 5% False Positive requirement **failed** on this auxiliary test split. Accuracy near 93% here does not validate the thesis claim for marketplace ads; the domain, language, and label distribution differ. Raw evaluation JSON is kept at `auxiliary_difraud_job_scams_evaluation.json` in the same Docker volume.
