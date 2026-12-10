from __future__ import annotations

import argparse
import hashlib
import json
import os
import urllib.request
from pathlib import Path

from app.core.config import settings

MODEL_SHA256 = "966487e0b8e43d35c803e7e6b794fb7164b1d9e23329388773a55f2b2bd4d1e4"
MODEL_URL = (
    "https://huggingface.co/Organika/sdxl-detector/resolve/"
    f"{settings.ai_image_detector_revision}/onnx/model.onnx"
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_model(destination: Path) -> dict[str, str | int]:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.is_file() and sha256_file(destination) == MODEL_SHA256:
        return {"path": str(destination), "sha256": MODEL_SHA256, "downloaded": 0}

    temporary_path = destination.with_suffix(destination.suffix + ".download")
    request = urllib.request.Request(MODEL_URL, headers={"User-Agent": "fraud-detector/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response, temporary_path.open("wb") as target:
            while chunk := response.read(1024 * 1024):
                target.write(chunk)
        actual_sha256 = sha256_file(temporary_path)
        if actual_sha256 != MODEL_SHA256:
            raise ValueError(f"model SHA-256 mismatch: expected {MODEL_SHA256}, got {actual_sha256}")
        os.replace(temporary_path, destination)
    except Exception:
        temporary_path.unlink(missing_ok=True)
        raise
    return {"path": str(destination), "sha256": MODEL_SHA256, "downloaded": 1}


def main() -> None:
    parser = argparse.ArgumentParser(description="Download and verify the pinned SDXL AI-image detector model.")
    parser.add_argument("--output", type=Path, default=Path(settings.ai_image_detector_model_path))
    args = parser.parse_args()
    print(json.dumps(download_model(args.output), indent=2))


if __name__ == "__main__":
    main()