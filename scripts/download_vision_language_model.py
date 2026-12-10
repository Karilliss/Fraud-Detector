from __future__ import annotations

import argparse
import hashlib
import os
import urllib.request
from pathlib import Path


MODEL_ID = "onnx-community/siglip2-base-patch16-224-ONNX"
REVISION = "dedd1e35000301332db9d8d769b3c0f9d5af72ad"
MODEL_SHA256 = "bfe28fe2ccdb685874586648035ea349593e487ce33bd0939b28813681a8f167"
TOKENIZER_SHA256 = "cb9140fae3ac5122c972d37adf83e1248471a38147ad76f8215c8872c6fd8322"
ARTIFACTS = {
    "onnx/model_int8.onnx": MODEL_SHA256,
    "tokenizer.json": TOKENIZER_SHA256,
    "config.json": None,
    "preprocessor_config.json": None,
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_artifact(relative_path: str, expected_hash: str | None, output_dir: Path) -> None:
    target = output_dir / relative_path
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_file() and (expected_hash is None or sha256_file(target) == expected_hash):
        print(f"Already present: {relative_path}")
        return

    url = f"https://huggingface.co/{MODEL_ID}/resolve/{REVISION}/{relative_path}"
    temporary = target.with_suffix(target.suffix + ".part")
    digest = hashlib.sha256()
    request = urllib.request.Request(url, headers={"User-Agent": "fraud-detector-model-setup/1.0"})
    with urllib.request.urlopen(request, timeout=60) as response, temporary.open("wb") as handle:
        while chunk := response.read(1024 * 1024):
            handle.write(chunk)
            digest.update(chunk)
    actual_hash = digest.hexdigest()
    if expected_hash is not None and actual_hash != expected_hash:
        temporary.unlink(missing_ok=True)
        raise ValueError(f"SHA-256 mismatch for {relative_path}")
    os.replace(temporary, target)
    print(f"Downloaded: {relative_path} ({target.stat().st_size} bytes)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Download pinned SigLIP2 ONNX artifacts.")
    parser.add_argument("--output-dir", type=Path, default=Path("/data/models/siglip2"))
    args = parser.parse_args()
    for relative_path, expected_hash in ARTIFACTS.items():
        download_artifact(relative_path, expected_hash, args.output_dir)


if __name__ == "__main__":
    main()