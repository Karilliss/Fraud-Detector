from __future__ import annotations

import argparse
import json
from pathlib import Path

from app.core.config import settings
from app.modules.cv import CVAnalyzer


def main() -> None:
    parser = argparse.ArgumentParser(description="Run one image through the configured local AI-image detector.")
    parser.add_argument("image", type=Path, help="JPEG or PNG image path")
    args = parser.parse_args()
    if not args.image.is_file():
        raise FileNotFoundError(args.image)

    result = CVAnalyzer().analyze([str(args.image)])
    image_result = result["details"]["images"][0]
    print(json.dumps({
        "model_id": settings.ai_image_detector_model_id,
        "model_revision": settings.ai_image_detector_revision,
        "protocol_status": image_result["protocol_checks"]["ai_generated_detector"],
        "result": image_result["details"].get("ai_generated_detector"),
        "risk_factors": image_result["risk_factors"],
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()