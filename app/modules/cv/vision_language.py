from __future__ import annotations

import math
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import numpy as np
from PIL import Image, ImageOps

from app.core.config import settings


def _cpu_session_options():
    import onnxruntime

    options = onnxruntime.SessionOptions()
    options.intra_op_num_threads = settings.cv_onnx_intra_op_threads
    options.inter_op_num_threads = 1
    return options


@lru_cache(maxsize=2)
def _load_siglip2_runtime(model_path: str, tokenizer_path: str, max_tokens: int):
    import onnxruntime
    from tokenizers import Tokenizer

    session = onnxruntime.InferenceSession(model_path, sess_options=_cpu_session_options(), providers=["CPUExecutionProvider"])
    tokenizer = Tokenizer.from_file(tokenizer_path)
    tokenizer.enable_truncation(max_length=max_tokens)
    tokenizer.enable_padding(length=max_tokens, pad_id=0, pad_token="<pad>")
    return session, tokenizer


class Siglip2ImageTextMatcher:
    """CPU-only multilingual image/text matching using pinned SigLIP2 ONNX artifacts."""

    def __init__(
        self,
        model_path: str | None = None,
        tokenizer_path: str | None = None,
        model_id: str | None = None,
        revision: str | None = None,
        max_tokens: int | None = None,
        session: Any | None = None,
        tokenizer: Any | None = None,
    ) -> None:
        self.model_path = model_path or settings.siglip2_model_path
        self.tokenizer_path = tokenizer_path or settings.siglip2_tokenizer_path
        self.model_id = model_id or settings.siglip2_model_id
        self.revision = revision or settings.siglip2_model_revision
        self.max_tokens = max_tokens or settings.siglip2_max_tokens
        self.session = session
        self.tokenizer = tokenizer
        self.error: str | None = None

        if self.session is not None and self.tokenizer is not None:
            return
        if not Path(self.model_path).is_file() or not Path(self.tokenizer_path).is_file():
            self.error = "model_weights_missing"
            return
        try:
            self.session, self.tokenizer = _load_siglip2_runtime(
                self.model_path, self.tokenizer_path, self.max_tokens
            )
        except Exception as exc:
            self.error = type(exc).__name__

    @property
    def available(self) -> bool:
        return self.session is not None and self.tokenizer is not None

    def score(self, image: Image.Image, text: str) -> dict[str, Any] | None:
        if not self.available or not text.strip():
            return None

        normalized_text = re.sub(r"\s+", " ", text).strip()[:4000]
        input_ids = np.asarray([self.tokenizer.encode(normalized_text).ids], dtype=np.int64)
        prepared = ImageOps.exif_transpose(image).convert("RGB").resize(
            (224, 224), Image.Resampling.BICUBIC
        )
        pixels = np.asarray(prepared, dtype=np.float32) / 255.0
        pixels = ((pixels - 0.5) / 0.5).transpose(2, 0, 1)[None, ...]
        outputs = self.session.run(
            ["logits_per_image"],
            {"input_ids": input_ids, "pixel_values": pixels},
        )
        logit = float(np.asarray(outputs[0]).reshape(-1)[0])
        if not math.isfinite(logit):
            return None
        return {
            "text_image_similarity_logit": logit,
            "vision_model_id": f"{self.model_id}@{self.revision}",
        }