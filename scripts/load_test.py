"""Locust profile for measuring authenticated JSON submission throughput.

Use disposable staging accounts and JWT access tokens. Each token should
belong to a separate user so per-account rate limits and daily quotas are representative.
"""

from __future__ import annotations

import os
import random
import uuid

from locust import HttpUser, constant_pacing, task
from locust.exception import StopUser


class SubmissionLoadUser(HttpUser):
    wait_time = constant_pacing(4.25)
    _token_cursor = 0

    def on_start(self) -> None:
        tokens = [value.strip() for value in os.getenv("LOADTEST_JWT_TOKENS", "").split(",") if value.strip()]
        if not tokens:
            raise StopUser("Set LOADTEST_JWT_TOKENS to comma-separated staging access tokens")
        token = tokens[self.__class__._token_cursor % len(tokens)]
        self.__class__._token_cursor += 1
        self.client.headers.update({"Authorization": f"Bearer {token}"})

    @task
    def submit_text_listing(self) -> None:
        marker = uuid.uuid4().hex[:12]
        payload = {
            "title": f"Load-test listing {marker}",
            "description": f"Synthetic load-test request {marker}; local inspection available.",
            "contact_email": f"load-{marker}@example.com",
            "metadata": {"source": "locust-staging"},
            "images": [],
        }
        with self.client.post("/submissions", json=payload, catch_response=True, name="POST /submissions") as response:
            if response.status_code != 202:
                response.failure(f"submission was not accepted: HTTP {response.status_code}")
