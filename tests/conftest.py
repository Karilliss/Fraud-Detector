import re
from urllib.parse import parse_qs, urlparse

import pytest
from app.core.config import settings


class CapturedEmailSink:
    def __init__(self) -> None:
        self.messages: list[dict[str, str]] = []

    def send(self, recipient: str, subject: str, body: str) -> None:
        self.messages.append({"recipient": recipient, "subject": subject, "body": body})

    def latest_token(self) -> str:
        body = self.messages[-1]["body"]
        link = re.search(r"https?://\S+", body)
        if link is None:
            raise AssertionError("email did not contain a verification/reset URL")
        return parse_qs(urlparse(link.group(0)).query)["token"][0]


@pytest.fixture(autouse=True)
def use_process_local_rate_limit(monkeypatch):
    monkeypatch.setattr(settings, "rate_limit_backend", "memory")


@pytest.fixture
def email_sink(monkeypatch):
    sink = CapturedEmailSink()
    monkeypatch.setattr("app.api.auth.send_email", sink.send)
    return sink
