from pydantic import SecretStr

from app.core import mailer


def test_send_email_uses_configured_starttls_and_auth(monkeypatch):
    calls = []

    class SMTPClient:
        def __init__(self, host, port, timeout):
            calls.append(("connect", host, port, timeout))

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return False

        def starttls(self, context):
            calls.append(("starttls", context.check_hostname))

        def login(self, username, password):
            calls.append(("login", username, password))

        def send_message(self, message):
            calls.append(("send", message["From"], message["To"], message["Subject"]))

    monkeypatch.setattr(mailer.smtplib, "SMTP", SMTPClient)
    monkeypatch.setattr(mailer.settings, "smtp_host", "smtp.test")
    monkeypatch.setattr(mailer.settings, "smtp_port", 587)
    monkeypatch.setattr(mailer.settings, "smtp_username", "test-user")
    monkeypatch.setattr(mailer.settings, "smtp_password", SecretStr("test-secret"))
    monkeypatch.setattr(mailer.settings, "smtp_use_starttls", True)
    monkeypatch.setattr(mailer.settings, "smtp_use_ssl", False)
    monkeypatch.setattr(mailer.settings, "smtp_from_email", "Fraud Detector <noreply@example.test>")

    mailer.send_email("recipient@example.test", "Verify", "Verification link")

    assert calls[0] == ("connect", "smtp.test", 587, 10)
    assert calls[1] == ("starttls", True)
    assert calls[2] == ("login", "test-user", "test-secret")
    assert calls[3] == (
        "send",
        "Fraud Detector <noreply@example.test>",
        "recipient@example.test",
        "Verify",
    )
