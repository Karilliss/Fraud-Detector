from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_frontend_routes_render_markups():
    for path in ["/login", "/register", "/verify-email"]:
        response = client.get(path)
        assert response.status_code == 200, path
        assert response.headers["content-type"].startswith("text/html")
        assert "Fraud Detector" in response.text
        assert "i18n.js" in response.text
        assert "data-language-toggle" in response.text
        assert "data-theme-toggle" in response.text
        assert 'class="brand-mark" href="/dashboard" aria-label="Головна">FD</a>' in response.text
        assert response.text.index("localStorage.getItem(\"fraudDetectorTheme\")") < response.text.index("/static/styles.css")
        assert "styles.css?v=ui-20261210-01" in response.text
        assert "i18n.js?v=ui-20261210-02" in response.text
        assert "app.js?v=ui-20261210-01" in response.text

    translation_script = client.get("/static/i18n.js").text
    app_script = client.get("/static/app.js").text
    style_sheet = client.get("/static/styles.css").text
    assert 'if (key === "DANGEROUS") return key;' in translation_script
    assert '"Наступне посилання можна отримати через 1 хвилину.": "You can request the next link in 1 minute."' in translation_script
    assert '"Очистити історію": "Clear history"' in translation_script
    assert '"Текст оголошення": "Listing text"' in translation_script
    assert "Наступне посилання можна отримати через 1 хвилину." in app_script
    assert app_script.index('showMessage(message, "Наступне посилання можна отримати через 1 хвилину.")') < app_script.index('await api("/auth/password/forgot"')
    assert 'Password may contain only Latin letters (A-Z, a-z) and digits (0-9). Spaces and all other characters are forbidden.' in translation_script
    assert "Для пароля дозволені лише латинські літери (A-Z, a-z) і цифри (0-9). Пробіли та інші символи заборонені." in translation_script
    assert '"Кількість оголошень від одного акаунта продавця перевищила налаштований поріг за 24 години.": "Listings from one marketplace seller account exceeded the configured 24-hour threshold."' in translation_script
    assert '"Оголошень одного автора за 24 год": "Listings from one seller account per 24 hours"' in translation_script
    assert '"Вага оголошень одного автора": "Same-author listing weight"' in translation_script
    assert '"Зображення вже траплялося; цей збіг не підвищує FraudScore.": "The image has appeared before; this match does not increase the FraudScore."' in translation_script
    login_page = client.get("/login").text
    register_page = client.get("/register").text
    assert 'data-password-toggle="login-password"' in login_page
    assert 'data-password-toggle="register-password"' in register_page
    assert 'data-password-icon="hidden"' in login_page and 'data-password-icon="visible"' in login_page
    assert 'aria-label="Перемкнути видимість пароля"' in register_page
    assert '"Перемкнути видимість пароля": "Toggle password visibility"' in translation_script
    assert "querySelector('[data-password-icon=\"hidden\"]')" in translation_script
    assert 'toggleAttribute("hidden", isVisible)' in translation_script
    assert "[data-password-icon][hidden] { display: none; }" in style_sheet

    reset_response = client.get("/auth/password/reset?token=layout-check")
    assert reset_response.status_code == 200
    assert 'class="password-reset-form"' in reset_response.text
    assert "styles.css?v=ui-20261210-01" in reset_response.text
    assert "i18n.js?v=ui-20261210-02" in reset_response.text
    assert 'data-password-toggle="new-password"' in reset_response.text
    assert 'data-password-icon="hidden"' in reset_response.text and 'data-password-icon="visible"' in reset_response.text
    assert "Пробіли та інші символи заборонені." in reset_response.text
    assert "Пароль змінено. Увійдіть із новим паролем." in reset_response.text

    for path in ["/dashboard", "/report", "/history", "/moderation", "/account"]:
        response = client.get(path, follow_redirects=False)
        assert response.status_code == 303, path
        assert response.headers["location"] == "/login"
    assert client.get("/service/api-keys").status_code == 404
