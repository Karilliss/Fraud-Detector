# Перевірка продуктивності

Проєкт має Locust-профіль для вимірювання приймання JSON-подань. Він перевіряє HTTP `202 Accepted` на `POST /submissions`; це вимірює пропускну здатність приймання, а не підтверджує end-to-end завершення аналізу, SLA 2/15 секунд чи доступність 99,5%.

## Вимоги перед запуском

- Використовуйте окрему staging-базу та staging-сервіси, не production.
- Підготуйте щонайменше два JWT access tokens для різних тестових користувачів; кожен токен має належати окремому обліковому запису.
- Для близького до цілі 100 запитів/хв запуску підготуйте 8 токенів для 8 staging-акаунтів; Locust розподілить їх між 8 користувачами й надсилатиме приблизно один запит кожні 4.25 секунди.
- Переконайтеся, що денна квота staging-користувачів достатня для тривалості запуску.
- API має бути налаштований на Redis rate limiter (`RATE_LIMIT_BACKEND=redis`); IP-ліміт 120/хв і per-user/API-key ліміт 60/хв. Один ключ сам не дасть досягти 100 подань/хв.

## Запуск у PowerShell

```powershell
$env:LOADTEST_JWT_TOKENS = "<staging-token-1>,<staging-token-2>,<staging-token-3>,<staging-token-4>,<staging-token-5>,<staging-token-6>,<staging-token-7>,<staging-token-8>"
locust -f scripts/load_test.py --host http://localhost:8000 --headless -u 8 -r 8 -t 1m --csv artifacts/load-test
Remove-Item Env:LOADTEST_JWT_TOKENS
```

Порівнюйте successful requests для `POST /submissions` із ціллю 100 за хвилину; окремо перевіряйте p95 latency, частку 429/5xx і результати аналізу в БД. Для повного медіапакета потрібен окремий профіль із JPEG/PNG та вимірюванням часу до `COMPLETED`. Результат одного локального запуску не є гарантією SLA чи 99,5% доступності.
