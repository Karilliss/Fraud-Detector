# Налаштування webhook завершення аналізу

Webhook є глобальним endpoint системи, налаштованим у `.env`. URL і секрет потрібно задавати разом:

```dotenv
COMPLETED_WEBHOOK_URL=https://your-receiver.example/hooks/fraud
COMPLETED_WEBHOOK_SECRET=<власний випадковий секрет>
```

Сервіс надсилає JSON-подію `submission.completed` після збереження результату `COMPLETED`. Підпис міститься в заголовку `X-FraudDetector-Signature` у форматі `sha256=<hex>` і обчислюється як HMAC-SHA256 від `timestamp + "." + raw_request_body`. Час події передається в `X-FraudDetector-Timestamp`; ідентифікатор доставки для дедуплікації — у `X-FraudDetector-Delivery`.

При невдалому HTTP-запиті Celery виконує до трьох повторів з експоненційною затримкою. Перенаправлення не виконуються. Endpoint мусить використовувати HTTPS; URL із вбудованими credentials не приймається.

Якщо webhook не використовується, обидві змінні можна залишити порожніми. Частково налаштована пара призведе до помилки конфігурації під час запуску.