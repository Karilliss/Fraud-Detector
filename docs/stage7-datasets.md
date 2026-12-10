# Етап 7: дані та оцінювання

У репозиторії є невеликий навчальний набір: користувацькі легітимні приклади та окремі синтетичні шахрайські сценарії. Він придатний для експериментального запуску пайплайна, але не для заяв про якість на реальному трафіку. Не запускайте тренування чи оцінювання на test-fixture даних із `tests/`: вони перевіряють код, а не якість моделі. До підтвердження незалежною репрезентативною held-out вибіркою показники «до 93%» та False Positive ≤5% не заявляються. Перелік критеріїв і обмежень: [`fraud-assessment-criteria.md`](fraud-assessment-criteria.md).

## Зведений набір

`scripts/build_training_dataset.py` з'єднує `user_verified_ads_dataset.csv` (мітка `legitimate`) і `fraud_scenarios.jsonl` (мітка `fraud`), а за потреби — ще й локально згенерований `synthetic_marketplace/listings.csv`, у `data/training/listings.jsonl`. Скрипт зберігає походження й прапорець синтетичності, перевіряє унікальні ID та наявність кожного фото. Фото користувацьких оголошень лишаються з міткою `legitimate`; fraud-фото використовуються тільки з генератора, де їх синтетичне походження явно позначене.

```powershell
docker compose exec -T api python scripts/create_synthetic_marketplace.py --output-dir /code/data/synthetic-marketplace --rows-per-class 300 --seed 42
docker compose exec -T api python scripts/build_training_dataset.py --synthetic-marketplace-csv /code/data/synthetic-marketplace/listings.csv
docker compose exec -T api python scripts/prepare_dataset.py `
  --input /code/data/training/listings.jsonl `
  --output-dir /code/artifacts/listing-splits `
  --text-columns title description `
  --label-column label `
  --positive-label fraud `
  --negative-label legitimate `
  --train-ratio 0.70 `
  --validation-ratio 0.15 `
  --seed 42 `
  --source "user_verified_ads_dataset.csv + fraud_scenarios.jsonl + generated synthetic marketplace" `
  --license "mixed/unspecified; local research use only"
```

## Формат текстового набору

`prepare_dataset.py` приймає CSV або JSONL. Потрібні колонки заголовка, опису й label; назви та точні значення класів передаються параметрами. Скрипт відкидає порожній текст, дедуплікує точні тексти, перевіряє конфліктні labels, виконує стратифікований split і записує manifest із джерелом, ліцензією, SHA-256 та балансом класів.

Приклад запуску з власним файлом, шляхом і ліцензією:

```powershell
docker compose exec -T api python scripts/prepare_dataset.py `
  --input /code/data/listings.csv `
  --output-dir /code/artifacts/splits `
  --text-columns title description `
  --label-column label `
  --positive-label fraud `
  --negative-label legitimate `
  --train-ratio 0.70 `
  --validation-ratio 0.15 `
  --seed 42 `
  --source "<dataset citation or URL>" `
  --license "<dataset license>"
```

Train ratio, validation ratio, labels, source та license мають бути вказані явно. Решта частки стає test split. Не використовуйте test split для вибору порога.

## Тренування й оцінювання

`train.py` навчає TF-IDF + LogisticRegression із class balancing. NLP та IsolationForest thresholds калібруються на validation split за обмеженням FP-rate. IsolationForest навчається лише на legitimate-рядках із повним набором реально заповнених behavior features; неповні рядки пропускаються, а число використаних прикладів входить у `training_report.json`. При використанні генератора це синтетичний baseline, не доказ поведінки реальних продавців. Артефакти записуються у `/data/models`, спільний persistent volume API/worker.

```powershell
docker compose exec -T api python scripts/train.py `
  --split-dir /code/artifacts/splits `
  --model-path /data/models/nlp_model.joblib `
  --behavior-model-path /data/models/behavior_model.joblib `
  --max-false-positive-rate 0.05

docker compose exec -T api python scripts/evaluate.py `
  --mode nlp `
  --test /code/artifacts/splits/test.csv `
  --model-path /data/models/nlp_model.joblib `
  --output /code/artifacts/evaluation.json

docker compose exec -T api python scripts/evaluate.py `
  --mode behavior `
  --test /code/artifacts/splits/test.csv `
  --behavior-model-path /data/models/behavior_model.joblib `
  --output /code/artifacts/behavior-evaluation.json
```

Evaluator виводить precision, recall, F1, accuracy та FP-rate на test split і завершується з помилкою, якщо FP-rate перевищує 5%. Behavior mode оцінює лише рядки з повним набором behavior features і повідомляє кількість пропущених рядків. Поле `accuracy_claim_93_percent_confirmed` з’являється лише як результат виміру, а не як задане наперед твердження. Для частково синтетичного набору результати є діагностичним експериментом і не підтверджують якість на реальному трафіку.

## Фото та поведінка

## AI-image detector

Використовується локальний ONNX detector `Organika/sdxl-detector`, revision `6f3a829d0fdc4043bdab8a6f0b0a20ecccfd9e23`; ліцензія ваг — CC BY-NC 3.0, тож використання обмежене некомерційними цілями з атрибуцією. Модель навчалась переважно на SDXL-парах і може помилятися на інших генераторах; її score є лише сигналом для review, не доказом походження фото.

Після збірки образів один раз завантажте ваги в persistent model volume. Скрипт перевіряє заздалегідь закріплений SHA-256 перед публікацією файлу:

```powershell
docker compose run --rm api python scripts/download_ai_image_detector.py
docker compose restart api worker
```

Модель виконується локально на CPU. Порогове значення `CV_AI_GENERATED_PROBABILITY_THRESHOLD` (типове `0.90`) налаштовується в `.env`; `CV_AI_GENERATED_SCORE_WEIGHT` типово дорівнює `0`, тож результат є advisory-сигналом для review і не змінює FraudScore до калібрування на репрезентативних фото оголошень. Відсутні або пошкоджені ваги залишають протокол зі статусом `not_available`/`error` і не вигадують класифікаційний результат.

CV рахує pHash, OCR-контакти, EXIF і ознаки редагування; таблиця `fraud_photo_hashes` приймає лише manifest вручну підтверджених шахрайських фото з колонками `image_path`, `source`, `label`:

```powershell
docker compose exec -T api python scripts/import_fraud_photo_hashes.py `
  --manifest /code/data/confirmed-fraud-photos.csv `
  --positive-label fraud `
  --dry-run
```

Приберіть `--dry-run` лише після перевірки звіту. Поведінкові лічильники реальних подань та повторів формує worker із БД; metadata `behavior`, надіслані клієнтом, не є джерелом істини. CV відстежує однаковий SHA-256 між різними акаунтами, pHash-збіги з локальною базою вручну підтверджених fraud-фото, дублікати в пакеті, OCR-контакти та EXIF. Exact SHA означає лише ті самі байти, не інтернет-походження. За замовчуванням AI-детектор, семантична відповідність зображення тексту й reverse-image пошук мають статус `not_available`; `review` можливий лише з довіреним результатом версійованої моделі/провайдера та журналом доказів. Усі model artifacts та fraud-photo hashes мають походити з даних із задокументованим джерелом/ліцензією.

## Ручна розмітка адміністратором

Сторінка **Адміністрування → Навчальні приклади** показує завершені подання. Адміністратор може позначити приклад як `fraud` або `legitimate`, додати коротку підставу, змінити чи зняти мітку. Ця розмітка зберігається окремо від завершеного автоматичного результату й не змінює verdict/FraudScore подання. Розмічені приклади експортуються кнопкою **Експортувати розмічені** у JSONL з полями `text`, `label`, `label_id`, `submission_id`, `source` і `note`.

Експорт можна підготувати існуючим скриптом, указавши строкові класи:

```powershell
docker compose exec -T api python scripts/prepare_dataset.py `
  --input /code/data/training/reviewed-training-samples.jsonl `
  --output-dir /code/artifacts/reviewed-splits `
  --text-columns text `
  --label-column label `
  --positive-label fraud `
  --negative-label legitimate `
  --train-ratio 0.70 `
  --validation-ratio 0.15 `
  --seed 42 `
  --source "admin-reviewed submissions" `
  --license "internal review data; verify permitted use"
```

Ручна розмітка не є автоматичним донавчанням. Перевіряйте джерело, згоду й ліцензію даних; не використовуйте ті самі приклади одночасно для калібрування порогу та незалежного тестування.
