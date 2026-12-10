(() => {
  const translations = {
    "Головна": "Home", "Історія": "History", "Модерація": "Moderation",
    "Адміністрування": "Administration", "Вхід": "Sign in",
    "Реєстрація": "Register", "Вийти": "Sign out", "Перемкнути на англійську": "Switch to English",
    "Перемкнути на українську": "Switch to Ukrainian", "Увійдіть до системи": "Sign in to your account",
    "Перемкнути тему": "Toggle theme",
    "Заповніть це поле.": "Please fill out this field.",
    "Введіть коректну адресу електронної пошти.": "Please enter a valid email address.",
    "Введіть допустиме значення.": "Please enter a valid value.",
    "Посилання на оголошення": "Listing URL",
    "Імпорт доступний для публічних HTTPS-сторінок маркетплейсів-партнерів: OLX, Prom, Shafa, Rozetka.": "Import supports public HTTPS pages from partner marketplaces: OLX, Prom, Shafa, Rozetka.",
    "Вкажіть заголовок і опис або додайте посилання на оголошення.": "Enter a title and description or provide a listing URL.",
    "У тексті вимагають передоплату або платіж до отримання товару.": "The listing requests advance payment before delivery.",
    "Продавець відмовляється від безпечної оплати або захищеної доставки.": "The seller refuses protected checkout or delivery.",
    "В оголошенні вказано зовнішній контакт або посилання.": "The listing includes an off-platform contact or link.",
    "Контактні дані замасковано пробілами, символами або словами.": "Contact details are obfuscated with spaces, symbols, or words.",
    "Текст імітує оформлену доставку чи запитує підтвердження платежу за посиланням.": "Text impersonates arranged delivery or asks to verify payment through a link.",
    "Вакансія обіцяє нереалістичний заробіток або просить оплату чи перекази.": "The job promises unrealistic income or asks for fees/transfers.",
    "Опис містить типову легенду для тиску терміновим продажем.": "The description uses a common urgent-sale story.",
    "Перевірка посилання: ": "URL check: ", " · Вміст імпортовано": " · Content imported", " · Вміст не імпортовано": " · Content not imported",
    "Вміст оголошення не вдалося отримати; оцінено лише посилання.": "Could not retrieve listing content; only the URL was assessed.",
    "Не вдалося завантажити оголошення з підтримуваного сайту.": "Could not import the listing from a supported site.",
    "Посилання використовує незахищений або недозволений протокол.": "The URL uses an insecure or unsupported scheme.",
    "Посилання маскує справжній домен через дані користувача в адресі.": "The URL masks its real host using userinfo.",
    "У посиланні використано IP-адресу замість доменного імені.": "The URL uses an IP address instead of a domain name.",
    "Домен використовує punycode або змішані абетки для маскування.": "The domain uses punycode or mixed scripts to disguise its name.",
    "Посилання використовує нестандартний мережевий порт.": "The URL uses a non-standard port.",
    "Використано скорочувач посилань, що приховує адресу призначення.": "A URL shortener hides the destination.",
    "Домен посилання не належить до підтримуваних маркетплейсів.": "The URL host is not a supported marketplace.",
    "Домен імітує назву відомого маркетплейсу або служби доставки.": "The domain imitates a marketplace or delivery brand.",
    "Посилання містить незвично багато піддоменів.": "The URL has an unusually large number of subdomains.",
    "Підозріла доменна зона поєднується з платіжними або доставковими словами.": "A suspicious TLD is combined with payment or delivery terms.",
    "URL містить параметр перенаправлення на інший сайт.": "The URL contains a redirect parameter.",
    "Посилання перенаправляє на інший домен.": "The URL redirects to a different domain.",
    "URL містить закодовані керуючі символи.": "The URL contains encoded control characters.",
    "URL містить надто довгий або непрозорий рядок параметрів.": "The URL contains an unusually long or opaque query string.",
    "Hard rule: фейкова доставка поєднана з ризиковим посиланням.": "Hard rule: fake-delivery claims combined with a risky link.",
    "Посилання веде на потенційно небезпечний файл.": "The URL points to a potentially dangerous file.",
    "Виявлено критичну структуру посилання.": "A critical URL structure was detected.",
    "Hard rule: критична структура URL; потрібна пріоритетна модерація.": "Hard rule: critical URL structure; priority review required.",
    "Створіть обліковий запис": "Create an account", "Підтвердження адреси": "Verify your email address",
    "Fraud Detector / Вхід до кабінету": "Fraud Detector / Account sign-in",
    "Fraud Detector / Новий акаунт": "Fraud Detector / New account",
    "Fraud Detector / Підтвердження": "Fraud Detector / Email verification",
    "Адресу електронної пошти підтверджено. Тепер ви можете увійти.": "Email verified; you can now sign in.",
    "Детектор виявив ознаки того, що зображення може бути згенероване ШІ.": "The detector found signs that the image may be AI-generated.",
    "У зображенні відсутні EXIF-метадані. Це допоміжний сигнал і сам по собі не доводить шахрайство.": "The image has no EXIF metadata. This is a supporting signal and does not prove fraud on its own.",
    "Поведінкові показники акаунта відхиляються від типового профілю.": "The account's behavioral indicators differ from the typical profile.",
    "Семантичний аналіз визначив, що зображення не відповідає заголовку або опису.": "Semantic analysis found that the image does not match the title or description.",
    "Можлива невідповідність зображення заголовку або опису; потрібна перевірка.": "The image may not match the title or description; review is needed.",
    "Знайдено збіг зображення з оголошенням на зовнішньому джерелі.": "The image matches a listing from an external source.",
    "Перцептивний хеш збігся із зображенням, раніше позначеним як шахрайське.": "The perceptual hash matches an image previously marked as fraudulent.",
    "Зображення вже траплялося; цей збіг не підвищує FraudScore.": "The image has appeared before; this match does not increase the FraudScore.",
    "Фото раніше використовувалося; сам факт повтору не підвищує FraudScore.": "This photo was used before; reuse alone does not increase the FraudScore.",
    "Зображення не знайдено у сховищі.": "The image was not found in storage.",
    "Розмір зображення перевищує допустиму межу.": "The image exceeds the allowed size.",
    "Низька роздільна здатність зображення обмежує точність перевірки.": "The image's low resolution limits analysis accuracy.",
    "Роздільна здатність зображення перевищує допустиму межу.": "The image resolution exceeds the allowed limit.",
    "У метаданих зображення знайдено назву програми для редагування.": "Image metadata contains the name of editing software.",
    "На зображенні розпізнано контактні дані.": "Contact information was detected in the image.",
    "Зображення пошкоджене або не може бути прочитане.": "The image is damaged or could not be read.",
    "Кількість зображень перевищує дозволений ліміт.": "The number of images exceeds the allowed limit.",
    "Не вдалося перевірити EXIF-метадані зображення.": "Image EXIF metadata could not be checked.",
    "Формат файлу не підтримується.": "The file format is not supported.",
    "Джерело оголошення не вдалося підтвердити.": "The listing source could not be verified.",
    "Виявлено ознаки автоматизованої активності.": "Signs of automated activity were detected.",
    "IP-адреса має підвищений ризик за доступною оцінкою.": "The IP address has an elevated risk score.",
    "Виявлено потенційно підозрілі посилання.": "Potentially suspicious links were detected.",
    "У тексті знайдено підозріле або скорочене посилання.": "A suspicious or shortened link was found in the text.",
    "Активність акаунта відбувається з незвично короткими інтервалами.": "Account activity occurs at unusually short intervals.",
    "Виявлено сплеск подань за короткий час.": "A burst of submissions was detected over a short period.",
    "Частота публікацій перевищує звичний рівень.": "The posting frequency is above the usual level.",
    "Виявлено сплеск подань; сам по собі він не додає балів.": "A burst of submissions was detected; by itself, it does not add points.",
    "Частота публікацій перевищує звичний рівень, але не додає балів.": "Posting frequency exceeds the usual level but does not add points.",
    "Новий акаунт часто подає оголошення; частота не додає балів.": "The new account posts frequently; frequency does not add points.",
    "Зафіксовано багато подань за добу; кількість не додає балів.": "Many daily submissions were recorded; the count does not add points.",
    "Нове подання надійшло невдовзі після попереднього; це не додає балів.": "A new submission arrived soon after the previous one; this does not add points.",
    "Кількість оголошень від одного акаунта продавця перевищила налаштований поріг за 24 години.": "Listings from one marketplace seller account exceeded the configured 24-hour threshold.",
    "Новий акаунт публікує оголошення незвично активно.": "A new account is posting listings unusually frequently.",
    "Зафіксовано високу кількість оголошень за добу.": "A high number of listings was recorded in one day.",
    "Нове оголошення подано невдовзі після попереднього.": "A new listing was submitted shortly after the previous one.",
    "Текст оголошення повторно використано в інших поданнях.": "The listing text was reused in other submissions.",
    "Контактні дані повторюються в інших оголошеннях.": "The contact information appears in other listings.",
    "Фото повторно використовується в інших оголошеннях.": "The photo is reused in other listings.",
    "У тексті є формулювання, що створюють тиск терміновості.": "The text uses wording that creates urgency pressure.",
    "Контактні дані вказані в заголовку.": "Contact information is included in the title.",
    "Аналітичний модуль недоступний; використано резервну оцінку.": "An analysis module is unavailable; a fallback score was used.",
    "Аналітичний модуль завершився помилкою.": "An analysis module failed.",
    "У тексті виявлено ризикове формулювання: «безкоштовно».": "Risk-related wording was found in the text: “free of charge.”",
    "У тексті виявлено ризикове формулювання: «виграйте».": "Risk-related wording was found in the text: “win.”",
    "У тексті виявлено ризикове формулювання: «передоплата».": "Risk-related wording was found in the text: “advance payment.”",
    "У тексті виявлено ризикове формулювання: «готівка».": "Risk-related wording was found in the text: “cash.”",
    "У тексті виявлено ризикове формулювання: «терміново».": "Risk-related wording was found in the text: “urgent.”",
    "У тексті виявлено ризикове формулювання: «швидко».": "Risk-related wording was found in the text: “quickly.”",
    "У тексті виявлено ризикове формулювання: «дешевше».": "Risk-related wording was found in the text: “cheaper.”",
    "У тексті виявлено ризикове формулювання: «обмін».": "Risk-related wording was found in the text: “exchange.”",
    "У тексті виявлено ризикове формулювання: «відправте».": "Risk-related wording was found in the text: “send.”",
    "У тексті виявлено ризикове формулювання: «переказ».": "Risk-related wording was found in the text: “transfer.”",
    "У тексті виявлено ризикове формулювання: «не дзвонити».": "Risk-related wording was found in the text: “do not call.”",
    "У тексті виявлено ризикове формулювання: «спам».": "Risk-related wording was found in the text: “spam.”",
    "У тексті виявлено ризикове формулювання: «схвалення».": "Risk-related wording was found in the text: “approval.”",
    "У тексті виявлено ризикове формулювання: «треба оплатити».": "Risk-related wording was found in the text: “payment is required.”",
    "У тексті виявлено ризикове формулювання: «фінансовий бонус».": "Risk-related wording was found in the text: “financial bonus.”",
    "Основні причини вердикту": "Main reasons for the verdict",
    "Конкретних ризикових факторів не виявлено; перегляньте оцінки модулів.": "No specific risk factors were found; review the module scores.",
    "Основні причини вердикту неможливо визначити з доступних даних.": "The main reasons for the verdict cannot be determined from the available data.",
    "внесок у FraudScore": "contribution to FraudScore", "внесок резервної оцінки": "fallback score contribution",
    "Оцінку підвищено пороговим правилом.": "The score was raised by a threshold rule.",
    "Семантичне зіставлення фото із заголовком та описом не виконувалось: відповідний модуль не налаштований.": "Semantic comparison of the image with the title and description was not performed because the module is not configured.",
    "AI-чутливі ділянки": "AI-sensitive areas",
    "Ділянка, маскування якої знизило оцінку AI": "Area whose masking lowered the AI score",
    "Оцінка SigLIP2 / поріг невідповідності: ": "SigLIP2 score / mismatch threshold: ",
    "Заголовок: оцінка SigLIP2 / поріг невідповідності: ": "Title: SigLIP2 score / mismatch threshold: ",
    "Максимальна оцінка AI-класифікатора: ": "Maximum AI-classifier score: ",
    "Виділено AI-чутливих ділянок: ": "AI-sensitive areas highlighted: ",
    "Цю адресу вже зареєстровано. Скористайтеся відновленням пароля.": "This email is already registered. Use password recovery.",
    "Увійдіть, щоб запускати перевірки та переглядати історію своїх оголошень.": "Sign in to run checks and view your listing history.",
    "Створіть акаунт, щоб перевіряти оголошення та зберігати результати аналізу.": "Create an account to check listings and save analysis results.",
    "Підтвердіть адресу електронної пошти, щоб активувати обліковий запис.": "Verify your email address to activate your account.",
    "Якщо обліковий запис існує, інструкції надіслано на пошту.": "If the account exists, password recovery instructions have been sent to your email.",
    "Наступне посилання можна отримати через 1 хвилину.": "You can request the next link in 1 minute.",
    "Пароль змінено. Увійдіть із новим паролем.": "Password updated. Sign in with your new password.",
    "Пароль": "Password", "Перемкнути видимість пароля": "Toggle password visibility",
    "Увійти": "Sign in", "Не пам’ятаю пароль": "Forgot password",
    "Надіслати підтвердження ще раз": "Resend verification", "Надіслати посилання": "Send reset link",
    "Надіслати лист підтвердження": "Send verification email", "Створити обліковий запис": "Create account",
    "Уже зареєстровані? Увійти": "Already registered? Sign in", "Перевірка оголошень": "Listing check",
    "Аналізуйте оголошення на ознаки шахрайства та порушення правил.": "Check listings for signs of fraud and policy violations.",
    "Переглянути історію": "View history", "Нове подання": "New submission", "Дані оголошення": "Listing details",
    "Заголовок": "Title", "Контактний email": "Contact email", "Опис": "Description", "Фотографії": "Photos",
    "До 3 файлів, до 8 MiB кожен. Зображення менше 300 × 300 можуть знизити оцінку.": "Up to 3 files, 8 MiB each. Images below 300 × 300 may lower the score.",
    "Метадані JSON": "JSON metadata", "Запустити аналіз": "Run analysis", "Останній результат": "Latest result",
    "Почати нову": "Start a new check", "Статус черги": "Queue status", "Вердикт": "Verdict",
    "Перевірки ще не запускались": "No checks have been run yet", "Ключових факторів ризику поки немає.": "No key risk factors yet.",
    "Детальний звіт": "Detailed report", "Ваші дані": "Your data", "Подання": "Submission", "Статус": "Status",
    "Уся історія": "Full history", "Історія перевірок": "Check history", "Перегляд попередніх аналізів і сформованих звітів.": "Review previous analyses and generated reports.",
    "Усього перевірок": "Total checks", "Небезпечні": "Dangerous", "Середній FraudScore": "Average FraudScore",
    "Очистити історію": "Clear history",
    "Завершено": "Completed", "Записи": "Records", "Усі подання": "All submissions",
    "Пошук за ID або назвою": "Search by ID or title", "Введіть запит…": "Enter a search term…",
    "За цим запитом записів не знайдено.": "No records match this search.", "Ви ще не виконували жодної перевірки.": "You have not run any checks yet.",
    "До історії": "Back to history", "Статус аналізу": "Analysis status", "Обробка подання": "Submission processing",
    "Створено": "Created", "Дата подання": "Submission date", "Аналіз": "Analysis", "Результат перевірки": "Check results", "Текст оголошення": "Listing text",
    "Очікування результату аналізу.": "Waiting for analysis results.", "Аудит": "Audit", "Історія подання": "Submission history",
    "Історія відсутня.": "No history available.", "Фактори ризику": "Risk factors", "Рішення": "Decision",
    "Зображення та OCR-сигнали": "Images and OCR signals",
    "Оскаржити автоматичний verdict": "Appeal the automated verdict", "Надіслати оскарження": "Submit appeal",
    "Перегляд і вирішення спірних або автоматично ескальованих перевірок.": "Review and resolve disputed or automatically escalated checks.",
    "Перегляд і вирішення оскаржень користувачів.": "Review and resolve user appeals.",
    "Очікують відповіді": "Awaiting a response", "Запит модератора": "Moderator's request",
    "Відповідь користувача": "User's response", "Очікується відповідь": "Awaiting a response",
    "Відкриті справи": "Open cases", "Оскарження": "Appeals", "Автоескалації": "Automatic escalations",
    "Disputed Cases Queue": "Disputed cases queue", "Справи, що потребують рішення": "Cases requiring a decision",
    "Автоматичний вердикт": "Automated verdict", "Причина оскарження": "Appeal reason", "Дія модератора": "Moderator action",
    "Черга порожня.": "The queue is empty.", "Черга модерації": "Moderation queue", "Автоескалація": "Automatic escalation", "Схвалити": "Approve", "Заблокувати": "Block",
    "Запит додаткових даних": "Request additional information", "Запитати": "Request", "Система": "System",
    "Стан обробки": "Processing status", "Перевірка…": "Checking…", "Доступні": "Available", "Недоступні": "Unavailable",
    "Воркери": "Workers", "Активні задачі": "Active tasks", "Очікують": "Reserved tasks", "Черги": "Queues",
    "Користувачі": "Users", "Активні": "Active", "Оголошення": "Listings", "Вага NLP": "NLP weight",
    "Вага CV": "CV weight", "Вага metadata/behavior": "Metadata/behavior weight", "Верхня межа SAFE": "SAFE threshold",
    "Поріг DANGEROUS": "DANGEROUS threshold", "Зберегти конфігурацію": "Save configuration",
    "Історія змін правил": "Rule change history", "Час": "Time", "Адміністратор": "Administrator",
    "Ваги NLP / CV / Behavior": "NLP / CV / Behavior weights", "Пороги SAFE / DANGEROUS": "SAFE / DANGEROUS thresholds",
    "Повний JSON": "Full JSON", "Параметри": "Parameters",
    "Змін конфігурації ще немає.": "No configuration changes yet.",
    "Зважена оцінка до правил: ": "Weighted score before rule adjustment: ",
    "EXIF містить Photoshop або GIMP.": "EXIF metadata names Photoshop or GIMP.",
    "У тексті вимагають передоплату або платіж до отримання товару.": "The listing requests advance payment before delivery.",
    "В оголошенні вказано зовнішній контакт або посилання.": "The listing includes an off-platform contact or link.",
    "Короткий текст поєднує кілька шаблонних рекламних обіцянок.": "Short text combines several generic promotional claims.",
    "Надто мало зрозумілого тексту, щоб підтвердити безпечність оголошення.": "There is too little meaningful text to establish that the listing is safe.",
    "Назва містить випадкову послідовність літер.": "The title contains a random-looking letter sequence.",
    "Hard rule: назва схожа на випадковий набір літер; потрібна пріоритетна модерація.": "Hard rule: title looks like random letters; priority review required.",
    "OCR виявив карткові реквізити або платіжне посилання на зображенні.": "OCR found card details or a payment link in the image.",
    "OCR виявив заклик оплатити або внести передоплату на зображенні.": "OCR found a payment or prepayment solicitation in the image.",
    "OCR виявив водяний знак фотобанку на зображенні.": "OCR found a stock-photo watermark in the image.",
    "Для облікового запису одночасно активна незвично велика кількість сесій.": "An unusually high number of sessions are active for this account.",
    "Hard rule: передоплата разом із зовнішнім контактом; потрібна пріоритетна модерація.": "Hard rule: advance payment and off-platform contact; priority moderation required.",
    "Hard rule: фото збігається з підтвердженим шахрайським зображенням.": "Hard rule: image matches a confirmed fraudulent image.",
    "Hard rule: EXIF-редактор разом із тиском терміновістю.": "Hard rule: EXIF editor metadata combined with urgency pressure.",
    "Hard rule: акаунт молодший за поріг і перевищив добовий ліміт подань.": "Hard rule: account is newer than the limit and exceeded daily submissions.",
    "Hard rule: на зображенні знайдено карткові реквізити або платіжне посилання.": "Hard rule: card details or payment link found in the image.",
    "CV: вага водяного знака stock": "CV stock watermark weight",
    "NLP: вага шаблонного тексту": "NLP promotional-template weight",
    "NLP: поріг SUSPICIOUS": "NLP SUSPICIOUS threshold", "NLP: поріг DANGEROUS": "NLP DANGEROUS threshold",
    "Новий акаунт: днів для hard rule": "New account days for hard rule", "Hard rule: подань за добу": "Hard rule daily submission count",
    "Поріг нового акаунта, днів": "New account threshold, days", "Підвищена активність, подань/год": "Elevated activity, submissions/hour",
    "Сплеск активності, подань/год": "Burst activity, submissions/hour", "Висока активність, подань/добу": "High activity, submissions/day",
    "Оголошень одного автора за 24 год": "Listings from one seller account per 24 hours", "Вага оголошень одного автора": "Same-author listing weight",
    "Оголошень одного автора за 24 год": "Listings from one seller account per 24 hours", "Вага оголошень одного автора": "Same-author listing weight",
    "Інтервал повторних подань, хв": "Repeat submission interval, min", "Поріг активних сесій": "Active session threshold",
    "SigLIP: поріг тексту+опису": "SigLIP title+description threshold", "SigLIP: поріг заголовка": "SigLIP title threshold",
    "NLP: вага терміновості": "NLP urgency weight", "NLP: вага передоплати": "NLP prepayment weight",
    "NLP: вага зовнішнього контакту": "NLP off-platform contact weight", "NLP: вага контакту в заголовку": "NLP title contact weight",
    "CV: вага EXIF редактора": "CV editing software weight", "CV: вага fraud pHash": "CV known-fraud pHash weight",
    "CV: вага OCR платежу": "CV OCR payment weight", "CV: вага OCR контакту": "CV OCR contact weight",
    "CV: вага дубліката фото": "CV duplicate image weight", "CV: вага невідповідності фото": "CV image-text mismatch weight",
    "Стандартні значення": "Default values", "Доступ": "Access", "Облікові записи": "Accounts", "Роль": "Role",
    "Стан": "State", "Застосувати": "Apply", "Вимкнений": "Disabled", "Зберегти": "Save",
    "Інтеграція": "Integration", "Назва": "Name", "Створити ключ": "Create key",
    "Мій кабінет": "My account", "Сесії, безпека та денний ліміт перевірок.": "Sessions, security, and your daily check limit.",
    "Профіль": "Profile", "Ліміт": "Quota", "перевірок сьогодні": "checks today", "Залишилось:": "Remaining:",
    "Активні сесії": "Active sessions", "Завершуйте сесії на пристроях, якими більше не користуєтесь.": "End sessions on devices you no longer use.",
    "Пристрій": "Device", "IP": "IP", "Завершити": "End session", "Поточна": "Current", "Завершена": "Ended", "Цей пристрій": "This device",
    "Активних сесій ще немає.": "No active sessions.", "Swagger документацію": "Swagger documentation", "Відкрити Swagger документацію": "Open Swagger documentation",
    "Використана денна квота": "Daily quota used", "Подій ще немає.": "No events yet.",
    "Перевірка": "Check", "Звіт": "Report", "Ризикових факторів не виявлено.": "No risk factors found.",
    "Використано fallback через збій модуля.": "Fallback result used because the module failed.",
    "Оскарження подано": "Appeal submitted", "Не запитано": "Not requested", "Оскарження вже подано.": "An appeal has already been submitted.",
    "Дані надіслано.": "Information sent.", "Оскарження надіслано.": "Appeal submitted.", "Модератор": "Moderator", "Адміністратор": "Administrator",
    "Перевірки сьогодні": "Checks today", "Документація API · Swagger": "API documentation · Swagger",
    "Відкриті оскарження": "Open appeals", "Розподіл вердиктів": "Verdict distribution", "Користувачі за ролями": "Users by role",
    "Нові аналізи": "Scoring configuration", "Пороги та ваги FraudScore": "FraudScore weights and thresholds",
    "Користувач": "User", "Дія": "Action", "Ручна мітка": "Manual label", "Підстава": "Rationale",
    "Джерело": "Source", "Автоескалація": "Automatic escalation", "Дата": "Date", "Активний": "Active",
    "Завантаження…": "Loading…", "Оновлено:": "Updated:", "Конфігурацію збережено. Вона застосовується до нових аналізів.": "Configuration saved. It applies to new analyses.",
    "Навчальну мітку збережено окремо від автоматичного результату.": "Training label saved separately from the automated result.",
    "Ручну мітку знято.": "Manual label removed.", "Віддалену сесію завершено.": "Remote session ended.",
    "Сторінка входу": "Sign-in page", "Вхід · Fraud Detector": "Sign in · Fraud Detector",
    "Реєстрація · Fraud Detector": "Register · Fraud Detector", "Підтвердження email · Fraud Detector": "Email verification · Fraud Detector",
    "Головна · Fraud Detector": "Home · Fraud Detector", "Історія · Fraud Detector": "History · Fraud Detector",
    "Звіт · Fraud Detector": "Report · Fraud Detector", "Модерація · Fraud Detector": "Moderation · Fraud Detector",
    "Адміністрування · Fraud Detector": "Administration · Fraud Detector", "Мій кабінет · Fraud Detector": "My account · Fraud Detector",
    "Відновлення пароля": "Password reset", "Відновлення пароля · Fraud Detector": "Password reset · Fraud Detector",
    "Новий пароль": "New password", "Змінити пароль": "Change password", "Обліковий запис": "Account"
  };

  const systemMessages = {
    "field required": ["Це поле обов’язкове.", "This field is required."],
    "email delivery temporarily unavailable": ["Наразі не вдається надіслати лист. Спробуйте пізніше.", "Email delivery is temporarily unavailable. Try again later."],
    "email already registered; use password recovery": ["Цю адресу вже зареєстровано. Скористайтеся відновленням пароля.", "This email is already registered. Use password recovery."],
    "check your email to activate your account": ["Перевірте пошту, щоб активувати обліковий запис.", "Check your email to activate your account."],
    "invalid or expired verification link": ["Посилання для підтвердження недійсне або протерміноване.", "The verification link is invalid or has expired."],
    "email verified; you can now sign in": ["Електронну пошту підтверджено. Тепер можна увійти.", "Email verified; you can now sign in."],
    "if the account needs verification, a link has been sent": ["Якщо адресу потрібно підтвердити, посилання надіслано на пошту.", "If the account needs verification, a link has been sent."],
    "login temporarily locked": ["Вхід тимчасово заблоковано. Спробуйте пізніше.", "Sign-in is temporarily locked. Try again later."],
    "invalid credentials": ["Неправильна адреса електронної пошти або пароль.", "The email address or password is incorrect."],
    "account is disabled": ["Обліковий запис вимкнено.", "This account is disabled."],
    "email verification required": ["Потрібно підтвердити адресу електронної пошти.", "Email verification is required."],
    "invalid refresh token": ["Токен оновлення недійсний.", "The refresh token is invalid."],
    "refresh session missing": ["Сесію оновлення не знайдено.", "Refresh session not found."],
    "session refreshed": ["Сесію оновлено.", "Session refreshed."],
    "if the account exists, password recovery instructions have been sent": ["Якщо обліковий запис існує, інструкції надіслано на пошту.", "If the account exists, password recovery instructions have been sent to your email."],
    "password updated; sign in with the new password": ["Пароль змінено. Увійдіть із новим паролем.", "Password updated. Sign in with your new password."],
    "invalid or expired reset link": ["Посилання для скидання пароля недійсне або протерміноване.", "This reset link is invalid or has expired."],
    "session not found": ["Сесію не знайдено.", "Session not found."],
    "user not found": ["Користувача не знайдено.", "User not found."],
    "no user changes provided": ["Не вказано змін для користувача.", "No user changes were provided."],
    "only completed submissions can be labeled": ["Мітки можна додавати лише до завершених подань.", "Only completed submissions can be labeled."],
    "training label not found": ["Навчальну мітку не знайдено.", "Training label not found."],
    "moderator access required": ["Потрібні права модератора.", "Moderator access is required."],
    "appeal not found": ["Оскарження не знайдено.", "Appeal not found."],
    "appeal is already resolved": ["Оскарження вже розглянуто.", "The appeal has already been resolved."],
    "additional information has already been requested": ["Додаткову інформацію вже запитували.", "Additional information has already been requested."],
    "submission analysis is not complete": ["Аналіз подання ще не завершено.", "Submission analysis is not complete."],
    "submission has already been reviewed": ["Подання вже розглянуто.", "The submission has already been reviewed."],
    "submission is not in the moderation queue": ["Подання відсутнє в черзі модерації.", "The submission is not in the moderation queue."],
    "submission request is too large": ["Запит на подання перевищує допустимий розмір.", "The submission request is too large."],
    "image filename and mime type must be jpeg or png": ["Файл зображення має бути у форматі JPEG або PNG.", "The image filename and MIME type must be JPEG or PNG."],
    "image data must be valid base64": ["Дані зображення мають бути коректним рядком Base64.", "The image data must be valid Base64."],
    "image exceeds the maximum allowed size": ["Зображення перевищує допустимий розмір.", "The image exceeds the maximum allowed size."],
    "image must not be empty": ["Файл зображення не може бути порожнім.", "The image must not be empty."],
    "image content does not match its mime type": ["Вміст зображення не відповідає заявленому MIME-типу.", "The image content does not match its MIME type."],
    "image resolution exceeds the maximum allowed pixels": ["Роздільна здатність зображення перевищує допустиму межу.", "The image resolution exceeds the maximum allowed pixel count."],
    "image is invalid or cannot be decoded": ["Зображення пошкоджене або його не вдалося декодувати.", "The image is invalid or could not be decoded."],
    "authentication required": ["Потрібно увійти до системи.", "Authentication is required."],
    "daily submission quota exceeded": ["Денну квоту подань вичерпано.", "The daily submission quota has been reached."],
    "media storage unavailable": ["Сховище медіафайлів тимчасово недоступне.", "Media storage is temporarily unavailable."],
    "analysis queue unavailable": ["Черга аналізу тимчасово недоступна.", "The analysis queue is temporarily unavailable."],
    "submission accepted to processing queue": ["Подання прийнято в чергу обробки.", "The submission was accepted into the processing queue."],
    "submission not found": ["Подання не знайдено.", "Submission not found."],
    "access denied": ["Доступ заборонено.", "Access denied."],
    "media not found": ["Медіафайл не знайдено.", "Media not found."],
    "unsupported media type": ["Тип медіафайлу не підтримується.", "The media type is not supported."],
    "submission must be completed before moderation": ["Подання має бути завершене перед модерацією.", "The submission must be completed before moderation."],
    "report is not ready": ["Звіт ще не готовий.", "The report is not ready yet."],
    "only completed submissions can be appealed": ["Оскаржити можна лише завершене подання.", "Only completed submissions can be appealed."],
    "an appeal has already been submitted for this submission": ["Для цього подання вже надіслано оскарження.", "An appeal has already been submitted for this submission."],
    "moderator has not requested additional information": ["Модератор не запитував додаткової інформації.", "The moderator has not requested additional information."],
    "additional information submitted": ["Додаткову інформацію надіслано.", "Additional information submitted."],
    "admin access required": ["Потрібні права адміністратора.", "Administrator access is required."],
    "invalid token": ["Токен недійсний.", "The token is invalid."],
    "database unavailable": ["База даних тимчасово недоступна.", "The database is temporarily unavailable."],
    "worker unavailable": ["Фоновий обробник тимчасово недоступний.", "The background worker is temporarily unavailable."],
  };

  const reverseTranslations = new Map();
  Object.entries(translations).forEach(([ukrainian, english]) => {
    const key = english.trim().replace(/\s+/g, " ").toLowerCase();
    if (!reverseTranslations.has(key)) reverseTranslations.set(key, ukrainian);
  });

  function translateSystemMessage(text, targetLanguage) {
    const key = text.trim().replace(/\s+/g, " ").toLowerCase();
    const fixedMessage = systemMessages[key];
    if (fixedMessage) return fixedMessage[targetLanguage === "en" ? 1 : 0];
    if (targetLanguage !== "uk") return null;

    const minimumLength = key.match(/^string should have at least (\d+) characters$/);
    if (minimumLength) return `Введіть щонайменше ${minimumLength[1]} символів.`;

    const imageLimit = key.match(/^at most (\d+) images are allowed$/);
    if (imageLimit) return `Дозволено не більше ${imageLimit[1]} зображень.`;

    const plainTextField = key.match(/^([a-z_]+) must contain plain text, not html or script urls$/);
    if (plainTextField) {
      const fieldNames = {
        title: "заголовок",
        description: "опис",
        contact_email: "контактний email",
        metadata: "метадані",
      };
      const field = fieldNames[plainTextField[1]] || plainTextField[1].replaceAll("_", " ");
      return `Поле «${field}» має містити звичайний текст без HTML і посилань на скрипти.`;
    }
    return null;
  }

  function translatedText(text, targetLanguage) {
    const key = text.trim().replace(/\s+/g, " ");
    if (key === "DANGEROUS") return key;
    const systemMessage = translateSystemMessage(key, targetLanguage);
    if (systemMessage) return systemMessage;
    if (targetLanguage === "en") return translations[key] || null;
    return reverseTranslations.get(key.toLowerCase()) || null;
  }

  function validationMessageFor(control, targetLanguage) {
    const validity = control.validity;
    const isEnglish = targetLanguage === "en";
    if (validity.valueMissing) return isEnglish ? "Please fill out this field." : "Заповніть це поле.";
    if (validity.tooShort && control.minLength > 0) {
      const currentLength = control.value.length;
      return isEnglish
        ? `Please lengthen this text to ${control.minLength} characters or more (you are currently using ${currentLength} characters).`
        : `Введіть щонайменше ${control.minLength} символів (зараз: ${currentLength}).`;
    }
    if (validity.tooLong && control.maxLength > 0) {
      return isEnglish
        ? `Please shorten this text to ${control.maxLength} characters or less.`
        : `Скоротіть текст до ${control.maxLength} символів або менше.`;
    }
    if (validity.typeMismatch && control.type === "email") {
      return isEnglish ? "Please enter a valid email address." : "Введіть коректну адресу електронної пошти.";
    }
    if (validity.patternMismatch) {
      const isPassword = control.type === "password" || /password/i.test(`${control.name} ${control.id}`);
      if (isPassword) {
        return isEnglish
          ? "Password may contain only Latin letters (A-Z, a-z) and digits (0-9). Spaces and all other characters are forbidden."
          : "Для пароля дозволені лише латинські літери (A-Z, a-z) і цифри (0-9). Пробіли та інші символи заборонені.";
      }
      return isEnglish ? "Please match the requested format." : "Введіть значення у потрібному форматі.";
    }
    if (validity.rangeUnderflow) {
      return isEnglish ? `Please enter a value greater than or equal to ${control.min}.` : `Введіть значення не менше ${control.min}.`;
    }
    if (validity.rangeOverflow) {
      return isEnglish ? `Please enter a value less than or equal to ${control.max}.` : `Введіть значення не більше ${control.max}.`;
    }
    if (validity.stepMismatch || validity.badInput || validity.customError) {
      const translated = translateSystemMessage(control.validationMessage, targetLanguage);
      if (translated) return translated;
    }
    return isEnglish ? "Please check this field." : "Перевірте це поле.";
  }

  function validationMessageTarget(control) {
    const form = control.form;
    return form?.querySelector("[data-form-message], #result")
      || form?.parentElement?.querySelector("[data-form-message], #result")
      || form?.closest(".panel")?.querySelector("[data-form-message], #result")
      || null;
  }

  function updateValidationMessages() {
    document.querySelectorAll("[data-validation-error]").forEach((control) => {
      const target = validationMessageTarget(control);
      if (target) target.textContent = validationMessageFor(control, language);
    });
  }

  const originalText = new WeakMap();
  const originalAttributes = new WeakMap();
  let language = "uk";

  function translateText(node) {
    if (node.parentElement?.closest("[data-report-description]")) return;
    const source = originalText.get(node) ?? node.nodeValue;
    if (!originalText.has(node)) originalText.set(node, node.nodeValue);
    const original = originalText.get(node);
    const translated = translatedText(original, language) || original;
    const prefix = original.match(/^\s*/)?.[0] || "";
    const suffix = original.match(/\s*$/)?.[0] || "";
    const value = `${prefix}${translated}${suffix}`;
    if (node.nodeValue !== value) node.nodeValue = value;
  }

  function translateAttribute(element, attribute) {
    const current = element.getAttribute(attribute);
    if (current === null) return;
    let values = originalAttributes.get(element);
    if (!values) { values = new Map(); originalAttributes.set(element, values); }
    if (!values.has(attribute)) values.set(attribute, current);
    const original = values.get(attribute);
    const translated = translatedText(original, language);
    element.setAttribute(attribute, translated || original);
  }

  function translateTree(root) {
    if (root.nodeType === Node.TEXT_NODE) translateText(root);
    if (root.nodeType !== Node.ELEMENT_NODE && root.nodeType !== Node.DOCUMENT_NODE) return;
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) translateText(walker.currentNode);
    const elements = root.querySelectorAll ? [root, ...root.querySelectorAll("*")] : [];
    elements.forEach((element) => ["aria-label", "placeholder", "title"].forEach((attribute) => translateAttribute(element, attribute)));
  }

  function updateToggleButtons() {
    document.querySelectorAll("[data-language-toggle]").forEach((button) => {
      button.textContent = language === "uk" ? "EN" : "UA";
      const label = language === "uk" ? "Перемкнути на англійську" : "Switch to Ukrainian";
      button.setAttribute("aria-label", label);
      button.title = label;
    });
  }

  function captureFormState() {
    const controls = [...document.querySelectorAll("input, textarea, select")]
      .filter((control) => !(control instanceof HTMLInputElement && control.type === "file"));
    return controls.map((control) => {
      let selection = null;
      try {
        if (typeof control.selectionStart === "number") {
          selection = { start: control.selectionStart, end: control.selectionEnd, direction: control.selectionDirection };
        }
      } catch {}
      return {
        control,
        value: control.value,
        checked: control instanceof HTMLInputElement ? control.checked : null,
        selected: control instanceof HTMLSelectElement ? [...control.options].map((option) => option.selected) : null,
        selection,
      };
    });
  }

  function restoreFormState(states) {
    states.forEach(({ control, value, checked, selected, selection }) => {
      if (control instanceof HTMLSelectElement && selected) {
        [...control.options].forEach((option, index) => {
          const wasSelected = selected[index] ?? false;
          if (option.selected !== wasSelected) option.selected = wasSelected;
        });
      } else if (control instanceof HTMLInputElement && ["checkbox", "radio"].includes(control.type)) {
        if (control.checked !== checked) control.checked = checked;
      } else if (control.value !== value) {
        control.value = value;
      }
      if (selection) {
        try { control.setSelectionRange(selection.start, selection.end, selection.direction); } catch {}
      }
    });
  }

  function setLanguage(next) {
    const formState = captureFormState();
    const focusedElement = document.activeElement;
    const scrollPosition = { x: window.scrollX, y: window.scrollY };
    language = next === "en" ? "en" : "uk";
    document.documentElement.lang = language;
    try { localStorage.setItem("fraudDetectorLanguage", language); } catch {}
    translateTree(document.head);
    translateTree(document.body);
    updateValidationMessages();
    updateToggleButtons();
    restoreFormState(formState);
    if (focusedElement instanceof HTMLElement && focusedElement.isConnected) {
      focusedElement.focus({ preventScroll: true });
    }
    window.scrollTo(scrollPosition.x, scrollPosition.y);
  }

  document.addEventListener("invalid", (event) => {
    const control = event.target;
    if (!control.validity || control.validity.valid) return;
    event.preventDefault();
    const form = control.form;
    let target = validationMessageTarget(control);
    if (!target && form) {
      target = document.createElement("p");
      target.className = "form-message error-text";
      target.setAttribute("role", "alert");
      form.append(target);
    }
    if (!target) return;
    control.dataset.validationError = "true";
    control.dataset.validationValue = control.value;
    control.setAttribute("aria-invalid", "true");
    target.dataset.validationMessage = "true";
    target.classList.add("error-text");
    target.textContent = validationMessageFor(control, language);
  }, true);

  for (const eventName of ["input", "change"]) {
    document.addEventListener(eventName, (event) => {
      const control = event.target;
      if (control instanceof HTMLInputElement || control instanceof HTMLTextAreaElement || control instanceof HTMLSelectElement) {
        if (eventName === "change" && control.dataset.validationError && control.value === control.dataset.validationValue) return;
        delete control.dataset.validationError;
        delete control.dataset.validationValue;
        control.removeAttribute("aria-invalid");
        const target = validationMessageTarget(control);
        if (target?.dataset.validationMessage === "true") {
          target.textContent = "";
          delete target.dataset.validationMessage;
          target.classList.remove("error-text");
        }
      }
    });
  }

  document.addEventListener("click", (event) => {
    if (event.target.closest("[data-language-toggle]")) setLanguage(language === "uk" ? "en" : "uk");
  });

  document.addEventListener("click", (event) => {
    const button = event.target.closest("[data-password-toggle]");
    if (!button) return;
    const input = document.getElementById(button.dataset.passwordToggle);
    if (!input) return;
    const isVisible = input.type === "password";
    input.type = isVisible ? "text" : "password";
    button.querySelector('[data-password-icon="hidden"]').toggleAttribute("hidden", isVisible);
    button.querySelector('[data-password-icon="visible"]').toggleAttribute("hidden", !isVisible);
    button.setAttribute("aria-pressed", String(isVisible));
  });

  document.addEventListener("DOMContentLoaded", () => {
    let saved = "uk";
    try { saved = localStorage.getItem("fraudDetectorLanguage") || "uk"; } catch {}
    setLanguage(saved);
    const observer = new MutationObserver((mutations) => {
      mutations.forEach((mutation) => {
        mutation.addedNodes.forEach((node) => translateTree(node));
        if (mutation.type === "characterData") translateText(mutation.target);
      });
    });
    observer.observe(document.body, { childList: true, subtree: true, characterData: true });
  });
})();