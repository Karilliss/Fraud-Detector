(() => {
  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

  function initializeTheme() {
    let theme = "light";
    try { theme = localStorage.getItem("fraudDetectorTheme") === "dark" ? "dark" : "light"; } catch {}
    document.documentElement.dataset.theme = theme;
    document.documentElement.classList.add("theme-ready");
    document.addEventListener("click", (event) => {
      if (!event.target.closest("[data-theme-toggle]")) return;
      theme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
      document.documentElement.dataset.theme = theme;
      try { localStorage.setItem("fraudDetectorTheme", theme); } catch {}
    });
  }

  initializeTheme();

  const messageOf = (error) => error?.message || "Сталася помилка. Спробуйте ще раз.";

  function responseErrorMessage(data, status) {
    const detail = data?.detail;
    if (typeof detail === "string" && detail.trim()) return detail;

    const errors = Array.isArray(detail) ? detail : Array.isArray(detail?.errors) ? detail.errors : [];
    const messages = errors.map((item) => {
      if (typeof item === "string") return item;
      if (item && typeof item.msg === "string") return item.msg;
      if (item && typeof item.message === "string") return item.message;
      return "";
    }).filter(Boolean);
    if (messages.length) return [...new Set(messages)].join(" ");

    if (detail && typeof detail === "object") {
      for (const key of ["message", "msg", "error"]) {
        if (typeof detail[key] === "string" && detail[key].trim()) return detail[key];
      }
    }

    return document.documentElement.lang === "en"
      ? `Request failed (${status}).`
      : `Помилка запиту (${status}).`;
  }

  async function api(path, options = {}, retry = true) {
    const headers = new Headers(options.headers || {});
    if (options.body && !(options.body instanceof FormData)) {
      headers.set("Content-Type", "application/json");
    }
    let response = await fetch(path, { ...options, headers, credentials: "same-origin" });
    if (response.status === 429 && retry) {
      // Rate limiter: пауза до наступного вікна й одна повторна спроба.
      await new Promise((resolve) => setTimeout(resolve, 2500));
      return api(path, options, false);
    }
    if (response.status === 401 && retry && !path.startsWith("/auth/")) {
      const refreshed = await fetch("/auth/browser/refresh", { method: "POST", credentials: "same-origin" });
      if (refreshed.ok) {
        return api(path, options, false);
      }
      location.assign("/login");
      throw new Error("Сеанс завершився. Увійдіть знову.");
    }
    if (response.status === 204) return null;
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(responseErrorMessage(data, response.status));
    return data;
  }

  function showMessage(target, text, isError = false) {
    if (!target) return;
    target.textContent = text;
    target.classList.toggle("error-text", isError);
    target.classList.toggle("success-text", !isError);
  }

  function element(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (className) node.className = className;
    return node;
  }

  function percent(score) {
    return Number.isFinite(Number(score)) ? `${Math.round(Number(score) * 100)}%` : "—";
  }

  function statusClass(value) {
    if (["SAFE", "APPROVED", "COMPLETED"].includes(value)) return "success";
    if (["SUSPICIOUS", "ANALYZING", "PENDING"].includes(value)) return "warning";
    if (["DANGEROUS", "BLOCKED"].includes(value)) return "danger";
    return "neutral";
  }

  const riskFactorDescriptions = {
    ai_generation_detector_signal: "Детектор виявив ознаки того, що зображення може бути згенероване ШІ.",
    missing_exif: "У зображенні відсутні EXIF-метадані. Це допоміжний сигнал і сам по собі не доводить шахрайство.",
    isolation_forest_anomaly: "Поведінкові показники акаунта відхиляються від типового профілю.",
    text_image_mismatch_signal: "Можлива невідповідність зображення заголовку або опису; потрібна перевірка.",
    prepayment_request: "У тексті вимагають передоплату або платіж до отримання товару.",
    safe_payment_evasion: "Продавець відмовляється від безпечної оплати або захищеної доставки.",
    off_platform_contact: "В оголошенні вказано зовнішній контакт або посилання.",
    obfuscated_contact: "Контактні дані замасковано пробілами, символами або словами.",
    phishing_delivery_claim: "Текст імітує оформлену доставку чи запитує підтвердження платежу за посиланням.",
    financial_job_scam: "Вакансія обіцяє нереалістичний заробіток або просить оплату чи перекази.",
    implausible_sale_story: "Опис містить типову легенду для тиску терміновим продажем.",
    promotional_template_text: "Короткий текст поєднує кілька шаблонних рекламних обіцянок.",
    listing_import_incomplete: "Вміст оголошення не вдалося отримати; оцінено лише посилання.",
    listing_import_failed: "Не вдалося завантажити оголошення з підтримуваного сайту.",
    url_unsafe_scheme: "Посилання використовує незахищений або недозволений протокол.",
    url_userinfo: "Посилання маскує справжній домен через дані користувача в адресі.",
    url_ip_host: "У посиланні використано IP-адресу замість доменного імені.",
    url_punycode_or_homoglyph: "Домен використовує punycode або змішані абетки для маскування.",
    url_nonstandard_port: "Посилання використовує нестандартний мережевий порт.",
    url_shortener: "Використано скорочувач посилань, що приховує адресу призначення.",
    url_unverified_host: "Домен посилання не належить до підтримуваних маркетплейсів.",
    url_brand_spoof: "Домен імітує назву відомого маркетплейсу або служби доставки.",
    url_many_subdomains: "Посилання містить незвично багато піддоменів.",
    url_suspicious_tld: "Підозріла доменна зона поєднується з платіжними або доставковими словами.",
    url_redirect_parameter: "URL містить параметр перенаправлення на інший сайт.",
    url_cross_domain_redirect: "Посилання перенаправляє на інший домен.",
    url_encoded_control_chars: "URL містить закодовані керуючі символи.",
    url_opaque_query: "URL містить надто довгий або непрозорий рядок параметрів.",
    url_dangerous_file: "Посилання веде на потенційно небезпечний файл.",
    url_critical_signal: "Виявлено критичну структуру посилання.",
    hard_rule_critical_listing_url: "Hard rule: критична структура URL; потрібна пріоритетна модерація.",
    hard_rule_phishing_delivery: "Hard rule: фейкова доставка поєднана з ризиковим посиланням.",
    insufficient_text_evidence: "Надто мало зрозумілого тексту, щоб підтвердити безпечність оголошення.",
    gibberish_text: "Назва містить випадкову послідовність літер.",
    hard_rule_gibberish_text: "Hard rule: назва схожа на випадковий набір літер; потрібна пріоритетна модерація.",
    payment_details_in_image: "OCR виявив карткові реквізити або платіжне посилання на зображенні.",
    payment_solicitation_in_image: "OCR виявив заклик оплатити або внести передоплату на зображенні.",
    stock_watermark_in_image: "OCR виявив водяний знак фотобанку на зображенні.",
    multiple_active_sessions: "Для облікового запису одночасно активна незвично велика кількість сесій.",
    hard_rule_off_platform_prepayment: "Hard rule: передоплата разом із зовнішнім контактом; потрібна пріоритетна модерація.",
    hard_rule_known_fraud_photo: "Hard rule: фото збігається з підтвердженим шахрайським зображенням.",
    hard_rule_edited_photo_with_urgency: "Hard rule: EXIF-редактор разом із тиском терміновістю.",
    hard_rule_new_account_burst: "Hard rule: акаунт молодший за поріг і перевищив добовий ліміт подань.",
    hard_rule_payment_details_in_image: "Hard rule: на зображенні знайдено карткові реквізити або платіжне посилання.",
    external_image_reuse_signal: "Знайдено збіг зображення з оголошенням на зовнішньому джерелі.",
    known_fraud_photo_match: "Перцептивний хеш збігся із зображенням, раніше позначеним як шахрайське.",
    duplicate_media: "Зображення вже траплялося; цей збіг не підвищує FraudScore.",
    missing_media: "Зображення не знайдено у сховищі.",
    oversized_media: "Розмір зображення перевищує допустиму межу.",
    low_resolution: "Низька роздільна здатність зображення обмежує точність перевірки.",
    excessive_resolution: "Роздільна здатність зображення перевищує допустиму межу.",
    editing_software_metadata: "У метаданих зображення знайдено назву програми для редагування.",
    photoshop_gimp_metadata: "EXIF містить Photoshop або GIMP.",
    contact_text_in_image: "На зображенні розпізнано контактні дані.",
    unreadable_media: "Зображення пошкоджене або не може бути прочитане.",
    multiple_images: "Кількість зображень перевищує дозволений ліміт.",
    exif_unavailable: "Не вдалося перевірити EXIF-метадані зображення.",
    unsupported_file_type: "Формат файлу не підтримується.",
    unknown_source: "Джерело оголошення не вдалося підтвердити.",
    bot_activity: "Виявлено ознаки автоматизованої активності.",
    high_risk_ip: "IP-адреса має підвищений ризик за доступною оцінкою.",
    suspicious_links: "Виявлено потенційно підозрілі посилання.",
    suspicious_link: "У тексті знайдено підозріле або скорочене посилання.",
    rapid_activity: "Активність акаунта відбувається з незвично короткими інтервалами.",
    submission_burst: "Виявлено сплеск подань; сам по собі він не додає балів.",
    elevated_submission_rate: "Частота публікацій перевищує звичний рівень, але не додає балів.",
    new_account_activity_burst: "Новий акаунт часто подає оголошення; частота не додає балів.",
    high_daily_activity: "Зафіксовано багато подань за добу; кількість не додає балів.",
    rapid_repeat_submission: "Нове подання надійшло невдовзі після попереднього; це не додає балів.",
    same_marketplace_author_volume: "Кількість оголошень від одного акаунта продавця перевищила налаштований поріг за 24 години.",
    reused_listing_text: "Текст оголошення повторно використано в інших поданнях.",
    reused_contact: "Контактні дані повторюються в інших оголошеннях.",
    reused_photo: "Фото раніше використовувалося; сам факт повтору не підвищує FraudScore.",
    urgency_pressure: "У тексті є формулювання, що створюють тиск терміновості.",
    contact_in_title: "Контактні дані вказані в заголовку.",
    analysis_module_unavailable: "Аналітичний модуль недоступний; використано резервну оцінку.",
    module_error: "Аналітичний модуль завершився помилкою.",
  };

  function describeRiskFactor(factor) {
    return riskFactorDescriptions[factor] || String(factor).replaceAll("_", " ");
  }

  function appendModuleEvidence(container, moduleName, result, analysisResults) {
    if (moduleName === "nlp") {
      const url = result.details?.listing_url_analysis;
      if (url?.host) {
        const line = element("p", undefined, "muted-text risk-evidence-detail");
        line.append(
          element("span", "Перевірка посилання: "),
          element("strong", url.host),
          element("span", url.import_available ? " · Вміст імпортовано" : " · Вміст не імпортовано"),
        );
        container.append(line);
      }
      return;
    }
    if (moduleName !== "cv") return;
    const images = result.details?.images || [];
    const factors = new Set(scoringRiskFactors(moduleName, result, analysisResults));
    const match = images.map((image) => image.details?.text_image_consistency).find((item) => item?.similarity_logit !== undefined);
    if (match && factors.has("text_image_mismatch_signal")) {
      const line = element("p", undefined, "muted-text risk-evidence-detail");
      line.append(
        element("span", "Оцінка SigLIP2 / поріг невідповідності: "),
        element("strong", `${Number(match.similarity_logit).toFixed(2)} / ${Number(match.mismatch_threshold).toFixed(2)}`),
      );
      container.append(line);
      if (Number.isFinite(match.title_similarity_logit) && Number.isFinite(match.title_mismatch_threshold)) {
        const titleLine = element("p", undefined, "muted-text risk-evidence-detail");
        titleLine.append(
          element("span", "Заголовок: оцінка SigLIP2 / поріг невідповідності: "),
          element("strong", `${match.title_similarity_logit.toFixed(2)} / ${match.title_mismatch_threshold.toFixed(2)}`),
        );
        container.append(titleLine);
      }
    }

    const scoringAiImages = factors.has("ai_generation_detector_signal") ? images.filter((image) =>
      (image.risk_factors || []).includes("ai_generation_detector_signal") && image.details?.ai_generated_detector?.score_weight > 0
    ) : [];
    const probabilities = scoringAiImages
      .map((image) => image.details?.ai_generated_detector?.probability)
      .filter((value) => Number.isFinite(value));
    if (probabilities.length) {
      const probabilityLine = element("p", undefined, "muted-text risk-evidence-detail");
      probabilityLine.append(
        element("span", "Максимальна оцінка AI-класифікатора: "),
        element("strong", `${Math.round(Math.max(...probabilities) * 100)}%`),
      );
      container.append(probabilityLine);
    }

    const highlightedRegions = scoringAiImages.reduce((total, image) => total + (image.details?.ai_generated_regions?.length || 0), 0);
    if (highlightedRegions) {
      const regionLine = element("p", undefined, "muted-text risk-evidence-detail");
      regionLine.append(
        element("span", "Виділено AI-чутливих ділянок: "),
        element("strong", highlightedRegions),
      );
      container.append(regionLine);
    }
  }

  const informationalRiskFactors = new Set([
    "duplicate_media", "reused_photo", "submission_burst", "elevated_submission_rate",
    "new_account_activity_burst", "high_daily_activity", "rapid_repeat_submission",
    "analysis_module_unavailable",
  ]);

  function scoringRiskFactors(module, result, analysisResults) {
    const aggregate = analysisResults?.aggregator || {};
    return (result.risk_factors || []).filter((factor) => {
      if (informationalRiskFactors.has(factor)) return false;
      if (factor === "ai_generation_detector_signal") {
        const detectors = (result.details?.images || []).map((image) => image.details?.ai_generated_detector).filter(Boolean);
        if (detectors.length && detectors.every((detector) => detector.score_weight === 0)) return false;
      }
      const moduleWeight = aggregate.weights?.[module];
      if (moduleWeight === 0 || result.score === 0) {
        return factor === "text_image_mismatch_signal"
          && Number.isFinite(aggregate.score) && Number.isFinite(aggregate.weighted_score)
          && aggregate.score > aggregate.weighted_score;
      }
      return true;
    });
  }

  function collectRiskFactors(analysisResults) {
    const moduleFactors = Object.entries(analysisResults?.modules || {}).flatMap(([module, result]) =>
      scoringRiskFactors(module, result, analysisResults).map((factor) => ({ module, factor, description: describeRiskFactor(factor) }))
    );
    const hardRuleFactors = (analysisResults?.aggregator?.risk_factors || [])
      .filter((factor) => factor.startsWith("hard_rule_"))
      .map((factor) => ({ module: "aggregator", factor, description: describeRiskFactor(factor) }));
    return [...moduleFactors, ...hardRuleFactors];
  }

  function mainVerdictReasons(analysisResults) {
    const factors = collectRiskFactors(analysisResults);
    const hardRules = factors.filter((item) => item.module === "aggregator");
    if (hardRules.length) return [...new Set(hardRules.map((item) => item.description))].slice(0, 3).map((description) => ({ description }));

    const aggregate = analysisResults?.aggregator || {};
    const weights = aggregate.weights || {};
    const informational = new Set([
      "duplicate_media", "reused_photo", "submission_burst", "elevated_submission_rate",
      "new_account_activity_burst", "high_daily_activity", "rapid_repeat_submission",
      "analysis_module_unavailable", "missing_exif", "exif_unavailable",
    ]);
    const contributions = Object.entries(analysisResults?.modules || {})
      .filter(([name, result]) => Number.isFinite(result.score) && Number.isFinite(weights[name]) && result.score * weights[name] > 0)
      .sort(([nameA, resultA], [nameB, resultB]) => resultB.score * weights[nameB] - resultA.score * weights[nameA])
      .map(([module, result]) => ({
        module,
        contribution: result.score * weights[module],
        degraded: result.degraded,
        signal: factors.find((item) => item.module === module && !informational.has(item.factor))?.description,
      }));
    const thresholdReasons = Number.isFinite(aggregate.score) && Number.isFinite(aggregate.weighted_score) && aggregate.score > aggregate.weighted_score
      ? [{ description: "Оцінку підвищено пороговим правилом." }]
      : [];
    return [...thresholdReasons, ...contributions].slice(0, 3);
  }

  function statusBadge(value) {
    return element("span", value || "—", `status-badge ${statusClass(value)}`);
  }

  function dateText(value) {
    if (!value) return "—";
    const date = new Date(value);
    const locale = document.documentElement.lang === "en" ? "en-GB" : "uk-UA";
    return Number.isNaN(date.valueOf()) ? "—" : new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" }).format(date);
  }

  async function readImage(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onerror = () => reject(new Error(`Не вдалося прочитати файл ${file.name}`));
      reader.onload = () => {
        const value = String(reader.result || "");
        resolve({ filename: file.name, content_type: file.type, data: value.split(",", 2)[1] || "" });
      };
      reader.readAsDataURL(file);
    });
  }

  async function initAuth() {
    const panel = $("[data-auth-mode]");
    if (!panel) return;
      const message = $("[data-form-message]", panel);
    const resendButton = $("[data-action=resend-verification]", panel);
    const resendForm = $("[data-form=verification-resend]", panel);
    const revealResend = (email) => {
      if (!resendButton || !resendForm) return;
      resendButton.hidden = false;
      const emailInput = $("input[name=email]", resendForm);
      if (emailInput && typeof email === "string") emailInput.value = email;
    };

    const loginForm = $("[data-form=login]", panel);
    if (loginForm) loginForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const form = new FormData(loginForm);
      try {
        await api("/auth/browser/login", { method: "POST", body: JSON.stringify({ email: form.get("email"), password: form.get("password") }) }, false);
        location.assign("/dashboard");
      } catch (error) {
        const detail = messageOf(error);
        if (detail === "email verification required") revealResend(form.get("email"));
        showMessage(message, detail, true);
      }
    });

    const registerForm = $("[data-form=register]", panel);
    if (registerForm) registerForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const form = new FormData(registerForm);
      try {
        const email = form.get("email");
        await api("/auth/register", { method: "POST", body: JSON.stringify({ email, password: form.get("password") }) }, false);
        registerForm.hidden = true;
        revealResend(email);
        showMessage(message, "Обліковий запис створено. Перевірте пошту та підтвердіть адресу.");
      } catch (error) {
        const detail = messageOf(error);
        const localizedMessage = detail === "email already registered; use password recovery"
          ? "Цю адресу вже зареєстровано. Скористайтеся відновленням пароля."
          : detail;
        showMessage(message, localizedMessage, true);
      }
    });

    const forgotButton = $("[data-action=forgot-password]", panel);
    const forgotForm = $("[data-form=forgot-password]", panel);
    const forgotSubmit = forgotForm ? $("button[type=submit]", forgotForm) : null;
    const forgotSubmitLabel = forgotSubmit?.textContent || "";
    let forgotCooldownInterval;
    const startPasswordResetCooldown = () => {
      if (!forgotSubmit) return;
      clearInterval(forgotCooldownInterval);
      let remaining = 60;
      forgotSubmit.disabled = true;
      const update = () => {
        if (remaining <= 0) {
          clearInterval(forgotCooldownInterval);
          forgotSubmit.disabled = false;
          forgotSubmit.textContent = forgotSubmitLabel;
          return;
        }
        const countdown = document.documentElement.lang === "en" ? `${remaining}s` : `${remaining} с`;
        forgotSubmit.textContent = `${forgotSubmitLabel} (${countdown})`;
        remaining -= 1;
      };
      update();
      forgotCooldownInterval = setInterval(update, 1000);
    };
    forgotButton?.addEventListener("click", () => { forgotForm.hidden = !forgotForm.hidden; });
    forgotForm?.addEventListener("submit", async (event) => {
      event.preventDefault();
      const form = new FormData(forgotForm);
      if (forgotSubmit) forgotSubmit.disabled = true;
      showMessage(message, "Наступне посилання можна отримати через 1 хвилину.");
      try {
        await api("/auth/password/forgot", { method: "POST", body: JSON.stringify({ email: form.get("email") }) }, false);
        startPasswordResetCooldown();
        showMessage(message, "Якщо обліковий запис існує, інструкції надіслано на пошту.");
        message.append(document.createElement("br"), element("span", "Наступне посилання можна отримати через 1 хвилину."));
      } catch (error) {
        if (forgotSubmit) forgotSubmit.disabled = false;
        showMessage(message, messageOf(error), true);
      }
    });

    resendButton?.addEventListener("click", () => { resendForm.hidden = !resendForm.hidden; });
    resendForm?.addEventListener("submit", async (event) => {
      event.preventDefault();
      const email = new FormData(resendForm).get("email");
      try {
        await api("/auth/verification/resend", { method: "POST", body: JSON.stringify({ email }) }, false);
        showMessage(message, "Якщо адресу ще не підтверджено, на неї надіслано нове посилання.");
      } catch (error) { showMessage(message, messageOf(error), true); }
    });

    const verifyResult = $("[data-verify-result]", panel);
    if (verifyResult) {
      const token = panel.dataset.verificationToken;
      try {
        await api(`/auth/verify-email?token=${encodeURIComponent(token)}`, {}, false);
        verifyResult.textContent = "Адресу електронної пошти підтверджено. Тепер ви можете увійти.";
        const loginLink = element("a", "Увійти", "text-link");
        loginLink.href = "/login";
        verifyResult.append(" ", loginLink);
      } catch (error) { verifyResult.textContent = messageOf(error); }
    }
  }

  function renderSubmissionRow(submission, includeAction = true) {
    const row = document.createElement("tr");
    const idCell = document.createElement("td");
    const reportLink = element("a", `#${submission.id.slice(0, 8)}`, "text-link");
    reportLink.href = `/report/${encodeURIComponent(submission.id)}`;
    idCell.append(reportLink);
    row.append(idCell, element("td", submission.title), element("td", dateText(submission.created_at)));
    if (includeAction) {
      row.append(element("td", submission.status));
      const verdictCell = document.createElement("td");
      verdictCell.append(statusBadge(submission.verdict));
      const scoreCell = document.createElement("td");
      scoreCell.append(element("span", percent(submission.fraud_score), `score ${statusClass(submission.verdict)}`));
      row.append(verdictCell, scoreCell);
      const actionCell = document.createElement("td");
      const action = element("a", "Звіт", "text-link");
      action.href = `/report/${encodeURIComponent(submission.id)}`;
      actionCell.append(action);
      row.append(actionCell);
    } else {
      const titleCell = document.createElement("td");
      titleCell.append(reportLink, element("small", submission.title));
      row.replaceChildren(titleCell);
      const scoreCell = document.createElement("td");
      const score = element("span", percent(submission.fraud_score), "score");
      score.classList.add(statusClass(submission.verdict));
      scoreCell.append(score);
      row.append(scoreCell);
      const verdictCell = document.createElement("td");
      verdictCell.append(statusBadge(submission.verdict));
      row.append(verdictCell);
    }
    return row;
  }

  function statusCell(value) {
    const cell = document.createElement("td");
    cell.append(statusBadge(value));
    return cell;
  }

  async function loadDashboard() {
    const root = $("[data-dashboard]");
    if (!root) return;
    const recent = $ ("[data-recent-submissions]");
    const dashboardMessage = $("[data-dashboard-message]");
    let refreshing = false;
    async function refreshDashboard() {
      if (refreshing) return;
      refreshing = true;
    try {
      const submissions = await api("/submissions");
      showMessage(dashboardMessage, "");
      recent.replaceChildren();
      if (!submissions.length) {
        const row = document.createElement("tr");
        const cell = element("td", "Перевірок ще немає.", "empty-state");
        cell.colSpan = 6;
        row.append(cell);
        recent.append(row);
      }
      else submissions.slice(0, 5).forEach((item) => recent.append(renderSubmissionRow(item, false)));

      const latest = submissions[0];
      if (latest) {
        const reportUrl = `/report/${encodeURIComponent(latest.id)}`;
        $(`[data-current-score]`).textContent = latest.fraud_score == null ? "—" : percent(latest.fraud_score);
        $(`[data-current-score]`).classList.remove("success", "warning", "danger", "neutral");
        $(`[data-current-score]`).classList.add(statusClass(latest.verdict));
        $(`[data-current-title]`).textContent = latest.title;
        $(`[data-current-title]`).href = reportUrl;
        $(`[data-current-status]`).textContent = latest.status;
        $(`[data-current-verdict]`).textContent = latest.verdict || "—";
        $(`[data-current-report]`).href = reportUrl;
        const factors = [...new Set(collectRiskFactors(latest.analysis_results).map((item) => item.factor))].slice(0, 2);
        const findings = $(`[data-current-factors]`);
        findings.replaceChildren();
        factors.forEach((factor) => findings.append(element("span", describeRiskFactor(factor), "finding-chip")));
        if (!factors.length) findings.append(element("span", "Ключових факторів ризику поки немає.", "muted-text"));
      } else {
        $(`[data-current-score]`).textContent = "—";
        $(`[data-current-score]`).classList.remove("success", "warning", "danger");
        $(`[data-current-title]`).textContent = "Перевірки ще не запускались";
        $(`[data-current-title]`).href = "/history";
        $(`[data-current-status]`).textContent = "—";
        $(`[data-current-verdict]`).textContent = "—";
        $(`[data-current-report]`).href = "/history";
        $(`[data-current-factors]`).replaceChildren();
      }
    } catch (error) { showMessage(dashboardMessage, messageOf(error), true); }
    finally { refreshing = false; }
    }
    await refreshDashboard();
    setInterval(() => { if (!document.hidden) refreshDashboard(); }, 5000);
    document.addEventListener("visibilitychange", () => { if (!document.hidden) refreshDashboard(); });

      const formElement = $("[data-form=submission]");
    formElement?.addEventListener("submit", async (event) => {
      event.preventDefault();
      const message = $("[data-form-message]", formElement);
      const form = new FormData(formElement);
      const listingUrl = String(form.get("listing_url") || "").trim();
      const title = String(form.get("title") || "").trim();
      const description = String(form.get("description") || "").trim();
      if (!listingUrl && (!title || !description)) {
        showMessage(message, "Вкажіть заголовок і опис або додайте посилання на оголошення.", true);
        return;
      }
      let metadata;
      try { metadata = JSON.parse(String(form.get("metadata") || '{"source":"web"}')); }
      catch { showMessage(message, "Метадані мають бути коректним JSON.", true); return; }
      const files = [...($("input[name=images]", formElement)?.files || [])];
      try {
        const images = await Promise.all(files.map(readImage));
        const result = await api("/submissions", {
          method: "POST",
          body: JSON.stringify({ title, description, listing_url: listingUrl || null, metadata, images }),
        });
        location.assign(`/report/${encodeURIComponent(result.id)}`);
      } catch (error) { showMessage(message, messageOf(error), true); }
    });
  }

  async function loadHistory() {
    const body = $("[data-history-list]");
    if (!body) return;
    try {
      const submissions = await api("/submissions");
      const scores = submissions.map((item) => item.fraud_score).filter((score) => typeof score === "number" && Number.isFinite(score));
      $(`[data-history-total]`).textContent = submissions.length;
      $(`[data-history-dangerous]`).textContent = submissions.filter((item) => item.verdict === "DANGEROUS").length;
      $(`[data-history-completed]`).textContent = submissions.filter((item) => item.status === "COMPLETED").length;
      $(`[data-history-average]`).textContent = scores.length ? percent(scores.reduce((sum, score) => sum + score, 0) / scores.length) : "—";

      const render = () => {
        const query = ($(`[data-history-search]`)?.value || "").trim().toLocaleLowerCase();
        const filtered = submissions.filter((item) => `${item.id} ${item.title}`.toLocaleLowerCase().includes(query));
        body.replaceChildren();
        if (!filtered.length) {
          const row = document.createElement("tr");
          const cell = element("td", query ? "За цим запитом записів не знайдено." : "Ви ще не виконували жодної перевірки.", "empty-state");
          cell.colSpan = 7;
          row.append(cell);
          body.append(row);
          return;
        }
        filtered.forEach((item) => body.append(renderSubmissionRow(item, true)));
      };
      render();
      $(`[data-history-search]`)?.addEventListener("input", render);
      $(`[data-action=clear-history]`)?.addEventListener("click", async (event) => {
        const button = event.currentTarget;
        const confirmation = document.documentElement.lang === "en"
          ? "Hide all checks from your history? The records will remain stored in the system."
          : "Приховати всі записи з історії? Вони залишаться збереженими в системі.";
        if (!window.confirm(confirmation)) return;
        button.disabled = true;
        try {
          await api("/submissions/history/clear", { method: "DELETE" });
          location.reload();
        } catch (error) {
          button.disabled = false;
          showMessage($(`[data-history-message]`), messageOf(error), true);
        }
      });
    } catch (error) {
      const row = document.createElement("tr");
      const cell = element("td", messageOf(error), "error-text");
      cell.colSpan = 7;
      row.append(cell);
      body.replaceChildren(row);
    }
  }

  function renderModuleResults(container, results) {
    container.replaceChildren();
    const modules = results?.modules || {};
    const seenDescriptions = new Set();
    Object.entries(modules).forEach(([name, result]) => {
      const item = document.createElement("div");
      item.className = "module-result";
      const heading = document.createElement("div");
      heading.className = "metric-row";
      heading.append(element("strong", name.toUpperCase()), element("span", percent(result.score)));
      item.append(heading);
      if (result.degraded) item.append(element("p", "Використано fallback через збій модуля.", "warning-text"));
      const factors = scoringRiskFactors(name, result, results)
        .map((factor) => describeRiskFactor(factor))
        .filter((text) => !seenDescriptions.has(text) && seenDescriptions.add(text));
      factors.forEach((text) => item.append(element("p", text, "risk-factor")));
      if (!factors.length && !result.degraded) item.append(element("p", "Ризикових факторів не виявлено.", "muted-text"));
      appendModuleEvidence(item, name, result, results);
      container.append(item);
    });
    if (!Object.keys(modules).length) container.append(element("p", "Дані аналізу поки відсутні.", "empty-state"));
  }

  async function loadReport() {
    const root = $("[data-report]");
    if (!root) return;
    const id = root.dataset.submissionId;
    if (!id) { location.replace("/history"); return; }
    const statusNode = $("[data-report-status]");
    try {
      let submission;
      for (let attempt = 0; attempt < 60; attempt += 1) {
        submission = await api(`/submissions/${encodeURIComponent(id)}`);
        statusNode.textContent = submission.status;
        if (submission.status === "COMPLETED") break;
        await new Promise((resolve) => setTimeout(resolve, 2000));
      }
      const report = await api(`/submissions/${encodeURIComponent(id)}/report`);
      $("[data-report-title]").textContent = report.title;
      $("[data-report-description]").textContent = report.description || "—";
      $("[data-report-subtitle]").textContent = `#${report.submission_id} · ${dateText(report.created_at)}`;
      $("[data-report-created]").textContent = dateText(report.created_at);
      const reportReasons = mainVerdictReasons(report.analysis_results);
      const reportSummary = $("[data-report-summary]");
      reportSummary.replaceChildren();
      if (reportReasons.length) {
        reportSummary.append(element("strong", "Основні причини вердикту"));
        reportSummary.append(document.createTextNode(` ${report.verdict} (${percent(report.fraud_score)}): `));
        reportReasons.forEach((reason, index) => {
          if (index) reportSummary.append(document.createTextNode(" "));
          if (reason.description) {
            reportSummary.append(element("span", reason.description));
          } else {
            reportSummary.append(
              element("strong", reason.module.toUpperCase()),
              document.createTextNode(`: ${percent(reason.contribution)} `),
              element("span", reason.degraded ? "внесок резервної оцінки" : "внесок у FraudScore"),
              document.createTextNode("."),
            );
            if (reason.signal && !reason.degraded) reportSummary.append(document.createTextNode(" "), element("span", reason.signal));
          }
        });
      } else {
        reportSummary.textContent = collectRiskFactors(report.analysis_results).length || report.fraud_score > 0
          ? "Основні причини вердикту неможливо визначити з доступних даних."
          : "Конкретних ризикових факторів не виявлено; перегляньте оцінки модулів.";
      }
      const aggregate = report.analysis_results?.aggregator;
      const aggregateDetails = $("[data-aggregate-details]");
      aggregateDetails.replaceChildren();
      if (Number.isFinite(aggregate?.weighted_score) && aggregate.weighted_score !== aggregate.score) {
        aggregateDetails.append(element("small", `Зважена оцінка до правил: ${percent(aggregate.weighted_score)}.`, "muted-text"));
      }
      $("[data-report-verdict]").replaceChildren(statusBadge(report.verdict));
      const reportScore = $("[data-report-score]");
      reportScore.textContent = percent(report.fraud_score);
      reportScore.closest(".report-score-stat").classList.add(statusClass(report.verdict));
      const evidence = $("[data-risk-spans]");
      const rawRiskSpans = report.analysis_results?.modules?.nlp?.risk_spans;
      const nlpResult = report.analysis_results?.modules?.nlp || {};
      const scoringNlpFactors = new Set(scoringRiskFactors("nlp", nlpResult, report.analysis_results));
      const riskSpans = Array.isArray(rawRiskSpans) ? rawRiskSpans.filter((span) => typeof span?.text === "string" && span.text && scoringNlpFactors.has(span.factor)) : [];
      evidence.replaceChildren();
      riskSpans.forEach((span) => {
        const excerpt = document.createElement("p");
        excerpt.className = "highlighted-phrase";
        const mark = document.createElement("mark");
        mark.textContent = span.text;
        excerpt.append(mark, element("small", span.factor || "NLP"));
        evidence.append(excerpt);
      });
      evidence.hidden = riskSpans.length === 0;
      const pdfLink = $("[data-report-pdf]");
        const reportLanguage = document.documentElement.lang === "en" ? "en" : "uk";
        pdfLink.href = `/submissions/${encodeURIComponent(id)}/report.pdf?lang=${reportLanguage}`;
      renderModuleResults($("[data-module-results]"), report.analysis_results);

      const mediaPanel = $("[data-report-media]");
      const mediaList = $("[data-report-media-list]");
      const mediaItems = await api(`/submissions/${encodeURIComponent(id)}/media`);
      if (mediaItems.length) {
        const analyzedImages = report.analysis_results?.modules?.cv?.details?.images || [];
        const consistencyStatus = $("[data-image-text-status]");
        const consistencyUnavailable = analyzedImages.some((image) => image.protocol_checks?.text_image_consistency === "not_available");
        consistencyStatus.hidden = !consistencyUnavailable;
        consistencyStatus.textContent = consistencyUnavailable
          ? "Семантичне зіставлення фото із заголовком та описом не виконувалось: відповідний модуль не налаштований."
          : "";
        const analyzedById = new Map(analyzedImages.map((item) => [item.details?.media_id, item]));
        mediaList.replaceChildren();
        mediaItems.forEach((media, index) => {
          const analyzedImage = analyzedById.get(media.id) || analyzedImages[index];
          const regions = analyzedImage?.details?.ocr_regions || [];
          const cvResult = report.analysis_results?.modules?.cv || {};
          const aiScores = scoringRiskFactors("cv", cvResult, report.analysis_results).includes("ai_generation_detector_signal");
          const aiRegions = aiScores && (analyzedImage?.risk_factors || []).includes("ai_generation_detector_signal")
            && analyzedImage?.details?.ai_generated_detector?.score_weight > 0
            ? analyzedImage?.details?.ai_generated_regions || [] : [];
          const figure = document.createElement("figure");
          figure.className = "media-evidence-item";
          const stage = document.createElement("div");
          stage.className = "media-evidence-stage";
          const image = document.createElement("img");
          image.src = media.url;
          image.alt = `${report.title} · ${media.width} × ${media.height}`;
          image.loading = "lazy";
          stage.append(image);
          regions.forEach((region) => {
            if (![region.left, region.top, region.width, region.height].every(Number.isFinite)) return;
            if (media.width <= 0 || media.height <= 0 || region.width <= 0 || region.height <= 0) return;
            const box = document.createElement("span");
            box.className = "ocr-evidence-box";
            box.style.left = `${Math.max(0, region.left / media.width * 100)}%`;
            box.style.top = `${Math.max(0, region.top / media.height * 100)}%`;
            box.style.width = `${Math.min(100, region.width / media.width * 100)}%`;
            box.style.height = `${Math.min(100, region.height / media.height * 100)}%`;
            box.title = region.text || "OCR contact signal";
            box.setAttribute("aria-label", region.text || "OCR contact signal");
            stage.append(box);
          });
          aiRegions.forEach((region) => {
            if (![region.left, region.top, region.width, region.height, region.score_drop].every(Number.isFinite)) return;
            if (media.width <= 0 || media.height <= 0 || region.width <= 0 || region.height <= 0) return;
            const box = document.createElement("span");
            box.className = "ai-suspicion-box";
            box.style.left = `${Math.max(0, region.left / media.width * 100)}%`;
            box.style.top = `${Math.max(0, region.top / media.height * 100)}%`;
            box.style.width = `${Math.min(100, region.width / media.width * 100)}%`;
            box.style.height = `${Math.min(100, region.height / media.height * 100)}%`;
            box.title = "Ділянка, маскування якої знизило оцінку AI";
            box.setAttribute("aria-label", box.title);
            stage.append(box);
          });
          const caption = element("figcaption", `${media.width} × ${media.height}${regions.length ? ` · ${regions.length} OCR сигнал(и)` : ""}`, "muted-text");
          if (aiRegions.length) {
            caption.append(document.createTextNode(" · "), element("span", "AI-чутливі ділянки", "ai-evidence-caption"), document.createTextNode(`: ${aiRegions.length}`));
          }
          figure.append(stage, caption);
          mediaList.append(figure);
        });
        mediaPanel.hidden = false;
      } else {
        mediaPanel.hidden = true;
      }

      const factors = $("[data-risk-factors]");
      if (factors) {
        factors.replaceChildren();
        const allFactors = collectRiskFactors(report.analysis_results).filter(
          (item, index, list) => list.findIndex((other) => other.description === item.description) === index
        );
        if (!allFactors.length) factors.append(element("li", "Ризикових факторів не виявлено."));
        allFactors.forEach(({ module, description }) => {
          const row = document.createElement("li");
          row.append(element("span", module.toUpperCase(), `tag ${module === "nlp" ? "red" : module === "cv" ? "amber" : "blue"}`), document.createTextNode(description));
          factors.append(row);
        });
      }

      $("[data-report-moderation]").textContent = report.moderator_decision?.decision || (report.appeal ? "Оскарження подано" : "Не запитано");
      const timeline = $("[data-report-history]");
      const history = await api(`/submissions/${encodeURIComponent(id)}/history`);
      timeline.replaceChildren();
      history.forEach((event) => timeline.append(element("div", `${event.event_type || "Подія"}: ${event.decision || event.reason || "—"} · ${dateText(event.created_at)}`)));
      if (!history.length) timeline.append(element("p", "Подій ще немає.", "empty-state"));

      const appealForm = $("[data-form=appeal]");
      if (report.appeal) {
        appealForm.replaceChildren(element("p", report.appeal.resolved_at ? `Оскарження завершено: ${report.appeal.decision}` : "Оскарження вже подано.", "muted-text"));
        if (report.appeal.moderator_question && !report.appeal.user_response && !report.appeal.resolved_at) {
          appealForm.append(element("p", `Потрібні додаткові дані: ${report.appeal.moderator_question}`));
          const responseForm = document.createElement("form");
          responseForm.className = "form-stack";
          responseForm.innerHTML = '<label>Ваша відповідь<textarea name="response" required maxlength="5000"></textarea></label><button class="secondary-button" type="submit">Надіслати дані</button><p class="form-message" data-form-message></p>';
          responseForm.addEventListener("submit", async (event) => {
            event.preventDefault();
            try {
              await api(`/submissions/${encodeURIComponent(id)}/appeal-response`, { method: "POST", body: JSON.stringify({ response: new FormData(responseForm).get("response") }) });
              showMessage($("[data-form-message]", responseForm), "Дані надіслано.");
            } catch (error) { showMessage($("[data-form-message]", responseForm), messageOf(error), true); }
          });
          appealForm.append(responseForm);
        }
      } else {
        appealForm.addEventListener("submit", async (event) => {
          event.preventDefault();
          const reason = new FormData(appealForm).get("reason");
          try {
            await api(`/submissions/${encodeURIComponent(id)}/appeals`, { method: "POST", body: JSON.stringify({ reason }) });
            showMessage($("[data-form-message]", appealForm), "Оскарження надіслано.");
            location.reload();
          } catch (error) { showMessage($("[data-form-message]", appealForm), messageOf(error), true); }
        });
      }

      $("[data-action=export-json]")?.addEventListener("click", () => {
        const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
        const link = document.createElement("a");
        link.href = URL.createObjectURL(blob);
        link.download = `fraud-report-${id}.json`;
        link.click();
        URL.revokeObjectURL(link.href);
      }, { once: true });
      const all = await api("/submissions");
      const index = all.findIndex((item) => item.id === id);
      const previous = $("[data-action=previous-check]");
      const next = $("[data-action=next-check]");
      if (index >= 0 && all[index + 1]) previous.onclick = () => location.assign(`/report/${encodeURIComponent(all[index + 1].id)}`);
      if (index > 0) next.onclick = () => location.assign(`/report/${encodeURIComponent(all[index - 1].id)}`);
    } catch (error) { showMessage(statusNode, messageOf(error), true); }
  }

  async function loadModerationCount() {
    const badge = $("[data-moderation-badge]");
    if (!badge) return;
    try {
      const { count } = await api("/moderation/count");
      badge.textContent = String(count);
      badge.hidden = count === 0;
    } catch { badge.hidden = true; }
  }

  async function loadModeration() {
    const body = $("[data-moderation-queue]");
    if (!body) return;
    try {
      const cases = await api("/moderation/queue");
      $(`[data-moderation-total]`).textContent = cases.length;
      $(`[data-moderation-appeals]`).textContent = cases.filter((item) => item.source === "APPEAL").length;
      $(`[data-moderation-awaiting]`).textContent = cases.filter((item) => item.appeal?.moderator_question && !item.appeal?.user_response).length;
      $(`[data-moderation-dangerous]`).textContent = cases.filter((item) => item.automated_verdict === "DANGEROUS").length;
      await loadModerationCount();
      body.replaceChildren();
      if (!cases.length) {
        const row = document.createElement("tr");
        const cell = element("td", "Черга порожня.", "empty-state");
        cell.colSpan = 6;
        row.append(cell);
        body.append(row);
        return;
      }
      cases.forEach((item) => {
        const row = document.createElement("tr");
        const title = document.createElement("td");
        const link = element("a", item.title, "text-link");
        link.href = `/report/${encodeURIComponent(item.submission_id)}`;
        title.append(link);
        row.append(title, element("td", item.source === "APPEAL" ? "Оскарження" : "Автоескалація"));
        const verdict = document.createElement("td"); verdict.append(statusBadge(item.automated_verdict)); row.append(verdict);
        const scoreCell = document.createElement("td");
        scoreCell.append(element("span", percent(item.fraud_score), `score ${statusClass(item.automated_verdict)}`));
        row.append(scoreCell);
        const appealDetails = element("td", undefined, "moderation-appeal-details");
        appealDetails.append(element("p", item.appeal?.reason || "—"));
        if (item.appeal?.moderator_question) {
          appealDetails.append(element("strong", "Запит модератора"), element("p", item.appeal.moderator_question));
          appealDetails.append(element("strong", "Відповідь користувача"), element("p", item.appeal.user_response || "Очікується відповідь"));
        }
        row.append(appealDetails);
        const actions = document.createElement("td");
        for (const [decision, label] of [["APPROVED", "Схвалити"], ["BLOCKED", "Заблокувати"]]) {
          const button = element("button", label, "secondary-button tiny");
          button.type = "button";
          button.addEventListener("click", async () => {
            try {
              await api(`/moderation/submissions/${encodeURIComponent(item.submission_id)}/decision`, {
                method: "POST", body: JSON.stringify({ decision, reason: `Модератор: ${label.toLowerCase()}` })
              });
              await loadModeration();
            } catch (error) { showMessage($("[data-moderation-message]"), messageOf(error), true); }
          });
          actions.append(button);
        }
        if (item.appeal && (!item.appeal.moderator_question || item.appeal.user_response)) {
          const question = document.createElement("textarea");
          question.placeholder = "Запит додаткових даних";
          question.maxLength = 5000;
          question.setAttribute("aria-label", "Запит додаткових даних");
          const ask = element("button", "Запитати", "secondary-button tiny");
          ask.type = "button";
          ask.addEventListener("click", async () => {
            try {
              await api(`/moderation/appeals/${encodeURIComponent(item.appeal.id)}/request-info`, { method: "POST", body: JSON.stringify({ question: question.value }) });
              await loadModeration();
            } catch (error) { showMessage($("[data-moderation-message]"), messageOf(error), true); }
          });
          actions.append(question, ask);
        }
        row.append(actions);
        body.append(row);
      });
    } catch (error) { showMessage($("[data-moderation-message]"), messageOf(error), true); }
  }

  async function loadAdmin() {
    const configForm = $("[data-admin-config]");
    if (!configForm) return;
    const configMessage = $("[data-admin-config-message]");
    const configHistoryBody = $("[data-admin-config-history]");
    const usersBody = $("[data-admin-users]");
    const usersMessage = $("[data-admin-users-message]");
    try {
      const [config, configHistory, stats, users, ops] = await Promise.all([
        api("/auth/admin/config"),
        api("/auth/admin/config/history"),
        api("/auth/admin/stats"),
        api("/auth/admin/users"),
        api("/auth/admin/ops"),
      ]);
      $("[data-ops-status]").textContent = ops.worker_status === "available" ? "Доступні" : "Недоступні";
      $("[data-ops-status]").classList.toggle("error-text", ops.worker_status !== "available");
      $("[data-ops-workers]").textContent = ops.workers;
      $("[data-ops-active]").textContent = ops.active_tasks;
      $("[data-ops-reserved]").textContent = ops.reserved_tasks;
      $("[data-ops-queues]").textContent = ops.queues.join(", ") || "—";
      for (const [key, value] of Object.entries(config)) {
        const field = configForm.elements.namedItem(key);
        if (field && typeof value === "number") field.value = value;
      }
      $("[data-admin-updated]").textContent = config.updated_at ? `Оновлено: ${new Date(config.updated_at).toLocaleString()}` : "Стандартні значення";
      configHistoryBody.replaceChildren();
      if (!configHistory.length) {
        const row = document.createElement("tr");
        const cell = element("td", "Змін конфігурації ще немає.", "empty-state");
        cell.colSpan = 5;
        row.append(cell);
        configHistoryBody.append(row);
      }
      configHistory.forEach((entry) => {
        const row = document.createElement("tr");
        const values = entry.config;
        const details = document.createElement("details");
        details.append(element("summary", "Повний JSON"));
        details.append(element("pre", JSON.stringify(values, null, 2), "config-history-json"));
        const detailsCell = document.createElement("td");
        detailsCell.append(details);
        row.append(
          element("td", dateText(entry.changed_at)),
          element("td", entry.changed_by || "—"),
          element("td", `${values.nlp_weight} / ${values.cv_weight} / ${values.metadata_behavior_weight}`),
          element("td", `${values.safe_threshold} / ${values.suspicious_threshold}`),
          detailsCell,
        );
        configHistoryBody.append(row);
      });
      $$('[data-stat]').forEach((node) => {
        const value = node.dataset.stat.split(".").reduce((current, key) => current?.[key], stats);
        node.textContent = value ?? 0;
      });
      $$('[data-distribution]').forEach((node) => {
        const count = stats.submissions.by_verdict?.[node.dataset.distribution] || 0;
        const total = stats.submissions.total || 0;
        node.style.width = `${total ? count / total * 100 : 0}%`;
      });

      usersBody.replaceChildren();
      users.forEach((user) => {
        const row = document.createElement("tr");
        row.append(element("td", user.email, "admin-user-email"));
        const roleCell = document.createElement("td");
        const role = document.createElement("select");
        role.setAttribute("aria-label", `Роль користувача ${user.email}`);
        for (const value of ["USER", "MODERATOR", "ADMIN"]) {
          const option = element("option", value);
          option.value = value;
          option.selected = value === user.role;
          role.append(option);
        }
        roleCell.append(role);
        row.append(roleCell);
        const stateCell = document.createElement("td");
        const active = document.createElement("input");
        active.type = "checkbox";
        active.checked = user.is_active;
        active.setAttribute("aria-label", `Активний обліковий запис ${user.email}`);
        stateCell.append(active, element("span", user.is_active ? " Активний" : " Вимкнений"));
        row.append(stateCell);
        const actionCell = document.createElement("td");
        const save = element("button", "Застосувати", "secondary-button tiny");
        save.type = "button";
        const isCurrentUser = user.id === $(`[data-admin-user-id]`).dataset.adminUserId;
        role.disabled = isCurrentUser;
        active.disabled = isCurrentUser;
        save.disabled = isCurrentUser;
        save.title = isCurrentUser ? "Власний обліковий запис не можна змінити тут" : "Зберегти зміни користувача";
        save.addEventListener("click", async () => {
          try {
            await api(`/auth/admin/users/${encodeURIComponent(user.id)}`, {
              method: "PATCH",
              body: JSON.stringify({ role: role.value, is_active: active.checked }),
            });
            showMessage(usersMessage, "Зміни збережено.");
            await loadAdmin();
          } catch (error) { showMessage(usersMessage, messageOf(error), true); }
        });
        actionCell.append(save);
        row.append(actionCell);
        usersBody.append(row);
      });
    } catch (error) {
      showMessage(configMessage, messageOf(error), true);
      showMessage(usersMessage, messageOf(error), true);
    }

    configForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const payload = Object.fromEntries(new FormData(configForm).entries());
      for (const key of Object.keys(payload)) payload[key] = Number(payload[key]);
      try {
        const updated = await api("/auth/admin/config", { method: "PATCH", body: JSON.stringify(payload) });
        showMessage(configMessage, "Конфігурацію збережено. Вона застосовується до нових аналізів.");
        $("[data-admin-updated]").textContent = `Оновлено: ${new Date(updated.updated_at).toLocaleString()}`;
        await loadAdmin();
      } catch (error) { showMessage(configMessage, messageOf(error), true); }
    }, { once: true });
  }


  async function loadAccountUsage() {
    const panels = $$('[data-user-usage], [data-account-usage]');
    if (!panels.length) return;
    try {
      const usage = await api("/auth/usage");
      panels.forEach((panel) => {
        $("[data-quota-used]", panel).textContent = usage.used;
        $("[data-quota-limit]", panel).textContent = usage.limit;
        $("[data-quota-remaining]", panel).textContent = usage.remaining;
        const progress = $("[data-quota-progress]", panel);
        progress.max = Math.max(usage.limit, 1);
        progress.value = Math.min(usage.used, usage.limit);
      });
    } catch (error) {
      panels.forEach((panel) => showMessage(panel, messageOf(error), true));
    }
  }

  async function loadAccountSessions() {
    const body = $("[data-account-sessions]");
    if (!body) return;
    const message = $("[data-session-message]");
    try {
      const sessions = await api("/auth/sessions");
      body.replaceChildren();
      if (!sessions.length) {
        const row = document.createElement("tr");
        const cell = element("td", "Активних сесій ще немає.", "empty-state");
        cell.colSpan = 5;
        row.append(cell);
        body.append(row);
        return;
      }
      sessions.forEach((session) => {
        const row = document.createElement("tr");
        row.append(element("td", session.user_agent || "Невідомий пристрій", "session-device"));
        row.append(element("td", dateText(session.created_at)));
        row.append(element("td", session.ip_address || "—"));
        const state = document.createElement("td");
        state.append(statusBadge(session.active ? (session.current ? "Поточна" : "Активна") : "Завершена"));
        row.append(state);
        const action = document.createElement("td");
        if (session.active && !session.current) {
          const revoke = element("button", "Завершити", "secondary-button tiny");
          revoke.type = "button";
          revoke.addEventListener("click", async () => {
            try {
              await api(`/auth/sessions/${encodeURIComponent(session.id)}`, { method: "DELETE" });
              showMessage(message, "Віддалену сесію завершено.");
              await loadAccountSessions();
            } catch (error) { showMessage(message, messageOf(error), true); }
          });
          action.append(revoke);
        } else if (session.current) {
          action.append(element("span", "Цей пристрій", "muted-text"));
        } else {
          action.append(element("span", "—", "muted-text"));
        }
        row.append(action);
        body.append(row);
      });
    } catch (error) { showMessage(message, messageOf(error), true); }
  }

  document.addEventListener("click", async (event) => {
    if (event.target.closest("[data-action=logout]")) {
      await fetch("/auth/browser/logout", { method: "POST", credentials: "same-origin" }).catch(() => {});
      location.assign("/login");
    }
  });

  document.addEventListener("DOMContentLoaded", () => {
    initAuth();
    loadDashboard();
    loadHistory();
    loadReport();
    loadModeration();
    loadModerationCount();
    if ($("[data-moderation-badge]")) setInterval(loadModerationCount, 30000);
    if ($("[data-moderation-queue]")) setInterval(() => {
      const body = $("[data-moderation-queue]");
      if (!document.hidden && !body.contains(document.activeElement) && !$$("textarea", body).some((field) => field.value.trim())) loadModeration();
    }, 30000);
    loadAdmin();
    loadAccountUsage();
    loadAccountSessions();
  });
})();
