# Безпека веб-застосунків — Лабораторні роботи № 1–4 (ТР-34, варіант 7)

**Виконавець**: Луценко Іван Сергійович, група ТР-34, варіант № 7  
**Навчальний стенд**: ЕкоМоніторинг (`eco-monitoring-lr1`, `eco-monitoring-lr2-lr4`)

## Структура гілок

| Гілка | Лабораторна робота | Ключові результати та теги |
|---|---|---|
| [`lr1`](../../tree/lr1) | **ЛР № 1**. Моделювання загроз і захищений базовий профіль | Модель OWASP Threat Dragon (`threat-model.json`, `threat-model-report.pdf`), фокус `src/middleware.ts` (вар. 7), `X-Frame-Options` + CSP `frame-ancestors`, HTTPS `server.js`, правила `lr1-rules.yaml` + `semgrep-lr1.sarif`, `diff/`, `ЛР1_Луценко_звіт.pdf`. |
| [`lr2`](../../tree/lr2) | **ЛР № 2**. Автентифікація та авторизація в API | Історія комітів `v0` → `lr2-final`: `argon2id`, RS256 JWT, ротація refresh-токенів і логування reuse з IP/UA/recordId (вар. 7), fail-closed RBAC + BOLA/BFLA, унікальні ключі станцій, захист від SSRF, rate limiting, TOTP MFA, `check-access.mjs` (0 fail), `ЛР2_Луценко_ТР-34_вар7_звіт.pdf`. |
| [`lr3`](../../tree/lr3) | **ЛР № 3**. Захист від XSS, CSRF та ін'єкцій | Історія `lr3-v0` → `lr3-final`: параметризований SQL, Zod v4 схеми, `isomorphic-dompurify` і безпечний JSX у `SearchForm.tsx` (вар. 7), CSRF (Fetch Metadata + HMAC), обробники 415/400/404/500, `check-input.mjs` (0 fail), `ЛР3_Луценко_ТР-34_вар7_звіт.pdf`. |
| [`lr4`](../../tree/lr4) | **ЛР № 4**. Пентест, аудит за OWASP Top 10:2025 та звіт | Історія `lr4-v0` → `lr4-final`: `scope.md`, `npm audit`, TLS 1.2+/1.3 AEAD, прив'язка `127.0.0.1`, JSONL-журнал `audit.js` + `alert-watch.mjs`, захист від CWE-117 (вар. 7), реєстр 17 знахідок CVSS v4.0 / GDPR / ISO 27001, усі 4 скрипти перевірки (0 fail), `ЛР4_Луценко_ТР-34_вар7_звіт.pdf`. |

> **Безпека репозиторію**: файли `.env`, `.env.local`, приватні ключі `*.pem` / `*.key`, локальні бази `*.db` та журнали `api/logs/` виключені через `.gitignore` і відсутні в усіх гілках.
