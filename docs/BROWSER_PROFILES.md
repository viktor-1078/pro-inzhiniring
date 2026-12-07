# Браузерные профили и независимые сессии

## 1. Изоляция Playwright

Модуль sandbox/browser_sessions.py предоставляет BrowserSessionManager для управления несколькими изолированными Playwright BrowserContext в одном Chrome.

- Каждый profile_id получает отдельный BrowserContext.
- Cookies, localStorage, разрешения и вкладки разных контекстов не смешиваются.
- У одного профиля может быть несколько вкладок через new_page(profile_id).
- Менеджер загружает состояние выбранного профиля и сохраняет его при закрытии контекста.
- Для одного профиля используется файловая блокировка от параллельной записи.
- Задание может открыть только профили, перечисленные в allowlist манифеста.

Это Playwright storage state (cookies и localStorage по origin), а не полный каталог Chrome User Data. История браузера, расширения и кэш не переносятся.

## 2. Межзапусковое зашифрованное хранилище

Модуль sandbox/browser_profile_repository.py использует отдельную Git-ветку для каждого профиля:

sandbox-browser-profiles/<profile_id>

Ветка содержит profile.enc.json. Состояние шифруется AES-256-GCM до отправки в GitHub. Plaintext storage state не попадает в Git, Actions Artifact или постоянную ветку результатов.

Цикл работы:
1. Dispatcher читает список профилей из манифеста.
2. Загружает и расшифровывает сохранённое состояние.
3. Временно размещает plaintext в RUNNER_TEMP, вне checkout.
4. Передаёт дочернему процессу только временные пути и allowlist. GitHub token и ключ шифрования удаляются из environment пользовательского кода.
5. BrowserSessionManager загружает state и при закрытии записывает обновлённый state во временный output-каталог.
6. После успешного выполнения dispatcher шифрует обновлённые state и публикует их в отдельные ветки.
7. Временный plaintext удаляется.

При ошибке или отмене workflow обновлённые профили не публикуются.

## 3. Секрет шифрования

Для межзапускового хранения добавьте GitHub Actions Repository Secret:

BROWSER_PROFILE_ENCRYPTION_KEY

Ключ — URL-safe Base64 от 32 случайных байт (AES-256). Сгенерируйте его локально из корня репозитория:

~~~powershell
python -c "import sys; sys.path.insert(0, 'sandbox'); from browser_profile_store import generate_key; print(generate_key())"
~~~

Скопируйте значение непосредственно в GitHub → Settings → Secrets and variables → Actions → New repository secret. Не вставляйте ключ в чат, JSON-манифест или исходники.

Для отдельного репозитория/сайта создавайте собственный ключ шифрования. Секрет необязателен, если задания не сохраняют браузерные профили между разными Runner.

## 4. Практические ограничения

- Хранится Playwright storage state, а не весь локальный профиль Chrome.
- Cookies и localStorage могут давать доступ к аккаунтам: обращайтесь с ними как с секретами.
- Не выводите токены, cookies, localStorage и значения авторизационных заголовков в журналы.
- Не добавляйте состояния профилей в обычные файлы входных данных.
- Для профилей разных сайтов используйте разные ID и отдельные репозитории.
