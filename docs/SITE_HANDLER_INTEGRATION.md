# Интеграция Cloud Sandbox с PHP Site Handler и MySQL

## 1. Схема подключения

Рекомендуемая конфигурация — **один репозиторий песочницы на один сайт**.

В GitHub Actions secret хранится индивидуальный ключ этого сайта: SITE_HANDLER_API_KEY.

Клиенты:
- sandbox/site_handler.py — Site Files API v2 и поддерживаемые операции с файлами и MySQL;
- sandbox/site_handler_package.py — проверка и установка сопровождаемого PHP-пакета через updater.

Ни ключ, ни конфигурация БД не должны храниться в исходниках или манифестах заданий.

## 2. Как клиент определяет адрес сайта

Ключ имеет три сегмента: 64 шестнадцатеричных символа, Base64 DNS-домена и ещё 64 шестнадцатеричных символа. Функция domain_from_api_key() проверяет формат и декодирует средний сегмент.

Основной endpoint: https://<domain-from-key>/cloud-agent/handler.php

Updater endpoint: https://<domain-from-key>/cloud-agent/updater.php

SITE_HANDLER_BASE_URL необязателен. Если задан, это должен быть только origin целевого сайта, а hostname должен строго совпадать с доменом внутри ключа. Это не позволяет случайно отправить ключ другому хосту.

HTTPS обязателен. Plain HTTP разрешён только в loopback mock-тестах.

## 3. GitHub Secrets и workflow

Добавьте в Settings → Secrets and variables → Actions → Repository secrets:

- SITE_HANDLER_API_KEY — ключ одного целевого сайта.

Основной dispatcher, functional worker, dynamic worker и queue workflow передают этот secret в окружение. sandbox/worker.py не позволяет задаче заменить секрет значением из JSON-манифеста.

GITHUB_TOKEN создаётся GitHub Actions автоматически. Основной workflow публикации результатов имеет contents: write; проверьте, что политика репозитория или организации не запрещает это разрешение.

Для разных сайтов используйте отдельные репозитории и отдельные ключи. Если понадобится обслуживать несколько доменов внутри одного репозитория, потребуется явное сопоставление ID сайта с разными secret; передавать один ключ на произвольный домен нельзя.

## 4. Требования к хостингу

Ожидаемые пути:

| Файл | Endpoint |
|---|---|
| site-handler/handler/handler.php | /cloud-agent/handler.php |
| site-handler/handler/handler_security.php | /cloud-agent/handler_security.php |
| site-handler/updater/updater.php | /cloud-agent/updater.php |

Для обновления комплекта через Python клиенту нужен уже доступный и аутентифицируемый /cloud-agent/updater.php. Если на новом хостинге этого endpoint ещё нет, сначала выполните первичную установку updater доверенным способом на стороне хостинга. Пакетный клиент не может установить endpoint через самого себя, когда endpoint отсутствует.

После bootstrap updater клиент:
1. читает локальный site-handler/manifest.json;
2. проверяет SHA-256 трёх управляемых PHP-файлов;
3. отправляет пакет через HTTPS и заголовок X-DCH-Updater-Key;
4. получает ID резервной копии и подтверждение версии;
5. проверяет на хостинге наличие файла, PHP-синтаксис и SHA-256 каждого файла.

Для отката используется rollback(backup_id). Не запускайте установку/откат без отдельного задания и проверки, что ключ относится к нужному сайту.

## 5. Конфигурация MySQL

Реквизиты находятся только на хостинге в /config/db.php. В репозитории должен находиться только пример структуры без настоящих значений:

~~~php
<?php
return [
    'driver' => 'mysql',
    'host' => 'localhost',
    'port' => 3306,
    'database' => 'DATABASE_NAME',
    'username' => 'DATABASE_USER',
    'password' => 'DATABASE_PASSWORD',
    'charset' => 'utf8mb4',
];
~~~

Файл config/db.php, его содержимое, DSN, пароль и SQL-дампы с данными не загружать в GitHub, inbox, uploads, логи или Actions Artifacts.

## 6. Инициализация MySQL

После настройки config/db.php и явного разрешения пользователя можно вызвать:

~~~python
from site_handler import SiteFilesApiClient

api = SiteFilesApiClient.from_environment()
print(api.db_ping())
api.db_initialize()
~~~

db_initialize() создаёт только фиксированную таблицу журнала идемпотентности __dch_handler_operations и проверяет её структуру. Если одноимённая таблица имеет несовместимую схему, обработчик не переписывает её.

Дополнительная таблица __dch_sandbox_test_records создаётся только при явном create_test_table=True. Разрешайте это исключительно на отдельной тестовой базе. Не создавайте тестовую таблицу в рабочей БД только ради проверки.

Стандартные DML-операции требуют соответствующих capabilities, operation ID, транзакции и резервирования затрагиваемых таблиц. Перед любыми записями проверяйте, какая БД подключена, и получайте разрешение на конкретную операцию.

## 7. Безопасная предварительная проверка

Для проверки подключения без изменения файлов или базы используйте:

sandbox/tasks/site_handler_preflight.py

Сценарий:
- запрашивает handler capabilities;
- проверяет ответ Site Files API;
- читает список поддерживаемых features;
- выполняет db_ping() только если обработчик объявляет поддержку database;
- не вызывает установку, db_initialize, SQL DML, backup или restore.

Результат не содержит ключа или реквизитов подключения.

## 8. Секреты и границы

Никогда не:
- помещайте SITE_HANDLER_API_KEY в JSON, Python, PHP или Git;
- печатайте ключ в stdout/stderr;
- сохраняйте config/db.php, пароль, DSN или реальные cookies в результаты;
- направляйте ключ на домен, отличный от встроенного в его Base64 сегмент;
- используйте производственную БД для destructive integration tests.

Для каждого нового сайта создавайте отдельный repository secret и отдельный репозиторий песочницы. Сопровождаемый PHP-код остаётся одинаковым; индивидуальные настройки и ключи хранятся на стороне соответствующего сайта и в секретах его репозитория.
