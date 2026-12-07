# Структура репозитория Cloud Sandbox

Краткая карта чистого экземпляра. Основная ветка — main.

## Быстрый ориентир

| Назначение | Путь |
|---|---|
| Инструкция для ChatGPT | CHATGPT_INSTRUCTIONS.md |
| Обзор проекта | README.md |
| Создание экземпляра для нового сайта | docs/TEMPLATE_SETUP_RU.md |
| Формат inbox-заданий | docs/TASK_SUBMISSION_PROTOCOL.md |
| Движок и инструменты | sandbox/ |
| Входящие задания | inbox/ |
| Файлы заданий | uploads/ |
| Управление и отмена | controls/ |
| PHP-комплект | site-handler/ |
| GitHub Actions | .github/workflows/ |
| Результаты запусков | отдельные ветки sandbox-results/ |

## Основная структура

~~~text
cloud-sandbox-instance/
├── .github/workflows/        # запуск, управление и тестирование
├── sandbox/                  # движок и вспомогательные Python-модули
│   ├── dispatch_worker.py
│   ├── worker.py
│   ├── publish_results.py
│   ├── control_worker.py
│   ├── browser_sessions.py
│   ├── browser_profile_store.py
│   ├── browser_profile_repository.py
│   ├── queue_server.py
│   ├── queue_client.py
│   ├── queue_store.py
│   ├── site_handler.py
│   ├── site_handler_package.py
│   ├── *_test.py
│   └── tasks/
├── site-handler/             # исходный PHP-пакет для хостинга
├── docs/                     # инструкции и протоколы
├── inbox/                    # новые JSON-манифесты
├── uploads/                  # файлы входных данных
├── controls/                 # JSON-команды управления
├── CHATGPT_INSTRUCTIONS.md
├── README.md
└── .gitignore
~~~

## Рабочий маршрут

1. ChatGPT загружает входные данные в uploads/<job-id>/.
2. Последним действием создаёт уникальный JSON в inbox/.
3. Push в main запускает cloud-sandbox-dispatch.yml.
4. dispatch_worker.py проверяет задание и готовит входные данные.
5. worker.py запускает процессы задач и собирает журналы/файлы.
6. publish_results.py публикует результаты в отдельную ветку sandbox-results/...; Actions Artifact служит дополнительным архивом.

Временные папки cloud-sandbox-inputs/, cloud-sandbox-output/ и control-output/ создаются на временном Windows Runner. Они не являются постоянными исходниками репозитория.

## Границы

- sandbox/ содержит программный механизм и Python-клиенты, а не постоянно работающую среду.
- site-handler/ содержит исходники PHP, которые могут быть установлены на хостинг.
- /config/db.php создаётся только на сервере сайта и не входит в Git.
- inbox/, uploads/ и controls/ должны содержать только новые задания/входные файлы/команды.
- sandbox-results/... и sandbox-browser-profiles/... — отдельные ветки, создаваемые во время работы.

## Безопасность

Не коммитьте API-ключи, пароли, DSN, config/db.php, cookies и plaintext browser storage state. Для каждого сайта используйте отдельный репозиторий и собственные GitHub Secrets.
