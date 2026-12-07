<?php
declare(strict_types=1);

// ==============================================================
// ЗАЩИТА ОТ ФАТАЛЬНЫХ ОШИБОК И ТАЙМАУТОВ
// ==============================================================
// Не даём PHP-FPM/Apache убить обработчик раньше нашего catch.
// (в CLI не действует, но и не мешает)
@set_time_limit(0);
@ini_set('max_execution_time', '0');
@ini_set('display_errors', '0');
@ini_set('display_startup_errors', '0');
@ini_set('html_errors', '0');
@ini_set('log_errors', '1');
if (ob_get_level() === 0) { @ob_start(); }

// Флаг «ответ уже отправлен», чтобы shutdown-обработчик не дублировал ответ.
$GLOBALS['__response_sent'] = false;
$GLOBALS['__request_id'] = bin2hex(random_bytes(16));

// Ловим фатальные ошибки (OOM, парсинг, E_COMPILE_ERROR и т.п.), которые
// НЕ перехватываются через try/catch(Throwable). Без этого клиент получил бы
// пустой ответ при exit_code=0 и без какой-либо диагностики.
register_shutdown_function(function () {
    if (!empty($GLOBALS['__response_sent'])) {
        return;
    }
    $e = error_get_last();
    if (!$e) {
        return;
    }
    $fatal = [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR, E_RECOVERABLE_ERROR];
    if (!in_array($e['type'], $fatal, true)) {
        return;
    }
    // Удаляем случайный вывод предупреждений, чтобы не испортить JSON-ответ.
    while (ob_get_level() > 0) { @ob_clean(); break; }
    if (!headers_sent()) {
        http_response_code(500);
        header('Content-Type: application/json; charset=utf-8');
        header('X-Content-Type-Options: nosniff');
    }
    error_log('[DCH_HANDLER_FATAL][' . ($GLOBALS['__request_id'] ?? '-') . '] '
        . 'type=' . (string) ($e['type'] ?? 'unknown')
        . ' message=' . preg_replace('/[\x00-\x1F\x7F]+/', ' ', (string) ($e['message'] ?? 'unknown'))
        . ' file=' . basename((string) ($e['file'] ?? 'unknown'))
        . ' line=' . (string) ($e['line'] ?? 'unknown'));
    $payload = [
        'ok'      => false,
        'outcome' => 'fatal_error',
        'request_id' => $GLOBALS['__request_id'] ?? null,
        'message' => 'Внутренняя ошибка обработчика. Сообщите request_id администратору.',
    ];
    $json = @json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    if ($json === false) {
        $json = '{"ok":false,"message":"Fatal (json_encode failed: ' . addslashes(json_last_error_msg()) . ')"}';
    }
    echo $json;
});

// ==============================================================
// НАСТРОЙКИ
// ==============================================================
// The handler normally lives in the web root. If it is installed in a subfolder,
// DCH_SITE_ROOT_OVERRIDE may point to the real document/application root.
$__dchSiteRoot = __DIR__;
$__dchRootOverride = trim((string) getenv('DCH_SITE_ROOT_OVERRIDE'));
if ($__dchRootOverride === '' && strcasecmp(basename(__DIR__), 'cloud-agent') === 0) {
    $__dchRootOverride = dirname(__DIR__);
}
if ($__dchRootOverride !== '') {
    $__dchResolvedOverride = realpath($__dchRootOverride);
    if ($__dchResolvedOverride === false || !is_dir($__dchResolvedOverride)) {
        error_log('[DCH_SITE_ROOT] Invalid DCH_SITE_ROOT_OVERRIDE; handler refused to start.');
        http_response_code(503);
        header('Content-Type: application/json; charset=utf-8');
        echo '{"ok":false,"error_code":"invalid_site_root","message":"DCH_SITE_ROOT_OVERRIDE не указывает на доступную папку."}';
        exit;
    }
    $__dchSiteRoot = $__dchResolvedOverride;
}
define('BASE_DIR', $__dchSiteRoot);
define('SITE_ROOT_DIR', $__dchSiteRoot);
define('DCH_HANDLER_DIR', __DIR__);
const DCH_HANDLER_VERSION = '2.5.0';
const DCH_API_VERSION = 2;
define('LEGACY_KEY_FILE', BASE_DIR . '/config/api_key.php'); // legacy key path under the configured site root
const MAX_SNIPPET_SIZE = 5 * 1024 * 1024;
const SITE_FILES_MAX_PAYLOAD = 2 * 1024 * 1024;               // 2 MiB JSON payload; binary transfers use resumable chunks
// Лимит stdout при РАЗБОРЕ сниппета (после экранирования JSON может быть
// в 1.5–2 раза больше исходного файла — поэтому лимит заметно выше).
const PARSE_MAX_OUTPUT = 3 * MAX_SNIPPET_SIZE;          // 15 МБ
// Лимит stdout при ВЫПОЛНЕНИИ установленного скрипта.
// Раньше был 50 КБ и МОЛЧА обрезал вывод — теперь 5 МБ.
const RUN_MAX_OUTPUT   = 8 * 1024 * 1024;              // 8 MiB вывод выполняемого PHP
// Жёсткий предел буфера stdout (17 MiB). Данные сверх лимита считаются,
// но не накапливаются в памяти. stderr ограничивается отдельно через RUN_STDERR_LIMIT + 1 байт.
const CAPTURE_HARD_CAP = PARSE_MAX_OUTPUT + 2 * 1024 * 1024; // 17 MiB
// Лимит stderr при ВЫПОЛНЕНИИ (ошибки компиляции, warnings и т.п.).
const RUN_STDERR_LIMIT = 128 * 1024;                    // 128 KiB диагностический вывод
// Песочница: все расширения разрешены (массив пуст)
const ALLOWED_EXTENSIONS = [];
// Директории, защищённые от записи через handler
const PROTECTED_DIRS   = []; // protection is applied to exact secret paths by handler_security.php
const PHP_CLI_BINARY   = 'php';   // путь к php-cli
const PARSE_TIMEOUT    = 15;      // сек — таймаут парсинга
const RUN_TIMEOUT      = 30;      // сек — внутренний таймаут выполнения (оставлен ниже типичного клиентского timeout=40 с)
const TARGET_PATH_LOCK_TIMEOUT = 60; // сек — максимум ожидания другого запроса к тому же целевому файлу
const ALLOWED_IPS      = [
    // '203.0.113.10',
];
require_once __DIR__ . '/handler_security.php';

// Первый обычный переход в браузере на handler.php по HTTPS выполняет bootstrap.
// API-запросы (POST/HEAD и GET без Accept: text/html) ключ автоматически не создают.
$__firstBrowserVisit = dch_is_first_browser_handler_visit();
if ($__firstBrowserVisit && !dch_is_secure_key_setup_transport()) {
    dch_render_key_setup_page(403, 'Для первичной настройки требуется HTTPS',
        'Откройте https://<ваш-домен>/cloud-agent/handler.php. Через обычный HTTP ключ не создаётся.');
    exit;
}

// ==============================================================
// ЗАГРУЗКА API-КЛЮЧА И БЕЗОПАСНАЯ МИГРАЦИЯ ИЗ СТАРОГО ФАЙЛА
// ==============================================================
// Старый config/api_key.php читается как текст и НИКОГДА не подключается через include.
// Новый файл хранится во внешнем каталоге 0700; если хостинг запрещает внешний путь,
// используется внутренний скрытый каталог только после подтверждения HTTP-блокировки. Ключ имеет права 0600.
try {
    $__requestDomain = $__firstBrowserVisit ? dch_get_setup_request_domain() : '';
    $__keyInfo = dch_load_or_migrate_api_key(BASE_DIR, LEGACY_KEY_FILE, $__firstBrowserVisit, $__requestDomain);
    $CURRENT_API_KEY = $__keyInfo['key'];
    $GLOBALS['__DCH_CURRENT_API_KEY'] = $CURRENT_API_KEY;
    $GLOBALS['__DCH_PRIVATE_DIR'] = $__keyInfo['private_dir'];
    $GLOBALS['__DCH_PRIVATE_STORE_MODE'] = $GLOBALS['__DCH_PRIVATE_STORE_MODE'] ?? 'external';

    // Display a freshly generated key to this first browser request only.
    // On later visits, never reveal an existing key (file, environment, or legacy migration).
    if ($__firstBrowserVisit) {
        if (!empty($__keyInfo['created'])) {
            dch_render_key_setup_page(200, 'DeepSeekChat: ключ создан',
                'Первый переход на handler.php завершил настройку. Скопируйте ключ сейчас и сохраните его в конфигурации DeepSeekChat.',
                $CURRENT_API_KEY);
            exit;
        }
        dch_render_key_setup_page(409, 'DeepSeekChat уже настроен',
            'API-ключ уже существует. Он намеренно не показывается повторно и не заменяется. Если ключ утерян, потребуется отдельная контролируемая процедура его замены.');
        exit;
    }

    dch_migrate_private_artifact(BASE_DIR . '/_handler.log', $__keyInfo['private_dir'], 'handler.log');
    dch_migrate_private_artifact(BASE_DIR . '/_handler_debug.log', $__keyInfo['private_dir'], 'handler_debug.log');
    dch_migrate_private_directory(BASE_DIR . '/_backups', $__keyInfo['private_dir'] . DIRECTORY_SEPARATOR . 'backups');
    dch_migrate_private_directory(BASE_DIR . '/_tmp', $__keyInfo['private_dir'] . DIRECTORY_SEPARATOR . 'tmp');
    dch_ensure_apache_deny_rules(BASE_DIR, ['config', '_sandbox']);
} catch (Throwable $e) {
    error_log('[DCH_HANDLER_KEY_STORE][' . ($GLOBALS['__request_id'] ?? '-') . '] ' . $e->getMessage());
    if (!headers_sent()) {
        http_response_code(503);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        header('X-Content-Type-Options: nosniff');
    }
    echo json_encode([
        'ok' => false,
        'error_code' => 'handler_key_store_unavailable',
        'request_id' => $GLOBALS['__request_id'] ?? null,
        'message' => 'Не удалось подготовить защищённое хранилище ключа. Проверьте PHP error log по request_id; для внутреннего режима требуется подтверждённая блокировка прямого HTTP-доступа.',
    ], JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

// ==============================================================
// СЛУЖЕБНЫЕ ФУНКЦИИ
// ==============================================================
header('Content-Type: application/json; charset=utf-8');

function privateDataPath(string $name): string {
    if (!preg_match('/^[a-zA-Z0-9_.-]{1,80}$/D', $name)) {
        throw new RuntimeException('Недопустимое имя внутреннего файла.');
    }
    $dir = (string) ($GLOBALS['__DCH_PRIVATE_DIR'] ?? '');
    if ($dir === '' || !is_dir($dir) || is_link($dir)) {
        throw new RuntimeException('Закрытое хранилище обработчика недоступно.');
    }
    return rtrim($dir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . $name;
}

function writeLog(string $line): void {
    $secret = (string) ($GLOBALS['__DCH_CURRENT_API_KEY'] ?? '');
    if ($secret !== '') { $line = str_replace($secret, '[REDACTED]', $line); }
    $ts = date('Y-m-d H:i:s');
    $ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
    try {
        $path = privateDataPath('handler.log');
        @file_put_contents($path, "[$ts][$ip] $line\n", FILE_APPEND | LOCK_EX);
        @chmod($path, 0600);
    } catch (Throwable $ignored) {
        error_log('[DCH_HANDLER_LOG] ' . $line);
    }
}

// Сохраняем нефатальные предупреждения самого handler в JSON-ответе, а не в теле
// HTTP-ответа: иначе клиент может получить смесь HTML/PHP-warning и JSON.
$GLOBALS['__handler_warnings'] = [];
set_error_handler(function (int $severity, string $message, string $file, int $line): bool {
    if (!(error_reporting() & $severity)) {
        return false; // уважаем оператор @ и текущую маску error_reporting
    }
    $labels = [
        E_WARNING => 'Warning', E_NOTICE => 'Notice', E_USER_WARNING => 'User warning',
        E_USER_NOTICE => 'User notice', E_DEPRECATED => 'Deprecated',
        E_USER_DEPRECATED => 'User deprecated', E_RECOVERABLE_ERROR => 'Recoverable error',
        E_STRICT => 'Strict',
    ];
    $warnings = &$GLOBALS['__handler_warnings'];
    if (count($warnings) < 50) {
        $privateDir = (string) ($GLOBALS['__DCH_PRIVATE_DIR'] ?? '');
        $message = str_replace(BASE_DIR, '<site-root>', $message);
        if ($privateDir !== '') { $message = str_replace($privateDir, '<private-store>', $message); }
        $warnings[] = [
            'severity' => $labels[$severity] ?? ('PHP-' . $severity),
            'message' => $message,
            'file' => (strpos($file, BASE_DIR) === 0) ? '.' . substr($file, strlen(BASE_DIR)) : basename($file),
            'line' => $line,
        ];
    }
    return true;
});

/**
 * Отправляет JSON-ответ. Безопасен к сбоям json_encode:
 *  - используется JSON_PARTIAL_OUTPUT_ON_ERROR (заменяет «плохие» значения)
 *  - если и это не помогло, отправляется минимальный fallback-JSON,
 *    чтобы клиент ВСЕГДА получил ответ.
 */
function respond(bool $ok, string $message, array $extra = [], ?int $httpStatus = null): void {
    if (!headers_sent()) {
        http_response_code($httpStatus ?? ($ok ? 200 : 400));
        header('Content-Type: application/json; charset=utf-8');
        header('X-Content-Type-Options: nosniff');
        header('Cache-Control: no-store');
    }

    $payload = array_merge([
        'ok' => $ok,
        'outcome' => $ok ? 'success' : 'error',
        'request_id' => $GLOBALS['__request_id'] ?? null,
        'message' => $message,
    ], $extra);
    $handlerWarnings = $GLOBALS['__handler_warnings'] ?? [];
    if (is_array($handlerWarnings) && $handlerWarnings) {
        $payload['handler_warnings'] = $handlerWarnings;
        $warningNotices = array_map(
            static fn(array $warning): string => ($warning['severity'] ?? 'PHP') . ': ' . ($warning['message'] ?? 'предупреждение'),
            $handlerWarnings
        );
        if (isset($payload['notices']) && is_array($payload['notices'])) {
            $payload['notices'] = array_merge($payload['notices'], $warningNotices);
        } else {
            $payload['notices'] = $warningNotices;
        }
    }
    // Never echo the configured bearer key, even if a PHP task accidentally prints it.
    $secretToRedact = (string) ($GLOBALS['__DCH_CURRENT_API_KEY'] ?? '');
    if ($secretToRedact !== '') {
        $redactValue = static function ($value) use (&$redactValue, $secretToRedact) {
            if (is_string($value)) { return str_replace($secretToRedact, '[REDACTED]', $value); }
            if (is_array($value)) {
                foreach ($value as $key => $item) { $value[$key] = $redactValue($item); }
            }
            return $value;
        };
        $payload = $redactValue($payload);
    }
    $flags   = JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES
             | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR;

    $json = @json_encode($payload, $flags);
    if ($json === false) {
        // Самый последний резерв — плоский JSON, который не сможет упасть.
        $json = @json_encode(
            ['ok' => $ok, 'message' => $message, 'encode_error' => json_last_error_msg()],
            JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE
        );
        if ($json === false) {
            $json = '{"ok":false,"message":"json_encode failed: ' . addslashes(json_last_error_msg()) . '"}';
        }
    }
    // Ответ должен оставаться чистым JSON даже если сторонний код что-то вывел.
    while (ob_get_level() > 0) { @ob_clean(); break; }
    $GLOBALS['__response_sent'] = true;
    echo $json;

    writeLog(($ok ? 'OK: ' : 'FAIL: ') . '[request=' . ($GLOBALS['__request_id'] ?? '-') . '] ' . $message);
    exit;
}

function humanSize(int $bytes): string {
    if ($bytes < 1024) return $bytes . ' Б';
    if ($bytes < 1048576) return round($bytes / 1024, 2) . ' КБ';
    return round($bytes / 1048576, 2) . ' МБ';
}

/** Преобразует значение PHP ini вроде 8M/512K в байты; 0 означает без лимита. */
function iniSizeToBytes($value): int {
    $value = trim((string) $value);
    if ($value === '' || $value === '-1') return 0;
    if (!preg_match('/^([0-9]+(?:\.[0-9]+)?)\s*([KMG])?$/i', $value, $m)) return 0;
    $number = (float) $m[1];
    $unit = strtoupper($m[2] ?? '');
    switch ($unit) {
        case 'K': $factor = 1024; break;
        case 'M': $factor = 1024 * 1024; break;
        case 'G': $factor = 1024 * 1024 * 1024; break;
        default: $factor = 1; break;
    }
    return (int) min(PHP_INT_MAX, $number * $factor);
}

/**
 * Запускает PHP-файл в изолированном дочернем процессе.
 *
 * Возвращает массив:
 *   executed, timed_out, exit_code,
 *   stdout, stderr,
 *   stdout_truncated, stderr_truncated,
 *   stdout_total_bytes, stderr_total_bytes,
 *   success
 *
 * ВАЖНО:
 *  - захват потоков ведётся БАЙТАМИ (substr/strlen, НЕ mb_*) — stdout/stderr
 *    могут содержать невалидный UTF-8, и mb_substr на них ведёт себя
 *    непредсказуемо (вплоть до возврата пустой строки);
 *  - буфер в памяти ограничен CAPTURE_HARD_CAP; сверх этого данные
 *    считаются, но не накапливаются — это защита от OOM при большом выводе.
 */
function removePrivateTempTree(string $path): void {
    if (is_link($path) || is_file($path)) { @unlink($path); return; }
    if (!is_dir($path)) { return; }
    foreach (scandir($path) ?: [] as $entry) {
        if ($entry === '.' || $entry === '..') { continue; }
        removePrivateTempTree($path . DIRECTORY_SEPARATOR . $entry);
    }
    @rmdir($path);
}

function runIsolated(string $fullPath, int $timeoutSeconds, array $args = [], int $maxStdoutBytes = RUN_MAX_OUTPUT): array {
    $descriptorSpec = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
    // Do not inherit the hosting account's real HOME (which may contain SSH/config files).
    // The child gets a fresh private temp HOME; the environment is an explicit allow-list,
    // and DCH_HANDLER_API_KEY / X-Api-Key are never copied into it.
    $jobHome = rtrim(sys_get_temp_dir(), DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR
        . 'dch-handler-home-' . bin2hex(random_bytes(12));
    if (!@mkdir($jobHome, 0700, false) || is_link($jobHome)) {
        return [
            'executed' => false, 'error' => 'Не удалось создать временный HOME дочернего PHP-процесса.',
            'success' => false, 'timed_out' => false, 'exit_code' => null,
            'stdout' => '', 'stderr' => '', 'stdout_truncated' => false,
            'stderr_truncated' => false, 'stdout_total_bytes' => 0, 'stderr_total_bytes' => 0,
        ];
    }
    @chmod($jobHome, 0700);

    // PHP file APIs inside the executor are confined to the site and the per-job
    // temporary directory. Add extra paths only through an explicit server-side
    // environment setting (for example a dedicated DB socket directory).
    $openBaseDirs = [realpath(BASE_DIR) ?: BASE_DIR, realpath($jobHome) ?: $jobHome];
    $extraOpenBase = trim((string) getenv('DCH_PHP_OPEN_BASEDIR_EXTRA'));
    if ($extraOpenBase !== '') {
        foreach (explode(PATH_SEPARATOR, $extraOpenBase) as $extraPath) {
            $extraPath = trim($extraPath);
            if ($extraPath === '') { continue; }
            $realExtra = realpath($extraPath);
            if ($realExtra === false || !is_dir($realExtra)) {
                removePrivateTempTree($jobHome);
                return [
                    'executed' => false, 'error' => 'DCH_PHP_OPEN_BASEDIR_EXTRA содержит недоступный каталог.',
                    'success' => false, 'timed_out' => false, 'exit_code' => null,
                    'stdout' => '', 'stderr' => '', 'stdout_truncated' => false,
                    'stderr_truncated' => false, 'stdout_total_bytes' => 0, 'stderr_total_bytes' => 0,
                ];
            }
            $privateDir = (string) ($GLOBALS['__DCH_PRIVATE_DIR'] ?? '');
            if ($privateDir !== '' && (dch_path_is_within($realExtra, $privateDir) || dch_path_is_within($privateDir, $realExtra))) {
                removePrivateTempTree($jobHome);
                return [
                    'executed' => false, 'error' => 'DCH_PHP_OPEN_BASEDIR_EXTRA не может включать закрытое хранилище обработчика.',
                    'success' => false, 'timed_out' => false, 'exit_code' => null,
                    'stdout' => '', 'stderr' => '', 'stdout_truncated' => false,
                    'stderr_truncated' => false, 'stdout_total_bytes' => 0, 'stderr_total_bytes' => 0,
                ];
            }
            $openBaseDirs[] = $realExtra;
        }
    }
    $openBasedir = implode(PATH_SEPARATOR, array_unique($openBaseDirs));
    $cmd = escapeshellcmd(PHP_CLI_BINARY)
         . ' -d display_errors=stderr -d display_startup_errors=0 -d html_errors=0'
         . ' -d error_reporting=E_ALL -d log_errors=0 -d variables_order=EGPCS'
         . ' -d ' . escapeshellarg('open_basedir=' . $openBasedir)
         . ' -d ' . escapeshellarg('sys_temp_dir=' . $jobHome)
         . ' ' . escapeshellarg($fullPath);
    foreach ($args as $a) {
        $cmd .= ' ' . escapeshellarg($a);
    }

    $env = [
        // Stable path contract for every PHP CLI task. BASEDIR/SANDBOX_ROOT
        // remain as backwards-compatible aliases for existing scripts.
        'DCH_SITE_ROOT' => realpath(SITE_ROOT_DIR) ?: SITE_ROOT_DIR,
        'DCH_HANDLER_DIR' => realpath(__DIR__) ?: __DIR__,
        'DCH_HANDLER_VERSION' => DCH_HANDLER_VERSION,
        'DCH_HANDLER_REQUEST_ID' => (string) ($GLOBALS['__request_id'] ?? ''),
        'BASEDIR'      => realpath(SITE_ROOT_DIR) ?: SITE_ROOT_DIR,
        'SANDBOX_ROOT' => realpath(SITE_ROOT_DIR) ?: SITE_ROOT_DIR,
        'PATH'         => getenv('PATH') ?: '/usr/bin:/bin:/usr/local/bin',
        'HOME'         => $jobHome,
        'TMPDIR'       => $jobHome,
        'TMP'          => $jobHome,
        'TEMP'         => $jobHome,
    ];
    $process = @proc_open($cmd, $descriptorSpec, $pipes, dirname($fullPath), $env);
    if (!is_resource($process)) {
        removePrivateTempTree($jobHome);
        return [
            'executed'           => false,
            'error'              => 'Не удалось запустить дочерний процесс (proc_open отключён на хостинге или PHP CLI недоступен).',
            'success'            => false,
            'timed_out'          => false,
            'exit_code'          => null,
            'stdout'             => '',
            'stderr'             => '',
            'stdout_truncated'   => false,
            'stderr_truncated'   => false,
            'stdout_total_bytes' => 0,
            'stderr_total_bytes' => 0,
        ];
    }
    fclose($pipes[0]);
    stream_set_blocking($pipes[1], false);
    stream_set_blocking($pipes[2], false);

    $stdout          = '';
    $stderr          = '';
    $stdoutTruncated = false;
    $stderrTruncated = false;
    $stdoutTotal     = 0;
    $stderrTotal     = 0;
    $start           = microtime(true);
    $timedOut        = false;
    $observedExitCode = null;

    // Захватываем немного больше разрешённого stdout, но не больше CAPTURE_HARD_CAP.
    // stderr ограничен независимо: большие диагностические потоки не должны
    // занимать ещё 16 MiB памяти.
    $stdoutCaptureCap = min(CAPTURE_HARD_CAP, max(0, $maxStdoutBytes) + 1024 * 1024);
    $stderrCaptureCap = RUN_STDERR_LIMIT + 1;
    $drain = function ($pipe, string &$buffer, bool &$truncFlag, int &$total, int $bufferLimit) {
        $chunk = stream_get_contents($pipe);
        if ($chunk === false || $chunk === '') {
            return;
        }
        $total += strlen($chunk);
        $bufLen = strlen($buffer);
        if ($bufLen < $bufferLimit) {
            $room = $bufferLimit - $bufLen;
            if (strlen($chunk) <= $room) {
                $buffer .= $chunk;
            } else {
                $buffer .= substr($chunk, 0, $room);
                $truncFlag = true;
            }
        } else {
            $truncFlag = true;
        }
    };

    while (true) {
        $status = proc_get_status($process);
        $drain($pipes[1], $stdout, $stdoutTruncated, $stdoutTotal, $stdoutCaptureCap);
        $drain($pipes[2], $stderr, $stderrTruncated, $stderrTotal, $stderrCaptureCap);
        if (!$status['running']) {
            // В PHP 8.3+ proc_close() иногда возвращает -1, если exit code уже
            // был считан через proc_get_status(). Запоминаем фактический код здесь.
            if (isset($status['exitcode']) && is_int($status['exitcode']) && $status['exitcode'] >= 0) {
                $observedExitCode = $status['exitcode'];
            }
            break;
        }
        if ((microtime(true) - $start) > $timeoutSeconds) {
            $timedOut = true;
            proc_terminate($process, 9);
            break;
        }
        usleep(50000);
    }
    // Дочитываем остатки
    $drain($pipes[1], $stdout, $stdoutTruncated, $stdoutTotal, $stdoutCaptureCap);
    $drain($pipes[2], $stderr, $stderrTruncated, $stderrTotal, $stderrCaptureCap);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $closeExitCode = proc_close($process);
    $exitCode = ($closeExitCode >= 0) ? $closeExitCode : ($observedExitCode ?? $closeExitCode);

    // Финальное урезание — байтами.
    if (strlen($stdout) > $maxStdoutBytes) {
        $stdout = substr($stdout, 0, $maxStdoutBytes);
        $stdoutTruncated = true;
    }
    if (strlen($stderr) > RUN_STDERR_LIMIT) {
        $stderr = substr($stderr, 0, RUN_STDERR_LIMIT);
        $stderrTruncated = true;
    }

    removePrivateTempTree($jobHome);
    return [
        'executed'           => true,
        'timed_out'          => $timedOut,
        'exit_code'          => $exitCode,
        'stdout'             => $stdout,
        'stderr'             => $stderr,
        'stdout_truncated'   => $stdoutTruncated,
        'stderr_truncated'   => $stderrTruncated,
        'stdout_total_bytes' => $stdoutTotal,
        'stderr_total_bytes' => $stderrTotal,
        'success'            => (!$timedOut && $exitCode === 0),
    ];
}

/**
 * Резолвит путь: проверяет безопасность, защищает запрещённые директории,
 * создаёт промежуточные папки. В песочнице разрешены ЛЮБЫЕ расширения.
 */
function resolveSafePath(string $relativePath): string {
    // Keep the legacy PHP gateway aligned with Site Files API secret rules.
    // _sandbox remains available only through the separately gated legacy run path.
    if (dch_fs_is_protected_path($relativePath, true)) {
        throw new RuntimeException('Запись в конкретный секретный или служебный файл запрещена.');
    }
    return dch_resolve_safe_path(BASE_DIR, $relativePath, PROTECTED_DIRS);
}

/** Create a backup in the private handler store outside the public web root. */
function createBackup(string $fullPath): ?string {
    if (!is_file($fullPath) || is_link($fullPath)) return null;
    $base = realpath(BASE_DIR);
    $realSource = realpath($fullPath);
    if ($base === false || $realSource === false || !dch_path_is_within($realSource, $base)) return null;
    $relativeFromBase = ltrim(substr($realSource, strlen($base)), DIRECTORY_SEPARATOR);
    if ($relativeFromBase === '' || strpos($relativeFromBase, '..') !== false) return null;

    $privateDir = (string) ($GLOBALS['__DCH_PRIVATE_DIR'] ?? '');
    if ($privateDir === '' || is_link($privateDir) || !is_dir($privateDir)) return null;
    $backupRoot = $privateDir . DIRECTORY_SEPARATOR . 'backups';
    if (is_link($backupRoot) || (!is_dir($backupRoot) && !@mkdir($backupRoot, 0700, true) && !is_dir($backupRoot))) return null;
    @chmod($backupRoot, 0700);
    $realBackupRoot = realpath($backupRoot);
    if ($realBackupRoot === false || !dch_path_is_within($realBackupRoot, $privateDir)) return null;

    $relativeDir = dirname($relativeFromBase);
    $backupSubDir = $realBackupRoot;
    if ($relativeDir !== '.') {
        foreach (explode(DIRECTORY_SEPARATOR, $relativeDir) as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..') return null;
            $candidate = $backupSubDir . DIRECTORY_SEPARATOR . $segment;
            if (is_link($candidate) || (!is_dir($candidate) && !@mkdir($candidate, 0700, false) && !is_dir($candidate))) return null;
            $resolved = realpath($candidate);
            if ($resolved === false || !dch_path_is_within($resolved, $realBackupRoot)) return null;
            $backupSubDir = $resolved;
        }
    }
    $baseName = pathinfo($realSource, PATHINFO_FILENAME);
    $ext = pathinfo($realSource, PATHINFO_EXTENSION);
    $backupName = $baseName . '.' . date('Ymd_His') . '.' . bin2hex(random_bytes(4))
        . ($ext !== '' ? '.' . $ext : '') . '.bak';
    $backupPath = $backupSubDir . DIRECTORY_SEPARATOR . $backupName;
    if (!@copy($realSource, $backupPath) || !@chmod($backupPath, 0600)) {
        @unlink($backupPath);
        return null;
    }
    $sourceHash = @hash_file('sha256', $backupPath);
    if (!is_string($sourceHash)) {
        @unlink($backupPath);
        return null;
    }
    $manifest = [
        'backup_id' => null,
        'original_path' => str_replace(DIRECTORY_SEPARATOR, '/', $relativeFromBase),
        'size_bytes' => (int) @filesize($backupPath),
        'sha256' => $sourceHash,
        'source_mtime' => (int) @filemtime($realSource),
        'created_at' => time(),
        'handler_request_id' => (string) ($GLOBALS['__request_id'] ?? ''),
    ];
    $relativeBackup = ($relativeDir === '.' ? '' : str_replace(DIRECTORY_SEPARATOR, '/', $relativeDir) . '/');
    $backupId = 'private-backups/' . $relativeBackup . $backupName;
    $manifest['backup_id'] = $backupId;
    $manifestPath = $backupPath . '.json';
    $manifestJson = json_encode($manifest, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    if (@file_put_contents($manifestPath, $manifestJson, LOCK_EX) !== strlen($manifestJson)) {
        @unlink($backupPath);
        @unlink($manifestPath);
        return null;
    }
    @chmod($manifestPath, 0600);
    return $backupId;
}


/**
 * Создаёт временную копию существующего файла в той же директории.
 * Она нужна для надёжного отката даже если пользовательский бэкап не удался.
 */
function createRollbackSnapshot(string $fullPath): string {
    if (!is_file($fullPath) || is_link($fullPath)) {
        throw new RuntimeException('Нельзя создать безопасную копию целевого файла для отката.');
    }
    $snapshot = @tempnam(dirname($fullPath), '.watcher-rollback-');
    if ($snapshot === false) {
        throw new RuntimeException('Не удалось создать временную копию для отката. Файл не изменён.');
    }
    if (!@copy($fullPath, $snapshot)) {
        @unlink($snapshot);
        throw new RuntimeException('Не удалось сохранить предыдущую версию для отката. Файл не изменён.');
    }
    $mode = @fileperms($fullPath);
    if ($mode !== false) {
        @chmod($snapshot, $mode & 0777);
    }
    return $snapshot;
}

/**
 * Перемещает файл на целевое место. В обычном Linux-hosting rename заменяет
 * файл атомарно. Есть резервный путь для систем, где rename не перезаписывает цель.
 */
function replaceFileAtomically(string $sourcePath, string $targetPath): void {
    if (@rename($sourcePath, $targetPath)) {
        return;
    }

    if (!file_exists($targetPath) && !is_link($targetPath)) {
        throw new RuntimeException('Не удалось переместить подготовленный файл на целевое место.');
    }

    $displacedPath = dirname($targetPath) . '/.watcher-displaced-' . bin2hex(random_bytes(8));
    if (!@rename($targetPath, $displacedPath)) {
        throw new RuntimeException('Не удалось безопасно заменить целевой файл; исходник оставлен без изменений.');
    }

    if (@rename($sourcePath, $targetPath)) {
        @unlink($displacedPath);
        return;
    }

    if (!@rename($displacedPath, $targetPath)) {
        throw new RuntimeException(
            'Не удалось завершить замену и автоматическое восстановление. Временная копия: ' . basename($displacedPath)
        );
    }
    throw new RuntimeException('Не удалось заменить файл; предыдущая версия возвращена на место.');
}

/** Возвращает true, если предыдущая версия восстановлена или новый файл удалён. */
function rollbackInstalledFile(string $fullPath, bool $existed, ?string $rollbackPath): bool {
    if (!$existed) {
        if (!file_exists($fullPath) && !is_link($fullPath)) {
            return true;
        }
        return @unlink($fullPath) || (!file_exists($fullPath) && !is_link($fullPath));
    }

    if ($rollbackPath === null || !is_file($rollbackPath)) {
        return false;
    }
    try {
        replaceFileAtomically($rollbackPath, $fullPath);
        return true;
    } catch (Throwable $e) {
        return false;
    }
}


/**
 * Получает межпроцессную блокировку конкретного целевого пути.
 * Файлы блокировки хранятся во временной директории ОС, а не в публичном web-root.
 * Блокировка удерживается до конца установки, выполнения и возможного отката.
 * Сам lock-файл намеренно не удаляется: unlink при конкурирующем flock может создать
 * разные inode и нарушить взаимное исключение.
 */
function acquireTargetPathLock(string $fullPath, int $timeoutSeconds = TARGET_PATH_LOCK_TIMEOUT): array {
    $realParent = realpath(dirname($fullPath));
    if ($realParent === false) {
        throw new RuntimeException('Не удалось канонизировать каталог для блокировки целевого файла.');
    }

    // Строим идентификатор из канонического родителя и basename, одинаковый
    // как до создания нового файла, так и после его появления.
    $identity = rtrim($realParent, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . basename($fullPath);
    if (DIRECTORY_SEPARATOR === '\\') {
        $identity = strtolower($identity);
    }

    $lockDir = rtrim(sys_get_temp_dir(), DIRECTORY_SEPARATOR)
        . DIRECTORY_SEPARATOR . 'watcher-handler-locks-' . substr(hash('sha256', realpath(BASE_DIR) ?: BASE_DIR), 0, 16);
    if (!is_dir($lockDir) && !@mkdir($lockDir, 0700, true) && !is_dir($lockDir)) {
        throw new RuntimeException('Не удалось создать системную директорию блокировок обработчика.');
    }
    @chmod($lockDir, 0700);

    $lockPath = $lockDir . DIRECTORY_SEPARATOR . hash('sha256', $identity) . '.lock';
    $handle = @fopen($lockPath, 'c');
    if (!is_resource($handle)) {
        throw new RuntimeException('Не удалось открыть файл блокировки целевого пути.');
    }

    $startedAt = microtime(true);
    while (!@flock($handle, LOCK_EX | LOCK_NB)) {
        if ((microtime(true) - $startedAt) >= max(1, $timeoutSeconds)) {
            @fclose($handle);
            throw new RuntimeException(
                'Таймаут ожидания блокировки файла после ' . max(1, $timeoutSeconds)
                . ' с. Другой запрос всё ещё устанавливает или выполняет этот же FILE_PATH. Повторите запрос позже.'
            );
        }
        usleep(100000);
    }

    return [
        'handle' => $handle,
        'wait_seconds' => max(0.0, microtime(true) - $startedAt),
        'identity' => $identity,
    ];
}

function releaseTargetPathLock(&$handle): void {
    if (is_resource($handle)) {
        @flock($handle, LOCK_UN);
        @fclose($handle);
    }
    $handle = null;
}

// ==============================================================
// ОСНОВНОЙ ПРОЦЕСС
// ==============================================================
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    respond(false, 'Разрешён только POST-запрос.', [], 405);
}

// TLS обязателен. Для reverse proxy заголовок учитывается только при явном
// серверном разрешении DCH_TRUST_PROXY_HTTPS=1 (не доверяем ему по умолчанию).
$isHttps = (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off')
    || (($_SERVER['SERVER_PORT'] ?? null) === '443');
if (!$isHttps && getenv('DCH_TRUST_PROXY_HTTPS') === '1') {
    $forwardedProto = strtolower(trim(explode(',', (string) ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? ''))[0]));
    $isHttps = ($forwardedProto === 'https');
}
if (!$isHttps) {
    respond(false, 'Для обработчика требуется HTTPS.', [], 426);
}

if (!empty(ALLOWED_IPS) && !in_array($_SERVER['REMOTE_ADDR'] ?? '', ALLOWED_IPS, true)) {
    respond(false, 'Доступ с вашего IP-адреса запрещён.', [], 403);
}

// Bind the bearer key to its embedded host; a key cannot be replayed via an unrelated Host header.
$hostHeader = strtolower(trim((string) ($_SERVER['HTTP_HOST'] ?? $_SERVER['SERVER_NAME'] ?? '')));
$hostParts = @parse_url('https://' . $hostHeader);
$requestHost = strtolower(rtrim((string) ($hostParts['host'] ?? ''), '.'));
if ($requestHost === '' || !hash_equals((string) $__keyInfo['domain'], $requestHost)) {
    respond(false, 'Домен запроса не совпадает с доменом ключа обработчика.', [], 421);
}

$contentType = strtolower(trim(explode(';', (string) ($_SERVER['CONTENT_TYPE'] ?? ''))[0]));
if ($contentType !== 'application/x-www-form-urlencoded') {
    respond(false, 'Разрешён только application/x-www-form-urlencoded.', [], 415);
}

$headers = function_exists('getallheaders') ? (getallheaders() ?: []) : [];
$apiKey = '';
foreach ($headers as $headerName => $headerValue) {
    if (strtolower((string) $headerName) === 'x-api-key') {
        $apiKey = is_string($headerValue) ? $headerValue : '';
        break;
    }
}
if ($apiKey === '') {
    $apiKey = (string) ($_SERVER['HTTP_X_API_KEY'] ?? '');
}
if ($apiKey === '' || !hash_equals($CURRENT_API_KEY, $apiKey)) {
    respond(false, 'Доступ запрещён: неверный или отсутствующий API-ключ.', [], 403);
}


// ==============================================================
// SITE FILES API v1 — обычные файловые операции без выполнения PHP
// ==============================================================
// This route is intentionally placed AFTER HTTPS/domain/API-key checks and BEFORE
// the legacy FILE_PATH/FILE_CONTENT parser. Worker code is never evaluated here.
if (($_POST['dch_action'] ?? '') === 'site_files_v1') {
    $rawPayload = $_POST['payload'] ?? '';
    if (!is_string($rawPayload) || $rawPayload === '' || strlen($rawPayload) > SITE_FILES_MAX_PAYLOAD) {
        respond(false, 'Некорректный запрос Site Files API.', [
            'site_files_api' => 1, 'site_files_api_version' => DCH_API_VERSION, 'error_code' => 'invalid_fs_payload'
        ], 400);
    }
    $fsPayload = null;
    try {
        $fsPayload = json_decode($rawPayload, true, 32, JSON_THROW_ON_ERROR);
        if (!is_array($fsPayload)) {
            throw new RuntimeException('Payload должен быть JSON-объектом.');
        }
        $fsResult = dch_site_files_dispatch(BASE_DIR, $fsPayload, static function (string $fullPath): ?string {
            return createBackup($fullPath);
        }, (string) ($GLOBALS['__DCH_PRIVATE_DIR'] ?? ''));
        respond(true, 'Файловая операция выполнена.', [
            'site_files_api' => 1,
            'site_files_api_version' => DCH_API_VERSION,
            'handler_version' => DCH_HANDLER_VERSION,
            'fs' => $fsResult,
        ]);
    } catch (Throwable $e) {
        $requestedOperation = is_array($fsPayload) && is_string($fsPayload['op'] ?? null)
            ? $fsPayload['op'] : '';
        if (str_starts_with($requestedOperation, 'db_') && function_exists('dch_db_exception_facts')) {
            $facts = dch_db_exception_facts($e);
            $diagnostic = ($e instanceof DchDatabaseOperationException)
                ? $e->getDiagnostic()
                : array_merge([
                    'operation' => $requestedOperation,
                    'stage' => 'connection_or_validation',
                    'table' => null,
                    'table_index' => null,
                    'statement_index' => null,
                ], $facts);
            $safeMessage = ($e instanceof DchDatabaseOperationException)
                ? $e->getMessage()
                : ($requestedOperation . ': ' . $facts['reason']);
            if (!($e instanceof DchDatabaseOperationException) && is_string($facts['sqlstate'] ?? null)) {
                $safeMessage .= ' (SQLSTATE ' . $facts['sqlstate'];
                if (is_int($facts['driver_code'] ?? null)) { $safeMessage .= ', MySQL ' . $facts['driver_code']; }
                $safeMessage .= ')';
            }
            writeLog('DATABASE API rejected request [' . ($GLOBALS['__request_id'] ?? '-') . ']: '
                . json_encode($diagnostic, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
            respond(false, $safeMessage, [
                'site_files_api' => 1,
                'site_files_api_version' => DCH_API_VERSION,
                'handler_version' => DCH_HANDLER_VERSION,
                'error_code' => 'database_operation_failed',
                'diagnostic' => $diagnostic,
            ], 400);
        }
        if ($e instanceof DchFileNotFoundException) {
            respond(false, $e->getMessage(), [
                'site_files_api' => 1,
                'site_files_api_version' => DCH_API_VERSION,
                'handler_version' => DCH_HANDLER_VERSION,
                'error_code' => 'file_not_found',
                'operation' => $requestedOperation,
                'path' => $e->path,
            ], 404);
        }
        writeLog('SITE FILES API rejected request [' . ($GLOBALS['__request_id'] ?? '-') . ']: '
            . preg_replace('/[\\x00-\\x1F\\x7F]+/', ' ', $e->getMessage()));
        respond(false, 'Файловая операция отклонена. Проверьте путь, права доступа и защиту секретных файлов.', [
            'site_files_api' => 1,
            'site_files_api_version' => DCH_API_VERSION,
            'handler_version' => DCH_HANDLER_VERSION,
            'error_code' => 'site_files_operation_rejected',
        ], 400);
    }
}

// ---- Capability discovery: tells the client what this host actually supports ----
if (($_POST['dch_action'] ?? '') === 'handler_capabilities_v2') {
    $siteRoot = realpath(SITE_ROOT_DIR) ?: SITE_ROOT_DIR;
    $privateDir = (string) ($GLOBALS['__DCH_PRIVATE_DIR'] ?? '');
    $disabled = array_filter(array_map('trim', explode(',', (string) ini_get('disable_functions'))));
    $drivers = [];
    if (class_exists(PDO::class)) {
        try { $drivers = PDO::getAvailableDrivers(); } catch (Throwable $ignored) {}
    }
    $free = @disk_free_space($siteRoot);
    $zip = class_exists(ZipArchive::class);
    $databaseIdempotency = false;
    if ($privateDir !== '' && dch_db_config_available($siteRoot)) {
        try { $databaseIdempotency = dch_db_operation_ledger_available(dch_db_pdo($siteRoot, $privateDir)); }
        catch (Throwable $ignored) { $databaseIdempotency = false; }
    }
    $cli = PHP_CLI_BINARY;
    $caps = [
        'handler' => ['name' => 'DCH Site Handler', 'version' => DCH_HANDLER_VERSION,
                      'api_versions' => [1, 2], 'request_id' => $GLOBALS['__request_id'] ?? null],
        'site' => ['root_available' => is_dir($siteRoot), 'root_writable' => is_writable($siteRoot),
                  'free_bytes' => ($free === false ? null : (int) $free)],
        'php' => ['version' => PHP_VERSION, 'sapi' => PHP_SAPI,
                  'extensions' => ['pdo' => extension_loaded('pdo'), 'pdo_drivers' => $drivers,
                    'mysqli' => extension_loaded('mysqli'), 'zip' => $zip,
                    'curl' => extension_loaded('curl'), 'mbstring' => extension_loaded('mbstring'),
                    'fileinfo' => extension_loaded('fileinfo'), 'gd' => extension_loaded('gd'),
                    'imagick' => extension_loaded('imagick')],
                  'limits' => ['post_max_size' => iniSizeToBytes(ini_get('post_max_size')),
                    'upload_max_filesize' => iniSizeToBytes(ini_get('upload_max_filesize')),
                    'memory_limit' => iniSizeToBytes(ini_get('memory_limit')),
                    'max_execution_time' => (int) ini_get('max_execution_time'),
                    'open_basedir_configured' => (string) ini_get('open_basedir') !== ''],
                  'disabled_functions' => array_values($disabled)],
        'execution' => ['proc_open' => function_exists('proc_open') && !in_array('proc_open', $disabled, true),
                        'exec' => function_exists('exec') && !in_array('exec', $disabled, true),
                        'php_binary' => $cli, 'run_timeout_seconds' => RUN_TIMEOUT],
        'features' => ['file_api' => true, 'pagination' => true, 'recursive_inventory' => true,
                       'chunked_upload' => true, 'sha256' => true, 'zip_create' => $zip,
                       'zip_extract' => $zip, 'database' => dch_db_config_available($siteRoot),
                       'database_initialize' => dch_db_config_available($siteRoot),
                       'database_export' => ($privateDir !== '' && dch_db_config_available($siteRoot)),
                       'database_table_backups' => ($privateDir !== '' && dch_db_config_available($siteRoot)),
                       'database_write' => ($privateDir !== '' && dch_db_config_available($siteRoot)),
                       'database_group_restore' => ($privateDir !== '' && dch_db_config_available($siteRoot)),
                       'database_idempotency' => $databaseIdempotency],
        'limits' => ['file_read_chunk_bytes' => 1024 * 1024, 'file_write_chunk_bytes' => 1024 * 1024,
                     'upload_chunk_bytes' => min(1024 * 1024, max(64 * 1024, (int) floor(max(1, iniSizeToBytes(ini_get('post_max_size'))) * 0.45))), 'list_page_max' => 1000,
                     'walk_page_max' => 500, 'walk_scan_max_entries' => 100000]
    ];
    respond(true, 'Возможности обработчика получены.', ['capabilities' => $caps, 'handler_version' => DCH_HANDLER_VERSION]);
}

// ---- Получение сниппета ----
// PHP может очистить $_POST до запуска скрипта, если тело превышает post_max_size.
// Это можно диагностировать, пока сам PHP обработчик ещё получил управление.
$requestBytes = max(0, (int) ($_SERVER['CONTENT_LENGTH'] ?? 0));
$postMaxRaw = (string) ini_get('post_max_size');
$postMaxBytes = iniSizeToBytes($postMaxRaw);
if ($requestBytes > 0 && $postMaxBytes > 0 && $requestBytes > $postMaxBytes && !isset($_POST['code']) && !isset($_POST['snippet'])) {
    respond(false,
        'Сервер не передал поля POST обработчику: тело запроса ' . humanSize($requestBytes)
        . ' превышает post_max_size=' . ($postMaxRaw !== '' ? $postMaxRaw : 'неизвестно')
        . '. Уменьшите размер кода или увеличьте post_max_size в панели хостинга.',
        [
            'error_code' => 'post_body_too_large',
            'request_bytes' => $requestBytes,
            'post_max_size' => $postMaxRaw,
            'post_max_bytes' => $postMaxBytes,
            'snippet_limit_bytes' => MAX_SNIPPET_SIZE,
        ],
        413
    );
}

$snippetValue = $_POST['code'] ?? $_POST['snippet'] ?? '';
if (!is_string($snippetValue)) {
    respond(false, 'Поле "code" должно быть текстовой строкой.', ['error_code' => 'invalid_code_field']);
}
$snippet = $snippetValue;
unset($snippetValue);
if ($snippet === '') {
    respond(false, 'Не передан код (поле "code").', ['error_code' => 'missing_code']);
}
if (strlen($snippet) > MAX_SNIPPET_SIZE) {
    respond(false, 'Размер кода превышает лимит ' . humanSize(MAX_SNIPPET_SIZE) . '.', [
        'error_code' => 'snippet_too_large',
        'actual_bytes' => strlen($snippet),
        'max_bytes' => MAX_SNIPPET_SIZE,
        'post_max_size' => $postMaxRaw,
    ], 413);
}

$runRequested = isset($_POST['run']) && in_array($_POST['run'], ['1', 'true', 'yes'], true);

// Статически разбираем только совместимую FILE_PATH/FILE_CONTENT-обёртку.
// ВАЖНО: пользовательский PHP-код на этом этапе НЕ запускается.
try {
    $parsed = dch_parse_payload_wrapper($snippet);
} catch (Throwable $e) {
    writeLog('Rejected invalid PHP wrapper [request=' . ($GLOBALS['__request_id'] ?? '-') . ']: ' . $e->getMessage());
    respond(false, 'Некорректная обёртка PHP. Допускаются только константы FILE_PATH и FILE_CONTENT в формате nowdoc.', [
        'error_code' => 'invalid_php_wrapper',
        'request_id' => $GLOBALS['__request_id'] ?? null,
    ], 400);
}

try {
    $relativePath = dch_normalize_relative_path((string) $parsed['path'], PROTECTED_DIRS);
} catch (Throwable $e) {
    writeLog('Rejected unsafe target path [request=' . ($GLOBALS['__request_id'] ?? '-') . ']: ' . $e->getMessage());
    respond(false, 'Недопустимый целевой путь.', ['error_code' => 'invalid_target_path'], 400);
}
$content      = (string) $parsed['content'];
unset($parsed);
if ($content === '') {
    respond(false, 'FILE_CONTENT пуст.', ['error_code' => 'empty_file_content']);
}

// Определяем, находится ли файл в _sandbox/
$isSandbox = (strpos($relativePath, '_sandbox/') === 0);

// ---- Подготовка и транзакционная установка файла ----
$report               = [];
$hasErrors            = false;
$fullPath             = null;
$stagingPath          = null;
$rollbackPath         = null;
$existed              = false;
$transactionActive    = false;
$rolledBack           = false;
$rollbackFailed       = false;
$executionFailed      = false;
$rollbackSucceeded    = false;
$targetLockHandle     = null;
$targetLockWaitSeconds = 0.0;
$expectedSha256        = null;
$diskVerification      = null;

try {
    $fullPath = resolveSafePath($relativePath);

    // Сериализуем операции только для одного целевого файла. Разные FILE_PATH
    // продолжают обрабатываться параллельно, а одинаковые пути защищены от гонок.
    $targetLockInfo = acquireTargetPathLock($fullPath, TARGET_PATH_LOCK_TIMEOUT);
    $targetLockHandle = $targetLockInfo['handle'];
    $targetLockWaitSeconds = (float) ($targetLockInfo['wait_seconds'] ?? 0.0);
    // Re-resolve after acquiring the per-target lock to narrow symlink/rename races.
    $lockedTarget = resolveSafePath($relativePath);
    if (!hash_equals($fullPath, $lockedTarget)) {
        throw new RuntimeException('Целевой путь изменился во время получения блокировки. Операция отменена.');
    }
    $fullPath = $lockedTarget;
    if ($targetLockWaitSeconds >= 0.1) {
        $waitMessage = 'Ожидал блокировку целевого файла ' . $relativePath . ' ' . round($targetLockWaitSeconds, 2) . ' с.';
        $report[] = $waitMessage;
        writeLog('LOCK WAIT: ' . $waitMessage);
    }

    // Не заменяем ссылки/каталоги: это защищает установку от неожиданных целей.
    if (is_link($fullPath)) {
        throw new RuntimeException('Целевой файл является символической ссылкой; запись отклонена.');
    }
    $existed = file_exists($fullPath);
    if ($existed && !is_file($fullPath)) {
        throw new RuntimeException('Целевой путь существует, но не является обычным файлом.');
    }

    $targetIsPhp = strtolower(pathinfo($fullPath, PATHINFO_EXTENSION)) === 'php';
    $contentBytes = strlen($content);
    // Контрольная сумма ожидаемого содержимого — эталон для проверки уже установленного файла.
    $expectedSha256 = hash('sha256', $content);

    // Сначала пишем рядом с целью: будущий rename остаётся в рамках той же ФС.
    $stagingPath = @tempnam(dirname($fullPath), '.watcher-stage-');
    if ($stagingPath === false) {
        throw new RuntimeException('Не удалось создать временный файл установки. Целевой файл не изменён.');
    }
    $written = @file_put_contents($stagingPath, $content, LOCK_EX);
    if ($written === false || $written !== $contentBytes) {
        throw new RuntimeException('Не удалось полностью записать временный файл установки. Целевой файл не изменён.');
    }

    // Сохраняем ожидаемые права доступа: tempnam обычно создаёт файл с режимом 0600.
    $targetMode = $existed ? (@fileperms($fullPath) & 0777) : 0644;
    if (!@chmod($stagingPath, $targetMode)) {
        throw new RuntimeException('Не удалось выставить права доступа временного файла. Установка отменена.');
    }

    // Lint выполняется ДО замены установленного файла.
    $lintResult = null;
    if ($targetIsPhp) {
        $lintOutput = [];
        $lintCode = 1;
        @exec(escapeshellarg(PHP_CLI_BINARY) . ' -l ' . escapeshellarg($stagingPath) . ' 2>&1', $lintOutput, $lintCode);
        $lintResult = ['exit_code' => $lintCode, 'output' => implode("\n", $lintOutput)];
        if ($lintCode !== 0) {
            @unlink($stagingPath);
            $stagingPath = null;
            releaseTargetPathLock($targetLockHandle);
            respond(false, 'PHP lint завершился ошибкой. Целевой файл не изменён.', [
                'error_code' => 'php_lint_failed',
                'path'    => $relativePath,
                'status'  => $existed ? 'не изменён' : 'не создан',
                'bytes'   => $contentBytes,
                'size'    => humanSize($contentBytes),
                'backup'  => null,
                'lint'    => $lintResult,
                'lock_wait_seconds' => round($targetLockWaitSeconds, 3),
                'notices' => array_merge($report, ['Новая версия не устанавливалась; предыдущий файл сохранён без изменений.']),
            ]);
        }
    }

    // Пользовательская архивная копия — дополнительная история, не механизм отката.
    $backupInfo = null;
    if ($existed) {
        $backupInfo = createBackup($fullPath);
        if ($backupInfo === null) {
            $report[] = 'Архивный бэкап в закрытом private store не создан; транзакционная копия для отката сохранена отдельно.';
        }
        $rollbackPath = createRollbackSnapshot($fullPath);
    }

    // Final path revalidation immediately before the atomic replacement.
    $finalTarget = resolveSafePath($relativePath);
    if (!hash_equals($fullPath, $finalTarget) || is_link($finalTarget)) {
        throw new RuntimeException('Целевой путь изменился перед записью. Операция отменена.');
    }
    // Включаем откат ДО попытки rename: замена может частично не удаться на отдельных ОС.
    $transactionActive = true;
    replaceFileAtomically($stagingPath, $fullPath);
    $stagingPath = null; // путь перемещён на целевое место

    // Проверяем фактическое содержимое установленного файла, а не только результат rename.
    // clearstatcache сбрасывает кэш метаданных; hash_file читает байты файла заново.
    clearstatcache(true, $fullPath);
    $actualSha256 = @hash_file('sha256', $fullPath);
    $actualBytes = @filesize($fullPath);
    $hashMatches = is_string($actualSha256)
        && is_string($expectedSha256)
        && hash_equals($expectedSha256, $actualSha256);
    $sizeMatches = is_int($actualBytes) && $actualBytes === $contentBytes;
    $diskVerification = [
        'checked' => true,
        'ok' => ($hashMatches && $sizeMatches),
        'expected_sha256' => $expectedSha256,
        'actual_sha256' => is_string($actualSha256) ? $actualSha256 : null,
        'expected_bytes' => $contentBytes,
        'actual_bytes' => is_int($actualBytes) ? $actualBytes : null,
    ];
    if (!$hashMatches || !$sizeMatches) {
        writeLog('VERIFY FAIL: on-disk content mismatch for ' . $relativePath
            . '; expected_sha256=' . (string) $expectedSha256
            . '; actual_sha256=' . (is_string($actualSha256) ? $actualSha256 : 'unavailable')
            . '; expected_bytes=' . $contentBytes
            . '; actual_bytes=' . (is_int($actualBytes) ? (string) $actualBytes : 'unavailable'));
        throw new RuntimeException('Проверка установленного файла по SHA-256/размеру не пройдена; выполняется откат.');
    }
    $report[] = 'Проверка файла на диске пройдена: SHA-256 и размер совпадают.';
    writeLog('VERIFY OK: on-disk SHA-256 matched for ' . $relativePath
        . '; sha256=' . $actualSha256 . '; bytes=' . $actualBytes);
    unset($content); // освобождаем память после успешной проверки установленного файла

    // ---- Выполнение ----
    $execResult      = null;
    $sandboxCleaned  = false;
    $stdoutTruncated = false;
    $stderrTruncated = false;
    $shouldRun       = $runRequested || $isSandbox;

    if ($shouldRun && $targetIsPhp) {
        $execResult      = runIsolated($fullPath, RUN_TIMEOUT);
        $stdoutTruncated = (bool) ($execResult['stdout_truncated'] ?? false);
        $stderrTruncated = (bool) ($execResult['stderr_truncated'] ?? false);
        $stderrText = trim((string) ($execResult['stderr'] ?? ''));
        $diagnosticsPresent = ($stderrText !== '');
        if ($diagnosticsPresent) {
            $report[] = 'PHP выдал диагностический вывод в stderr; подробности находятся в execution.stderr.';
            $safeDiagnostic = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F]+/', ' ', substr($stderrText, 0, 350));
            writeLog('PHP STDERR [' . $relativePath . ']: ' . trim((string) $safeDiagnostic));
        }

        if (($execResult['success'] ?? false) !== true) {
            $hasErrors = true;
            $executionFailed = true;
            $rollbackSucceeded = rollbackInstalledFile($fullPath, $existed, $rollbackPath);
            if ($rollbackSucceeded) {
                $transactionActive = false;
                $rolledBack = true;
                if ($existed) {
                    $rollbackPath = null; // snapshot перемещён обратно на целевое место
                    $report[] = 'Выполнение завершилось ошибкой; предыдущая версия файла восстановлена.';
                } else {
                    $report[] = 'Выполнение завершилось ошибкой; новый файл удалён.';
                }
                if ($isSandbox) {
                    $sandboxCleaned = true;
                }
            } else {
                $rollbackFailed = true;
                $snapshotHint = $rollbackPath !== null
                    ? str_replace(BASE_DIR . '/', '', $rollbackPath)
                    : 'нет доступной копии';
                $report[] = 'КРИТИЧЕСКАЯ ОШИБКА: автоматический откат не удался. Копия для восстановления: ' . $snapshotHint;
                writeLog('CRITICAL: rollback failed for ' . $relativePath . '; snapshot=' . $snapshotHint);
            }
        } else {
            if ($isSandbox) {
                // Удаляем временную версию после успешного запуска; если до этого файл существовал,
                // возвращаем его прежнее содержимое, а не удаляем его безвозвратно.
                $sandboxCleaned = rollbackInstalledFile($fullPath, $existed, $rollbackPath);
                if ($sandboxCleaned) {
                    $transactionActive = false;
                    if ($existed) {
                        $rollbackPath = null;
                        $report[] = 'Временная версия из _sandbox удалена; прежний файл восстановлен.';
                    } else {
                        $report[] = 'Временный файл из _sandbox удалён после успешного выполнения.';
                    }
                } else {
                    $hasErrors = true;
                    $rollbackFailed = true;
                    $snapshotHint = $rollbackPath !== null
                        ? str_replace(BASE_DIR . '/', '', $rollbackPath)
                        : 'нет доступной копии';
                    $report[] = 'Выполнение прошло, но не удалось очистить временный файл/восстановить прежний. Копия: ' . $snapshotHint;
                    writeLog('CRITICAL: sandbox cleanup/restore failed for ' . $relativePath . '; snapshot=' . $snapshotHint);
                }
            } else {
                $transactionActive = false;
            }
        }

        if ($stdoutTruncated) {
            $report[] = 'ВНИМАНИЕ: stdout урезан до лимита ' . humanSize(RUN_MAX_OUTPUT)
                      . ' (всего было ' . humanSize((int)($execResult['stdout_total_bytes'] ?? 0)) . ').';
            writeLog('WARN: stdout выполнения урезан до лимита ' . humanSize(RUN_MAX_OUTPUT) . ' (' . $relativePath . ').');
        }
        if ($stderrTruncated) {
            $report[] = 'ВНИМАНИЕ: stderr урезан до лимита ' . humanSize(RUN_STDERR_LIMIT)
                      . ' (всего было ' . humanSize((int)($execResult['stderr_total_bytes'] ?? 0)) . ').';
            writeLog('WARN: stderr выполнения урезан до лимита ' . humanSize(RUN_STDERR_LIMIT) . ' (' . $relativePath . ').');
        }
    } else {
        // Lint прошёл (если это PHP), запуск не запрашивался: установка завершена.
        $transactionActive = false;
    }

    // Когда откат больше не нужен, удаляем временный снимок.
    if (!$transactionActive && $rollbackPath !== null && file_exists($rollbackPath)) {
        @unlink($rollbackPath);
        $rollbackPath = null;
    }

    $status = $rolledBack
        ? ($existed ? 'предыдущая версия восстановлена' : 'новый файл удалён после ошибки выполнения')
        : ($sandboxCleaned
            ? ($existed ? 'временная версия удалена; прежняя версия восстановлена' : 'выполнен и удалён из _sandbox')
            : ($existed ? 'перезаписан' : 'создан'));

    $responseExtra = [
        'path'    => $relativePath,
        'status'  => $status,
        'bytes'   => $written,
        'size'    => humanSize($written),
        'backup'  => $backupInfo,
        'lint'    => $lintResult,
        'disk_verification' => $diskVerification,
        'lock_wait_seconds' => round($targetLockWaitSeconds, 3),
        'notices' => $report,
    ];
    if ($rolledBack) {
        $responseExtra['rollback'] = [
            'performed'       => true,
            'success'         => true,
            'previous_exists' => $existed,
            'message'         => $existed ? 'Предыдущая версия восстановлена.' : 'Новый файл удалён.',
        ];
    } elseif ($rollbackFailed) {
        $responseExtra['rollback'] = [
            'performed' => true,
            'success'   => false,
            'snapshot'  => $rollbackPath !== null ? str_replace(BASE_DIR . '/', '', $rollbackPath) : null,
        ];
    }

    if ($execResult !== null) {
        $responseExtra['execution'] = [
            'status'             => (($execResult['executed'] ?? false) !== true) ? 'not_started' : ((($execResult['timed_out'] ?? false) === true) ? 'timed_out' : ((($execResult['success'] ?? false) === true) ? (($stderrText ?? trim((string) ($execResult['stderr'] ?? ''))) !== '' ? 'completed_with_diagnostics' : 'completed') : 'failed')),
            'error'              => $execResult['error'] ?? null,
            'diagnostics_present'=> trim((string) ($execResult['stderr'] ?? '')) !== '',
            'executed'           => $execResult['executed'] ?? false,
            'success'            => $execResult['success'] ?? false,
            'exit_code'          => $execResult['exit_code'] ?? null,
            'timed_out'          => $execResult['timed_out'] ?? false,
            'stdout'             => $execResult['stdout'] ?? '',
            'stderr'             => $execResult['stderr'] ?? '',
            'stdout_truncated'   => $stdoutTruncated,
            'stderr_truncated'   => $stderrTruncated,
            'stdout_total_bytes' => $execResult['stdout_total_bytes'] ?? null,
            'stderr_total_bytes' => $execResult['stderr_total_bytes'] ?? null,
        ];
        $responseExtra['sandbox_cleaned'] = $sandboxCleaned;
    }

    if ($execResult !== null) {
        if ($executionFailed) {
            if ($rollbackSucceeded) {
                $msg = $existed
                    ? 'Выполнение завершилось ошибкой; предыдущая версия восстановлена.'
                    : 'Выполнение завершилось ошибкой; установленный файл удалён.';
            } else {
                $msg = 'Выполнение завершилось ошибкой, и автоматический откат не удался. Проверьте notices и сохранённую копию.';
            }
        } elseif ($rollbackFailed) {
            $msg = 'Скрипт завершился, но не удалось безопасно завершить установку/очистку. Проверьте notices.';
        } elseif ($stdoutTruncated || $stderrTruncated) {
            $msg = 'Файл обработан. Вывод урезан по лимиту; подробности находятся в execution и notices.';
        } elseif (!empty($diagnosticsPresent)) {
            $msg = 'Файл выполнен с диагностическими сообщениями PHP. Проверьте execution.stderr и notices.';
        } elseif ($sandboxCleaned) {
            $msg = 'Файл успешно выполнен; временная версия из _sandbox удалена.';
        } else {
            $msg = 'Файл успешно установлен и выполнен.';
        }
    } else {
        $msg = 'Файл успешно установлен.';
    }

    // Release only after installation, execution and rollback are fully resolved.
    releaseTargetPathLock($targetLockHandle);
    respond(!$hasErrors, $msg, $responseExtra);

} catch (Throwable $e) {
    if ($stagingPath !== null && (file_exists($stagingPath) || is_link($stagingPath))) {
        @unlink($stagingPath);
    }

    $catchRollback = null;
    if ($transactionActive && $fullPath !== null) {
        $restored = rollbackInstalledFile($fullPath, $existed, $rollbackPath);
        $catchRollback = [
            'performed' => true,
            'success'   => $restored,
        ];
        if ($restored) {
            $transactionActive = false;
            if ($existed) {
                $rollbackPath = null;
            }
        } else {
            $snapshotHint = $rollbackPath !== null
                ? str_replace(BASE_DIR . '/', '', $rollbackPath)
                : null;
            $catchRollback['snapshot'] = $snapshotHint;
            writeLog('CRITICAL: rollback after exception failed for ' . (string)$relativePath . '; snapshot=' . (string)$snapshotHint);
        }
    }

    if (!$transactionActive && $rollbackPath !== null && file_exists($rollbackPath)) {
        @unlink($rollbackPath);
    }

    releaseTargetPathLock($targetLockHandle);
    writeLog('REQUEST FAILED [request=' . ($GLOBALS['__request_id'] ?? '-') . '] '
        . get_class($e) . ': ' . preg_replace('/[\x00-\x1F\x7F]+/', ' ', $e->getMessage()));
    respond(false, 'Операция не выполнена. Сообщите request_id администратору.', [
        'error_code' => 'operation_failed',
        'request_id' => $GLOBALS['__request_id'] ?? null,
        'lock_wait_seconds' => round($targetLockWaitSeconds, 3),
        'rollback'        => $catchRollback,
        'disk_verification' => $diskVerification,
    ]);
}
