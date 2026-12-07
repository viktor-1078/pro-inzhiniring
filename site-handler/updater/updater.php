<?php
declare(strict_types=1);

/**
 * DCH Site Handler updater.
 *
 * This file is deliberately standalone and independent of the main handler.
 * It manages exactly three PHP files in the Cloud Agent namespace.
 */
const DCH_UPDATER_VERSION = '1.3.2';
const DCH_UPDATER_MANAGED_FILES = [
    'cloud-agent/handler_security.php',
    'cloud-agent/handler.php',
    'cloud-agent/updater.php',
];
const DCH_UPDATER_MAX_BODY = 16 * 1024 * 1024;

function dchu_json(bool $ok, string $message, array $data = [], int $status = 200): void
{
    if (!headers_sent()) {
        http_response_code($status);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
        header('X-Content-Type-Options: nosniff');
        header('Referrer-Policy: no-referrer');
    }
    echo json_encode(array_merge(['ok' => $ok, 'message' => $message], $data),
        JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function dchu_html(int $status, string $title, string $message, ?string $key = null): void
{
    if (ob_get_level() > 0) {
        @ob_clean();
    }
    http_response_code($status);
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
    header('Expires: 0');
    header('X-Robots-Tag: noindex, nofollow, noarchive');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');
    header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
    $safeTitle = htmlspecialchars($title, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    $safeMessage = htmlspecialchars($message, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    echo '<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">';
    echo '<title>' . $safeTitle . '</title><style>body{font:16px system-ui,sans-serif;max-width:760px;margin:48px auto;padding:0 20px;color:#20242a}h1{font-size:24px}textarea{box-sizing:border-box;width:100%;min-height:112px;font:13px ui-monospace,monospace;overflow-wrap:anywhere;padding:12px}p{line-height:1.55}.warn{padding:12px;background:#fff4d6;border-left:4px solid #c58b16}</style></head><body>';
    echo '<h1>' . $safeTitle . '</h1><p>' . $safeMessage . '</p>';
    if ($key !== null) {
        echo '<label for="dch-updater-key"><strong>Единый ключ хостинга Cloud Agent</strong></label>';
        echo '<textarea id="dch-updater-key" readonly spellcheck="false">' .
            htmlspecialchars($key, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</textarea>';
        echo '<p class="warn"><strong>Сохраните ключ сейчас.</strong> Он показывается только в этом первом HTTPS-ответе. Позже существующий ключ не раскрывается повторно и не заменяется.</p>';
    }
    echo '</body></html>';
}

function dchu_is_first_browser_visit(): bool
{
    return ($_SERVER['REQUEST_METHOD'] ?? '') === 'GET'
        && stripos((string) ($_SERVER['HTTP_ACCEPT'] ?? ''), 'text/html') !== false;
}

function dchu_is_https(): bool
{
    $secure = (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off')
        || (string) ($_SERVER['SERVER_PORT'] ?? '') === '443';
    if (!$secure && getenv('DCH_TRUST_PROXY_HTTPS') === '1') {
        $proto = strtolower(trim(explode(',', (string) ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? ''))[0]));
        $secure = $proto === 'https';
    }
    return $secure;
}

function dchu_domain_from_host(): string
{
    $host = trim((string) ($_SERVER['HTTP_HOST'] ?? $_SERVER['SERVER_NAME'] ?? ''));
    if ($host === '' || strlen($host) > 300 || preg_match('~[\x00-\x20/\\\\@?#]~', $host)) {
        throw new RuntimeException('Не удалось определить домен первого запуска.');
    }
    $parsed = parse_url('https://' . $host);
    $domain = strtolower(rtrim((string) ($parsed['host'] ?? ''), '.'));
    if ($domain === '' || !preg_match('/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/D', $domain)) {
        throw new RuntimeException('HTTP Host не является корректным DNS-доменом.');
    }
    return $domain;
}

function dchu_validate_key(string $key): string
{
    $parts = explode('.', trim($key));
    if (count($parts) !== 3 || !preg_match('/^[a-f0-9]{64}$/D', $parts[0])
        || !preg_match('/^[a-f0-9]{64}$/D', $parts[2])) {
        throw new RuntimeException('Ключ хостинга имеет неверный формат.');
    }
    $domain = base64_decode($parts[1], true);
    if (!is_string($domain) || $domain === '' || strlen($domain) > 253
        || strtolower($domain) !== $domain
        || !preg_match('/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/D', $domain)) {
        throw new RuntimeException('Домен внутри ключа хостинга имеет неверный формат.');
    }
    return $domain;
}

function dchu_verify_internal_private_http_block(string $baseDir, string $privateDir): void
{
    if (!dchu_is_https()) {
        throw new RuntimeException('Для проверки внутреннего хранилища требуется HTTPS.');
    }
    $domain = dchu_domain_from_host();
    $ip = gethostbyname($domain);
    if (!is_string($ip) || $ip === $domain
        || filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
        throw new RuntimeException('Не удалось определить публичный IPv4-адрес сайта для проверки закрытого хранилища.');
    }
    $base = realpath($baseDir);
    $realDir = realpath($privateDir);
    if ($base === false || $realDir === false
        || !str_starts_with(rtrim($realDir, DIRECTORY_SEPARATOR), rtrim($base, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR)
        || $realDir === $base) {
        throw new RuntimeException('Внутреннее хранилище находится вне ожидаемого каталога сайта.');
    }
    $relative = str_replace(DIRECTORY_SEPARATOR, '/', ltrim(substr($realDir, strlen($base)), DIRECTORY_SEPARATOR));
    if ($relative === '' || strpos($relative, '..') !== false) {
        throw new RuntimeException('Не удалось сформировать путь проверки внутреннего хранилища.');
    }
    $scriptName = str_replace('\\', '/', (string) ($_SERVER['SCRIPT_NAME'] ?? '/cloud-agent/updater.php'));
    $scriptDir = dirname($scriptName);
    $scriptPrefix = ($scriptDir === '.' || $scriptDir === '/' || $scriptDir === '\\')
        ? '' : '/' . trim($scriptDir, '/');
    $extensions = ['key', 'log', 'bak', 'tmp', 'php'];
    $probeFiles = [];
    try {
        foreach ($extensions as $extension) {
            $name = 'dchu-access-probe-' . bin2hex(random_bytes(10)) . '.' . $extension;
            $path = $realDir . DIRECTORY_SEPARATOR . $name;
            $token = 'DCH_UPDATER_PRIVATE_PROBE_' . bin2hex(random_bytes(24));
            $body = $extension === 'php'
                ? "<?php header('Content-Type: text/plain'); echo '" . $token . "'; exit;\n"
                : $token;
            if (@file_put_contents($path, $body, LOCK_EX) === false || !@chmod($path, 0644)) {
                @unlink($path);
                throw new RuntimeException('Не удалось создать проверочный файл .' . $extension . ' во внутреннем хранилище.');
            }
            $probeFiles[] = ['path' => $path, 'name' => $name, 'token' => $token];
        }
        foreach ($probeFiles as $probe) {
            $segments = array_merge(
                array_filter(explode('/', trim($scriptPrefix, '/')), static fn($v) => $v !== ''),
                explode('/', $relative),
                [$probe['name']]
            );
            $requestPath = '/' . implode('/', array_map('rawurlencode', $segments));
            $status = 0;
            $body = '';
            if (function_exists('curl_init')) {
                $ch = curl_init('https://' . $domain . $requestPath);
                if ($ch === false) {
                    throw new RuntimeException('Не удалось инициализировать HTTPS-проверку закрытого хранилища.');
                }
                curl_setopt_array($ch, [
                    CURLOPT_RETURNTRANSFER => true,
                    CURLOPT_FOLLOWLOCATION => false,
                    CURLOPT_MAXREDIRS => 0,
                    CURLOPT_CONNECTTIMEOUT => 6,
                    CURLOPT_TIMEOUT => 8,
                    CURLOPT_SSL_VERIFYPEER => true,
                    CURLOPT_SSL_VERIFYHOST => 2,
                    CURLOPT_RESOLVE => [$domain . ':443:' . $ip],
                    CURLOPT_PROXY => '',
                    CURLOPT_HTTPHEADER => ['Cache-Control: no-cache', 'Accept: text/plain'],
                    CURLOPT_USERAGENT => 'DCH-Updater-Private-Storage-Check/1.0',
                    CURLOPT_MAXFILESIZE => 8192,
                ]);
                $responseBody = curl_exec($ch);
                $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
                $curlError = curl_error($ch);
                curl_close($ch);
                if (!is_string($responseBody) || $status === 0 || strlen($responseBody) > 8192) {
                    throw new RuntimeException('Не удалось проверить HTTP-защиту внутреннего хранилища: ' . ($curlError ?: 'пустой или слишком большой ответ') . '.');
                }
                $body = $responseBody;
            } elseif (function_exists('stream_socket_client')) {
                $context = stream_context_create(['ssl' => [
                    'verify_peer' => true, 'verify_peer_name' => true,
                    'peer_name' => $domain, 'SNI_enabled' => true,
                    'SNI_server_name' => $domain, 'allow_self_signed' => false,
                ]]);
                $errno = 0;
                $errstr = '';
                $socket = @stream_socket_client('tls://' . $ip . ':443', $errno, $errstr, 6, STREAM_CLIENT_CONNECT, $context);
                if (!is_resource($socket)) {
                    throw new RuntimeException('Не удалось подключиться для HTTPS-проверки закрытого хранилища: ' . ($errstr ?: 'соединение недоступно'));
                }
                try {
                    stream_set_timeout($socket, 8);
                    $request = "GET {$requestPath} HTTP/1.1\r\n"
                        . "Host: {$domain}\r\nUser-Agent: DCH-Updater-Private-Storage-Check/1.0\r\n"
                        . "Accept: text/plain\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
                    if (@fwrite($socket, $request) === false) {
                        throw new RuntimeException('Не удалось отправить HTTPS-проверку закрытого хранилища.');
                    }
                    $response = '';
                    while (!feof($socket) && strlen($response) <= 8192) {
                        $part = @fread($socket, 2048);
                        if ($part === false || $part === '') {
                            $meta = stream_get_meta_data($socket);
                            if (!empty($meta['timed_out'])) {
                                throw new RuntimeException('Истекло время HTTPS-проверки закрытого хранилища.');
                            }
                            break;
                        }
                        $response .= $part;
                    }
                    if (!preg_match('/\AHTTP\/\d(?:\.\d)?\s+(\d{3})\b/', $response, $match)) {
                        throw new RuntimeException('Веб-сервер не вернул корректный HTTP-статус при проверке хранилища.');
                    }
                    $status = (int) $match[1];
                    $separator = strpos($response, "\r\n\r\n");
                    $body = $separator === false ? '' : substr($response, $separator + 4);
                } finally {
                    @fclose($socket);
                }
            } else {
                throw new RuntimeException('Хостинг отключил cURL и stream_socket_client; нельзя проверить HTTP-защиту внутреннего хранилища.');
            }
            if (($status !== 403 && $status !== 404) || str_contains($body, $probe['token'])) {
                throw new RuntimeException('Веб-сервер не подтвердил блокировку внутреннего хранилища для файла .' . pathinfo($probe['name'], PATHINFO_EXTENSION) . ' (HTTP ' . $status . ').');
            }
        }
    } finally {
        foreach ($probeFiles as $probe) {
            if (is_file($probe['path']) && !is_link($probe['path'])) {
                @unlink($probe['path']);
            }
        }
    }
}

function dchu_prepare_internal_private_directory(string $baseDir, string $base): string
{
    $name = '.deepseekchat-private-' . substr(hash('sha256', $base), 0, 16);
    $directory = $base . DIRECTORY_SEPARATOR . $name;
    if (is_link($directory)) {
        throw new RuntimeException('Внутреннее закрытое хранилище является символической ссылкой.');
    }
    if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) {
        throw new RuntimeException('Не удалось создать закрытое хранилище внутри сайта.');
    }
    if (!@chmod($directory, 0700)) {
        throw new RuntimeException('Не удалось установить права 0700 для внутреннего хранилища.');
    }
    $real = realpath($directory);
    $mode = $real !== false ? @fileperms($real) : false;
    if ($real === false || $real === $base || $mode === false || (($mode & 0077) !== 0)
        || !str_starts_with(rtrim($real, DIRECTORY_SEPARATOR), rtrim($base, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR)) {
        throw new RuntimeException('Внутреннее хранилище не имеет безопасных прав или расположения.');
    }
    $htaccess = $real . DIRECTORY_SEPARATOR . '.htaccess';
    if (is_link($htaccess)) {
        throw new RuntimeException('Файл .htaccess внутреннего хранилища является символической ссылкой.');
    }
    $rules = is_file($htaccess) ? (string) @file_get_contents($htaccess) : '';
    if (!str_contains($rules, 'Require all denied') || !str_contains($rules, 'Deny from all')) {
        $rules = rtrim($rules) . "\n\n# DCH private storage: deny all HTTP access\nRequire all denied\nDeny from all\n";
        $tmp = @tempnam($real, '.dchu-deny-');
        if ($tmp === false || @file_put_contents($tmp, $rules, LOCK_EX) === false
            || !@chmod($tmp, 0600) || !@rename($tmp, $htaccess)) {
            if (is_string($tmp) && is_file($tmp)) { @unlink($tmp); }
            throw new RuntimeException('Не удалось записать правила запрета Apache для внутреннего хранилища.');
        }
    }
    $index = $real . DIRECTORY_SEPARATOR . 'index.php';
    if (is_link($index)) {
        throw new RuntimeException('Индексный файл внутреннего хранилища является символической ссылкой.');
    }
    if (!is_file($index)) {
        if (@file_put_contents($index, "<?php http_response_code(404); header('Cache-Control: no-store'); exit;\n", LOCK_EX) === false) {
            throw new RuntimeException('Не удалось создать защитный индекс внутреннего хранилища.');
        }
    }
    @chmod($index, 0600);
    $webConfig = $real . DIRECTORY_SEPARATOR . 'web.config';
    if (is_link($webConfig)) {
        throw new RuntimeException('Файл web.config внутреннего хранилища является символической ссылкой.');
    }
    if (!is_file($webConfig)) {
        $xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration><system.webServer><security><authorization><remove users=\"*\" roles=\"\" verbs=\"\" /><add accessType=\"Deny\" users=\"*\" /></authorization></security></system.webServer></configuration>\n";
        if (@file_put_contents($webConfig, $xml, LOCK_EX) === false) {
            throw new RuntimeException('Не удалось создать правила запрета IIS для внутреннего хранилища.');
        }
        @chmod($webConfig, 0644);
    }
    $marker = $real . DIRECTORY_SEPARATOR . '.handler-private-http-verified';
    $expected = "DCH_PRIVATE_HTTP_BLOCK_V1\n" . hash('sha256', $real . "\n" . $base) . "\n";
    $verified = !is_link($marker) && is_file($marker)
        && hash_equals($expected, (string) @file_get_contents($marker));
    if (!$verified) {
        dchu_verify_internal_private_http_block($baseDir, $real);
        $tmp = @tempnam($real, '.dchu-verify-');
        if ($tmp === false || @file_put_contents($tmp, $expected, LOCK_EX) === false
            || !@chmod($tmp, 0600) || !@rename($tmp, $marker)) {
            if (is_string($tmp) && is_file($tmp)) { @unlink($tmp); }
            throw new RuntimeException('Не удалось сохранить отметку проверки HTTP-защиты внутреннего хранилища.');
        }
    }
    return $real;
}

function dchu_private_directory(string $baseDir): string
{
    $base = realpath($baseDir);
    if ($base === false || !is_dir($base)) {
        throw new RuntimeException('Не удалось определить корневой каталог сайта.');
    }
    $suffix = substr(hash('sha256', $base), 0, 16);
    $internal = $base . DIRECTORY_SEPARATOR . '.deepseekchat-private-' . $suffix;
    $internalEstablished = is_dir($internal) && !is_link($internal)
        && (is_file($internal . DIRECTORY_SEPARATOR . 'dch_hosting_api.key')
            || is_file($internal . DIRECTORY_SEPARATOR . 'dch_updater_api.key')
            || is_file($internal . DIRECTORY_SEPARATOR . 'handler_api.key')
            || is_file($internal . DIRECTORY_SEPARATOR . '.handler-key-bootstrap.used')
            || is_file($internal . DIRECTORY_SEPARATOR . '.handler-private-http-verified'));
    if ($internalEstablished) {
        return dchu_prepare_internal_private_directory($baseDir, $base);
    }

    $configured = trim((string) getenv('DCH_HANDLER_PRIVATE_DIR'));
    $external = $configured !== '' ? $configured
        : dirname($base) . DIRECTORY_SEPARATOR . '.deepseekchat-handler-' . $suffix;
    $isAbsolute = $external !== '' && (
        $external[0] === DIRECTORY_SEPARATOR
        || (DIRECTORY_SEPARATOR === '\\' && preg_match('/^[A-Za-z]:[\\\\\/]/', $external))
    );
    if (!$isAbsolute) {
        $external = dirname($base) . DIRECTORY_SEPARATOR . '.deepseekchat-handler-' . $suffix;
    }
    try {
        if (is_link($external)) {
            throw new RuntimeException('Внешнее закрытое хранилище является символической ссылкой.');
        }
        if (!is_dir($external) && !@mkdir($external, 0700, true) && !is_dir($external)) {
            throw new RuntimeException('Хостинг не разрешает создать внешнее закрытое хранилище.');
        }
        if (!@chmod($external, 0700)) {
            throw new RuntimeException('Не удалось установить права 0700 для внешнего хранилища.');
        }
        $realExternal = realpath($external);
        $mode = $realExternal !== false ? @fileperms($realExternal) : false;
        if ($realExternal === false || $mode === false || (($mode & 0077) !== 0)
            || $realExternal === $base
            || str_starts_with(rtrim($realExternal, DIRECTORY_SEPARATOR), rtrim($base, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR)
            || is_link($external)) {
            throw new RuntimeException('Внешнее хранилище должно быть закрытым и находиться за пределами корня сайта.');
        }
        $probe = $realExternal . DIRECTORY_SEPARATOR . '.dchu-write-' . bin2hex(random_bytes(8));
        $probeContent = bin2hex(random_bytes(24));
        if (@file_put_contents($probe, $probeContent . "\n", LOCK_EX) === false
            || !@chmod($probe, 0600)
            || !hash_equals($probeContent, trim((string) @file_get_contents($probe)))) {
            @unlink($probe);
            throw new RuntimeException('Не удалось проверить запись во внешнее закрытое хранилище.');
        }
        @unlink($probe);
        return $realExternal;
    } catch (Throwable $externalError) {
        error_log('[DCH_UPDATER_PRIVATE_STORE_EXTERNAL] ' . $externalError->getMessage());
    }
    return dchu_prepare_internal_private_directory($baseDir, $base);
}

function dchu_hosting_key_path(string $privateDir): string
{
    return rtrim($privateDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'dch_hosting_api.key';
}

/**
 * Resolve one canonical host key. Older installations may have an updater key,
 * a handler key, or both. The updater key wins because it already authorizes
 * this endpoint; legacy files remain private recovery copies.
 */
function dchu_load_hosting_key(string $privateDir, bool $createIfMissing = false, string $domain = ''): ?array
{
    $keyPath = dchu_hosting_key_path($privateDir);
    $lockPath = $privateDir . DIRECTORY_SEPARATOR . '.dch-hosting-key.lock';
    if (is_link($keyPath) || is_link($lockPath)) {
        throw new RuntimeException('Файл единого ключа или блокировки является символической ссылкой.');
    }
    $lock = @fopen($lockPath, 'c');
    if (!is_resource($lock)) {
        throw new RuntimeException('Не удалось открыть блокировку единого ключа хостинга.');
    }
    @chmod($lockPath, 0600);
    if (!@flock($lock, LOCK_EX)) {
        @fclose($lock);
        throw new RuntimeException('Не удалось заблокировать операции с единым ключом хостинга.');
    }

    try {
        clearstatcache(true, $keyPath);
        if (file_exists($keyPath)) {
            if (!is_file($keyPath)) {
                throw new RuntimeException('Путь единого ключа занят объектом недопустимого типа.');
            }
            $existing = trim((string) @file_get_contents($keyPath));
            $keyDomain = dchu_validate_key($existing);
            if (!@chmod($keyPath, 0600)) {
                throw new RuntimeException('Не удалось установить права 0600 для единого ключа хостинга.');
            }
            return ['key' => $existing, 'domain' => $keyDomain, 'created' => false, 'migrated' => false];
        }

        // Prefer the old updater key, then the old handler key.
        foreach (['dch_updater_api.key', 'handler_api.key'] as $legacyName) {
            $legacyPath = $privateDir . DIRECTORY_SEPARATOR . $legacyName;
            clearstatcache(true, $legacyPath);
            if (!file_exists($legacyPath) && !is_link($legacyPath)) {
                continue;
            }
            if (is_link($legacyPath) || !is_file($legacyPath)) {
                throw new RuntimeException('Обнаружен небезопасный старый файл ключа: ' . $legacyName);
            }
            $legacyKey = trim((string) @file_get_contents($legacyPath));
            $legacyDomain = dchu_validate_key($legacyKey);
            $tmp = @tempnam($privateDir, '.dch-host-key-');
            if ($tmp === false) {
                throw new RuntimeException('Не удалось создать временный файл единого ключа.');
            }
            try {
                if (@file_put_contents($tmp, $legacyKey . "\n", LOCK_EX) === false
                    || !@chmod($tmp, 0600)
                    || !@rename($tmp, $keyPath)
                    || !@chmod($keyPath, 0600)
                    || !hash_equals($legacyKey, trim((string) @file_get_contents($keyPath)))) {
                    @unlink($keyPath);
                    throw new RuntimeException('Не удалось безопасно перенести старый ключ в единое хранилище.');
                }
            } finally {
                if (is_file($tmp)) { @unlink($tmp); }
            }
            return ['key' => $legacyKey, 'domain' => $legacyDomain, 'created' => false, 'migrated' => true];
        }

        if (!$createIfMissing) {
            return null;
        }
        foreach ([
            '.dch-updater-key-bootstrap.used',
            '.handler-key-bootstrap.used',
            '.dch-hosting-key-bootstrap.used',
        ] as $markerName) {
            $markerPath = $privateDir . DIRECTORY_SEPARATOR . $markerName;
            if (is_link($markerPath) || file_exists($markerPath)) {
                throw new RuntimeException('Первичная настройка ключа уже выполнялась, но ключ не найден. Автоматическая генерация нового ключа запрещена.');
            }
        }
        $domain = strtolower(trim($domain));
        if ($domain === '') {
            throw new RuntimeException('Не удалось определить домен для создания единого ключа хостинга.');
        }
        $key = bin2hex(random_bytes(32)) . '.' . base64_encode($domain) . '.' . bin2hex(random_bytes(32));
        $tmp = @tempnam($privateDir, '.dch-host-key-');
        if ($tmp === false) {
            throw new RuntimeException('Не удалось создать временный файл единого ключа.');
        }
        try {
            if (@file_put_contents($tmp, $key . "\n", LOCK_EX) === false
                || !@chmod($tmp, 0600)
                || !@rename($tmp, $keyPath)
                || !@chmod($keyPath, 0600)
                || !hash_equals($key, trim((string) @file_get_contents($keyPath)))) {
                @unlink($keyPath);
                throw new RuntimeException('Не удалось сохранить и проверить единый ключ хостинга.');
            }
        } finally {
            if (is_file($tmp)) { @unlink($tmp); }
        }
        $markerPath = $privateDir . DIRECTORY_SEPARATOR . '.dch-hosting-key-bootstrap.used';
        $markerTmp = @tempnam($privateDir, '.dch-host-used-');
        if ($markerTmp === false) {
            @unlink($keyPath);
            throw new RuntimeException('Не удалось создать отметку однократной первичной настройки.');
        }
        try {
            if (@file_put_contents($markerTmp, gmdate('c') . "\n", LOCK_EX) === false
                || !@chmod($markerTmp, 0600)
                || !@rename($markerTmp, $markerPath)
                || !@chmod($markerPath, 0600)) {
                @unlink($keyPath);
                throw new RuntimeException('Не удалось сохранить отметку однократной первичной настройки.');
            }
        } finally {
            if (is_file($markerTmp)) { @unlink($markerTmp); }
        }
        return ['key' => $key, 'domain' => $domain, 'created' => true, 'migrated' => false];
    } finally {
        @flock($lock, LOCK_UN);
        @fclose($lock);
    }
}

function dchu_create_first_key(string $privateDir, string $domain): array
{
    $result = dchu_load_hosting_key($privateDir, true, $domain);
    if (!is_array($result) || empty($result['key'])) {
        throw new RuntimeException('Не удалось получить единый ключ хостинга.');
    }
    return $result;
}

function dchu_file_version(string $name, string $source): ?string
{
    $constant = in_array($name, ['handler.php', 'cloud-agent/handler.php'], true)
        ? 'DCH_HANDLER_VERSION'
        : (in_array($name, ['dch-updater.php', 'cloud-agent/updater.php'], true)
            ? 'DCH_UPDATER_VERSION' : '');
    if ($constant === '') { return null; }
    $pattern = '/(?:const\s+' . preg_quote($constant, '/') . '\s*=\s*|define\s*\(\s*[\'"]' .
        preg_quote($constant, '/') . '[\'"]\s*,\s*)[\'"]([0-9]+\.[0-9]+\.[0-9]+)[\'"]/';
    return preg_match($pattern, $source, $m) ? $m[1] : null;
}

function dchu_php_syntax_ok(string $source): bool
{
    try {
        token_get_all($source, TOKEN_PARSE);
        return true;
    } catch (ParseError $e) {
        return false;
    }
}

function dchu_managed_path(string $root, string $name): string
{
    if (!in_array($name, DCH_UPDATER_MANAGED_FILES, true)) {
        throw new RuntimeException('Путь не входит в список управляемых компонентов: ' . $name);
    }
    $rootReal = realpath($root);
    if ($rootReal === false || !is_dir($rootReal)) {
        throw new RuntimeException('Не удалось определить корневой каталог сайта.');
    }
    $relative = str_replace(['/', '\\'], DIRECTORY_SEPARATOR, $name);
    if ($relative === '' || str_contains($relative, '..') || str_starts_with($relative, DIRECTORY_SEPARATOR)) {
        throw new RuntimeException('Недопустимый относительный путь компонента: ' . $name);
    }
    $target = $rootReal . DIRECTORY_SEPARATOR . $relative;
    $parent = dirname($target);
    if ($parent !== $rootReal) {
        if (is_link($parent) || (file_exists($parent) && !is_dir($parent))) {
            throw new RuntimeException('Каталог компонента имеет недопустимый тип: ' . $name);
        }
        if (is_dir($parent)) {
            $realParent = realpath($parent);
            $expectedParent = $rootReal . DIRECTORY_SEPARATOR . 'cloud-agent';
            if ($realParent === false || $realParent !== $expectedParent) {
                throw new RuntimeException('Каталог компонента выходит за пределы корня сайта.');
            }
        }
    }
    return $target;
}

function dchu_ensure_managed_parent(string $root, string $name): string
{
    $target = dchu_managed_path($root, $name);
    $rootReal = realpath($root);
    $parent = dirname($target);
    if ($parent !== $rootReal) {
        if (!is_dir($parent) && !@mkdir($parent, 0755, true) && !is_dir($parent)) {
            throw new RuntimeException('Не удалось создать каталог Cloud Agent на сайте.');
        }
        if (is_link($parent) || !is_dir($parent)) {
            throw new RuntimeException('Каталог Cloud Agent имеет недопустимый тип.');
        }
        $realParent = realpath($parent);
        $expectedParent = $rootReal . DIRECTORY_SEPARATOR . 'cloud-agent';
        if ($realParent === false || $realParent !== $expectedParent) {
            throw new RuntimeException('Каталог Cloud Agent выходит за пределы корня сайта.');
        }
        @chmod($realParent, 0755);
    }
    return $target;
}

function dchu_backup_filename(string $name): string
{
    return str_replace('/', '__', $name);
}

function dchu_status(string $root): array
{
    $files = [];
    foreach (DCH_UPDATER_MANAGED_FILES as $name) {
        $path = dchu_managed_path($root, $name);
        clearstatcache(true, $path);
        $exists = is_file($path) && !is_link($path);
        $readable = $exists && is_readable($path);
        $source = $readable ? (string) @file_get_contents($path) : '';
        $files[$name] = [
            'exists' => $exists,
            'readable' => $readable,
            'size_bytes' => $readable ? strlen($source) : null,
            'sha256' => $readable ? hash('sha256', $source) : null,
            'syntax_ok' => $readable ? dchu_php_syntax_ok($source) : false,
            'version' => $readable ? dchu_file_version($name, $source) : null,
        ];
    }
    return ['updater_version' => DCH_UPDATER_VERSION, 'files' => $files];
}

function dchu_safe_backup_id(string $value): string
{
    if (!preg_match('/^[a-f0-9]{24}$/D', $value)) {
        throw new RuntimeException('Некорректный идентификатор резервной копии.');
    }
    return $value;
}

function dchu_restore_backup(string $root, string $privateDir, string $backupId): array
{
    $backupId = dchu_safe_backup_id($backupId);
    $backupDir = $privateDir . DIRECTORY_SEPARATOR . 'dch-updater-backups' . DIRECTORY_SEPARATOR . $backupId;
    $metaPath = $backupDir . DIRECTORY_SEPARATOR . 'manifest.json';
    if (is_link($backupDir) || !is_file($metaPath) || is_link($metaPath)) {
        throw new RuntimeException('Резервная копия не найдена.');
    }
    $meta = json_decode((string) @file_get_contents($metaPath), true);
    if (!is_array($meta) || !is_array($meta['files'] ?? null)) {
        throw new RuntimeException('Манифест резервной копии повреждён.');
    }
    $restored = [];
    foreach (DCH_UPDATER_MANAGED_FILES as $name) {
        $target = dchu_ensure_managed_parent($root, $name);
        if (is_link($target) || (file_exists($target) && !is_file($target))) {
            throw new RuntimeException('Целевой файл имеет недопустимый тип: ' . $name);
        }
        $entry = $meta['files'][$name] ?? null;
        if (!is_array($entry)) {
            throw new RuntimeException('В резервной копии отсутствует запись: ' . $name);
        }
        if (empty($entry['exists'])) {
            if (is_file($target) && !@unlink($target)) {
                throw new RuntimeException('Не удалось удалить новый файл при откате: ' . $name);
            }
            $restored[] = $name . ':removed';
            continue;
        }
        $source = $backupDir . DIRECTORY_SEPARATOR . dchu_backup_filename($name);
        if (!is_file($source) || is_link($source)) {
            throw new RuntimeException('Файл резервной копии отсутствует: ' . $name);
        }
        $tmp = @tempnam(dirname($target), '.dchu-rollback-');
        if ($tmp === false || !@copy($source, $tmp)) {
            if (is_string($tmp) && is_file($tmp)) { @unlink($tmp); }
            throw new RuntimeException('Не удалось подготовить восстановление: ' . $name);
        }
        @chmod($tmp, (int) ($entry['mode'] ?? 0644) & 0777);
        if (!@rename($tmp, $target)) {
            @unlink($tmp);
            throw new RuntimeException('Не удалось восстановить файл: ' . $name);
        }
        $restored[] = $name;
    }
    if (function_exists('opcache_invalidate')) {
        foreach (DCH_UPDATER_MANAGED_FILES as $name) {
            @opcache_invalidate(dchu_managed_path($root, $name), true);
        }
    }
    return ['restored' => $restored, 'backup_id' => $backupId];
}

function dchu_create_backup(string $root, string $privateDir): string
{
    $backupRoot = $privateDir . DIRECTORY_SEPARATOR . 'dch-updater-backups';
    if (!is_dir($backupRoot) && !@mkdir($backupRoot, 0700, true) && !is_dir($backupRoot)) {
        throw new RuntimeException('Не удалось создать каталог резервных копий.');
    }
    @chmod($backupRoot, 0700);
    $id = bin2hex(random_bytes(12));
    $directory = $backupRoot . DIRECTORY_SEPARATOR . $id;
    if (!@mkdir($directory, 0700)) {
        throw new RuntimeException('Не удалось создать резервную копию.');
    }
    $meta = ['created_at' => gmdate('c'), 'files' => []];
    try {
        foreach (DCH_UPDATER_MANAGED_FILES as $name) {
            $path = dchu_managed_path($root, $name);
            if (is_link($path) || (file_exists($path) && !is_file($path))) {
                throw new RuntimeException('Целевой файл имеет недопустимый тип: ' . $name);
            }
            if (is_file($path)) {
                $destination = $directory . DIRECTORY_SEPARATOR . dchu_backup_filename($name);
                if (!@copy($path, $destination)) {
                    throw new RuntimeException('Не удалось скопировать резервную копию: ' . $name);
                }
                @chmod($destination, 0600);
                $meta['files'][$name] = [
                    'exists' => true,
                    'mode' => (int) (fileperms($path) ?: 0644) & 0777,
                    'sha256' => hash_file('sha256', $destination),
                ];
            } else {
                $meta['files'][$name] = ['exists' => false, 'mode' => 0644, 'sha256' => null];
            }
        }
        $metaPath = $directory . DIRECTORY_SEPARATOR . 'manifest.json';
        if (@file_put_contents($metaPath, json_encode($meta, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX) === false) {
            throw new RuntimeException('Не удалось записать манифест резервной копии.');
        }
        @chmod($metaPath, 0600);
    } catch (Throwable $e) {
        foreach (glob($directory . DIRECTORY_SEPARATOR . '*') ?: [] as $file) { if (is_file($file)) { @unlink($file); } }
        @rmdir($directory);
        throw $e;
    }
    $directories = glob($backupRoot . DIRECTORY_SEPARATOR . '[a-f0-9]*', GLOB_ONLYDIR) ?: [];
    usort($directories, static fn(string $a, string $b): int => (int) @filemtime($b) <=> (int) @filemtime($a));
    foreach (array_slice($directories, 5) as $old) {
        foreach (glob($old . DIRECTORY_SEPARATOR . '*') ?: [] as $file) { if (is_file($file)) { @unlink($file); } }
        @rmdir($old);
    }
    return $id;
}

function dchu_stage_package(array $payload, string $root, string $privateDir): array
{
    $files = $payload['files'] ?? null;
    if (!is_array($files) || count($files) !== count(DCH_UPDATER_MANAGED_FILES)) {
        throw new RuntimeException('Пакет должен содержать ровно три файла Cloud Agent в каталоге /cloud-agent/.');
    }
    $contents = [];
    foreach (DCH_UPDATER_MANAGED_FILES as $name) {
        $entry = $files[$name] ?? null;
        if (!is_array($entry) || !is_string($entry['content_base64'] ?? null)
            || !is_string($entry['sha256'] ?? null) || !preg_match('/^[a-f0-9]{64}$/D', $entry['sha256'])) {
            throw new RuntimeException('Некорректное описание файла пакета: ' . $name);
        }
        $raw = base64_decode($entry['content_base64'], true);
        if (!is_string($raw) || strlen($raw) > 8 * 1024 * 1024
            || !hash_equals($entry['sha256'], hash('sha256', $raw))
            || !dchu_php_syntax_ok($raw)) {
            throw new RuntimeException('Контрольная сумма или PHP-синтаксис не прошли проверку: ' . $name);
        }
        $contents[$name] = $raw;
    }
    $handlerVersion = dchu_file_version('cloud-agent/handler.php', $contents['cloud-agent/handler.php']);
    $updaterVersion = dchu_file_version('cloud-agent/updater.php', $contents['cloud-agent/updater.php']);
    if ($handlerVersion === null || $updaterVersion === null
        || $handlerVersion !== (string) ($payload['handler_version'] ?? '')
        || $updaterVersion !== (string) ($payload['updater_version'] ?? '')) {
        throw new RuntimeException('Версии PHP-файлов не совпадают с манифестом пакета.');
    }
    if (!str_contains($contents['cloud-agent/handler.php'], "require_once __DIR__ . '/handler_security.php'")) {
        throw new RuntimeException('Обработчик Cloud Agent не подключает свой файл handler_security.php.');
    }
    $staged = [];
    try {
        foreach ($contents as $name => $source) {
            $tmp = @tempnam($root, '.dchu-stage-');
            if ($tmp === false || @file_put_contents($tmp, $source, LOCK_EX) !== strlen($source)
                || !@chmod($tmp, 0644) || !dchu_php_syntax_ok((string) @file_get_contents($tmp))) {
                if (is_string($tmp) && is_file($tmp)) { @unlink($tmp); }
                throw new RuntimeException('Не удалось подготовить файл обновления: ' . $name);
            }
            $staged[$name] = $tmp;
        }
        foreach (DCH_UPDATER_MANAGED_FILES as $name) {
            dchu_ensure_managed_parent($root, $name);
        }
        $backupId = dchu_create_backup($root, $privateDir);
        $installOrder = [
            'cloud-agent/handler_security.php',
            'cloud-agent/handler.php',
            'cloud-agent/updater.php',
        ];
        foreach ($installOrder as $name) {
            $target = dchu_managed_path($root, $name);
            if (is_link($target) || (file_exists($target) && !is_file($target))) {
                throw new RuntimeException('Целевой путь имеет недопустимый тип: ' . $name);
            }
            if (!@rename($staged[$name], $target)) {
                throw new RuntimeException('Не удалось атомарно установить файл: ' . $name);
            }
            unset($staged[$name]);
            @chmod($target, 0644);
        }
        if (function_exists('opcache_invalidate')) {
            foreach (DCH_UPDATER_MANAGED_FILES as $name) {
                @opcache_invalidate(dchu_managed_path($root, $name), true);
            }
        }
        return ['backup_id' => $backupId, 'handler_version' => $handlerVersion,
            'updater_version' => $updaterVersion, 'files' => dchu_status($root)['files']];
    } catch (Throwable $e) {
        foreach ($staged as $tmp) { if (is_file($tmp)) { @unlink($tmp); } }
        if (isset($backupId)) {
            try { dchu_restore_backup($root, $privateDir, $backupId); } catch (Throwable $ignored) {}
        }
        throw $e;
    }
}


/**
 * Remove only the three exact compatibility shims deployed by DCH Updater 1.1.
 * Unknown/custom root files are deliberately preserved. A private copy is kept
 * before deletion so the transition is reversible by the hosting administrator.
 */
function dchu_prune_legacy_bridges(string $root, string $privateDir): array
{
    $rootReal = realpath($root);
    if ($rootReal === false || !is_dir($rootReal)) {
        throw new RuntimeException('Не удалось определить корень сайта для очистки старых переходников.');
    }
    $approved = [
        'handler.php' => '32f232dbb414e6079c5d252a4ee9259cf2091e684e2d446bfbbd6e04de9fcd7a',
        'handler_security.php' => 'f52361d199eb7480f13279537abd52d5e3b31ec2468cdbfe9b5608f20e15ea52',
        'dch-updater.php' => '0bda8be8639516608b87289ebe772bde0bc81a520c5df7de0b78db21df3e1c02',
    ];
    $backupRoot = $privateDir . DIRECTORY_SEPARATOR . 'dch-updater-legacy-bridges';
    if (is_link($backupRoot)) {
        throw new RuntimeException('Каталог резервных копий старых переходников является символической ссылкой.');
    }
    if (!is_dir($backupRoot) && !@mkdir($backupRoot, 0700, true) && !is_dir($backupRoot)) {
        throw new RuntimeException('Не удалось создать закрытую резервную копию старых переходников.');
    }
    @chmod($backupRoot, 0700);

    $candidates = [];
    $preserved = [];
    foreach ($approved as $name => $expectedHash) {
        $path = $rootReal . DIRECTORY_SEPARATOR . $name;
        clearstatcache(true, $path);
        if (!file_exists($path) && !is_link($path)) {
            continue;
        }
        if (is_link($path) || !is_file($path)) {
            $preserved[] = $name;
            continue;
        }
        $actualHash = hash_file('sha256', $path);
        if (!is_string($actualHash) || !hash_equals($expectedHash, strtolower($actualHash))) {
            $preserved[] = $name;
            continue;
        }
        $backupPath = $backupRoot . DIRECTORY_SEPARATOR . $name . '.' . $expectedHash . '.bak';
        if (is_link($backupPath)) {
            throw new RuntimeException('Резервная копия переходника является символической ссылкой: ' . $name);
        }
        if (!is_file($backupPath)) {
            if (!@copy($path, $backupPath) || !@chmod($backupPath, 0600)) {
                throw new RuntimeException('Не удалось сохранить резервную копию переходника: ' . $name);
            }
        }
        if (!hash_equals($expectedHash, strtolower((string) @hash_file('sha256', $backupPath)))) {
            throw new RuntimeException('Контрольная сумма резервной копии переходника не совпадает: ' . $name);
        }
        $candidates[$name] = ['path' => $path, 'backup' => $backupPath, 'sha256' => $expectedHash];
    }

    $removed = [];
    foreach ($candidates as $name => $entry) {
        clearstatcache(true, $entry['path']);
        $currentHash = is_file($entry['path']) && !is_link($entry['path'])
            ? hash_file('sha256', $entry['path']) : false;
        if (!is_string($currentHash) || !hash_equals($entry['sha256'], strtolower($currentHash))) {
            $preserved[] = $name;
            continue;
        }
        if (!@unlink($entry['path'])) {
            // Restore any bridges removed earlier in this same operation.
            foreach ($removed as $removedName) {
                $restore = $candidates[$removedName];
                $tmp = @tempnam($rootReal, '.dchu-bridge-restore-');
                if ($tmp !== false && @copy($restore['backup'], $tmp)) {
                    @chmod($tmp, 0644);
                    @rename($tmp, $restore['path']);
                } elseif (is_string($tmp) && is_file($tmp)) {
                    @unlink($tmp);
                }
            }
            throw new RuntimeException('Не удалось удалить совместимый переходник: ' . $name);
        }
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate($entry['path'], true);
        }
        $removed[] = $name;
    }
    return ['removed' => $removed, 'preserved' => array_values(array_unique($preserved))];
}

if (defined('DCH_UPDATER_TEST_MODE')) {
    return;
}

$__dchuScriptDir = realpath(__DIR__);
$__dchuRoot = ($__dchuScriptDir !== false && strcasecmp(basename($__dchuScriptDir), 'cloud-agent') === 0)
    ? realpath(dirname($__dchuScriptDir)) : $__dchuScriptDir;
if ($__dchuRoot === false || !is_dir($__dchuRoot)) {
    dchu_json(false, 'Не удалось определить каталог сайта.', [], 503);
}
try {
    $__dchuPrivate = dchu_private_directory($__dchuRoot);
    $__dchuKeyPath = dchu_hosting_key_path($__dchuPrivate);
    $__dchuFirstVisit = dchu_is_first_browser_visit();

    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET' && $__dchuFirstVisit) {
        if (!dchu_is_https()) {
            dchu_html(403, 'Для первичной настройки требуется HTTPS',
                'Откройте https://<ваш-домен>/cloud-agent/updater.php. Через обычный HTTP ключ не создаётся.');
            exit;
        }
        $__dchuSetup = dchu_create_first_key($__dchuPrivate, dchu_domain_from_host());
        if (!empty($__dchuSetup['created'])) {
            dchu_html(200, 'Cloud Agent: единый ключ хостинга создан',
                'Первый HTTPS-переход завершил настройку. Скопируйте ключ и сохраните его в Cloud Agent.', $__dchuSetup['key']);
            exit;
        }
        dchu_html(409, 'Cloud Agent уже настроен',
            'Ключ уже существует. Он намеренно не показывается повторно и не заменяется.');
        exit;
    }

    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        dchu_json(false, 'Используйте POST для API обновлятора.', [], 405);
    }
    if (!dchu_is_https()) {
        dchu_json(false, 'Для API обновлятора требуется HTTPS.', [], 403);
    }
    $length = max(0, (int) ($_SERVER['CONTENT_LENGTH'] ?? 0));
    if ($length > DCH_UPDATER_MAX_BODY) {
        dchu_json(false, 'Размер запроса превышает допустимый предел.', [], 413);
    }
    $headers = function_exists('getallheaders') ? (getallheaders() ?: []) : [];
    $providedKey = (string) ($_SERVER['HTTP_X_DCH_UPDATER_KEY'] ?? '');
    foreach ($headers as $headerName => $headerValue) {
        if (strtolower((string) $headerName) === 'x-dch-updater-key') {
            $providedKey = is_string($headerValue) ? $headerValue : '';
            break;
        }
    }
    $__dchuHostingKey = dchu_load_hosting_key($__dchuPrivate, false);
    if (!is_array($__dchuHostingKey) || $providedKey === '') {
        dchu_json(false, 'Единый ключ хостинга не настроен или не передан.', [], 403);
    }
    $__dchuStoredKey = (string) $__dchuHostingKey['key'];
    $__dchuDomain = dchu_validate_key($__dchuStoredKey);
    if (!hash_equals($__dchuStoredKey, $providedKey)) {
        dchu_json(false, 'Неверный ключ хостинга.', [], 403);
    }
    $hostHeader = trim((string) ($_SERVER['HTTP_HOST'] ?? $_SERVER['SERVER_NAME'] ?? ''));
    $hostParts = parse_url('https://' . $hostHeader);
    $requestDomain = strtolower(rtrim((string) ($hostParts['host'] ?? ''), '.'));
    if ($requestDomain === '' || !hash_equals($__dchuDomain, $requestDomain)) {
        dchu_json(false, 'Домен запроса не совпадает с доменом ключа хостинга.', [], 421);
    }
    $contentType = strtolower(trim(explode(';', (string) ($_SERVER['CONTENT_TYPE'] ?? ''))[0]));
    if ($contentType !== 'application/json') {
        dchu_json(false, 'Разрешён только application/json.', [], 415);
    }
    $rawBody = file_get_contents('php://input', false, null, 0, DCH_UPDATER_MAX_BODY + 1);
    if (!is_string($rawBody) || strlen($rawBody) > DCH_UPDATER_MAX_BODY) {
        dchu_json(false, 'Не удалось прочитать JSON-запрос.', [], 413);
    }
    $payload = json_decode($rawBody, true, 32);
    if (!is_array($payload)) {
        dchu_json(false, 'Некорректный JSON-запрос.', [], 400);
    }
    $operation = (string) ($payload['op'] ?? '');
    if ($operation === 'status') {
        dchu_json(true, 'Состояние серверных компонентов получено.', dchu_status($__dchuRoot));
    }
    if ($operation === 'install') {
        $result = dchu_stage_package($payload, $__dchuRoot, $__dchuPrivate);
        dchu_json(true, 'Серверные компоненты установлены.', $result);
    }
    if ($operation === 'rollback') {
        $result = dchu_restore_backup($__dchuRoot, $__dchuPrivate, (string) ($payload['backup_id'] ?? ''));
        dchu_json(true, 'Предыдущая версия серверных компонентов восстановлена.', $result);
    }
    if ($operation === 'prune_legacy_bridges') {
        $result = dchu_prune_legacy_bridges($__dchuRoot, $__dchuPrivate);
        dchu_json(true, 'Старые корневые переходники обработчиков удалены или оставлены без изменений.', $result);
    }
    dchu_json(false, 'Неизвестная операция обновлятора.', [], 400);
} catch (Throwable $e) {
    error_log('[DCH_UPDATER] ' . preg_replace('/[\x00-\x1F\x7F]+/', ' ', $e->getMessage()));
    dchu_json(false, 'Операция обновлятора не выполнена: ' . $e->getMessage(), [], 400);
}
