<?php
declare(strict_types=1);

/**
 * Security helpers for DeepSeekChat handler.php.
 * This file must live beside handler.php and be deployed with it.
 */

/** A requested filesystem object is absent (distinct from permission/type failures). */
final class DchFileNotFoundException extends RuntimeException
{
    public string $path;

    public function __construct(string $path, string $message = 'Запрошенный файл или путь не найден.')
    {
        $this->path = $path;
        parent::__construct($message);
    }
}

function dch_path_is_within(string $path, string $base): bool
{
    $path = rtrim($path, DIRECTORY_SEPARATOR);
    $base = rtrim($base, DIRECTORY_SEPARATOR);
    if ($path === $base) {
        return true;
    }
    $prefix = $base . DIRECTORY_SEPARATOR;
    if (DIRECTORY_SEPARATOR === '\\') {
        return strncasecmp($path, $prefix, strlen($prefix)) === 0;
    }
    return strncmp($path, $prefix, strlen($prefix)) === 0;
}

/**
 * Parse only the legacy FILE_PATH/FILE_CONTENT wrapper emitted by sbx.py.
 * No user PHP statement is executed. The only accepted grammar is:
 *   <?php [declare(strict_types=1);] const FILE_PATH = '...';
 *   const FILE_CONTENT = <<<'RANDOM_MARKER' ... RANDOM_MARKER;
 */
function dch_parse_payload_wrapper(string $source): array
{
    if ($source === '' || strlen($source) > 5 * 1024 * 1024) {
        throw new RuntimeException('Пустая или слишком большая PHP-обёртка.');
    }
    if (strncmp($source, "\xEF\xBB\xBF", 3) === 0) {
        $source = substr($source, 3);
    }

    try {
        $tokens = token_get_all($source, TOKEN_PARSE);
    } catch (Throwable $e) {
        throw new RuntimeException('PHP-обёртка имеет неверный синтаксис.', 0, $e);
    }

    $i = 0;
    $count = count($tokens);
    $skipWs = static function () use (&$tokens, &$i, $count): void {
        while ($i < $count && is_array($tokens[$i]) && $tokens[$i][0] === T_WHITESPACE) {
            $i++;
        }
    };
    $expectId = static function (int $id, string $label) use (&$tokens, &$i, $count): array {
        if ($i >= $count || !is_array($tokens[$i]) || $tokens[$i][0] !== $id) {
            throw new RuntimeException('Неверная PHP-обёртка: ожидалось ' . $label . '.');
        }
        return $tokens[$i++];
    };
    $expectChar = static function (string $char, string $label) use (&$tokens, &$i, $count): void {
        if ($i >= $count || is_array($tokens[$i]) || $tokens[$i] !== $char) {
            throw new RuntimeException('Неверная PHP-обёртка: ожидалось ' . $label . '.');
        }
        $i++;
    };

    $expectId(T_OPEN_TAG, '<?php');
    $skipWs();

    // HostedHandlerClient adds this exact harmless declaration.
    if ($i < $count && is_array($tokens[$i]) && $tokens[$i][0] === T_DECLARE) {
        $i++;
        $skipWs(); $expectChar('(', '('); $skipWs();
        $decl = $expectId(T_STRING, 'strict_types');
        if (strtolower($decl[1]) !== 'strict_types') {
            throw new RuntimeException('Разрешена только декларация strict_types=1.');
        }
        $skipWs(); $expectChar('=', '='); $skipWs();
        $value = $expectId(T_LNUMBER, 'значение 1');
        if ($value[1] !== '1') {
            throw new RuntimeException('Разрешена только декларация strict_types=1.');
        }
        $skipWs(); $expectChar(')', ')'); $skipWs(); $expectChar(';', ';');
        $skipWs();
    }

    $expectId(T_CONST, 'const FILE_PATH');
    $skipWs();
    $pathName = $expectId(T_STRING, 'FILE_PATH');
    if ($pathName[1] !== 'FILE_PATH') {
        throw new RuntimeException('Первой константой должна быть FILE_PATH.');
    }
    $skipWs(); $expectChar('=', '='); $skipWs();
    $pathToken = $expectId(T_CONSTANT_ENCAPSED_STRING, 'строковый FILE_PATH');
    $pathLiteral = $pathToken[1];
    // Client wrappers use a single-quoted path with no escapes. Requiring that
    // exact form avoids evaluating PHP expressions or interpreting escape rules.
    if (strlen($pathLiteral) < 2 || $pathLiteral[0] !== "'" || substr($pathLiteral, -1) !== "'"
        || strpos(substr($pathLiteral, 1, -1), "'") !== false
        || strpos(substr($pathLiteral, 1, -1), '\\') !== false) {
        throw new RuntimeException('FILE_PATH должен быть простым литералом в одинарных кавычках.');
    }
    $relativePath = substr($pathLiteral, 1, -1);
    $skipWs(); $expectChar(';', ';'); $skipWs();

    $expectId(T_CONST, 'const FILE_CONTENT');
    $skipWs();
    $contentName = $expectId(T_STRING, 'FILE_CONTENT');
    if ($contentName[1] !== 'FILE_CONTENT') {
        throw new RuntimeException('Второй константой должна быть FILE_CONTENT.');
    }
    $skipWs(); $expectChar('=', '='); $skipWs();
    $start = $expectId(T_START_HEREDOC, 'nowdoc FILE_CONTENT');
    if (!preg_match("~\\A<<<'([A-Za-z_][A-Za-z0-9_]*)'\\r?\\n\\z~D", $start[1], $markerMatch)) {
        throw new RuntimeException('FILE_CONTENT должен использовать nowdoc с уникальной меткой.');
    }
    $marker = $markerMatch[1];
    $content = '';
    if ($i < $count && is_array($tokens[$i]) && $tokens[$i][0] === T_ENCAPSED_AND_WHITESPACE) {
        $content = $tokens[$i][1];
        $i++;
    }
    $end = $expectId(T_END_HEREDOC, 'закрывающая метка nowdoc');
    if ($end[1] !== $marker) {
        throw new RuntimeException('Метка закрытия FILE_CONTENT не совпадает.');
    }
    $expectChar(';', ';');
    $skipWs();
    if ($i !== $count) {
        throw new RuntimeException('В PHP-обёртке запрещён исполняемый код вне FILE_CONTENT.');
    }

    return ['path' => $relativePath, 'content' => $content];
}

/** Normalize a relative site path and reject traversal and protected roots. */
function dch_normalize_relative_path(string $relativePath, array $protectedDirs = []): string
{
    if ($relativePath === '' || strlen($relativePath) > 1024 || strpos($relativePath, "\0") !== false
        || preg_match('/[\x00-\x1F\x7F]/', $relativePath)) {
        throw new RuntimeException('Недопустимый или слишком длинный относительный путь.');
    }

    $path = str_replace('\\', '/', $relativePath);
    if ($path[0] === '/' || preg_match('/^[A-Za-z]:/', $path) || strpos($path, '://') !== false) {
        throw new RuntimeException('Абсолютные пути и stream wrappers запрещены.');
    }

    $segments = explode('/', $path);
    if (!$segments) {
        throw new RuntimeException('Путь пуст.');
    }
    foreach ($segments as $segment) {
        if ($segment === '' || $segment === '.' || $segment === '..' || strpos($segment, ':') !== false) {
            throw new RuntimeException('Путь содержит пустой, транзитный или специальный сегмент.');
        }
        if (strpos($segment, '?') !== false || strpos($segment, '#') !== false) {
            throw new RuntimeException('Символы ? и # в путях запрещены.');
        }
    }

    $protected = array_map('strtolower', $protectedDirs);
    if (in_array(strtolower($segments[0]), $protected, true)) {
        throw new RuntimeException('Запись в защищённую директорию запрещена.');
    }

    return implode('/', $segments);
}

/** Resolve a normalized site-relative path, rejecting symlinks in every component. */
function dch_resolve_safe_path(string $baseDir, string $relativePath, array $protectedDirs = []): string
{
    $relativePath = dch_normalize_relative_path($relativePath, $protectedDirs);
    $base = realpath($baseDir);
    if ($base === false || !is_dir($base)) {
        throw new RuntimeException('Корень сайта недоступен.');
    }

    $segments = explode('/', $relativePath);
    $fileName = array_pop($segments);
    $current = $base;

    foreach ($segments as $segment) {
        $candidate = $current . DIRECTORY_SEPARATOR . $segment;
        clearstatcache(true, $candidate);
        if (is_link($candidate)) {
            throw new RuntimeException('Символические ссылки в пути запрещены.');
        }
        if (!file_exists($candidate)) {
            if (!@mkdir($candidate, 0755, false) && !is_dir($candidate)) {
                throw new RuntimeException('Не удалось создать промежуточную директорию.');
            }
        }
        if (!is_dir($candidate) || is_link($candidate)) {
            throw new RuntimeException('Компонент пути не является безопасной директорией.');
        }
        $resolved = realpath($candidate);
        if ($resolved === false || !dch_path_is_within($resolved, $base)) {
            throw new RuntimeException('Путь выходит за пределы корня сайта.');
        }
        $current = $resolved;
    }

    $target = $current . DIRECTORY_SEPARATOR . $fileName;
    clearstatcache(true, $target);
    if (is_link($target)) {
        throw new RuntimeException('Целевой файл является символической ссылкой.');
    }
    if (file_exists($target)) {
        if (!is_file($target)) {
            throw new RuntimeException('Целевой путь существует, но не является обычным файлом.');
        }
        $resolvedTarget = realpath($target);
        if ($resolvedTarget === false || !dch_path_is_within($resolvedTarget, $base)) {
            throw new RuntimeException('Целевой файл выходит за пределы корня сайта.');
        }
    }
    if (!is_writable($current)) {
        throw new RuntimeException('Нет прав на запись в целевую директорию.');
    }
    return $target;
}

/** Return the domain embedded in the compatible three-part key. */
function dch_validate_api_key(string $apiKey): string
{
    $parts = explode('.', trim($apiKey));
    if (count($parts) !== 3 || !preg_match('/^[a-f0-9]{64}$/D', $parts[0])
        || !preg_match('/^[a-f0-9]{64}$/D', $parts[2])) {
        throw new RuntimeException('Ключ обработчика имеет неверный формат.');
    }
    $domain = base64_decode($parts[1], true);
    if (!is_string($domain) || $domain === '' || strlen($domain) > 253
        || strtolower($domain) !== $domain
        || !preg_match('/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/D', $domain)) {
        throw new RuntimeException('Домен внутри ключа обработчика имеет неверный формат.');
    }
    return $domain;
}

/**
 * Prepare an owner-only storage directory. The directory must not be inside
 * the public document root. This is always attempted before the in-site mode.
 */
function dch_prepare_external_private_directory(string $dir, string $base): string
{
    if (is_link($dir)) {
        throw new RuntimeException('Внешнее хранилище является символической ссылкой.');
    }
    if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
        throw new RuntimeException('Хостинг не разрешает создать внешнее закрытое хранилище.');
    }
    if (is_link($dir) || !is_dir($dir)) {
        throw new RuntimeException('Внешнее хранилище имеет небезопасный тип.');
    }
    if (!@chmod($dir, 0700)) {
        throw new RuntimeException('Не удалось установить права 0700 для внешнего хранилища.');
    }
    $mode = @fileperms($dir);
    if ($mode === false || (($mode & 0077) !== 0)) {
        throw new RuntimeException('Внешнее хранилище не обеспечивает права доступа 0700.');
    }
    $realDir = realpath($dir);
    if ($realDir === false || dch_path_is_within($realDir, $base)) {
        throw new RuntimeException('Внешнее хранилище должно находиться за пределами корня сайта.');
    }
    return $realDir;
}

/**
 * Verify that direct HTTP access to the file types used by the private store is
 * blocked. Do not use .txt here: Timeweb's Nginx serves .txt as static content
 * before Apache, so Apache .htaccess rules do not apply to that probe. The
 * actual store uses .key/.log/.bak/.tmp files, which are checked individually.
 * A .php probe also confirms that executable files are denied, not executed.
 * The probe files are world-readable on purpose so the check tests the web
 * server's access policy rather than relying only on their Unix file mode.
 */
function dch_verify_internal_private_http_block(string $baseDir, string $privateDir): void
{
    if (!dch_is_secure_key_setup_transport()) {
        throw new RuntimeException('Для проверки внутреннего хранилища требуется HTTPS.');
    }
    $domain = dch_get_setup_request_domain();
    $ip = gethostbyname($domain);
    if (!is_string($ip) || $ip === $domain
        || filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
        throw new RuntimeException('Не удалось безопасно определить публичный IPv4-адрес домена для проверки закрытого хранилища.');
    }

    $base = realpath($baseDir);
    $realDir = realpath($privateDir);
    if ($base === false || $realDir === false || !dch_path_is_within($realDir, $base) || $realDir === $base) {
        throw new RuntimeException('Внутреннее хранилище находится вне ожидаемой директории сайта.');
    }
    $relative = str_replace(DIRECTORY_SEPARATOR, '/', ltrim(substr($realDir, strlen($base)), DIRECTORY_SEPARATOR));
    if ($relative === '' || strpos($relative, '..') !== false) {
        throw new RuntimeException('Не удалось сформировать путь проверки внутреннего хранилища.');
    }

    $scriptName = str_replace('\\', '/', (string) ($_SERVER['SCRIPT_NAME'] ?? '/cloud-agent/handler.php'));
    $scriptDir = dirname($scriptName);
    $scriptPrefix = ($scriptDir === '.' || $scriptDir === '/' || $scriptDir === '\\') ? '' : '/' . trim($scriptDir, '/');
    $probeExtensions = ['key', 'log', 'bak', 'tmp', 'php'];
    $probeFiles = [];
    $probeNames = [];
    try {
        foreach ($probeExtensions as $extension) {
            $probeName = 'dch-access-probe-' . bin2hex(random_bytes(10)) . '.' . $extension;
            $probePath = $realDir . DIRECTORY_SEPARATOR . $probeName;
            $token = 'DCH_PRIVATE_PROBE_' . bin2hex(random_bytes(24));
            if ($extension === 'php') {
                $content = "<?php header('Content-Type: text/plain'); echo '" . $token . "'; exit;\n";
            } else {
                $content = $token;
            }
            if (@file_put_contents($probePath, $content, LOCK_EX) === false || !@chmod($probePath, 0644)) {
                @unlink($probePath);
                throw new RuntimeException('Не удалось создать файл проверки HTTP-доступа (' . $extension . ') во внутреннем хранилище.');
            }
            $probeFiles[] = $probePath;
            $probeNames[] = $probeName;
        }

        foreach ($probeNames as $probeName) {
            $segments = array_merge(
                array_filter(explode('/', trim($scriptPrefix, '/')), static fn($v) => $v !== ''),
                explode('/', $relative),
                [$probeName]
            );
            $requestPath = '/' . implode('/', array_map('rawurlencode', $segments));
            $status = 0;

            if (function_exists('curl_init')) {
                // Pin the request to the validated public IPv4. TLS verifies the
                // hostname, and redirects/proxies are disabled deliberately.
                $url = 'https://' . $domain . $requestPath;
                $ch = curl_init($url);
                if ($ch === false) {
                    throw new RuntimeException('Не удалось инициализировать HTTPS-проверку внутреннего хранилища.');
                }
                $bodyBytes = 0;
                curl_setopt_array($ch, [
                    CURLOPT_RETURNTRANSFER => false,
                    CURLOPT_FOLLOWLOCATION => false,
                    CURLOPT_MAXREDIRS => 0,
                    CURLOPT_CONNECTTIMEOUT => 6,
                    CURLOPT_TIMEOUT => 8,
                    CURLOPT_SSL_VERIFYPEER => true,
                    CURLOPT_SSL_VERIFYHOST => 2,
                    CURLOPT_RESOLVE => [$domain . ':443:' . $ip],
                    CURLOPT_PROXY => '',
                    CURLOPT_HTTPHEADER => ['Cache-Control: no-cache', 'Accept: text/plain'],
                    CURLOPT_USERAGENT => 'DeepSeekChat-Private-Storage-Check/1.1',
                    CURLOPT_WRITEFUNCTION => static function ($handle, string $chunk) use (&$bodyBytes): int {
                        $bodyBytes += strlen($chunk);
                        return ($bodyBytes <= 8192) ? strlen($chunk) : 0;
                    },
                ]);
                curl_exec($ch);
                $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
                $curlError = curl_error($ch);
                curl_close($ch);
                if ($status === 0) {
                    throw new RuntimeException('Не удалось выполнить HTTPS-проверку внутреннего хранилища (' . $probeName . '): ' . ($curlError !== '' ? $curlError : 'соединение недоступно') . '.');
                }
            } elseif (function_exists('stream_socket_client')) {
                $context = stream_context_create(['ssl' => [
                    'verify_peer' => true,
                    'verify_peer_name' => true,
                    'peer_name' => $domain,
                    'SNI_enabled' => true,
                    'SNI_server_name' => $domain,
                    'allow_self_signed' => false,
                ]]);
                $errno = 0;
                $errstr = '';
                $socket = @stream_socket_client('tls://' . $ip . ':443', $errno, $errstr, 6, STREAM_CLIENT_CONNECT, $context);
                if (!is_resource($socket)) {
                    throw new RuntimeException('Не удалось выполнить HTTPS-проверку внутреннего хранилища (' . $probeName . '): ' . ($errstr !== '' ? $errstr : 'соединение недоступно') . '.');
                }
                try {
                    stream_set_timeout($socket, 6);
                    $request = "GET {$requestPath} HTTP/1.1\r\n"
                        . "Host: {$domain}\r\n"
                        . "User-Agent: DeepSeekChat-Private-Storage-Check/1.1\r\n"
                        . "Accept: text/plain\r\n"
                        . "Cache-Control: no-cache\r\n"
                        . "Connection: close\r\n\r\n";
                    if (@fwrite($socket, $request) === false) {
                        throw new RuntimeException('Не удалось отправить HTTPS-проверку внутреннего хранилища (' . $probeName . ').');
                    }
                    $headers = '';
                    while (strpos($headers, "\r\n\r\n") === false && strlen($headers) < 16384 && !feof($socket)) {
                        $chunk = @fread($socket, 2048);
                        if ($chunk === false || $chunk === '') {
                            $meta = stream_get_meta_data($socket);
                            if (!empty($meta['timed_out'])) {
                                throw new RuntimeException('Истекло время проверки HTTP-защиты внутреннего хранилища (' . $probeName . ').');
                            }
                            break;
                        }
                        $headers .= $chunk;
                    }
                    if (!preg_match('/\\AHTTP\\/\\d(?:\\.\\d)?\\s+(\\d{3})\\b/', $headers, $m)) {
                        throw new RuntimeException('Веб-сервер не вернул корректный HTTP-статус при проверке хранилища (' . $probeName . ').');
                    }
                    $status = (int) $m[1];
                } finally {
                    @fclose($socket);
                }
            } else {
                throw new RuntimeException('Хостинг отключил cURL и stream_socket_client; нельзя проверить HTTP-защиту внутреннего хранилища.');
            }

            if ($status !== 403 && $status !== 404) {
                throw new RuntimeException('Веб-сервер не подтвердил блокировку внутреннего хранилища для файла .' . pathinfo($probeName, PATHINFO_EXTENSION) . ' (HTTP ' . $status . ').');
            }
        }
    } finally {
        foreach ($probeFiles as $probePath) {
            if (is_file($probePath) && !is_link($probePath)) {
                @unlink($probePath);
            }
        }
    }
}

/** Prepare a private directory inside the document root, but only if HTTP denies it. */
function dch_prepare_internal_private_directory(string $baseDir, string $base): string
{
    $dirName = '.deepseekchat-private-' . substr(hash('sha256', $base), 0, 16);
    $dir = $base . DIRECTORY_SEPARATOR . $dirName;
    if (is_link($dir)) {
        throw new RuntimeException('Внутреннее закрытое хранилище является символической ссылкой.');
    }
    if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
        throw new RuntimeException('Не удалось создать резервное закрытое хранилище внутри сайта.');
    }
    if (!@chmod($dir, 0700)) {
        throw new RuntimeException('Не удалось установить права 0700 для внутреннего хранилища.');
    }
    $mode = @fileperms($dir);
    $realDir = realpath($dir);
    if ($mode === false || (($mode & 0077) !== 0) || $realDir === false
        || !dch_path_is_within($realDir, $base) || $realDir === $base || is_link($dir)) {
        throw new RuntimeException('Внутреннее хранилище не имеет безопасных прав или расположения.');
    }

    $relative = $dirName;
    dch_ensure_apache_deny_rules($baseDir, [$relative]);
    $htaccess = $realDir . DIRECTORY_SEPARATOR . '.htaccess';
    $rules = is_file($htaccess) && !is_link($htaccess) ? (string) @file_get_contents($htaccess) : '';
    if (strpos($rules, 'Require all denied') === false || strpos($rules, 'Deny from all') === false) {
        throw new RuntimeException('Не удалось подтвердить правила запрета Apache для внутреннего хранилища.');
    }

    $indexPath = $realDir . DIRECTORY_SEPARATOR . 'index.php';
    if (is_link($indexPath)) {
        throw new RuntimeException('Индексный файл внутреннего хранилища является символической ссылкой.');
    }
    if (!is_file($indexPath)) {
        $indexSource = "<?php\nhttp_response_code(404);\nheader('Cache-Control: no-store');\nexit;\n";
        if (@file_put_contents($indexPath, $indexSource, LOCK_EX) === false || !@chmod($indexPath, 0600)) {
            throw new RuntimeException('Не удалось создать защитный индекс внутреннего хранилища.');
        }
    }

    // IIS/Windows hosting equivalent. Nginx is verified separately by the HTTPS probe.
    $webConfigPath = $realDir . DIRECTORY_SEPARATOR . 'web.config';
    if (is_link($webConfigPath)) {
        throw new RuntimeException('Файл web.config внутреннего хранилища является символической ссылкой.');
    }
    if (!is_file($webConfigPath)) {
        $webConfig = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration><system.webServer><security><authorization><remove users=\"*\" roles=\"\" verbs=\"\" /><add accessType=\"Deny\" users=\"*\" /></authorization></security></system.webServer></configuration>\n";
        if (@file_put_contents($webConfigPath, $webConfig, LOCK_EX) === false || !@chmod($webConfigPath, 0644)) {
            throw new RuntimeException('Не удалось создать правила запрета IIS для внутреннего хранилища.');
        }
    }

    $verificationMarker = $realDir . DIRECTORY_SEPARATOR . '.handler-private-http-verified';
    $expectedMarker = "DCH_PRIVATE_HTTP_BLOCK_V1\n" . hash('sha256', $realDir . "\n" . $base) . "\n";
    $verified = !is_link($verificationMarker) && is_file($verificationMarker)
        && hash_equals($expectedMarker, (string) @file_get_contents($verificationMarker));
    if (!$verified) {
        dch_verify_internal_private_http_block($baseDir, $realDir);
        $tmp = @tempnam($realDir, '.private-verify-');
        if ($tmp === false) {
            throw new RuntimeException('Не удалось сохранить отметку проверки внутреннего хранилища.');
        }
        try {
            if (@file_put_contents($tmp, $expectedMarker, LOCK_EX) === false || !@chmod($tmp, 0600)
                || !@rename($tmp, $verificationMarker) || !@chmod($verificationMarker, 0600)) {
                throw new RuntimeException('Не удалось зафиксировать проверенную HTTP-защиту внутреннего хранилища.');
            }
        } finally {
            if (is_file($tmp)) { @unlink($tmp); }
        }
    }

    return $realDir;
}

function dch_private_key_directory(string $baseDir): string
{
    $base = realpath($baseDir);
    if ($base === false || !is_dir($base)) {
        throw new RuntimeException('Не удалось определить корень сайта для хранилища ключа.');
    }

    $internalName = '.deepseekchat-private-' . substr(hash('sha256', $base), 0, 16);
    $internalPath = $base . DIRECTORY_SEPARATOR . $internalName;

    // Once an internal store actually contains a key, a one-time bootstrap
    // marker, or a successful HTTP-protection marker, keep using it. An empty
    // directory left by a failed probe is NOT sticky: try the external store
    // again on the next request in case the hosting permissions were fixed.
    $internalEstablished = is_dir($internalPath) && !is_link($internalPath)
        && (is_file($internalPath . DIRECTORY_SEPARATOR . 'dch_hosting_api.key')
            || is_file($internalPath . DIRECTORY_SEPARATOR . 'dch_updater_api.key')
            || is_file($internalPath . DIRECTORY_SEPARATOR . 'handler_api.key')
            || is_file($internalPath . DIRECTORY_SEPARATOR . '.handler-key-bootstrap.used')
            || is_file($internalPath . DIRECTORY_SEPARATOR . '.handler-private-http-verified'));
    if ($internalEstablished) {
        $real = dch_prepare_internal_private_directory($baseDir, $base);
        $GLOBALS['__DCH_PRIVATE_STORE_MODE'] = 'internal_verified';
        return $real;
    }

    $configured = getenv('DCH_HANDLER_PRIVATE_DIR');
    if (is_string($configured) && trim($configured) !== '') {
        $dir = trim($configured);
        $isAbsolute = $dir !== '' && ($dir[0] === DIRECTORY_SEPARATOR
            || (DIRECTORY_SEPARATOR === '\\' && preg_match('/^[A-Za-z]:\\\\/', $dir)));
        if (!$isAbsolute) {
            error_log('[DCH_PRIVATE_STORE] DCH_HANDLER_PRIVATE_DIR is not absolute; trying the default external store.');
            $dir = dirname($base) . DIRECTORY_SEPARATOR . '.deepseekchat-handler-' . substr(hash('sha256', $base), 0, 16);
        }
    } else {
        $dir = dirname($base) . DIRECTORY_SEPARATOR . '.deepseekchat-handler-' . substr(hash('sha256', $base), 0, 16);
    }

    try {
        $real = dch_prepare_external_private_directory($dir, $base);
        $GLOBALS['__DCH_PRIVATE_STORE_MODE'] = 'external';
        return $real;
    } catch (Throwable $externalError) {
        // Keep the detailed reason in the server log; never expose paths to clients.
        error_log('[DCH_PRIVATE_STORE_EXTERNAL] ' . $externalError->getMessage());
    }

    $real = dch_prepare_internal_private_directory($baseDir, $base);
    $GLOBALS['__DCH_PRIVATE_STORE_MODE'] = 'internal_verified';
    error_log('[DCH_PRIVATE_STORE] Using verified in-site private storage because external storage is unavailable.');
    return $real;
}
function dch_write_private_key(string $baseDir, string $apiKey): string
{
    dch_validate_api_key($apiKey);
    $dir = dch_private_key_directory($baseDir);
    $path = $dir . DIRECTORY_SEPARATOR . 'handler_api.key';
    if (is_link($path)) {
        throw new RuntimeException('Файл закрытого ключа не может быть символической ссылкой.');
    }
    if (file_exists($path)) {
        throw new RuntimeException('Ключ уже существует; автоматическая перезапись запрещена.');
    }

    $tmp = @tempnam($dir, '.key-');
    if ($tmp === false) {
        throw new RuntimeException('Не удалось создать временный файл ключа.');
    }
    try {
        if (@file_put_contents($tmp, trim($apiKey) . "\n", LOCK_EX) === false || !@chmod($tmp, 0600)) {
            throw new RuntimeException('Не удалось безопасно записать файл ключа.');
        }
        if (!@rename($tmp, $path)) {
            throw new RuntimeException('Не удалось атомарно установить файл ключа.');
        }
        @chmod($path, 0600);
    } finally {
        if (is_file($tmp)) {
            @unlink($tmp);
        }
    }
    return $path;
}

/**
 * Read the old PHP return-file as data (never include/eval it), migrate it to
 * a private file outside web-root, and preserve the same client-facing key.
 */
function dch_load_or_migrate_api_key(string $baseDir, string $legacyKeyFile, bool $allowFirstRunProvision = false, string $requestDomain = ''): array
{
    $dir = dch_private_key_directory($baseDir);
    $hostingPath = $dir . DIRECTORY_SEPARATOR . 'dch_hosting_api.key';
    if (is_link($hostingPath)) {
        throw new RuntimeException('Файл единого ключа хостинга является символической ссылкой.');
    }
    if (is_file($hostingPath)) {
        $hostingKey = trim((string) @file_get_contents($hostingPath));
        $hostingDomain = dch_validate_api_key($hostingKey);
        if (!@chmod($hostingPath, 0600)) {
            throw new RuntimeException('Не удалось установить права 0600 для единого ключа хостинга.');
        }
        return [
            'key' => $hostingKey,
            'domain' => $hostingDomain,
            'private_dir' => $dir,
            'regenerated' => false,
            'was_corrupted' => false,
            'migrated' => false,
            'key_source' => 'unified_hosting_key',
        ];
    }
    $privatePath = $dir . DIRECTORY_SEPARATOR . 'handler_api.key';
    $legacyExists = file_exists($legacyKeyFile) || is_link($legacyKeyFile);

    // Preferred deployment: inject the key through the PHP-FPM/Apache environment.
    // proc_open() below passes an explicit allowlisted environment to the executor,
    // so this variable is not copied into the child PHP process environment.
    $environmentKey = getenv('DCH_HANDLER_API_KEY');
    if (is_string($environmentKey) && trim($environmentKey) !== '') {
        $key = trim($environmentKey);
        $domain = dch_validate_api_key($key);
        if ($legacyExists) {
            if (is_link($legacyKeyFile) || !is_file($legacyKeyFile)) {
                throw new RuntimeException('Обнаружен небезопасный legacy-файл ключа.');
            }
            $legacyRaw = (string) @file_get_contents($legacyKeyFile);
            if (!preg_match("~\\A\\s*<\\?php\\s*return\\s+'([a-f0-9]{64}\\.[A-Za-z0-9+/=]+\\.[a-f0-9]{64})';\\s*\\z~D", $legacyRaw, $m)
                || !hash_equals($key, $m[1])) {
                throw new RuntimeException('Переменная DCH_HANDLER_API_KEY и legacy-файл не совпадают.');
            }
            if (!@unlink($legacyKeyFile)) {
                throw new RuntimeException('Не удалось удалить старую копию ключа из web-root.');
            }
        }
        // Remove any stale file copy so the environment remains the sole source.
        if (is_file($privatePath) && !is_link($privatePath)) {
            $stored = trim((string) @file_get_contents($privatePath));
            if (!hash_equals($key, $stored) || !@unlink($privatePath)) {
                throw new RuntimeException('Файл ключа не совпадает с DCH_HANDLER_API_KEY.');
            }
        }
        return ['key' => $key, 'domain' => $domain, 'private_dir' => $dir, 'regenerated' => false, 'was_corrupted' => false, 'migrated' => false, 'key_source' => 'environment'];
    }

    if (is_link($privatePath)) {
        throw new RuntimeException('Файл закрытого ключа является символической ссылкой.');
    }

    if (is_file($privatePath)) {
        $key = trim((string) @file_get_contents($privatePath));
        dch_validate_api_key($key);
        if (!@chmod($privatePath, 0600)) {
            throw new RuntimeException('Не удалось установить права 0600 для файла ключа.');
        }
        if ($legacyExists) {
            if (is_link($legacyKeyFile) || !is_file($legacyKeyFile)) {
                throw new RuntimeException('Обнаружен небезопасный legacy-файл ключа.');
            }
            $legacyRaw = (string) @file_get_contents($legacyKeyFile);
            if (!preg_match("~\\A\\s*<\\?php\\s*return\\s+'([a-f0-9]{64}\\.[A-Za-z0-9+/=]+\\.[a-f0-9]{64})';\\s*\\z~D", $legacyRaw, $m)
                || !hash_equals($key, $m[1])) {
                throw new RuntimeException('Legacy-файл и закрытый ключ не совпадают. Требуется ручная проверка.');
            }
            if (!@unlink($legacyKeyFile)) {
                throw new RuntimeException('Не удалось удалить старую копию API-ключа из web-root.');
            }
        }
        return ['key' => $key, 'domain' => dch_validate_api_key($key), 'private_dir' => $dir, 'regenerated' => false, 'was_corrupted' => false, 'migrated' => false];
    }

    if (!$legacyExists) {
        if (!$allowFirstRunProvision) {
            throw new RuntimeException('API-ключ не настроен. Откройте handler.php первым браузерным запросом по HTTPS для однократной первичной настройки.');
        }
        if ($requestDomain === '') {
            throw new RuntimeException('Не удалось определить домен для первичного API-ключа.');
        }
        return dch_create_first_run_api_key($dir, $requestDomain);
    }
    if (is_link($legacyKeyFile) || !is_file($legacyKeyFile)) {
        throw new RuntimeException('Legacy-файл API-ключа небезопасен.');
    }

    $legacyRaw = (string) @file_get_contents($legacyKeyFile);
    if (!preg_match("~\\A\\s*<\\?php\\s*return\\s+'([a-f0-9]{64}\\.[A-Za-z0-9+/=]+\\.[a-f0-9]{64})';\\s*\\z~D", $legacyRaw, $m)) {
        throw new RuntimeException('Legacy-файл API-ключа повреждён; автоматическое выполнение отключено.');
    }
    $key = $m[1];
    $domain = dch_validate_api_key($key);

    $tmp = @tempnam($dir, '.migrate-');
    if ($tmp === false) {
        throw new RuntimeException('Не удалось создать временный файл миграции ключа.');
    }
    try {
        if (@file_put_contents($tmp, $key . "\n", LOCK_EX) === false || !@chmod($tmp, 0600)) {
            throw new RuntimeException('Не удалось записать закрытый API-ключ.');
        }
        if (!@rename($tmp, $privatePath)) {
            throw new RuntimeException('Не удалось перенести API-ключ за пределы web-root.');
        }
        @chmod($privatePath, 0600);
    } finally {
        if (is_file($tmp)) {
            @unlink($tmp);
        }
    }

    if (!@unlink($legacyKeyFile)) {
        @unlink($privatePath);
        throw new RuntimeException('Не удалось удалить старую копию API-ключа из web-root; миграция отменена.');
    }

    return ['key' => $key, 'domain' => $domain, 'private_dir' => $dir, 'regenerated' => false, 'was_corrupted' => false, 'migrated' => true];
}



/** Move legacy handler logs outside web-root and set owner-only access. */
function dch_migrate_private_artifact(string $sourcePath, string $privateDir, string $targetName): void
{
    if (!preg_match('/^[a-zA-Z0-9_.-]{1,80}$/D', $targetName)) {
        throw new RuntimeException('Недопустимое имя приватного артефакта.');
    }
    if (!file_exists($sourcePath) && !is_link($sourcePath)) {
        return;
    }
    if (is_link($sourcePath) || !is_file($sourcePath)) {
        throw new RuntimeException('Старый приватный артефакт имеет небезопасный тип.');
    }
    $target = rtrim($privateDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . $targetName;
    if (is_link($target)) {
        throw new RuntimeException('Целевой приватный артефакт является символической ссылкой.');
    }
    if (file_exists($target)) {
        $suffix = bin2hex(random_bytes(4));
        $target .= '.' . $suffix;
    }
    if (!@copy($sourcePath, $target) || !@chmod($target, 0600)) {
        @unlink($target);
        throw new RuntimeException('Не удалось перенести старый лог за пределы web-root.');
    }
    if (!@unlink($sourcePath)) {
        @unlink($target);
        throw new RuntimeException('Не удалось удалить старую копию лога из web-root.');
    }
}

/** Add server-level denial rules for implementation-only directories on Apache. */
function dch_ensure_apache_deny_rules(string $baseDir, array $directories): array
{
    $created = [];
    $base = realpath($baseDir);
    if ($base === false) {
        throw new RuntimeException('Не удалось определить корень сайта.');
    }
    $rules = "\n# BEGIN DEEPSEEKCHAT PRIVATE DIRECTORY\n"
        . "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n"
        . "<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n"
        . "# END DEEPSEEKCHAT PRIVATE DIRECTORY\n";
    foreach ($directories as $relative) {
        $relative = dch_normalize_relative_path((string) $relative, []);
        $dir = $base . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $relative);
        if (is_link($dir)) {
            throw new RuntimeException('Защищаемая директория не может быть символической ссылкой.');
        }
        if (!is_dir($dir) && !@mkdir($dir, 0755, true) && !is_dir($dir)) {
            throw new RuntimeException('Не удалось создать защищаемую директорию.');
        }
        $real = realpath($dir);
        if ($real === false || !dch_path_is_within($real, $base) || is_link($dir)) {
            throw new RuntimeException('Защищаемая директория выходит за пределы сайта.');
        }
        $file = $real . DIRECTORY_SEPARATOR . '.htaccess';
        if (is_link($file)) {
            throw new RuntimeException('Файл .htaccess в защищаемой директории является ссылкой.');
        }
        $existing = is_file($file) ? (string) @file_get_contents($file) : '';
        if (strpos($existing, '# BEGIN DEEPSEEKCHAT PRIVATE DIRECTORY') === false) {
            $tmp = @tempnam($real, '.dch-deny-');
            if ($tmp === false) {
                throw new RuntimeException('Не удалось создать файл правил доступа.');
            }
            try {
                $body = rtrim($existing) . $rules;
                if (@file_put_contents($tmp, $body, LOCK_EX) === false || !@chmod($tmp, 0644)
                    || !@rename($tmp, $file)) {
                    throw new RuntimeException('Не удалось установить правила запрета HTTP-доступа.');
                }
            } finally {
                if (is_file($tmp)) { @unlink($tmp); }
            }
        }
        $created[] = $relative;
    }
    return $created;
}

function dch_generate_api_key(string $domain): string
{
    $domain = strtolower(rtrim(trim($domain), '.'));
    if (!preg_match('/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/D', $domain)) {
        throw new RuntimeException('Укажите корректный DNS-домен без схемы, пути и порта.');
    }
    return bin2hex(random_bytes(32)) . '.' . base64_encode($domain) . '.' . bin2hex(random_bytes(32));
}


/** True only for a top-level browser navigation to handler.php. */
function dch_is_first_browser_handler_visit(): bool
{
    return ($_SERVER['REQUEST_METHOD'] ?? '') === 'GET'
        && stripos((string) ($_SERVER['HTTP_ACCEPT'] ?? ''), 'text/html') !== false;
}

/** Require TLS for first-run key generation and one-time display. */
function dch_is_secure_key_setup_transport(): bool
{
    $isHttps = (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off')
        || (string) ($_SERVER['SERVER_PORT'] ?? '') === '443';
    if (!$isHttps && getenv('DCH_TRUST_PROXY_HTTPS') === '1') {
        $forwardedProto = strtolower(trim(explode(',', (string) ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? ''))[0]));
        $isHttps = ($forwardedProto === 'https');
    }
    return $isHttps;
}

/** Extract and validate the exact DNS host to which the first key is bound. */
function dch_get_setup_request_domain(): string
{
    $rawHost = trim((string) ($_SERVER['HTTP_HOST'] ?? $_SERVER['SERVER_NAME'] ?? ''));
    if ($rawHost === '' || strlen($rawHost) > 300
        || preg_match('~[\x00-\x20/\\\\@?#]~', $rawHost)) {
        throw new RuntimeException('Не удалось безопасно определить домен первого запуска.');
    }
    $parsed = parse_url('https://' . $rawHost);
    $domain = strtolower(rtrim((string) ($parsed['host'] ?? ''), '.'));
    if ($domain === ''
        || !preg_match('/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/D', $domain)) {
        throw new RuntimeException('HTTP Host не является корректным DNS-доменом.');
    }
    return $domain;
}

/** Return the new key only to the one request which created it. */
function dch_create_first_run_api_key(string $privateDir, string $domain): array
{
    $privatePath = $privateDir . DIRECTORY_SEPARATOR . 'handler_api.key';
    $lockPath = $privateDir . DIRECTORY_SEPARATOR . '.handler-key-bootstrap.lock';
    if (is_link($lockPath)) {
        throw new RuntimeException('Файл блокировки первичной настройки является символической ссылкой.');
    }
    $lock = @fopen($lockPath, 'c');
    if (!is_resource($lock)) {
        throw new RuntimeException('Не удалось открыть блокировку первичной настройки ключа.');
    }
    @chmod($lockPath, 0600);
    if (!@flock($lock, LOCK_EX)) {
        @fclose($lock);
        throw new RuntimeException('Не удалось заблокировать первичную настройку ключа.');
    }

    try {
        clearstatcache(true, $privatePath);
        if (is_link($privatePath)) {
            throw new RuntimeException('Файл закрытого ключа является символической ссылкой.');
        }
        if (file_exists($privatePath)) {
            if (!is_file($privatePath)) {
                throw new RuntimeException('Путь закрытого ключа занят объектом недопустимого типа.');
            }
            $existingKey = trim((string) @file_get_contents($privatePath));
            $existingDomain = dch_validate_api_key($existingKey);
            if (!@chmod($privatePath, 0600)) {
                throw new RuntimeException('Не удалось установить права 0600 для существующего ключа.');
            }
            return [
                'key' => $existingKey,
                'domain' => $existingDomain,
                'private_dir' => $privateDir,
                'regenerated' => false,
                'was_corrupted' => false,
                'migrated' => false,
                'created' => false,
            ];
        }

        $usedMarker = $privateDir . DIRECTORY_SEPARATOR . '.handler-key-bootstrap.used';
        if (is_link($usedMarker) || file_exists($usedMarker)) {
            throw new RuntimeException('Первичная настройка уже выполнялась. Автоматическое создание нового ключа запрещено; используйте отдельную контролируемую процедуру ротации.');
        }

        $key = dch_generate_api_key($domain);
        $tmp = @tempnam($privateDir, '.first-key-');
        if ($tmp === false) {
            throw new RuntimeException('Не удалось создать временный файл первичного ключа.');
        }
        try {
            if (@file_put_contents($tmp, $key . "\n", LOCK_EX) === false || !@chmod($tmp, 0600)) {
                throw new RuntimeException('Не удалось безопасно записать первичный API-ключ.');
            }
            // rename is atomic within the private directory; the exclusive lock
            // prevents two first-run requests from replacing each other's key.
            if (!@rename($tmp, $privatePath)) {
                throw new RuntimeException('Не удалось атомарно сохранить первичный API-ключ.');
            }
            if (!@chmod($privatePath, 0600)) {
                @unlink($privatePath);
                throw new RuntimeException('Не удалось установить права 0600 для первичного ключа.');
            }
            $stored = trim((string) @file_get_contents($privatePath));
            if (!hash_equals($key, $stored)) {
                @unlink($privatePath);
                throw new RuntimeException('Проверка сохранённого первичного API-ключа не пройдена.');
            }
            $markerTmp = @tempnam($privateDir, '.bootstrap-used-');
            if ($markerTmp === false) {
                @unlink($privatePath);
                throw new RuntimeException('Не удалось создать отметку однократной первичной настройки.');
            }
            try {
                if (@file_put_contents($markerTmp, gmdate('c') . "\n", LOCK_EX) === false
                    || !@chmod($markerTmp, 0600)
                    || !@rename($markerTmp, $usedMarker)
                    || !@chmod($usedMarker, 0600)) {
                    @unlink($privatePath);
                    throw new RuntimeException('Не удалось зафиксировать однократное создание первичного ключа.');
                }
            } finally {
                if (is_file($markerTmp)) { @unlink($markerTmp); }
            }
        } finally {
            if (is_file($tmp)) {
                @unlink($tmp);
            }
        }

        return [
            'key' => $key,
            'domain' => $domain,
            'private_dir' => $privateDir,
            'regenerated' => false,
            'was_corrupted' => false,
            'migrated' => false,
            'created' => true,
        ];
    } finally {
        @flock($lock, LOCK_UN);
        @fclose($lock);
    }
}

/** Emit a no-store one-time setup page. The key is never written to logs. */
function dch_render_key_setup_page(int $status, string $title, string $message, ?string $key = null): void
{
    // Clear accidental buffered output without closing the buffer; this keeps
    // headers writable until the one-time key page has been fully assembled.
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
        echo '<label for="dch-key"><strong>Новый API-ключ DeepSeekChat</strong></label>';
        echo '<textarea id="dch-key" readonly spellcheck="false">' . htmlspecialchars($key, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</textarea>';
        echo '<p class="warn"><strong>Сохраните ключ сейчас.</strong> Он показывается только в этом первом ответе и не раскрывается повторно. Так как дополнительное подтверждение отключено, первый посетитель handler.php после установки получает ключ. Поэтому откройте эту страницу самостоятельно сразу после загрузки файлов и не сообщайте адрес обработчика посторонним до настройки.</p>';
    }
    echo '</body></html>';
}


// -------------------- Site Files API v1 --------------------
// The API exposes ordinary web-root file management to the authenticated
// DeepSeekChat host gateway. It never executes worker-supplied PHP code.

function dch_fs_custom_path_rule_matches(string $candidate, string $pattern): bool
{
    if ($candidate === $pattern) {
        return true;
    }
    if (substr($pattern, -3) === '/**') {
        $prefix = substr($pattern, 0, -3);
        return $candidate === $prefix
            || strpos($candidate, $prefix . '/') === 0;
    }
    return false;
}

function dch_fs_is_protected_path(string $relativePath, bool $allowSandbox = false): bool
{
    // Match exact secret/control names, not ordinary words such as "auth" or
    // "token" that frequently occur in routes, assets, translations and code.
    $candidate = strtolower(str_replace('\\', '/', trim($relativePath, '/')));
    if ($candidate === '') {
        return false;
    }
    $parts = explode('/', $candidate);

    // Internal fallback store is secret-bearing and must never be exposed through Site Files API.
    if (isset($parts[0]) && preg_match('/^\.deepseekchat-private-[a-f0-9]{16}$/D', $parts[0])) {
        return true;
    }

    // _sandbox is intentionally unavailable through the general Site Files API.
    // The legacy PHP gateway may access it through its separately gated run path.
    if (!$allowSandbox && isset($parts[0]) && $parts[0] === '_sandbox') {
        return true;
    }

    $protectedDirectories = ['.ssh', '.gnupg', '.aws', '.azure', '.kube', 'secrets', 'credentials'];
    $protectedFiles = [
        // Handler implementation and provisioning material.
        'handler.php', 'handler_security.php', 'provision_handler_key.php',
        'api_key.php', 'api.key', 'api_key', 'api-key', 'api-key.txt', 'api_token', 'api-token', 'apikey',
        // Common, explicitly named application credentials/configuration files.
        'secret', 'secrets.php', 'secret.php', 'secret.txt', 'secrets.txt', 'secret.json', 'secrets.json',
        'credentials.php', 'credentials.json', 'database_credentials.php',
        'db_credentials.php', 'credentials.txt', 'database.php', 'database.yml', 'database.ini',
        'db.php', 'db.yml', 'db.ini', 'mysql.php', 'my.cnf', 'db_password',
        'database_password', 'mysql_password', 'password.txt', 'passwords.txt', 'passwd', 'shadow',
        'config.php', 'wp-config.php',
        // Explicit token / auth data files. A source file named auth.php is allowed.
        'auth.json', 'token', 'tokens', 'token.txt', 'tokens.txt',
        'token.json', 'tokens.json', 'access_token', 'access_token.txt',
        'access_token.json', 'access-token', 'access-token.txt', 'access-token.json',
        'refresh_token', 'refresh_token.txt', 'refresh_token.json', 'refresh-token',
        'refresh-token.txt', 'refresh-token.json', 'client_secret', 'client_secret.txt',
        'client_secret.json', 'client-secret', 'client-secret.json', 'service-account.json', 'service_account.json',
        'application_default_credentials.json',
        // SSH trust/authorization files.
        'authorized_keys', 'known_hosts',
    ];
    $safeEnvTemplates = [
        '.env.example', '.env.sample', '.env.template', '.env.dist', '.env.defaults',
    ];

    foreach ($parts as $part) {
        if (in_array($part, $protectedDirectories, true)
            || in_array($part, $protectedFiles, true)) {
            return true;
        }

        // Real environment files remain protected; common checked-in templates
        // are intentionally allowed so normal development workflows keep working.
        if ($part === '.env' || (strpos($part, '.env.') === 0 && !in_array($part, $safeEnvTemplates, true))) {
            return true;
        }

        // Private-key files. Public SSH keys (*.pub) are not credentials and stay usable.
        if (preg_match('/^id_(rsa|ed25519)(?:$|[._-])/', $part) && !preg_match('/\.pub$/', $part)) {
            return true;
        }
        if (preg_match('/\.(pem|key|p12|pfx|keystore)$/', $part)) {
            return true;
        }
    }

    // Explicit owner-approved paths override only the host-specific deny manifest.
    // The hard-coded secret/control checks above are final and cannot be overridden:
    // in particular any file named db.php remains inaccessible.
    static $customAllowedPaths = null;
    if ($customAllowedPaths === null) {
        $customAllowedPaths = [];
        $privateDir = (string) ($GLOBALS['__DCH_PRIVATE_DIR'] ?? '');
        if ($privateDir !== '') {
            $allowManifest = rtrim($privateDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'allowed_site_paths.json';
            if (file_exists($allowManifest) || is_link($allowManifest)) {
                if (is_link($allowManifest) || !is_file($allowManifest) || (int) @filesize($allowManifest) > 65536) {
                    throw new RuntimeException('Allowed-path manifest is not a safe regular file.');
                }
                $decoded = json_decode((string) @file_get_contents($allowManifest), true);
                if (!is_array($decoded) || array_values($decoded) !== $decoded) {
                    throw new RuntimeException('Allowed-path manifest must be a JSON array of paths.');
                }
                foreach ($decoded as $entry) {
                    if (!is_string($entry) || $entry === '' || strlen($entry) > 1024
                        || strpos($entry, "\0") !== false || strpos($entry, '\\') !== false
                        || $entry[0] === '/' || strpos($entry, '..') !== false
                        || preg_match('/[\x00-\x1F\x7F]/', $entry)) {
                        throw new RuntimeException('Allowed-path manifest contains an invalid path.');
                    }
                    $pattern = strtolower(rtrim($entry, '/'));
                    $base = (substr($pattern, -3) === '/**') ? substr($pattern, 0, -3) : $pattern;
                    if ($base === '' || strpos($base, '*') !== false) {
                        throw new RuntimeException('Allowed-path manifest supports only exact paths and /** subtree rules.');
                    }
                    $segments = explode('/', $base);
                    if (in_array('', $segments, true) || in_array('.', $segments, true) || in_array('..', $segments, true)) {
                        throw new RuntimeException('Allowed-path manifest contains an invalid path segment.');
                    }
                    $customAllowedPaths[] = $pattern;
                }
            }
        }
    }
    foreach ($customAllowedPaths as $pattern) {
        if (dch_fs_custom_path_rule_matches($candidate, $pattern)) {
            return false;
        }
    }

    // Hosting-specific secrets can be protected by exact path or explicit subtree
    // patterns in a manifest stored outside the web-root.
    static $customProtectedPaths = null;
    if ($customProtectedPaths === null) {
        $customProtectedPaths = [];
        $privateDir = (string) ($GLOBALS['__DCH_PRIVATE_DIR'] ?? '');
        if ($privateDir !== '') {
            $manifest = rtrim($privateDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'protected_site_paths.json';
            if (file_exists($manifest) || is_link($manifest)) {
                if (is_link($manifest) || !is_file($manifest) || (int) @filesize($manifest) > 65536) {
                    throw new RuntimeException('Protected-path manifest is not a safe regular file.');
                }
                $decoded = json_decode((string) @file_get_contents($manifest), true);
                if (!is_array($decoded) || array_values($decoded) !== $decoded) {
                    throw new RuntimeException('Protected-path manifest must be a JSON array of paths.');
                }
                foreach ($decoded as $entry) {
                    if (!is_string($entry) || $entry === '' || strlen($entry) > 1024
                        || strpos($entry, "\0") !== false || strpos($entry, '\\') !== false
                        || $entry[0] === '/' || strpos($entry, '..') !== false) {
                        throw new RuntimeException('Protected-path manifest contains an invalid path.');
                    }
                    $pattern = strtolower(rtrim($entry, '/'));
                    if ($pattern !== '') { $customProtectedPaths[] = $pattern; }
                }
            }
        }
    }
    foreach ($customProtectedPaths as $pattern) {
        if (dch_fs_custom_path_rule_matches($candidate, $pattern)) {
            return true;
        }
        if (substr($pattern, -2) === '/*') {
            $prefix = substr($pattern, 0, -2);
            if ($candidate === $prefix || dirname($candidate) === $prefix) {
                return true;
            }
        }
    }
    return false;
}

function dch_fs_normalize_path($value, bool $allowRoot = false): string
{
    if (!is_string($value) || strlen($value) > 1024 || strpos($value, "\0") !== false
        || preg_match('/[\x00-\x1F\x7F]/', $value)) {
        throw new RuntimeException('Недопустимый путь Site Files API.');
    }
    if ($allowRoot && ($value === '' || $value === '.')) {
        return '';
    }
    if ($value === '' || strpos($value, '\\') !== false) {
        throw new RuntimeException('Разрешены только относительные пути сайта.');
    }
    $path = dch_normalize_relative_path($value, []);
    if (dch_fs_is_protected_path($path)) {
        throw new RuntimeException('Путь относится к ключам, секретам или служебным файлам и защищён.');
    }
    return $path;
}

function dch_fs_base(string $baseDir): string
{
    $base = realpath($baseDir);
    if ($base === false || !is_dir($base)) {
        throw new RuntimeException('Корень сайта недоступен.');
    }
    return $base;
}

/** Resolve an existing path without following symlinks; optionally create parents. */
function dch_fs_resolve(string $baseDir, string $relativePath, bool $allowRoot = false, bool $createParents = false): string
{
    $base = dch_fs_base($baseDir);
    $relativePath = dch_fs_normalize_path($relativePath, $allowRoot);
    if ($relativePath === '') {
        return $base;
    }
    $segments = explode('/', $relativePath);
    $leaf = array_pop($segments);
    $current = $base;
    foreach ($segments as $segment) {
        if (dch_fs_is_protected_path($segment)) {
            throw new RuntimeException('Служебные и секретные директории защищены.');
        }
        $candidate = $current . DIRECTORY_SEPARATOR . $segment;
        clearstatcache(true, $candidate);
        if (is_link($candidate)) {
            throw new RuntimeException('Символические ссылки запрещены.');
        }
        if (!file_exists($candidate) && $createParents) {
            if (!@mkdir($candidate, 0755, false) && !is_dir($candidate)) {
                throw new RuntimeException('Не удалось создать родительскую папку.');
            }
        }
        if (!is_dir($candidate) || is_link($candidate)) {
            throw new RuntimeException('Родительский компонент пути не является обычной папкой.');
        }
        $resolved = realpath($candidate);
        if ($resolved === false || !dch_path_is_within($resolved, $base)) {
            throw new RuntimeException('Путь выходит за пределы корня сайта.');
        }
        $current = $resolved;
    }
    $target = $current . DIRECTORY_SEPARATOR . $leaf;
    clearstatcache(true, $target);
    if (is_link($target)) {
        throw new RuntimeException('Символические ссылки запрещены.');
    }
    if (file_exists($target)) {
        $real = realpath($target);
        if ($real === false || !dch_path_is_within($real, $base)) {
            throw new RuntimeException('Целевой путь выходит за пределы корня сайта.');
        }
    }
    return $target;
}

function dch_fs_mkdir_parents(string $baseDir, string $relativePath): string
{
    $base = dch_fs_base($baseDir);
    $relativePath = dch_fs_normalize_path($relativePath, false);
    $current = $base;
    foreach (explode('/', $relativePath) as $segment) {
        $candidate = $current . DIRECTORY_SEPARATOR . $segment;
        clearstatcache(true, $candidate);
        if (is_link($candidate)) {
            throw new RuntimeException('Символические ссылки запрещены.');
        }
        if (!is_dir($candidate)) {
            if (file_exists($candidate) || !@mkdir($candidate, 0755, false)) {
                throw new RuntimeException('Не удалось создать папку: путь занят или нет прав.');
            }
        }
        $real = realpath($candidate);
        if ($real === false || !dch_path_is_within($real, $base) || is_link($candidate)) {
            throw new RuntimeException('Созданная папка небезопасна.');
        }
        $current = $real;
    }
    return $current;
}

/**
 * Execute one bounded file operation. $backupCallback receives an absolute
 * regular-file path and returns the created backup's relative path or null.
 */
/** Resolve the protected site config/db.php without exposing its contents to the file API. */
function dch_db_config_path(string $baseDir): ?string
{
    $root = realpath($baseDir);
    if ($root === false || !is_dir($root)) { return null; }
    $configDir = $root . DIRECTORY_SEPARATOR . 'config';
    $candidate = $configDir . DIRECTORY_SEPARATOR . 'db.php';
    if (is_link($configDir) || is_link($candidate) || !is_file($candidate) || !is_readable($candidate)) { return null; }
    $real = realpath($candidate);
    if ($real === false || !dch_path_is_within($real, $root) || strtolower(basename($real)) !== 'db.php') { return null; }
    return $real;
}

function dch_db_config_available(string $baseDir): bool
{
    return dch_db_config_path($baseDir) !== null
        && class_exists(PDO::class)
        && in_array('mysql', PDO::getAvailableDrivers(), true);
}

/** Connect internally through the site's existing config/db.php. Credentials never leave this PHP process. */
function dch_db_context(string $baseDir, string $privateDir = ''): array
{
    if (!class_exists(PDO::class)) { throw new RuntimeException('В PHP не установлено расширение PDO.'); }
    if (!in_array('mysql', PDO::getAvailableDrivers(), true)) {
        throw new RuntimeException('На хостинге не установлен PDO-драйвер MySQL (pdo_mysql).');
    }
    $configPath = dch_db_config_path($baseDir);
    if ($configPath === null) {
        throw new RuntimeException('Защищённый файл config/db.php не найден, недоступен или расположен небезопасно.');
    }
    try {
        $config = require $configPath;
    } catch (Throwable $ignored) {
        throw new RuntimeException('Не удалось загрузить внутреннюю конфигурацию подключения к базе данных.');
    }
    if (!is_array($config) || strtolower(trim((string) ($config['driver'] ?? ''))) !== 'mysql') {
        throw new RuntimeException('config/db.php должен возвращать массив настроек MySQL.');
    }
    $host = trim((string) ($config['host'] ?? ''));
    $portRaw = (string) ($config['port'] ?? '3306');
    $database = trim((string) ($config['database'] ?? ''));
    $username = (string) ($config['username'] ?? '');
    $password = (string) ($config['password'] ?? '');
    $charset = trim((string) ($config['charset'] ?? 'utf8mb4'));
    $port = filter_var($portRaw, FILTER_VALIDATE_INT);
    if ($host === '' || !preg_match('/^[A-Za-z0-9.:\-\[\]]{1,255}$/D', $host)
        || $port === false || $port < 1 || $port > 65535
        || !preg_match('/^[A-Za-z0-9_$.-]{1,128}$/D', $database)
        || $username === '' || strlen($username) > 256 || strpos($username, "\0") !== false
        || strlen($password) > 4096 || strpos($password, "\0") !== false
        || !preg_match('/^[A-Za-z0-9_]{1,32}$/D', $charset)) {
        throw new RuntimeException('В config/db.php отсутствуют обязательные или корректные параметры подключения.');
    }
    $dsn = 'mysql:host=' . $host . ';port=' . $port . ';dbname=' . $database . ';charset=' . $charset;
    try {
        $pdo = new PDO($dsn, $username, $password, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
            PDO::ATTR_TIMEOUT => 15,
            PDO::MYSQL_ATTR_MULTI_STATEMENTS => false,
        ]);
    } catch (Throwable $connectionError) {
        throw new RuntimeException(
            'Не удалось подключиться к базе данных. Проверьте настройки config/db.php и доступность MySQL.',
            0,
            $connectionError
        );
    }
    return ['pdo' => $pdo, 'allow_write' => true, 'database' => $database];
}

function dch_db_pdo(string $baseDir, string $privateDir = ''): PDO
{
    return dch_db_context($baseDir, $privateDir)['pdo'];
}

function dch_db_quote_identifier(string $identifier, string $driver): string
{
    if ($identifier === '' || strpos($identifier, "\0") !== false) { throw new RuntimeException('Пустое или недопустимое имя поля базы данных.'); }
    if ($driver === 'mysql') { return '`' . str_replace('`', '``', $identifier) . '`'; }
    if ($driver === 'sqlsrv') { return '[' . str_replace(']', ']]', $identifier) . ']'; }
    return '"' . str_replace('"', '""', $identifier) . '"';
}

function dch_db_sql_literal(PDO $pdo, $value): string
{
    if ($value === null) { return 'NULL'; }
    if (is_bool($value)) { return $value ? '1' : '0'; }
    if (is_int($value) || is_float($value)) { return (string) $value; }
    $value = (string) $value;
    if (strpos($value, "\0") !== false || preg_match('//u', $value) !== 1) {
        return '0x' . bin2hex($value);
    }
    $quoted = $pdo->quote($value);
    if (!is_string($quoted)) { throw new RuntimeException('PDO-драйвер не смог корректно экранировать значение при экспорте.'); }
    return $quoted;
}

function dch_private_export_paths(string $privateDir, string $exportId): array
{
    if (!preg_match('/^[a-f0-9]{32}$/D', $exportId)) { throw new RuntimeException('Некорректный export_id.'); }
    $root = rtrim($privateDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'exports';
    if (is_link($root) || (!is_dir($root) && !@mkdir($root, 0700, true) && !is_dir($root))) {
        throw new RuntimeException('Не удалось подготовить закрытый каталог экспортов базы данных.');
    }
    @chmod($root, 0700);
    return [$root, $root . DIRECTORY_SEPARATOR . $exportId . '.sql', $root . DIRECTORY_SEPARATOR . $exportId . '.json'];
}

function dch_resolve_private_backup(string $privateDir, string $backupId): string
{
    if (!str_starts_with($backupId, 'private-backups/')) { throw new RuntimeException('backup_id должен ссылаться на private-backups/.'); }
    $relative = substr($backupId, strlen('private-backups/'));
    $parts = explode('/', $relative);
    if ($relative === '' || strpos($relative, '\\') !== false || in_array('', $parts, true)
        || in_array('.', $parts, true) || in_array('..', $parts, true)) {
        throw new RuntimeException('Некорректный путь резервной копии.');
    }
    $backupRoot = rtrim($privateDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'backups';
    $realRoot = realpath($backupRoot);
    $candidate = $backupRoot . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $relative);
    $realFile = realpath($candidate);
    if ($realRoot === false || $realFile === false || is_link($candidate) || !is_file($realFile)
        || !dch_path_is_within($realFile, $realRoot)) {
        throw new RuntimeException('Файл резервной копии не найден или вышел за пределы закрытого хранилища.');
    }
    return $realFile;
}

function dch_restore_private_backup_to(string $privateDir, string $backupId, string $target): void
{
    $backup = dch_resolve_private_backup($privateDir, $backupId);
    $tmp = @tempnam(dirname($target), '.dch-rollback-');
    if ($tmp === false) { throw new RuntimeException('Не удалось создать временный файл отката.'); }
    try {
        if (!@copy($backup, $tmp) || (int) @filesize($tmp) !== (int) @filesize($backup)
            || !hash_equals((string) hash_file('sha256', $backup), (string) hash_file('sha256', $tmp))) {
            throw new RuntimeException('Не удалось проверить резервную копию при откате.');
        }
        @chmod($tmp, (@fileperms($target) ?: 0644) & 0777);
        if (is_link($target) || !@rename($tmp, $target)) { throw new RuntimeException('Не удалось восстановить файл из резервной копии.'); }
    } finally { if (is_file($tmp)) { @unlink($tmp); } }
}

/** Reject multiple SQL statements without treating semicolons inside quoted strings as separators. */
/**
 * Reject SQL comments in DML so comments cannot hide an effective action
 * (notably ON DUPLICATE KEY UPDATE) from dependency analysis. Comment-like
 * text inside quoted strings and identifiers remains allowed.
 */
function dch_sql_has_comments(string $sql): bool
{
    $quote = null;
    $escaped = false;
    $length = strlen($sql);
    for ($i = 0; $i < $length; $i++) {
        $ch = $sql[$i];
        $next = ($i + 1 < $length) ? $sql[$i + 1] : '';
        if ($quote !== null) {
            if ($escaped) { $escaped = false; continue; }
            if ($ch === "\\" && $quote !== chr(96)) { $escaped = true; continue; }
            if ($ch === $quote) {
                if ($next === $quote) { $i++; continue; }
                $quote = null;
            }
            continue;
        }
        if ($ch === "'" || $ch === '"' || $ch === chr(96)) {
            $quote = $ch;
            continue;
        }
        if ($ch === '#' || ($ch === '-' && $next === '-') || ($ch === '/' && $next === '*')) {
            return true;
        }
    }
    return false;
}

function dch_sql_is_single_statement(string $sql): bool
{
    $quote = null; $escaped = false; $length = strlen($sql);
    for ($i = 0; $i < $length; $i++) {
        $ch = $sql[$i]; $next = ($i + 1 < $length) ? $sql[$i + 1] : '';
        if ($quote !== null) {
            if ($escaped) { $escaped = false; continue; }
            if ($ch === "\\" && $quote !== '`') { $escaped = true; continue; }
            if ($ch === $quote) {
                if ($next === $quote) { $i++; continue; }
                $quote = null;
            }
            continue;
        }
        if ($ch === "'" || $ch === '"' || $ch === '`') { $quote = $ch; continue; }
        if ($ch === ';') {
            if (trim(substr($sql, $i + 1)) !== '') { return false; }
            return true;
        }
        if ($ch === '-' && $next === '-') { $end = strpos($sql, "\n", $i + 2); $i = ($end === false ? $length : $end); continue; }
        if ($ch === '/' && $next === '*') { $end = strpos($sql, '*/', $i + 2); if ($end === false) { return false; } $i = $end + 1; }
    }
    return $quote === null;
}

function dch_db_normalize_value($value)
{
    if (is_string($value) && preg_match('//u', $value) !== 1) {
        return ['__encoding' => 'base64', 'data' => base64_encode($value)];
    }
    if (is_resource($value)) { return '[resource omitted]'; }
    if (is_object($value)) { return '[object omitted]'; }
    return $value;
}

/** Remove an expired tree without following symbolic links. Used only inside private storage. */
function dch_private_remove_tree(string $path): void
{
    if (is_link($path) || is_file($path)) { @unlink($path); return; }
    if (!is_dir($path)) { return; }
    foreach (scandir($path) ?: [] as $name) {
        if ($name === '.' || $name === '..') { continue; }
        dch_private_remove_tree($path . DIRECTORY_SEPARATOR . $name);
    }
    @rmdir($path);
}

/** Opportunistic garbage collection for temporary state; backups are deliberately never pruned. */
function dch_private_gc(string $privateDir, ?int $now = null): array
{
    $now = $now ?? time();
    if ($privateDir === '' || !is_dir($privateDir) || is_link($privateDir)) {
        return ['ran' => false, 'reason' => 'private_store_unavailable'];
    }
    $lockPath = rtrim($privateDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'gc.lock';
    if (is_link($lockPath)) { return ['ran' => false, 'reason' => 'gc_lock_is_link']; }
    $lock = @fopen($lockPath, 'c');
    if (!is_resource($lock) || !@flock($lock, LOCK_EX | LOCK_NB)) {
        if (is_resource($lock)) { fclose($lock); }
        return ['ran' => false, 'reason' => 'gc_already_running'];
    }
    $removed = ['uploads' => 0, 'walks' => 0, 'exports' => 0, 'zip_staging' => 0];
    try {
        $lastPath = rtrim($privateDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'gc.last';
        if (is_link($lastPath)) { return ['ran' => false, 'reason' => 'gc_marker_is_link']; }
        $last = is_file($lastPath) ? (int) @file_get_contents($lastPath) : 0;
        if ($last > 0 && $now - $last < 600) { return ['ran' => false, 'reason' => 'recently_ran']; }

        $uploadRoot = $privateDir . DIRECTORY_SEPARATOR . 'uploads';
        if (is_dir($uploadRoot) && !is_link($uploadRoot)) {
            $seen = 0;
            foreach (glob($uploadRoot . DIRECTORY_SEPARATOR . '*.json') ?: [] as $metaPath) {
                if (++$seen > 500) { break; }
                if (is_link($metaPath) || !is_file($metaPath)) { continue; }
                $id = basename($metaPath, '.json');
                if (!preg_match('/^[a-f0-9]{32}$/D', $id)) { continue; }
                $meta = json_decode((string) @file_get_contents($metaPath), true);
                $updated = is_array($meta) ? (int) ($meta['updated_at'] ?? 0) : (int) @filemtime($metaPath);
                if ($updated > 0 && $now - $updated <= 86400) { continue; }
                $lockFile = $uploadRoot . DIRECTORY_SEPARATOR . $id . '.lock';
                if (is_link($lockFile)) { continue; }
                $sessionLock = @fopen($lockFile, 'c');
                if (!is_resource($sessionLock)) { continue; }
                if (@flock($sessionLock, LOCK_EX | LOCK_NB)) {
                    @unlink($uploadRoot . DIRECTORY_SEPARATOR . $id . '.part');
                    @unlink($metaPath); $removed['uploads']++;
                    @flock($sessionLock, LOCK_UN);
                    fclose($sessionLock); @unlink($lockFile);
                } else { fclose($sessionLock); }
            }
        }

        $walkRoot = $privateDir . DIRECTORY_SEPARATOR . 'walks';
        if (is_dir($walkRoot) && !is_link($walkRoot)) {
            $seen = 0;
            foreach (glob($walkRoot . DIRECTORY_SEPARATOR . '*.json') ?: [] as $metaPath) {
                if (++$seen > 500) { break; }
                if (is_link($metaPath) || !is_file($metaPath)) { continue; }
                $meta = json_decode((string) @file_get_contents($metaPath), true);
                $expires = is_array($meta) ? (int) ($meta['expires_at'] ?? 0) : 0;
                if ($expires > $now) { continue; }
                $id = basename($metaPath, '.json');
                if (!preg_match('/^[a-f0-9]{32}$/D', $id)) { continue; }
                @unlink($walkRoot . DIRECTORY_SEPARATOR . $id . '.jsonl');
                @unlink($metaPath); $removed['walks']++;
            }
        }

        $exportRoot = $privateDir . DIRECTORY_SEPARATOR . 'exports';
        if (is_dir($exportRoot) && !is_link($exportRoot)) {
            $seen = 0;
            foreach (glob($exportRoot . DIRECTORY_SEPARATOR . '*.json') ?: [] as $metaPath) {
                if (++$seen > 500) { break; }
                if (is_link($metaPath) || !is_file($metaPath)) { continue; }
                $meta = json_decode((string) @file_get_contents($metaPath), true);
                $expires = is_array($meta) ? (int) ($meta['expires_at'] ?? 0) : 0;
                if ($expires > $now) { continue; }
                $id = basename($metaPath, '.json');
                if (!preg_match('/^[a-f0-9]{32}$/D', $id)) { continue; }
                @unlink($exportRoot . DIRECTORY_SEPARATOR . $id . '.sql');
                @unlink($metaPath); $removed['exports']++;
            }
        }

        $stageRoot = $privateDir . DIRECTORY_SEPARATOR . 'zip-staging';
        if (is_dir($stageRoot) && !is_link($stageRoot)) {
            $seen = 0;
            foreach (glob($stageRoot . DIRECTORY_SEPARATOR . '*') ?: [] as $stage) {
                if (++$seen > 100) { break; }
                if (is_link($stage)) { @unlink($stage); $removed['zip_staging']++; continue; }
                if (!is_dir($stage) || $now - (int) @filemtime($stage) < 86400) { continue; }
                dch_private_remove_tree($stage); $removed['zip_staging']++;
            }
        }
        $tmp = $lastPath . '.' . bin2hex(random_bytes(4)) . '.tmp';
        if (@file_put_contents($tmp, (string) $now, LOCK_EX) !== strlen((string) $now)) { @unlink($tmp); }
        else { @chmod($tmp, 0600); @rename($tmp, $lastPath); }
        return ['ran' => true, 'removed' => $removed, 'backups_pruned' => false];
    } finally {
        @flock($lock, LOCK_UN); fclose($lock);
    }
}

/** Create a resumable MySQL/MariaDB SQL dump in private storage. It contains base tables and rows. */
function dch_db_export_create(PDO $pdo, string $driver, string $privateDir): array
{
    if ($driver !== 'mysql') {
        throw new RuntimeException('database_export_unsupported: SQL export currently supports MySQL/MariaDB PDO only.');
    }
    if ($privateDir === '' || !is_dir($privateDir) || is_link($privateDir)) {
        throw new RuntimeException('Закрытое хранилище экспортов недоступно.');
    }
    $exportId = bin2hex(random_bytes(16));
    [$exportRoot, $exportPath, $metaPath] = dch_private_export_paths($privateDir, $exportId);
    $out = @fopen($exportPath, 'xb');
    if (!is_resource($out)) { throw new RuntimeException('Не удалось создать SQL-экспорт в закрытом хранилище.'); }
    @chmod($exportPath, 0600);
    $transaction = false; $tables = []; $views = []; $rowCounts = []; $totalRows = 0;
    $write = static function (string $text) use ($out): void {
        $length = strlen($text); $offset = 0;
        while ($offset < $length) {
            $written = fwrite($out, substr($text, $offset));
            if (!is_int($written) || $written <= 0) { throw new RuntimeException('Не удалось полностью записать SQL-экспорт.'); }
            $offset += $written;
        }
    };
    try {
        $pdo->exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        $pdo->exec('START TRANSACTION WITH CONSISTENT SNAPSHOT');
        $transaction = $pdo->inTransaction();
        $write("-- DCH Site Handler SQL export v1
-- Created: " . gmdate('c') . "
SET NAMES utf8mb4;
SET FOREIGN_KEY_CHECKS=0;

");
        $objects = $pdo->query('SHOW FULL TABLES')->fetchAll(PDO::FETCH_NUM);
        foreach ($objects as $object) {
            $name = (string) ($object[0] ?? ''); $type = strtoupper((string) ($object[1] ?? 'BASE TABLE'));
            if ($name === '') { continue; }
            if ($type !== 'BASE TABLE') { $views[] = $name; continue; }
            $quoted = dch_db_quote_identifier($name, 'mysql');
            $create = $pdo->query('SHOW CREATE TABLE ' . $quoted)->fetch(PDO::FETCH_NUM);
            $createSql = (string) ($create[1] ?? '');
            if ($createSql === '') { throw new RuntimeException('Не удалось получить CREATE TABLE для ' . $name . '.'); }
            $write('DROP TABLE IF EXISTS ' . $quoted . ";
" . $createSql . ";

");
            $select = $pdo->query('SELECT * FROM ' . $quoted);
            $columns = [];
            for ($i = 0; $i < $select->columnCount(); $i++) {
                $meta = $select->getColumnMeta($i);
                $column = (string) ($meta['name'] ?? '');
                if ($column === '') { throw new RuntimeException('Не удалось определить имя столбца таблицы ' . $name . '.'); }
                $columns[] = dch_db_quote_identifier($column, 'mysql');
            }
            $columnSql = implode(', ', $columns);
            $count = 0;
            while (($row = $select->fetch(PDO::FETCH_NUM)) !== false) {
                $values = [];
                foreach ($row as $value) { $values[] = dch_db_sql_literal($pdo, $value); }
                $write('INSERT INTO ' . $quoted . ' (' . $columnSql . ') VALUES (' . implode(', ', $values) . ");
");
                $count++; $totalRows++;
                if (($totalRows % 250) === 0) { if (!fflush($out)) { throw new RuntimeException('Ошибка сброса буфера SQL-экспорта.'); } }
            }
            $tables[] = $name; $rowCounts[$name] = $count;
            $write("
");
        }
        if ($transaction && $pdo->inTransaction()) { $pdo->commit(); $transaction = false; }
        $write("SET FOREIGN_KEY_CHECKS=1;
");
        if (!fflush($out)) { throw new RuntimeException('Не удалось завершить запись SQL-экспорта.'); }
        if (function_exists('fsync')) { @fsync($out); }
        fclose($out); $out = null;
        $size = (int) @filesize($exportPath); $hash = @hash_file('sha256', $exportPath);
        if (!is_string($hash)) { throw new RuntimeException('Не удалось вычислить SHA-256 SQL-экспорта.'); }
        $meta = ['export_id' => $exportId, 'format' => 'mysql-sql-v1', 'created_at' => time(),
            'expires_at' => time() + 86400, 'size_bytes' => $size, 'sha256' => $hash,
            'tables' => $tables, 'table_count' => count($tables), 'rows' => $totalRows,
            'row_counts' => $rowCounts, 'views_skipped' => $views,
            'objects_not_included' => ['triggers', 'stored_procedures', 'functions', 'events'],
            'consistency' => 'InnoDB consistent snapshot where supported'];
        $json = json_encode($meta, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        $tmpMeta = $metaPath . '.' . bin2hex(random_bytes(4)) . '.tmp';
        if (@file_put_contents($tmpMeta, $json, LOCK_EX) !== strlen($json)) { @unlink($tmpMeta); throw new RuntimeException('Не удалось сохранить манифест SQL-экспорта.'); }
        @chmod($tmpMeta, 0600);
        if (!@rename($tmpMeta, $metaPath)) { @unlink($tmpMeta); throw new RuntimeException('Не удалось опубликовать манифест SQL-экспорта.'); }
        return ['export_id' => $exportId, 'format' => 'mysql-sql-v1', 'size_bytes' => $size, 'sha256' => $hash,
            'table_count' => count($tables), 'tables' => $tables, 'rows' => $totalRows,
            'views_skipped' => $views, 'objects_not_included' => $meta['objects_not_included'],
            'expires_at' => $meta['expires_at'], 'read_chunk_bytes' => 1024 * 1024];
    } catch (Throwable $e) {
        if ($transaction && $pdo->inTransaction()) { try { $pdo->rollBack(); } catch (Throwable $ignored) {} }
        if (is_resource($out)) { fclose($out); }
        @unlink($exportPath); @unlink($metaPath);
        throw $e;
    }
}

if (!class_exists('DchDatabaseOperationException', false)) {
    final class DchDatabaseOperationException extends RuntimeException
    {
        private array $diagnostic;

        public function __construct(string $message, array $diagnostic, ?Throwable $previous = null)
        {
            parent::__construct($message, 0, $previous);
            $this->diagnostic = $diagnostic;
        }

        public function getDiagnostic(): array
        {
            return $this->diagnostic;
        }
    }
}

/** Redact paths and secret-like values before an error is logged or returned. */
function dch_db_sanitize_diagnostic_text(string $message): string
{
    $message = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $message) ?? 'Database operation failed.';
    $message = trim($message);
    $baseDir = defined('BASE_DIR') ? (string) BASE_DIR : '';
    $privateDir = (string) ($GLOBALS['__DCH_PRIVATE_DIR'] ?? '');
    if ($baseDir !== '') { $message = str_replace($baseDir, '<site-root>', $message); }
    if ($privateDir !== '') { $message = str_replace($privateDir, '<private-store>', $message); }
    $message = preg_replace('/\b(password|passwd|token|api[_-]?key|secret)\b\s*[:=]\s*(?:"[^"]*"|\'[^\']*\'|[^,\s;]+)/i', '$1=[REDACTED]', $message) ?? $message;
    $message = preg_replace('/\b(?:mysql|pgsql|sqlite|sqlsrv):[^\s]+/i', '[DSN REDACTED]', $message) ?? $message;
    if (strlen($message) > 500) { $message = substr($message, 0, 497) . '...'; }
    return $message !== '' ? $message : 'Database operation failed.';
}

/** Convert PDO exceptions to safe facts; never return SQL text, bound parameters, DSN or raw driver messages. */
function dch_db_exception_facts(Throwable $error): array
{
    $pdoError = null;
    for ($current = $error; $current !== null; $current = $current->getPrevious()) {
        if ($current instanceof PDOException) { $pdoError = $current; break; }
    }
    if ($pdoError instanceof PDOException) {
        $info = is_array($pdoError->errorInfo ?? null) ? $pdoError->errorInfo : [];
        $state = (string) ($info[0] ?? $pdoError->getCode());
        if (!preg_match('/^[0-9A-Z]{5}$/D', $state)) { $state = null; }
        $driverCodeRaw = $info[1] ?? null;
        $driverCode = (is_int($driverCodeRaw) || (is_string($driverCodeRaw) && ctype_digit($driverCodeRaw)))
            ? (int) $driverCodeRaw : null;
        $summaries = [
            1048 => 'Поле не может содержать NULL.',
            1054 => 'В SQL указан неизвестный столбец.',
            1062 => 'Нарушен уникальный индекс: такая запись уже существует.',
            1146 => 'Указанная таблица не найдена в базе данных.',
            1205 => 'Истекло время ожидания блокировки MySQL.',
            1213 => 'MySQL обнаружил взаимную блокировку транзакций (deadlock).',
            1364 => 'Для обязательного поля не задано значение по умолчанию.',
            1406 => 'Значение превышает допустимую длину столбца.',
            1451 => 'Операция запрещена: на запись ссылаются связанные строки.',
            1452 => 'Нарушен внешний ключ: связанная родительская запись отсутствует.',
        ];
        $reason = $summaries[$driverCode] ?? 'MySQL отклонил SQL-операцию.';
        return ['reason' => $reason, 'sqlstate' => $state, 'driver_code' => $driverCode];
    }
    return [
        'reason' => dch_db_sanitize_diagnostic_text($error->getMessage()),
        'sqlstate' => null,
        'driver_code' => null,
    ];
}

function dch_db_wrap_operation_failure(string $operation, string $stage, Throwable $error, array $context = []): DchDatabaseOperationException
{
    if ($error instanceof DchDatabaseOperationException) { return $error; }
    $facts = dch_db_exception_facts($error);
    $diagnostic = array_merge([
        'operation' => $operation,
        'stage' => $stage,
        'table' => null,
        'table_index' => null,
        'statement_index' => null,
    ], $context, $facts);
    $where = $operation . ' (' . $stage . ')';
    if (is_string($diagnostic['table'] ?? null) && $diagnostic['table'] !== '') {
        $where .= ' — таблица ' . $diagnostic['table'];
    }
    if (is_int($diagnostic['statement_index'] ?? null)) {
        $where .= ', оператор #' . $diagnostic['statement_index'];
    }
    $message = $where . ': ' . $facts['reason'];
    if (is_string($facts['sqlstate'] ?? null)) {
        $message .= ' (SQLSTATE ' . $facts['sqlstate'];
        if (is_int($facts['driver_code'] ?? null)) { $message .= ', MySQL ' . $facts['driver_code']; }
        $message .= ')';
    }
    return new DchDatabaseOperationException($message, $diagnostic, $error);
}

/**
 * Collect every table that MySQL may modify through incoming FK actions.
 *
 * The walk follows the actual action type:
 * - DELETE/REPLACE + ON DELETE CASCADE => DELETE in the child table.
 * - ON DELETE SET NULL/SET DEFAULT => UPDATE in the child table.
 * - UPDATE/ON DUPLICATE KEY UPDATE + ON UPDATE action => UPDATE in the child.
 *
 * A table is added once to the backup set even when it is reached by multiple
 * constraints or paths. Both action states are visited separately so mixed
 * and self-referencing FK graphs are handled without an infinite loop.
 *
 * Unknown metadata, excessive dependency graphs or query failures fail closed.
 */
function dch_db_collect_write_dependencies(PDO $pdo, string $table, string $sql): array
{
    $statement = ltrim($sql);
    $rootActions = [];
    if (preg_match('/^(?:DELETE|REPLACE)\b/i', $statement) === 1) {
        $rootActions[] = 'DELETE';
    } elseif (preg_match('/^UPDATE\b/i', $statement) === 1
        || (preg_match('/^INSERT\b/i', $statement) === 1
            && preg_match('/\bON\s+DUPLICATE\s+KEY\s+UPDATE\b/i', $statement) === 1)) {
        $rootActions[] = 'UPDATE';
    }

    if (!$rootActions) {
        return [];
    }

    $maxDependencyTables = 512;
    $maxQueuedStates = 1024;
    $queue = [];
    $queuedStates = [];
    $visitedStates = [];
    $edgeCache = [];
    $dependencies = [];

    foreach ($rootActions as $action) {
        $stateKey = $table . "\0" . $action;
        $queuedStates[$stateKey] = true;
        $queue[] = [$table, $action];
    }

    for ($cursor = 0; $cursor < count($queue); $cursor++) {
        [$parentTable, $parentAction] = $queue[$cursor];
        $stateKey = $parentTable . "\0" . $parentAction;
        if (isset($visitedStates[$stateKey])) {
            continue;
        }
        $visitedStates[$stateKey] = true;

        if (!array_key_exists($parentTable, $edgeCache)) {
            $stmt = $pdo->prepare("SELECT DISTINCT kcu.TABLE_SCHEMA, kcu.TABLE_NAME, rc.DELETE_RULE, rc.UPDATE_RULE
                FROM information_schema.REFERENTIAL_CONSTRAINTS rc
                JOIN information_schema.KEY_COLUMN_USAGE kcu
                  ON kcu.CONSTRAINT_SCHEMA = rc.CONSTRAINT_SCHEMA
                 AND kcu.CONSTRAINT_NAME = rc.CONSTRAINT_NAME
                 AND kcu.TABLE_NAME = rc.TABLE_NAME
                WHERE kcu.REFERENCED_TABLE_SCHEMA = DATABASE()
                  AND kcu.REFERENCED_TABLE_NAME = ?
                ORDER BY kcu.TABLE_SCHEMA, kcu.TABLE_NAME");
            $stmt->execute([$parentTable]);
            $edgeCache[$parentTable] = [];
            $currentSchema = (string) $pdo->query('SELECT DATABASE()')->fetchColumn();
            if ($currentSchema === '') {
                $stmt->closeCursor();
                throw new RuntimeException('Не удалось определить текущую базу данных при проверке внешних ключей.');
            }
            while (($row = $stmt->fetch(PDO::FETCH_ASSOC)) !== false) {
                $childSchema = (string) ($row['TABLE_SCHEMA'] ?? '');
                $childTable = (string) ($row['TABLE_NAME'] ?? '');
                if ($childSchema !== $currentSchema) {
                    $stmt->closeCursor();
                    throw new RuntimeException(
                        'Таблица ' . $childSchema . '.' . $childTable .
                        ' из другой базы данных ссылается на ' . $parentTable .
                        '. Обработчик не может создать резервную копию внешней базы; операция остановлена без изменений.'
                    );
                }
                $deleteRule = strtoupper(trim((string) ($row['DELETE_RULE'] ?? '')));
                $updateRule = strtoupper(trim((string) ($row['UPDATE_RULE'] ?? '')));
                if ($childTable === '' || $deleteRule === '' || $updateRule === '') {
                    $stmt->closeCursor();
                    throw new RuntimeException('Не удалось полностью прочитать метаданные входящего внешнего ключа для таблицы ' . $parentTable . '.');
                }
                $edgeCache[$parentTable][] = [
                    'table' => $childTable,
                    'delete_rule' => $deleteRule,
                    'update_rule' => $updateRule,
                ];
            }
            $stmt->closeCursor();
        }

        foreach ($edgeCache[$parentTable] as $edge) {
            $childTable = $edge['table'];
            $rule = ($parentAction === 'DELETE') ? $edge['delete_rule'] : $edge['update_rule'];

            if (in_array($rule, ['RESTRICT', 'NO ACTION'], true)) {
                // These rules never mutate the referencing rows. MySQL may
                // reject the statement; its transaction will then roll back.
                continue;
            }
            if (!in_array($rule, ['CASCADE', 'SET NULL', 'SET DEFAULT'], true)) {
                throw new RuntimeException(
                    'Неизвестное действие внешнего ключа ' . $rule .
                    ' для зависимой таблицы ' . $childTable . '. Изменение остановлено.'
                );
            }

            // Preserve the original string value: PHP casts numeric string keys to integers.
            $dependencies[$childTable] = $childTable;
            if (count($dependencies) > $maxDependencyTables) {
                throw new RuntimeException('Граф каскадных зависимостей превышает безопасный предел ' . $maxDependencyTables . ' таблиц. Изменение остановлено.');
            }

            // A cascading DELETE deletes child rows. SET NULL/DEFAULT changes
            // child rows, and every UPDATE action also updates child rows.
            $childAction = ($parentAction === 'DELETE' && $rule === 'CASCADE')
                ? 'DELETE'
                : 'UPDATE';
            $childStateKey = $childTable . "\0" . $childAction;
            if (!isset($visitedStates[$childStateKey]) && !isset($queuedStates[$childStateKey])) {
                $queuedStates[$childStateKey] = true;
                $queue[] = [$childTable, $childAction];
                if (count($queue) > $maxQueuedStates) {
                    throw new RuntimeException('Граф каскадных зависимостей превышает безопасный предел обхода. Изменение остановлено.');
                }
            }
        }
    }

    // The statement target is already included in the explicit DML backup set.
    unset($dependencies[$table]);
    $tables = array_values($dependencies);
    sort($tables, SORT_STRING);
    return $tables;
}

/** Resolve a single MySQL DML target table. Multi-table and DDL statements are not accepted. */
function dch_db_parse_write_target(string $sql, PDO $pdo): string
{
    $identifier = '(?:\x60(?:\x60\x60|[^\x60])+\x60|[A-Za-z0-9_$-]+)';
    $qualified = '(' . $identifier . ')(?:\s*\.\s*(' . $identifier . '))?';
    $patterns = [
        '/^\s*(?:INSERT\s+(?:IGNORE\s+)?INTO|REPLACE\s+INTO)\s+' . $qualified . '(?=\s|\()/i',
        '/^\s*UPDATE\s+' . $qualified . '\s+SET\s+/i',
        '/^\s*DELETE\s+FROM\s+' . $qualified . '(?=\s*(?:WHERE\b|ORDER\s+BY\b|LIMIT\b|;\s*$|$))/i',
    ];
    $match = null;
    foreach ($patterns as $pattern) {
        if (preg_match($pattern, $sql, $candidate) === 1) { $match = $candidate; break; }
    }
    if (!is_array($match)) {
        throw new RuntimeException('Разрешены только отдельные INSERT, REPLACE, UPDATE или DELETE для одной таблицы. DDL, JOIN и многотабличные операции не поддерживаются.');
    }
    $unquote = static function (string $value): string {
        if (str_starts_with($value, chr(96)) && str_ends_with($value, chr(96))) {
            return str_replace(chr(96) . chr(96), chr(96), substr($value, 1, -1));
        }
        return $value;
    };
    $first = $unquote((string) ($match[1] ?? ''));
    $second = $unquote((string) ($match[2] ?? ''));
    $database = (string) $pdo->query('SELECT DATABASE()')->fetchColumn();
    if ($second !== '') {
        if ($first !== $database) { throw new RuntimeException('SQL-запрос может изменять только таблицы текущей базы данных сайта.'); }
        $table = $second;
    } else {
        $table = $first;
    }
    if ($table === '' || strpos($table, "\0") !== false) { throw new RuntimeException('Не удалось определить целевую таблицу SQL-запроса.'); }
    return $table;
}

/** Require a transactional base table and capture its exact ordered column set. */
function dch_db_table_info(PDO $pdo, string $table): array
{
    $stmt = $pdo->prepare("SELECT t.ENGINE, t.AUTO_INCREMENT, e.TRANSACTIONS FROM information_schema.TABLES t LEFT JOIN information_schema.ENGINES e ON e.ENGINE = t.ENGINE WHERE t.TABLE_SCHEMA = DATABASE() AND t.TABLE_NAME = ? AND t.TABLE_TYPE = 'BASE TABLE'");
    $stmt->execute([$table]);
    $info = $stmt->fetch(PDO::FETCH_ASSOC);
    $stmt->closeCursor();
    if (!is_array($info)) { throw new RuntimeException('Целевая таблица не найдена в текущей базе данных.'); }
    if (strtoupper((string) ($info['TRANSACTIONS'] ?? 'NO')) !== 'YES') {
        throw new RuntimeException('Изменение остановлено: таблица не поддерживает транзакции; автоматический откат не гарантируется.');
    }
    $triggerCheck = $pdo->prepare('SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE() AND EVENT_OBJECT_TABLE = ?');
    $triggerCheck->execute([$table]);
    $triggerCount = (int) $triggerCheck->fetchColumn();
    $triggerCheck->closeCursor();
    if ($triggerCount > 0) {
        throw new RuntimeException('Изменение остановлено: у таблицы есть SQL-триггеры. Сначала проверьте их побочные изменения, чтобы резервировать все затрагиваемые таблицы.');
    }
    $quoted = dch_db_quote_identifier($table, 'mysql');
    $columnsInfo = $pdo->query('SHOW FULL COLUMNS FROM ' . $quoted)->fetchAll(PDO::FETCH_ASSOC);
    $columns = []; $insertColumns = [];
    foreach ($columnsInfo as $column) {
        $name = (string) ($column['Field'] ?? '');
        if ($name === '') { throw new RuntimeException('Не удалось прочитать список полей таблицы.'); }
        $columns[] = $name;
        $extra = strtoupper((string) ($column['Extra'] ?? ''));
        if (!preg_match('/\b(?:VIRTUAL|STORED)\s+GENERATED\b/', $extra)) { $insertColumns[] = $name; }
    }
    if (!$columns || !$insertColumns) { throw new RuntimeException('В таблице нет доступных для резервного копирования/восстановления столбцов.'); }
    return [
        'table' => $table,
        'engine' => (string) ($info['ENGINE'] ?? ''),
        'auto_increment' => isset($info['AUTO_INCREMENT']) ? (int) $info['AUTO_INCREMENT'] : null,
        'columns' => $columns,
        'insert_columns' => $insertColumns,
    ];
}

function dch_db_backup_root(string $privateDir, bool $create = true): string
{
    if ($privateDir === '' || !is_dir($privateDir) || is_link($privateDir)) {
        throw new RuntimeException('Закрытое хранилище резервных копий базы данных недоступно.');
    }
    $privateRoot = realpath($privateDir);
    if ($privateRoot === false) { throw new RuntimeException('Не удалось определить закрытое хранилище обработчика.'); }
    $root = $privateRoot . DIRECTORY_SEPARATOR . 'database-backups';
    if (is_link($root)) { throw new RuntimeException('Каталог резервных копий базы данных не может быть символической ссылкой.'); }
    if (!is_dir($root) && $create && !@mkdir($root, 0700, true) && !is_dir($root)) {
        throw new RuntimeException('Не удалось создать закрытый каталог резервных копий таблиц.');
    }
    if (!is_dir($root)) { return $root; }
    @chmod($root, 0700);
    $real = realpath($root);
    if ($real === false || !dch_path_is_within($real, $privateRoot) || is_link($root)) {
        throw new RuntimeException('Каталог резервных копий вышел за пределы закрытого хранилища.');
    }
    return $real;
}

function dch_db_table_backup_paths(string $privateDir, string $backupId, bool $createRoot = false): array
{
    if (!preg_match('/^[a-f0-9]{32}$/D', $backupId)) { throw new RuntimeException('Некорректный идентификатор резервной копии таблицы.'); }
    $root = dch_db_backup_root($privateDir, $createRoot);
    return [$root, $root . DIRECTORY_SEPARATOR . $backupId . '.jsonl', $root . DIRECTORY_SEPARATOR . $backupId . '.json'];
}

/** Stream a full pre-change table snapshot into private storage before permitting DML. */
function dch_db_table_backup_create(PDO $pdo, string $table, string $privateDir, ?string $transactionId = null): array
{
    if (!$pdo->inTransaction()) {
        throw new RuntimeException('Резервное копирование таблицы должно выполняться внутри транзакции изменения.');
    }
    $info = dch_db_table_info($pdo, $table);
    $backupId = bin2hex(random_bytes(16));
    [, $dataPath, $metaPath] = dch_db_table_backup_paths($privateDir, $backupId, true);
    $out = @fopen($dataPath, 'xb');
    if (!is_resource($out)) { throw new RuntimeException('Не удалось создать файл резервной копии таблицы.'); }
    @chmod($dataPath, 0600);
    $buffered = true; $unbufferedSet = false; $rows = 0;
    try { $buffered = (bool) $pdo->getAttribute(PDO::MYSQL_ATTR_USE_BUFFERED_QUERY); } catch (Throwable $ignored) {}
    try {
        if (!$pdo->setAttribute(PDO::MYSQL_ATTR_USE_BUFFERED_QUERY, false)) {
            throw new RuntimeException('Не удалось включить потоковое чтение таблицы для резервного копирования.');
        }
        $unbufferedSet = true;
        $quoted = dch_db_quote_identifier($table, 'mysql');
        $select = $pdo->query('SELECT * FROM ' . $quoted . ' FOR UPDATE');
        try {
            while (($row = $select->fetch(PDO::FETCH_NUM)) !== false) {
                $values = [];
                foreach ($row as $value) {
                    if (is_resource($value)) {
                        $read = stream_get_contents($value);
                        if ($read === false) { throw new RuntimeException('Не удалось прочитать бинарное поле при резервном копировании.'); }
                        $value = $read;
                    }
                    $values[] = ($value === null) ? null : base64_encode((string) $value);
                }
                $line = json_encode($values, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";
                $offset = 0; $length = strlen($line);
                while ($offset < $length) {
                    $written = fwrite($out, substr($line, $offset));
                    if (!is_int($written) || $written <= 0) { throw new RuntimeException('Не удалось полностью записать резервную копию таблицы.'); }
                    $offset += $written;
                }
                $rows++;
            }
        } finally {
            $select->closeCursor();
        }
        if (!fflush($out)) { throw new RuntimeException('Не удалось сбросить данные резервной копии на диск.'); }
        if (function_exists('fsync')) { @fsync($out); }
        fclose($out); $out = null;
        $size = (int) @filesize($dataPath);
        $hash = @hash_file('sha256', $dataPath);
        if (!is_string($hash)) { throw new RuntimeException('Не удалось вычислить SHA-256 резервной копии.'); }
        $meta = [
            'backup_id' => $backupId, 'backup_type' => 'database_table',
            'transaction_id' => $transactionId,
            'database' => (string) $pdo->query('SELECT DATABASE()')->fetchColumn(),
            'table' => $table, 'engine' => $info['engine'], 'columns' => $info['columns'],
            'insert_columns' => $info['insert_columns'], 'auto_increment' => $info['auto_increment'],
            'row_count' => $rows, 'format' => 'base64-jsonl-v1', 'size_bytes' => $size,
            'sha256' => $hash, 'created_at' => time(),
        ];
        $json = json_encode($meta, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        $tmp = $metaPath . '.' . bin2hex(random_bytes(4)) . '.tmp';
        if (@file_put_contents($tmp, $json, LOCK_EX) !== strlen($json)) {
            @unlink($tmp); throw new RuntimeException('Не удалось сохранить метаданные резервной копии.');
        }
        @chmod($tmp, 0600);
        if (!@rename($tmp, $metaPath)) { @unlink($tmp); throw new RuntimeException('Не удалось сохранить манифест резервной копии таблицы.'); }
        return [
            'backup_id' => $backupId, 'backup_type' => 'database_table', 'table' => $table,
            'transaction_id' => $transactionId,
            'row_count' => $rows, 'size_bytes' => $size, 'sha256' => $hash, 'created_at' => $meta['created_at'],
        ];
    } catch (Throwable $e) {
        if (is_resource($out)) { fclose($out); }
        @unlink($dataPath); @unlink($metaPath);
        throw $e;
    } finally {
        if ($unbufferedSet) { try { $pdo->setAttribute(PDO::MYSQL_ATTR_USE_BUFFERED_QUERY, $buffered); } catch (Throwable $ignored) {} }
    }
}

/** Validate backup metadata and payload integrity before use. */
function dch_db_table_backup_read(string $privateDir, string $backupId): array
{
    [, $dataPath, $metaPath] = dch_db_table_backup_paths($privateDir, $backupId, false);
    $root = dch_db_backup_root($privateDir, false);
    $realRoot = realpath($root);
    $realData = realpath($dataPath);
    if ($realRoot === false || $realData === false || is_link($dataPath) || is_link($metaPath)
        || !is_file($realData) || !is_file($metaPath) || !dch_path_is_within($realData, $realRoot)
        || (int) @filesize($metaPath) > 1024 * 1024) {
        throw new RuntimeException('Резервная копия таблицы не найдена или повреждена.');
    }
    $meta = json_decode((string) @file_get_contents($metaPath), true, 32, JSON_THROW_ON_ERROR);
    if (!is_array($meta) || ($meta['backup_id'] ?? '') !== $backupId
        || ($meta['backup_type'] ?? '') !== 'database_table' || ($meta['format'] ?? '') !== 'base64-jsonl-v1'
        || !is_string($meta['table'] ?? null) || !is_array($meta['columns'] ?? null)
        || !is_array($meta['insert_columns'] ?? null)
        || !preg_match('/^[a-f0-9]{64}$/D', (string) ($meta['sha256'] ?? ''))) {
        throw new RuntimeException('Метаданные резервной копии таблицы имеют неверный формат.');
    }
    $hash = @hash_file('sha256', $realData);
    if (!is_string($hash) || !hash_equals((string) $meta['sha256'], $hash)) {
        throw new RuntimeException('SHA-256 резервной копии не совпадает; восстановление остановлено.');
    }
    return ['meta' => $meta, 'data_path' => $realData, 'meta_path' => $metaPath];
}

function dch_db_table_backup_list(string $privateDir, int $limit, int $cursor): array
{
    if ($limit < 1 || $limit > 100 || $cursor < 0) { throw new RuntimeException('Лимит списка резервных копий — 1–100; cursor не может быть отрицательным.'); }
    $root = dch_db_backup_root($privateDir, false);
    if (!is_dir($root)) { return ['items' => [], 'count' => 0, 'total' => 0, 'cursor' => $cursor, 'next_cursor' => null, 'has_more' => false]; }
    $items = [];
    foreach (glob($root . DIRECTORY_SEPARATOR . '*.json') ?: [] as $metaPath) {
        if (count($items) >= 100000) { break; }
        if (is_link($metaPath) || !is_file($metaPath) || (int) @filesize($metaPath) > 1024 * 1024) { continue; }
        $meta = json_decode((string) @file_get_contents($metaPath), true);
        if (!is_array($meta) || ($meta['backup_type'] ?? '') !== 'database_table') { continue; }
        $id = basename($metaPath, '.json');
        if (!preg_match('/^[a-f0-9]{32}$/D', $id) || ($meta['backup_id'] ?? '') !== $id) { continue; }
        $dataPath = $root . DIRECTORY_SEPARATOR . $id . '.jsonl';
        if (is_link($dataPath) || !is_file($dataPath)) { continue; }
        $items[] = ['backup_id' => $id, 'backup_type' => 'database_table',
            'database' => $meta['database'] ?? null, 'table' => $meta['table'] ?? null,
            'row_count' => (int) ($meta['row_count'] ?? 0), 'size_bytes' => (int) @filesize($dataPath),
            'sha256' => $meta['sha256'] ?? null, 'transaction_id' => $meta['transaction_id'] ?? null,
            'created_at' => (int) ($meta['created_at'] ?? 0)];
    }
    usort($items, static fn($a, $b) => ($b['created_at'] <=> $a['created_at']) ?: strcmp($a['backup_id'], $b['backup_id']));
    $total = count($items); $page = array_slice($items, $cursor, $limit); $next = $cursor + count($page);
    return ['items' => $page, 'count' => count($page), 'total' => $total, 'cursor' => $cursor,
        'next_cursor' => ($next < $total ? $next : null), 'has_more' => ($next < $total), 'scan_truncated' => ($total >= 100000)];
}

function dch_db_table_backup_delete(string $privateDir, string $backupId): array
{
    $stored = dch_db_table_backup_read($privateDir, $backupId);
    if (!@unlink($stored['data_path'])) {
        throw new RuntimeException('Не удалось удалить файл данных резервной копии.');
    }
    if (!@unlink($stored['meta_path'])) {
        throw new RuntimeException('Файл данных удалён, но метаданные резервной копии удалить не удалось. Проверьте хранилище вручную.');
    }
    return ['backup_id' => $backupId, 'deleted' => true];
}

/** Restore a full table. The current rows are preserved first as an undo backup. */
function dch_db_table_backup_restore(PDO $pdo, string $privateDir, string $backupId): array
{
    $stored = dch_db_table_backup_read($privateDir, $backupId);
    $meta = $stored['meta'];
    $database = (string) $pdo->query('SELECT DATABASE()')->fetchColumn();
    if (!hash_equals($database, (string) ($meta['database'] ?? ''))) {
        throw new RuntimeException('Резервная копия создана для другой базы данных.');
    }
    $table = (string) $meta['table'];
    $info = dch_db_table_info($pdo, $table);
    $referenceCheck = $pdo->prepare('SELECT COUNT(DISTINCT TABLE_NAME) FROM information_schema.KEY_COLUMN_USAGE WHERE CONSTRAINT_SCHEMA = DATABASE() AND REFERENCED_TABLE_SCHEMA = DATABASE() AND REFERENCED_TABLE_NAME = ?');
    $referenceCheck->execute([$table]);
    $referencingTables = (int) $referenceCheck->fetchColumn();
    $referenceCheck->closeCursor();
    if ($referencingTables > 0) {
        throw new RuntimeException('Восстановление остановлено: на эту таблицу ссылаются внешние ключи других таблиц. Восстановление должно учитывать связанные таблицы.');
    }
    if ($info['columns'] !== $meta['columns'] || $info['insert_columns'] !== $meta['insert_columns']) {
        throw new RuntimeException('Структура таблицы изменилась после резервного копирования; автоматическое восстановление остановлено.');
    }
    $quoted = dch_db_quote_identifier($table, 'mysql');
    $insertNames = array_map(static fn($name) => dch_db_quote_identifier((string) $name, 'mysql'), $meta['insert_columns']);
    $insertSql = 'INSERT INTO ' . $quoted . ' (' . implode(', ', $insertNames) . ') VALUES ('
        . implode(', ', array_fill(0, count($insertNames), '?')) . ')';
    $indices = [];
    foreach ($meta['insert_columns'] as $name) {
        $index = array_search($name, $meta['columns'], true);
        if (!is_int($index)) { throw new RuntimeException('Метаданные резервной копии не соответствуют списку столбцов.'); }
        $indices[] = $index;
    }
    $rowsRestored = 0;
    $undo = null;
    try {
        $pdo->exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        if (!$pdo->beginTransaction()) { throw new RuntimeException('Не удалось начать транзакцию восстановления таблицы.'); }
        $undo = dch_db_table_backup_create($pdo, $table, $privateDir);
        $insert = $pdo->prepare($insertSql);
        $pdo->exec('DELETE FROM ' . $quoted);
        $handle = @fopen($stored['data_path'], 'rb');
        if (!is_resource($handle)) { throw new RuntimeException('Не удалось открыть данные резервной копии.'); }
        try {
            while (($line = fgets($handle)) !== false) {
                $encoded = json_decode($line, true, 64, JSON_THROW_ON_ERROR);
                if (!is_array($encoded) || count($encoded) !== count($meta['columns'])) {
                    throw new RuntimeException('Запись резервной копии имеет неверное число столбцов.');
                }
                $values = [];
                foreach ($indices as $index) {
                    $value = $encoded[$index] ?? null;
                    if ($value === null) { $values[] = null; continue; }
                    $decoded = base64_decode((string) $value, true);
                    if (!is_string($decoded)) { throw new RuntimeException('В резервной копии найдено некорректное Base64-поле.'); }
                    $values[] = $decoded;
                }
                $insert->execute($values);
                $rowsRestored++;
            }
        } finally { fclose($handle); }
        if ($rowsRestored !== (int) $meta['row_count']) { throw new RuntimeException('Количество восстановленных строк не совпадает с резервной копией.'); }
        $pdo->commit();
    } catch (Throwable $e) {
        $rollbackSucceeded = false;
        if ($pdo->inTransaction()) {
            try {
                $pdo->rollBack();
                $rollbackSucceeded = !$pdo->inTransaction();
            } catch (Throwable $rollbackError) {
                if (function_exists('writeLog')) {
                    writeLog('DB single-table restore rollback failed: ' . json_encode(
                        dch_db_exception_facts($rollbackError),
                        JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
                    ));
                }
            }
        }
        // Only discard the undo snapshot after a confirmed rollback. If the
        // connection/transaction outcome is uncertain, retain it for recovery.
        if ($rollbackSucceeded && is_array($undo)) {
            try { dch_db_table_backup_delete($privateDir, (string) ($undo['backup_id'] ?? '')); }
            catch (Throwable $ignored) {}
        }
        throw dch_db_wrap_operation_failure('db_backup_restore', 'transaction', $e);
    }
    $autoIncrementRestored = false; $restoreWarning = null;
    if (is_int($meta['auto_increment'] ?? null) && $meta['auto_increment'] > 0) {
        try {
            $pdo->exec('ALTER TABLE ' . $quoted . ' AUTO_INCREMENT = ' . (int) $meta['auto_increment']);
            $autoIncrementRestored = true;
        } catch (Throwable $ignored) {
            $restoreWarning = 'Данные таблицы восстановлены, но исходное значение AUTO_INCREMENT установить не удалось.';
        }
    }
    return ['restored' => true, 'table' => $table, 'row_count' => $rowsRestored,
        'backup_id' => $backupId, 'undo_backup_id' => $undo['backup_id'],
        'auto_increment_restored' => $autoIncrementRestored, 'warning' => $restoreWarning];
}



/** Canonicalize JSON-compatible input so object key order does not change an idempotency hash. */
function dch_db_canonicalize_value($value)
{
    if (!is_array($value)) { return $value; }
    if (array_is_list($value)) {
        return array_map('dch_db_canonicalize_value', $value);
    }
    ksort($value, SORT_STRING);
    foreach ($value as $key => $item) {
        $value[$key] = dch_db_canonicalize_value($item);
    }
    return $value;
}

function dch_db_operation_ledger_table(): string
{
    return '__dch_handler_operations';
}

/** Verify the optional operation ledger exists and is transaction-capable. */
function dch_db_operation_ledger_available(PDO $pdo): bool
{
    $stmt = $pdo->prepare("SELECT ENGINE FROM information_schema.TABLES
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND TABLE_TYPE = 'BASE TABLE'");
    $stmt->execute([dch_db_operation_ledger_table()]);
    $engine = $stmt->fetchColumn();
    $stmt->closeCursor();
    if (!is_string($engine) || strtoupper($engine) !== 'INNODB') { return false; }
    $columns = $pdo->query('SHOW FULL COLUMNS FROM ' . dch_db_quote_identifier(dch_db_operation_ledger_table(), 'mysql'))
        ->fetchAll(PDO::FETCH_ASSOC);
    $byName = [];
    foreach ($columns as $column) {
        $name = (string) ($column['Field'] ?? '');
        if ($name !== '') { $byName[$name] = $column; }
    }
    $expectedTypes = [
        'operation_id' => 'varchar(128)',
        'payload_sha256' => 'char(64)',
        'operation_name' => 'varchar(64)',
        'result_json' => 'longtext',
        'created_at' => 'datetime(6)',
    ];
    foreach ($expectedTypes as $name => $type) {
        $column = $byName[$name] ?? null;
        if (!is_array($column) || strtolower((string) ($column['Type'] ?? '')) !== $type) {
            return false;
        }
    }
    $indexRows = $pdo->query('SHOW INDEX FROM ' . dch_db_quote_identifier(dch_db_operation_ledger_table(), 'mysql'))
        ->fetchAll(PDO::FETCH_ASSOC);
    $primaryColumns = [];
    foreach ($indexRows as $row) {
        if (($row['Key_name'] ?? '') === 'PRIMARY') {
            $primaryColumns[(int) ($row['Seq_in_index'] ?? 0)] = (string) ($row['Column_name'] ?? '');
        }
    }
    ksort($primaryColumns, SORT_NUMERIC);
    return array_values($primaryColumns) === ['operation_id'];
}

/**
 * Create the fixed idempotency ledger on first use.
 * No table name, SQL fragment, or schema can be supplied by the caller.
 */
function dch_db_table_engine(PDO $pdo, string $table): ?string
{
    $stmt = $pdo->prepare("SELECT ENGINE FROM information_schema.TABLES
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND TABLE_TYPE = 'BASE TABLE'");
    $stmt->execute([$table]);
    $engine = $stmt->fetchColumn();
    $stmt->closeCursor();
    return is_string($engine) ? $engine : null;
}

function dch_db_operation_ledger_initialize(PDO $pdo): array
{
    if ((string) $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) !== 'mysql') {
        throw new RuntimeException('Журнал идемпотентности поддерживается только для MySQL/MariaDB.');
    }
    $table = dch_db_operation_ledger_table();
    $existingEngine = dch_db_table_engine($pdo, $table);
    $created = false;
    if ($existingEngine === null) {
        try {
            $pdo->exec("CREATE TABLE IF NOT EXISTS `__dch_handler_operations` (
                `operation_id` VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                `payload_sha256` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                `operation_name` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
                `result_json` LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,
                `created_at` DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
                PRIMARY KEY (`operation_id`),
                KEY `idx_dch_handler_operations_created_at` (`created_at`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin");
            $created = true;
        } catch (Throwable $e) {
            throw new RuntimeException(
                'Не удалось создать служебную таблицу идемпотентности. Проверьте право CREATE TABLE и отсутствие одноимённого объекта.',
                0,
                $e
            );
        }
    }
    if (!dch_db_operation_ledger_available($pdo)) {
        throw new RuntimeException(
            'Таблица __dch_handler_operations уже существует, но её структура не соответствует требованиям. Она не изменялась; требуется ручная проверка.'
        );
    }
    return ['table' => $table, 'created' => $created, 'available' => true];
}

function dch_db_sandbox_test_table_name(): string
{
    return '__dch_sandbox_test_records';
}

/** Validate the explicitly opt-in test table before it is used for DML tests. */
function dch_db_sandbox_test_table_available(PDO $pdo): bool
{
    if (strtoupper((string) dch_db_table_engine($pdo, dch_db_sandbox_test_table_name())) !== 'INNODB') {
        return false;
    }
    $quoted = dch_db_quote_identifier(dch_db_sandbox_test_table_name(), 'mysql');
    $columns = $pdo->query('SHOW FULL COLUMNS FROM ' . $quoted)->fetchAll(PDO::FETCH_ASSOC);
    $expectedTypes = [
        'id' => 'bigint unsigned',
        'label' => 'varchar(190)',
        'payload' => 'longtext',
        'created_at' => 'datetime(6)',
        'updated_at' => 'datetime(6)',
    ];
    $byName = [];
    foreach ($columns as $column) {
        $name = (string) ($column['Field'] ?? '');
        if ($name !== '') { $byName[$name] = $column; }
    }
    if (count($byName) !== count($expectedTypes)) { return false; }
    foreach ($expectedTypes as $name => $type) {
        if (!isset($byName[$name]) || strtolower((string) ($byName[$name]['Type'] ?? '')) !== $type) {
            return false;
        }
    }
    $indexRows = $pdo->query('SHOW INDEX FROM ' . $quoted)->fetchAll(PDO::FETCH_ASSOC);
    $primaryColumns = [];
    foreach ($indexRows as $row) {
        if (($row['Key_name'] ?? '') === 'PRIMARY') {
            $primaryColumns[(int) ($row['Seq_in_index'] ?? 0)] = (string) ($row['Column_name'] ?? '');
        }
    }
    ksort($primaryColumns, SORT_NUMERIC);
    return array_values($primaryColumns) === ['id']
        && stripos((string) ($byName['id']['Extra'] ?? ''), 'auto_increment') !== false;
}

function dch_db_sandbox_test_table_initialize(PDO $pdo): array
{
    $table = dch_db_sandbox_test_table_name();
    $existingEngine = dch_db_table_engine($pdo, $table);
    $created = false;
    if ($existingEngine === null) {
        try {
            $pdo->exec("CREATE TABLE IF NOT EXISTS `__dch_sandbox_test_records` (
                `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
                `label` VARCHAR(190) NOT NULL,
                `payload` LONGTEXT NULL,
                `created_at` DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
                `updated_at` DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
                PRIMARY KEY (`id`),
                KEY `idx_dch_sandbox_test_records_label` (`label`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
            $created = true;
        } catch (Throwable $e) {
            throw new RuntimeException(
                'Не удалось создать тестовую таблицу песочницы. Проверьте право CREATE TABLE и отсутствие одноимённого объекта.',
                0,
                $e
            );
        }
    }
    if (!dch_db_sandbox_test_table_available($pdo)) {
        throw new RuntimeException(
            'Таблица __dch_sandbox_test_records уже существует, но её структура не соответствует тестовой схеме. Она не изменялась.'
        );
    }
    return ['table' => $table, 'created' => $created, 'available' => true];
}

function dch_db_require_operation_ledger(PDO $pdo): string
{
    $table = dch_db_operation_ledger_table();
    if (!dch_db_operation_ledger_available($pdo)) {
        throw new RuntimeException(
            'Для безопасного повтора запросов установите таблицу __dch_handler_operations из database/install_idempotency.sql. Операция не выполнена.'
        );
    }
    return dch_db_quote_identifier($table, 'mysql');
}

function dch_db_validate_operation_id($operationId): ?string
{
    if ($operationId === null || $operationId === '') { return null; }
    if (!is_string($operationId) || strlen($operationId) < 16 || strlen($operationId) > 128
        || preg_match('/^[A-Za-z0-9._:-]+$/D', $operationId) !== 1) {
        throw new RuntimeException('operation_id должен содержать 16–128 символов: латинские буквы, цифры, точку, подчёркивание, двоеточие или дефис.');
    }
    return $operationId;
}

function dch_db_operation_payload_hash(array $statements): string
{
    $canonical = dch_db_canonicalize_value($statements);
    $json = json_encode($canonical, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION | JSON_THROW_ON_ERROR);
    return hash('sha256', $json);
}

/** Return a previously committed response, or null when the key is unused. */
function dch_db_operation_load(PDO $pdo, string $quotedLedger, string $operationId, string $payloadHash): ?array
{
    $stmt = $pdo->prepare('SELECT payload_sha256, operation_name, result_json FROM ' . $quotedLedger . ' WHERE operation_id = ?');
    $stmt->execute([$operationId]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    $stmt->closeCursor();
    if (!is_array($row)) { return null; }
    if (!hash_equals((string) ($row['payload_sha256'] ?? ''), $payloadHash)) {
        throw new RuntimeException('operation_id уже использован для другого набора SQL-операций. Используйте новый идентификатор.');
    }
    if (($row['operation_name'] ?? '') !== 'db_execute' || !is_string($row['result_json'] ?? null)
        || $row['result_json'] === '') {
        throw new RuntimeException('Найдена неполная или повреждённая запись operation_id. Повторная запись запрещена до ручной проверки.');
    }
    $result = json_decode($row['result_json'], true, 64, JSON_THROW_ON_ERROR);
    if (!is_array($result) || ($result['transaction_committed'] ?? false) !== true) {
        throw new RuntimeException('Запись operation_id не содержит подтверждённый результат COMMIT. Повторная запись запрещена.');
    }
    $result['idempotent_replay'] = true;
    return $result;
}

/** Validate reference placeholders before opening a database transaction. */
function dch_db_validate_statement_params(array $params, int $statementIndex): void
{
    foreach ($params as $value) {
        if (is_array($value) && array_key_exists('$ref', $value)) {
            if (count($value) !== 1 || !is_array($value['$ref'])
                || array_diff(array_keys($value['$ref']), ['statement', 'field'])
                || !isset($value['$ref']['statement'], $value['$ref']['field'])
                || !is_int($value['$ref']['statement'])
                || $value['$ref']['statement'] < 1 || $value['$ref']['statement'] >= $statementIndex
                || !in_array($value['$ref']['field'], ['last_insert_id', 'affected_rows'], true)) {
                throw new RuntimeException(
                    'Некорректная ссылка на результат SQL-оператора. Разрешена только ссылка на более ранний оператор и поля last_insert_id или affected_rows.'
                );
            }
            continue;
        }
        if (!is_null($value) && !is_scalar($value)) {
            throw new RuntimeException('Параметры SQL должны быть скалярными значениями, NULL или допустимыми ссылками $ref.');
        }
    }
}

/** Resolve references to results already produced inside the same transaction. */
function dch_db_resolve_statement_params(array $params, array $results, int $statementIndex): array
{
    foreach ($params as $key => $value) {
        if (!is_array($value) || !array_key_exists('$ref', $value)) { continue; }
        dch_db_validate_statement_params([$value], $statementIndex);
        $reference = $value['$ref'];
        $source = $results[$reference['statement'] - 1] ?? null;
        if (!is_array($source)) {
            throw new RuntimeException('Ссылка $ref указывает на результат, который ещё не получен.');
        }
        $resolved = $source[$reference['field']] ?? null;
        if ($resolved === null || (!is_scalar($resolved))) {
            throw new RuntimeException(
                'Невозможно разрешить ссылку $ref: предыдущий оператор не вернул требуемое значение ' . $reference['field'] . '.'
            );
        }
        $params[$key] = $resolved;
    }
    return $params;
}

/** Restore row data from a verified table snapshot; caller owns the surrounding transaction. */
function dch_db_restore_table_backup_rows(PDO $pdo, string $table, array $meta, string $dataPath): int
{
    $columns = $meta['columns'] ?? null;
    $insertColumns = $meta['insert_columns'] ?? null;
    if (!is_array($columns) || !is_array($insertColumns) || !$insertColumns) {
        throw new RuntimeException('Резервная копия таблицы ' . $table . ' не содержит корректную схему столбцов.');
    }
    $quoted = dch_db_quote_identifier($table, 'mysql');
    $insertNames = array_map(static fn($name) => dch_db_quote_identifier((string) $name, 'mysql'), $insertColumns);
    $insertSql = 'INSERT INTO ' . $quoted . ' (' . implode(', ', $insertNames) . ') VALUES ('
        . implode(', ', array_fill(0, count($insertNames), '?')) . ')';
    $indices = [];
    foreach ($insertColumns as $name) {
        $index = array_search($name, $columns, true);
        if (!is_int($index)) { throw new RuntimeException('Метаданные резервной копии не соответствуют списку столбцов.'); }
        $indices[] = $index;
    }
    $handle = @fopen($dataPath, 'rb');
    if (!is_resource($handle)) { throw new RuntimeException('Не удалось открыть данные резервной копии таблицы ' . $table . '.'); }
    $insert = $pdo->prepare($insertSql);
    $rowsRestored = 0;
    try {
        while (($line = fgets($handle)) !== false) {
            $encoded = json_decode($line, true, 64, JSON_THROW_ON_ERROR);
            if (!is_array($encoded) || count($encoded) !== count($columns)) {
                throw new RuntimeException('Запись резервной копии таблицы ' . $table . ' имеет неверное число столбцов.');
            }
            $values = [];
            foreach ($indices as $index) {
                $value = $encoded[$index] ?? null;
                if ($value === null) { $values[] = null; continue; }
                $decoded = base64_decode((string) $value, true);
                if (!is_string($decoded)) { throw new RuntimeException('В резервной копии таблицы ' . $table . ' найдено некорректное Base64-поле.'); }
                $values[] = $decoded;
            }
            $insert->execute($values);
            $rowsRestored++;
        }
    } finally {
        fclose($handle);
    }
    if ($rowsRestored !== (int) ($meta['row_count'] ?? -1)) {
        throw new RuntimeException('Количество восстановленных строк таблицы ' . $table . ' не совпадает с резервной копией.');
    }
    return $rowsRestored;
}

/** Restore all tables captured by one db_execute transaction as one FK-aware unit. */
function dch_db_table_backup_restore_group(PDO $pdo, string $privateDir, array $backupIds): array
{
    if (!array_is_list($backupIds) || count($backupIds) < 1 || count($backupIds) > 512) {
        throw new RuntimeException('Для группового восстановления передайте список из 1–512 backup_id.');
    }
    $database = (string) $pdo->query('SELECT DATABASE()')->fetchColumn();
    if ($database === '') { throw new RuntimeException('Не удалось определить текущую базу данных.'); }

    $tables = [];
    $sourceTransactionId = null;
    foreach ($backupIds as $backupId) {
        if (!is_string($backupId) || preg_match('/^[a-f0-9]{32}$/D', $backupId) !== 1) {
            throw new RuntimeException('Каждый backup_id должен быть 32-значным шестнадцатеричным идентификатором.');
        }
        $stored = dch_db_table_backup_read($privateDir, $backupId);
        $meta = $stored['meta'];
        if (!hash_equals($database, (string) ($meta['database'] ?? ''))) {
            throw new RuntimeException('Групповое восстановление остановлено: резервные копии относятся к другой базе данных.');
        }
        $transactionId = (string) ($meta['transaction_id'] ?? '');
        if (preg_match('/^[a-f0-9]{32}$/D', $transactionId) !== 1) {
            throw new RuntimeException('Эта резервная копия не принадлежит известной группе транзакции. Используйте обычное восстановление отдельной таблицы.');
        }
        if ($sourceTransactionId === null) { $sourceTransactionId = $transactionId; }
        elseif (!hash_equals($sourceTransactionId, $transactionId)) {
            throw new RuntimeException('Нельзя объединять резервные копии из разных транзакций.');
        }
        $table = (string) ($meta['table'] ?? '');
        if ($table === '' || isset($tables[$table])) {
            throw new RuntimeException('Группа содержит пустое или повторяющееся имя таблицы.');
        }
        $info = dch_db_table_info($pdo, $table);
        if ($info['columns'] !== ($meta['columns'] ?? null)
            || $info['insert_columns'] !== ($meta['insert_columns'] ?? null)) {
            throw new RuntimeException('Структура таблицы ' . $table . ' изменилась после создания копии. Восстановление остановлено.');
        }
        $tables[$table] = ['stored' => $stored, 'meta' => $meta, 'info' => $info];
    }

    // A full-table restore must include every table that currently references
    // each restored parent; otherwise deleting/replacing the parent could
    // cascade into data for which this group has no matching snapshot.
    $edges = [];
    $indegree = array_fill_keys(array_keys($tables), 0);
    foreach (array_keys($tables) as $parentTable) {
        $stmt = $pdo->prepare("SELECT DISTINCT TABLE_SCHEMA, TABLE_NAME
            FROM information_schema.KEY_COLUMN_USAGE
            WHERE REFERENCED_TABLE_SCHEMA = DATABASE() AND REFERENCED_TABLE_NAME = ?
            ORDER BY TABLE_SCHEMA, TABLE_NAME");
        $stmt->execute([$parentTable]);
        while (($row = $stmt->fetch(PDO::FETCH_ASSOC)) !== false) {
            $childSchema = (string) ($row['TABLE_SCHEMA'] ?? '');
            $childTable = (string) ($row['TABLE_NAME'] ?? '');
            if ($childSchema !== $database) {
                $stmt->closeCursor();
                throw new RuntimeException('Групповое восстановление остановлено: на таблицу ' . $parentTable . ' ссылается таблица из другой базы данных.');
            }
            if (!isset($tables[$childTable])) {
                $stmt->closeCursor();
                throw new RuntimeException('Группа неполная: вместе с таблицей ' . $parentTable . ' необходимо восстановить зависимую таблицу ' . $childTable . '.');
            }
            $edges[$parentTable][$childTable] = true;
            $indegree[$childTable]++;
        }
        $stmt->closeCursor();
    }

    // Parent-before-child topological order for INSERT; DELETE uses reverse order.
    $queue = [];
    foreach ($indegree as $table => $degree) { if ($degree === 0) { $queue[] = (string) $table; } }
    sort($queue, SORT_STRING);
    $insertOrder = [];
    while ($queue) {
        $table = array_shift($queue);
        $insertOrder[] = $table;
        foreach (array_keys($edges[$table] ?? []) as $child) {
            $indegree[$child]--;
            if ($indegree[$child] === 0) {
                $queue[] = (string) $child;
                sort($queue, SORT_STRING);
            }
        }
    }
    if (count($insertOrder) !== count($tables)) {
        throw new RuntimeException('Групповое восстановление не поддерживает циклические или самоссылочные связи между таблицами. Никакие данные не изменены.');
    }

    $undoTransactionId = bin2hex(random_bytes(16));
    $undoBackups = [];
    $transactionStarted = false;
    $transactionCommitted = false;
    try {
        $pdo->exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        if (!$pdo->beginTransaction()) { throw new RuntimeException('Не удалось начать транзакцию группового восстановления.'); }
        $transactionStarted = true;

        // Snapshot all current tables before deleting or inserting any row.
        $snapshotTables = array_keys($tables);
        sort($snapshotTables, SORT_STRING);
        foreach ($snapshotTables as $table) {
            $undoBackups[$table] = dch_db_table_backup_create($pdo, $table, $privateDir, $undoTransactionId);
        }

        foreach (array_reverse($insertOrder) as $table) {
            $quoted = dch_db_quote_identifier($table, 'mysql');
            $pdo->exec('DELETE FROM ' . $quoted);
        }
        $restoredRows = [];
        foreach ($insertOrder as $table) {
            $entry = $tables[$table];
            $restoredRows[$table] = dch_db_restore_table_backup_rows(
                $pdo,
                $table,
                $entry['meta'],
                $entry['stored']['data_path']
            );
        }
        if ($pdo->inTransaction()) { $pdo->commit(); $transactionCommitted = true; }
    } catch (Throwable $e) {
        $rollbackSucceeded = false;
        if ($pdo->inTransaction()) {
            try {
                $pdo->rollBack();
                $rollbackSucceeded = !$pdo->inTransaction();
            } catch (Throwable $rollbackError) {
                if (function_exists('writeLog')) {
                    writeLog('DB group restore rollback failed: ' . json_encode(
                        dch_db_exception_facts($rollbackError),
                        JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
                    ));
                }
            }
        }
        if ($rollbackSucceeded) {
            foreach ($undoBackups as $backup) {
                try { dch_db_table_backup_delete($privateDir, (string) ($backup['backup_id'] ?? '')); }
                catch (Throwable $ignored) {}
            }
        }
        throw dch_db_wrap_operation_failure('db_backup_restore_group', 'transaction', $e);
    }

    $autoIncrementWarnings = [];
    foreach ($tables as $table => $entry) {
        $autoIncrement = $entry['meta']['auto_increment'] ?? null;
        if (is_int($autoIncrement) && $autoIncrement > 0) {
            try {
                $pdo->exec('ALTER TABLE ' . dch_db_quote_identifier($table, 'mysql') . ' AUTO_INCREMENT = ' . $autoIncrement);
            } catch (Throwable $ignored) {
                $autoIncrementWarnings[] = $table;
            }
        }
    }

    return [
        'restored' => true,
        'source_transaction_id' => $sourceTransactionId,
        'undo_transaction_id' => $undoTransactionId,
        'restored_tables' => $insertOrder,
        'delete_order' => array_reverse($insertOrder),
        'insert_order' => $insertOrder,
        'restored_rows' => $restoredRows,
        'undo_backups' => array_values($undoBackups),
        'transaction_started' => $transactionStarted,
        'transaction_committed' => $transactionCommitted,
        'auto_increment_warning_tables' => $autoIncrementWarnings,
    ];
}

/** Validate and reject SQL forms with side effects or locking from the read API. */
function dch_db_sql_code_without_literals(string $sql): string
{
    $out = '';
    $quote = null;
    $escaped = false;
    $length = strlen($sql);
    for ($i = 0; $i < $length; $i++) {
        $ch = $sql[$i];
        $next = ($i + 1 < $length) ? $sql[$i + 1] : '';
        if ($quote !== null) {
            $out .= ' ';
            if ($escaped) { $escaped = false; continue; }
            if ($ch === "\\" && $quote !== chr(96)) { $escaped = true; continue; }
            if ($ch === $quote) {
                if ($next === $quote) { $out .= ' '; $i++; continue; }
                $quote = null;
            }
            continue;
        }
        if ($ch === "'" || $ch === '"' || $ch === chr(96)) {
            $quote = $ch;
            $out .= ' ';
            continue;
        }
        $out .= $ch;
    }
    return $out;
}

/** Validate and reject SQL forms with side effects or locking from the read API. */
function dch_db_validate_read_sql(string $sql): void
{
    if (!dch_sql_is_single_statement($sql) || dch_sql_has_comments($sql)) {
        throw new RuntimeException('db_query принимает один SQL-оператор без комментариев.');
    }
    $code = dch_db_sql_code_without_literals($sql);
    $normalized = preg_replace('/\\s+/', ' ', trim($code)) ?? trim($code);
    $unsafe = [
        '/\\bINTO\\b/i',
        '/\\bFOR\\s+(?:UPDATE|SHARE)\\b/i',
        '/\\bLOCK\\s+IN\\s+SHARE\\s+MODE\\b/i',
        '/\\b(?:GET_LOCK|RELEASE_LOCK|RELEASE_ALL_LOCKS|IS_FREE_LOCK|IS_USED_LOCK|SLEEP|BENCHMARK|LOAD_FILE)\\s*\\(/i',
        '/:=/',
    ];
    foreach ($unsafe as $pattern) {
        if (preg_match($pattern, $normalized) === 1) {
            throw new RuntimeException('db_query отклонил запрос с потенциальной записью, файловым доступом, блокировкой или побочным эффектом.');
        }
    }
}


function dch_site_files_dispatch(string $baseDir, array $payload, ?callable $backupCallback = null, string $privateDir = ''): array
{
    if ($privateDir !== '') {
        $GLOBALS['__DCH_PRIVATE_DIR'] = $privateDir;
    }
    if (!isset($payload['op']) || !is_string($payload['op'])) {
        throw new RuntimeException('Операция Site Files API не указана.');
    }
    $op = $payload['op'];
    if ($privateDir !== '' && $op !== 'ping') { dch_private_gc($privateDir); }
    $allowed = [
        'ping' => ['op'],
        'capabilities' => ['op'],
        'list' => ['op', 'path', 'limit', 'cursor'],
        'walk' => ['op', 'path', 'limit', 'cursor', 'scan_id', 'max_depth', 'max_entries', 'include_hidden'],
        'walk_close' => ['op', 'scan_id'],
        'read' => ['op', 'path', 'offset', 'limit'],
        'hash' => ['op', 'path'],
        'write' => ['op', 'path', 'content_base64', 'create_parents'],
        'upload_begin' => ['op', 'path', 'total_bytes', 'sha256', 'create_parents', 'overwrite', 'expected_target_sha256'],
        'upload_chunk' => ['op', 'upload_id', 'offset', 'content_base64'],
        'upload_status' => ['op', 'upload_id'],
        'upload_commit' => ['op', 'upload_id'],
        'upload_abort' => ['op', 'upload_id'],
        'zip_create' => ['op', 'path', 'destination', 'overwrite', 'include_hidden', 'exclude'],
        'zip_list' => ['op', 'path', 'limit', 'cursor'],
        'zip_test' => ['op', 'path'],
        'zip_extract' => ['op', 'path', 'destination', 'overwrite'],
        'db_initialize' => ['op', 'create_test_table'],
        'db_ping' => ['op'],
        'db_schema' => ['op', 'limit', 'cursor'],
        'db_query' => ['op', 'sql', 'params', 'max_rows', 'offset', 'max_bytes'],
        'db_execute' => ['op', 'statements', 'operation_id'],
        'db_export_create' => ['op'],
        'db_export_read' => ['op', 'export_id', 'offset', 'limit'],
        'db_export_delete' => ['op', 'export_id'],
        'db_backup_list' => ['op', 'limit', 'cursor'],
        'db_backup_restore' => ['op', 'backup_id'],
        'db_backup_restore_group' => ['op', 'backup_ids'],
        'db_backup_delete' => ['op', 'backup_id'],
        'backup_list' => ['op', 'limit', 'cursor'],
        'backup_restore' => ['op', 'backup_id', 'destination', 'expected_target_sha256'],
        'delete' => ['op', 'path'],
        'mkdir' => ['op', 'path', 'parents'],
        'rmdir' => ['op', 'path'],
        'copy' => ['op', 'path', 'destination', 'create_parents'],
        'move' => ['op', 'path', 'destination', 'create_parents'],
        'stat' => ['op', 'path'],
    ];
    if (!isset($allowed[$op]) || array_diff(array_keys($payload), $allowed[$op])) {
        throw new RuntimeException('Операция Site Files API содержит недопустимые поля.');
    }
    if ($op === 'ping') {
        return ['api' => 'deepseekchat-site-files', 'version' => 2, 'backward_compatible' => true, 'operations' => array_keys($allowed)];
    }
    if ($op === 'capabilities') {
        $drivers = class_exists(PDO::class) ? PDO::getAvailableDrivers() : [];
        $private = ($privateDir !== '' && is_dir($privateDir) && !is_link($privateDir));
        return ['handler_version' => DCH_HANDLER_VERSION, 'api_version' => 2,
            'php_version' => PHP_VERSION, 'sapi' => PHP_SAPI,
            'extensions' => ['pdo_drivers' => $drivers, 'zip' => class_exists(ZipArchive::class),
                'curl' => extension_loaded('curl'), 'mbstring' => extension_loaded('mbstring'),
                'mysqli' => extension_loaded('mysqli')],
            'features' => ['pagination' => true, 'recursive_inventory' => true, 'inventory_snapshots' => $private,
                'sha256' => true, 'resumable_upload' => $private, 'backup_list_restore' => $private,
                'zip_create' => class_exists(ZipArchive::class), 'zip_list_test_extract' => class_exists(ZipArchive::class),
                'database' => dch_db_config_available($baseDir),
                'database_initialize' => dch_db_config_available($baseDir),
                'database_export' => ($private && dch_db_config_available($baseDir)),
                'database_table_backups' => ($private && dch_db_config_available($baseDir)),
                'database_write' => ($private && dch_db_config_available($baseDir)),
                'database_group_restore' => ($private && dch_db_config_available($baseDir)),
                'database_idempotency' => ($private && dch_db_config_available($baseDir)
                    && (static function () use ($baseDir, $privateDir): bool {
                        try { return dch_db_operation_ledger_available(dch_db_pdo($baseDir, $privateDir)); }
                        catch (Throwable $ignored) { return false; }
                    })())],
            'limits' => ['list_page_max' => 1000, 'walk_page_max' => 500,
                'read_write_chunk_bytes' => 1024 * 1024, 'upload_chunk_bytes' => 1024 * 1024,
                'walk_scan_max_entries' => 500000, 'upload_session_max_age_seconds' => 86400,
                'inventory_snapshot_max_age_seconds' => 3600]];
    }
    if (in_array($op, ['db_initialize', 'db_ping', 'db_schema', 'db_query', 'db_execute', 'db_export_create', 'db_backup_list', 'db_backup_restore', 'db_backup_restore_group', 'db_backup_delete'], true)) {
        $dbContext = dch_db_context($baseDir, $privateDir);
        $pdo = $dbContext['pdo'];
        $driver = (string) $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
        if ($op === 'db_initialize') {
            if ($driver !== 'mysql') {
                throw new RuntimeException('Первичная настройка служебных таблиц поддерживается только для MySQL/MariaDB.');
            }
            $createTestTable = $payload['create_test_table'] ?? false;
            if (!is_bool($createTestTable)) {
                throw new RuntimeException('Поле create_test_table должно быть логическим значением.');
            }
            $ledger = dch_db_operation_ledger_initialize($pdo);
            $testTable = $createTestTable ? dch_db_sandbox_test_table_initialize($pdo) : null;
            return [
                'driver' => $driver,
                'idempotency' => $ledger,
                'idempotency_ready' => dch_db_operation_ledger_available($pdo),
                'test_table' => $testTable,
            ];
        }
        if ($op === 'db_ping') {
            $version = null;
            try {
                $versionSql = ['mysql' => 'SELECT VERSION()', 'sqlite' => 'SELECT sqlite_version()',
                    'pgsql' => 'SHOW server_version', 'sqlsrv' => 'SELECT @@VERSION'][$driver] ?? null;
                if ($versionSql) { $version = $pdo->query($versionSql)->fetchColumn(); }
            } catch (Throwable $ignored) {}
            return ['connected' => true, 'driver' => $driver, 'server_version' => ($version === false ? null : $version)];
        }
        if ($op === 'db_schema') {
            $limit = $payload['limit'] ?? 50; $cursor = $payload['cursor'] ?? 0;
            if (!is_int($limit) || $limit < 1 || $limit > 100 || !is_int($cursor) || $cursor < 0) {
                throw new RuntimeException('Лимит страницы схемы должен быть 1–100, cursor — неотрицательное целое число.');
            }
            $tables = []; $total = 0;
            if ($driver === 'mysql') {
                $all = $pdo->query('SHOW FULL TABLES')->fetchAll(PDO::FETCH_NUM);
                $total = count($all);
                foreach (array_slice($all, $cursor, $limit) as $row) {
                    $name = (string) ($row[0] ?? ''); $type = (string) ($row[1] ?? 'BASE TABLE');
                    if ($name === '') { continue; }
                    $quoted = dch_db_quote_identifier($name, $driver);
                    $create = $pdo->query('SHOW CREATE TABLE ' . $quoted)->fetch(PDO::FETCH_NUM);
                    $tables[] = ['name' => $name, 'type' => $type, 'create_sql' => (string) ($create[1] ?? '')];
                }
            } elseif ($driver === 'sqlite') {
                $total = (int) $pdo->query("SELECT COUNT(*) FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%'")->fetchColumn();
                $stmt = $pdo->query("SELECT name, type, sql FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY name LIMIT " . (int) $limit . ' OFFSET ' . (int) $cursor);
                foreach ($stmt->fetchAll() as $row) { $tables[] = ['name' => $row['name'], 'type' => $row['type'], 'create_sql' => $row['sql']]; }
            } elseif ($driver === 'pgsql') {
                $countStmt = $pdo->query("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = current_schema()");
                $total = (int) $countStmt->fetchColumn();
                $stmt = $pdo->prepare("SELECT table_name, table_type FROM information_schema.tables WHERE table_schema = current_schema() ORDER BY table_name LIMIT :lim OFFSET :off");
                $stmt->bindValue(':lim', $limit, PDO::PARAM_INT); $stmt->bindValue(':off', $cursor, PDO::PARAM_INT); $stmt->execute();
                foreach ($stmt->fetchAll() as $row) { $tables[] = ['name' => $row['table_name'], 'type' => $row['table_type'], 'create_sql' => null]; }
            } else {
                throw new RuntimeException('Для PDO driver ' . $driver . ' интроспекция схемы пока не реализована.');
            }
            $next = $cursor + count($tables);
            return ['driver' => $driver, 'tables' => $tables, 'count' => count($tables), 'total' => $total,
                'cursor' => $cursor, 'next_cursor' => ($next < $total ? $next : null), 'has_more' => ($next < $total), 'limit' => $limit];
        }
        if ($op === 'db_query') {
            $sql = $payload['sql'] ?? null; $params = $payload['params'] ?? [];
            $maxRows = $payload['max_rows'] ?? 100; $offset = $payload['offset'] ?? 0; $maxBytes = $payload['max_bytes'] ?? (128 * 1024);
            if (!is_string($sql) || strlen($sql) > 200000 || !is_array($params)
                || !is_int($maxRows) || $maxRows < 1 || $maxRows > 2000
                || !is_int($offset) || $offset < 0 || !is_int($maxBytes) || $maxBytes < 1024 || $maxBytes > 128 * 1024
                || !dch_sql_is_single_statement($sql)) {
                throw new RuntimeException('Некорректный SQL-запрос, смещение, размер ответа или параметры чтения.');
            }
            dch_db_validate_read_sql($sql);
            $cleanSql = ltrim($sql);
            if (!preg_match('/^(SELECT|SHOW|DESCRIBE|DESC|EXPLAIN)(?:\\s|$)/i', $cleanSql)) {
                throw new RuntimeException('db_query принимает только SELECT, SHOW, DESCRIBE и EXPLAIN.');
            }
            $stmt = $pdo->prepare($sql); $stmt->execute($params);
            $rows = []; $truncated = false; $bytesUsed = 0; $skipped = 0;
            while (($row = $stmt->fetch(PDO::FETCH_ASSOC)) !== false) {
                if ($skipped < $offset) { $skipped++; continue; }
                foreach ($row as $key => $value) { $row[$key] = dch_db_normalize_value($value); }
                $encodedRow = json_encode($row, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
                if (!is_string($encodedRow)) { throw new RuntimeException('Не удалось сериализовать строку результата БД.'); }
                $rowBytes = strlen($encodedRow) + 1;
                if (count($rows) >= $maxRows || $bytesUsed + $rowBytes > $maxBytes) {
                    $truncated = true;
                    if (!$rows && $rowBytes > $maxBytes) { throw new RuntimeException('Одна строка SQL-результата превышает max_bytes; уменьшите набор столбцов или запросите крупный файл отдельно.'); }
                    break;
                }
                $rows[] = $row; $bytesUsed += $rowBytes;
            }
            $nextOffset = $offset + count($rows);
            return ['driver' => $driver, 'rows' => $rows, 'count' => count($rows), 'offset' => $offset,
                'next_offset' => ($truncated ? $nextOffset : null), 'has_more' => $truncated,
                'truncated' => $truncated, 'response_bytes' => $bytesUsed];
        }
        if ($op === 'db_export_create') {
            return dch_db_export_create($pdo, $driver, $privateDir);
        }
        if ($op === 'db_backup_list') {
            $limit = $payload['limit'] ?? 50; $cursor = $payload['cursor'] ?? 0;
            if (!is_int($limit) || $limit < 1 || $limit > 100 || !is_int($cursor) || $cursor < 0) {
                throw new RuntimeException('Лимит списка резервных копий — 1–100; cursor — неотрицательное целое число.');
            }
            return dch_db_table_backup_list($privateDir, $limit, $cursor);
        }
        if ($op === 'db_backup_restore') {
            return dch_db_table_backup_restore($pdo, $privateDir, (string) ($payload['backup_id'] ?? ''));
        }
        if ($op === 'db_backup_restore_group') {
            $backupIds = $payload['backup_ids'] ?? null;
            if (!is_array($backupIds) || !array_is_list($backupIds)) {
                throw new RuntimeException('db_backup_restore_group ожидает backup_ids как JSON-массив идентификаторов.');
            }
            return dch_db_table_backup_restore_group($pdo, $privateDir, $backupIds);
        }
        if ($op === 'db_backup_delete') {
            return dch_db_table_backup_delete($privateDir, (string) ($payload['backup_id'] ?? ''));
        }
        $statements = $payload['statements'] ?? null;
        if (!is_array($statements) || !array_is_list($statements) || count($statements) < 1 || count($statements) > 100) {
            throw new RuntimeException('db_execute принимает JSON-массив от 1 до 100 отдельных SQL-операторов.');
        }
        if ($driver !== 'mysql') {
            throw new RuntimeException('Безопасные изменения записей с автоматическими копиями поддерживаются для MySQL/MariaDB.');
        }

        $operationId = dch_db_validate_operation_id($payload['operation_id'] ?? null);
        $operationHash = $operationId !== null ? dch_db_operation_payload_hash($statements) : null;
        $quotedLedger = null;
        if ($operationId !== null) {
            $quotedLedger = dch_db_require_operation_ledger($pdo);
            $replay = dch_db_operation_load($pdo, $quotedLedger, $operationId, (string) $operationHash);
            if ($replay !== null) { return $replay; }
        }

        $prepared = []; $tablesToBackup = [];
        foreach ($statements as $index => $entry) {
            $table = null;
            if (is_string($entry)) { $sql = $entry; $params = []; }
            elseif (is_array($entry)) { $sql = $entry['sql'] ?? null; $params = $entry['params'] ?? []; }
            else { throw new RuntimeException('Некорректный элемент списка SQL-операторов.'); }
            if (!is_string($sql) || trim($sql) === '' || strlen($sql) > 200000 || !is_array($params)
                || !dch_sql_is_single_statement($sql) || dch_sql_has_comments($sql)) {
                throw new RuntimeException('Некорректный SQL-оператор #' . ($index + 1) . '.');
            }
            dch_db_validate_statement_params($params, $index + 1);
            try {
                $table = dch_db_parse_write_target($sql, $pdo);
                if ($table === dch_db_operation_ledger_table()) {
                    throw new RuntimeException('Внутренняя таблица журнала операций недоступна для пользовательских SQL-изменений.');
                }
                $dependencyTables = dch_db_collect_write_dependencies($pdo, $table, $sql);
            } catch (Throwable $e) {
                throw dch_db_wrap_operation_failure('db_execute', 'statement_validation', $e, [
                    'table' => $table,
                    'statement_index' => $index + 1,
                ]);
            }
            $kindMatch = [];
            preg_match('/^\s*(INSERT|REPLACE|UPDATE|DELETE)\b/i', $sql, $kindMatch);
            $prepared[] = ['sql' => $sql, 'params' => $params, 'table' => $table,
                'kind' => strtoupper((string) ($kindMatch[1] ?? ''))];
            $tablesToBackup[$table] = $table;
            foreach ($dependencyTables as $dependencyTable) {
                $tablesToBackup[$dependencyTable] = $dependencyTable;
            }
            if (count($tablesToBackup) > 512) {
                throw new RuntimeException('Пакет затрагивает более 512 таблиц с учётом внешних ключей. Разделите задачу на меньшие согласованные пакеты.');
            }
        }

        $results = []; $backupByTable = []; $transactionStarted = false; $transactionCommitted = false;
        $transactionId = bin2hex(random_bytes(16));
        $operationClaimDuplicate = false;
        try {
            $pdo->exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
            if (!$pdo->beginTransaction()) { throw new RuntimeException('Не удалось начать транзакцию изменения базы данных.'); }
            $transactionStarted = true;

            // The idempotency row and all business DML commit or roll back together.
            if ($operationId !== null) {
                try {
                    $claim = $pdo->prepare('INSERT INTO ' . $quotedLedger .
                        ' (operation_id, payload_sha256, operation_name, result_json, created_at) VALUES (?, ?, ?, NULL, CURRENT_TIMESTAMP(6))');
                    $claim->execute([$operationId, $operationHash, 'db_execute']);
                } catch (Throwable $e) {
                    $facts = dch_db_exception_facts($e);
                    if (($facts['driver_code'] ?? null) === 1062) { $operationClaimDuplicate = true; }
                    throw dch_db_wrap_operation_failure('db_execute', 'idempotency_claim', $e);
                }
            }

            $tableNames = array_values($tablesToBackup);
            sort($tableNames, SORT_STRING);
            foreach ($tableNames as $tableIndex => $tableName) {
                try {
                    $backupByTable[$tableName] = dch_db_table_backup_create($pdo, $tableName, $privateDir, $transactionId);
                } catch (Throwable $e) {
                    throw dch_db_wrap_operation_failure('db_execute', 'table_backup', $e, [
                        'table' => $tableName,
                        'table_index' => $tableIndex + 1,
                    ]);
                }
            }

            foreach ($prepared as $index => $entry) {
                try {
                    $resolvedParams = dch_db_resolve_statement_params($entry['params'], $results, $index + 1);
                    $stmt = $pdo->prepare($entry['sql']);
                    $stmt->execute($resolvedParams);
                } catch (Throwable $e) {
                    throw dch_db_wrap_operation_failure('db_execute', 'sql_execute', $e, [
                        'table' => $entry['table'],
                        'statement_index' => $index + 1,
                    ]);
                }
                $lastInsertId = null;
                $isInsertUpsert = ($entry['kind'] === 'INSERT'
                    && preg_match('/\\bON\\s+DUPLICATE\\s+KEY\\s+UPDATE\\b/i', $entry['sql']) === 1);
                $isInsertIgnore = ($entry['kind'] === 'INSERT'
                    && preg_match('/^\\s*INSERT\\s+IGNORE\\b/i', $entry['sql']) === 1);
                if (in_array($entry['kind'], ['INSERT', 'REPLACE'], true) && !$isInsertUpsert && !$isInsertIgnore) {
                    $rawInsertId = $pdo->lastInsertId();
                    if (is_string($rawInsertId) && $rawInsertId !== '' && $rawInsertId !== '0') {
                        $lastInsertId = $rawInsertId;
                    }
                }
                $results[] = [
                    'index' => $index + 1,
                    'table' => $entry['table'],
                    'affected_rows' => $stmt->rowCount(),
                    'last_insert_id' => $lastInsertId,
                    'backup_id' => $backupByTable[$entry['table']]['backup_id'],
                ];
            }

            $response = [
                'driver' => $driver,
                'statements' => $results,
                'count' => count($results),
                'backups' => array_values($backupByTable),
                'transaction_id' => $transactionId,
                'transaction_started' => $transactionStarted,
                // A committed ledger row is visible only if this entire transaction committed.
                'transaction_committed' => true,
                'transaction_note' => 'Целевые таблицы и все таблицы, затрагиваемые входящими действиями FK, сохранены до записи; весь DML выполнен одной транзакцией.',
                'operation_id' => $operationId,
                'idempotent_replay' => false,
            ];
            if ($operationId !== null) {
                $resultJson = json_encode($response, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
                $saveResult = $pdo->prepare('UPDATE ' . $quotedLedger .
                    ' SET result_json = ? WHERE operation_id = ? AND payload_sha256 = ?');
                $saveResult->execute([$resultJson, $operationId, $operationHash]);
                if ($saveResult->rowCount() !== 1) {
                    throw new RuntimeException('Не удалось сохранить результат операции в журнале идемпотентности.');
                }
            }
            if ($pdo->inTransaction()) { $pdo->commit(); $transactionCommitted = true; }
            $response['transaction_committed'] = $transactionCommitted;
            return $response;
        } catch (Throwable $e) {
            $rollbackSucceeded = false;
            if ($pdo->inTransaction()) {
                try {
                    $pdo->rollBack();
                    $rollbackSucceeded = !$pdo->inTransaction();
                } catch (Throwable $rollbackError) {
                    if (function_exists('writeLog')) {
                        writeLog('DB rollback failed: ' . json_encode(
                            dch_db_exception_facts($rollbackError),
                            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
                        ));
                    }
                }
            }
            if ($rollbackSucceeded) {
                foreach ($backupByTable as $backup) {
                    try {
                        dch_db_table_backup_delete($privateDir, (string) ($backup['backup_id'] ?? ''));
                    } catch (Throwable $ignored) {}
                }
            }
            if ($operationClaimDuplicate && $operationId !== null && $quotedLedger !== null) {
                // A concurrent identical request committed first. Roll back the
                // losing transaction, then return the committed response.
                $replay = dch_db_operation_load($pdo, $quotedLedger, $operationId, (string) $operationHash);
                if ($replay !== null) { return $replay; }
            }
            if ($e instanceof DchDatabaseOperationException) { throw $e; }
            throw dch_db_wrap_operation_failure('db_execute', 'transaction', $e);
        }
    }
    $pathlessOps = ['upload_chunk', 'upload_status', 'upload_commit', 'upload_abort', 'db_initialize', 'db_ping', 'db_schema', 'db_query', 'db_execute',
        'db_export_create', 'db_export_read', 'db_export_delete', 'db_backup_list', 'db_backup_restore', 'db_backup_restore_group', 'db_backup_delete', 'backup_list', 'walk_close'];
    if ($op === 'db_export_read' || $op === 'db_export_delete') {
        if ($privateDir === '' || !is_dir($privateDir) || is_link($privateDir)) { throw new RuntimeException('Закрытое хранилище экспортов недоступно.'); }
        $exportId = strtolower((string) ($payload['export_id'] ?? ''));
        if (!preg_match('/^[a-f0-9]{32}$/D', $exportId)) { throw new RuntimeException('Некорректный export_id.'); }
        [$exportRoot, $exportPath, $metaPath] = dch_private_export_paths($privateDir, $exportId);
        if (!is_file($metaPath) || is_link($metaPath) || !is_file($exportPath) || is_link($exportPath)) { throw new RuntimeException('Экспорт базы данных не найден или истёк.'); }
        $meta = json_decode((string) @file_get_contents($metaPath), true, 16, JSON_THROW_ON_ERROR);
        if (!is_array($meta) || ($meta['export_id'] ?? '') !== $exportId || (int) ($meta['expires_at'] ?? 0) < time()) {
            @unlink($exportPath); @unlink($metaPath); throw new RuntimeException('Экспорт базы данных истёк или повреждён.');
        }
        if ($op === 'db_export_delete') { @unlink($exportPath); @unlink($metaPath); return ['export_id' => $exportId, 'deleted' => true]; }
        $offset = $payload['offset'] ?? 0; $limit = $payload['limit'] ?? (1024 * 1024);
        if (!is_int($offset) || $offset < 0 || !is_int($limit) || $limit < 1 || $limit > 1024 * 1024 || $offset > (int) $meta['size_bytes']) {
            throw new RuntimeException('Некорректный диапазон чтения экспорта базы данных.');
        }
        $f = @fopen($exportPath, 'rb'); if (!is_resource($f)) { throw new RuntimeException('Не удалось открыть экспорт базы данных.'); }
        try { if ($offset && fseek($f, $offset) !== 0) { throw new RuntimeException('Не удалось перейти к смещению экспорта.'); } $bytes = fread($f, $limit); if ($bytes === false) { throw new RuntimeException('Ошибка чтения экспорта базы данных.'); } }
        finally { fclose($f); }
        return ['export_id' => $exportId, 'offset' => $offset, 'size_bytes' => (int) $meta['size_bytes'],
            'bytes_read' => strlen($bytes), 'eof' => ($offset + strlen($bytes) >= (int) $meta['size_bytes']),
            'sha256' => $meta['sha256'], 'content_base64' => base64_encode($bytes)];
    }
    if ($op === 'backup_list') {
        if ($privateDir === '' || !is_dir($privateDir) || is_link($privateDir)) { throw new RuntimeException('Закрытое хранилище резервных копий недоступно.'); }
        $limit = $payload['limit'] ?? 100; $cursor = $payload['cursor'] ?? 0;
        if (!is_int($limit) || $limit < 1 || $limit > 100 || !is_int($cursor) || $cursor < 0) { throw new RuntimeException('Лимит страницы резервных копий — 1–100; cursor — неотрицательное целое число.'); }
        $backupRoot = rtrim($privateDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'backups';
        if (!is_dir($backupRoot) || is_link($backupRoot)) { return ['items' => [], 'count' => 0, 'total' => 0, 'cursor' => $cursor, 'next_cursor' => null, 'has_more' => false]; }
        $items = []; $stack = [$backupRoot]; $scanned = 0;
        while ($stack && $scanned < 100000) {
            $dir = array_pop($stack); $names = scandir($dir); if ($names === false) { continue; }
            foreach ($names as $name) {
                if ($name === '.' || $name === '..') { continue; }
                $full = $dir . DIRECTORY_SEPARATOR . $name; if (is_link($full)) { continue; }
                if (is_dir($full)) { $stack[] = $full; continue; }
                if (!is_file($full) || !str_ends_with($name, '.bak')) { continue; }
                $scanned++; $relative = substr($full, strlen($backupRoot) + 1);
                $manifestPath = $full . '.json'; $manifest = [];
                if (is_file($manifestPath) && !is_link($manifestPath) && (int) @filesize($manifestPath) <= 32768) {
                    $decoded = json_decode((string) @file_get_contents($manifestPath), true); if (is_array($decoded)) { $manifest = $decoded; }
                }
                $items[] = ['backup_id' => 'private-backups/' . str_replace(DIRECTORY_SEPARATOR, '/', $relative),
                    'original_path' => $manifest['original_path'] ?? null, 'size_bytes' => (int) @filesize($full),
                    'modified' => (int) @filemtime($full), 'sha256' => $manifest['sha256'] ?? @hash_file('sha256', $full),
                    'created_at' => $manifest['created_at'] ?? null];
                if ($scanned >= 100000) { break; }
            }
        }
        usort($items, static fn($a, $b) => ($b['modified'] <=> $a['modified']) ?: strcmp($a['backup_id'], $b['backup_id']));
        $total = count($items); $page = array_slice($items, $cursor, $limit); $next = $cursor + count($page);
        return ['items' => $page, 'count' => count($page), 'total' => $total, 'cursor' => $cursor,
            'next_cursor' => ($next < $total ? $next : null), 'has_more' => ($next < $total), 'scan_truncated' => ($scanned >= 100000)];
    }
    if ($op === 'backup_restore') {
        if ($privateDir === '' || !is_dir($privateDir) || is_link($privateDir)) { throw new RuntimeException('Закрытое хранилище резервных копий недоступно.'); }
        $backupId = (string) ($payload['backup_id'] ?? '');
        $realBackup = dch_resolve_private_backup($privateDir, $backupId);
        $targetRel = dch_fs_normalize_path($payload['destination'] ?? null, false);
        $expectedTargetHash = strtolower((string) ($payload['expected_target_sha256'] ?? ''));
        if ($expectedTargetHash !== '' && !preg_match('/^[a-f0-9]{64}$/D', $expectedTargetHash)) { throw new RuntimeException('Некорректный SHA-256 текущего файла.'); }
        $target = dch_fs_resolve($baseDir, $targetRel, false, true); $exists = file_exists($target); $currentBackup = null;
        if ($exists) {
            if (!is_file($target) || is_link($target) || $expectedTargetHash === '' || !hash_equals($expectedTargetHash, (string) hash_file('sha256', $target))) {
                throw new RuntimeException('Целевой файл существует. Для восстановления передайте его актуальный SHA-256; исходный файл не изменён.');
            }
            $currentBackup = $backupCallback ? $backupCallback($target) : null;
            if ($currentBackup === null) { throw new RuntimeException('Не удалось сохранить текущую версию перед восстановлением.'); }
        }
        $tmp = @tempnam(dirname($target), '.dch-restore-');
        if ($tmp === false) { throw new RuntimeException('Не удалось создать временный файл восстановления.'); }
        try {
            if (!@copy($realBackup, $tmp) || (int) @filesize($tmp) !== (int) @filesize($realBackup)
                || !hash_equals((string) hash_file('sha256', $realBackup), (string) hash_file('sha256', $tmp))) {
                throw new RuntimeException('Не удалось проверить копию перед восстановлением.');
            }
            @chmod($tmp, $exists ? ((@fileperms($target) ?: 0644) & 0777) : 0644);
            if (is_link($target) || !@rename($tmp, $target)) { throw new RuntimeException('Не удалось атомарно восстановить файл.'); }
        } finally { if (is_file($tmp)) { @unlink($tmp); } }
        return ['backup_id' => $backupId, 'destination' => $targetRel, 'restored' => true,
            'sha256' => hash_file('sha256', $target), 'previous_version_backup' => $currentBackup];
    }
    if ($op === 'walk_close') {
        if ($privateDir === '' || !is_dir($privateDir) || is_link($privateDir)) { return ['closed' => false]; }
        $scanId = strtolower((string) ($payload['scan_id'] ?? ''));
        if (!preg_match('/^[a-f0-9]{32}$/D', $scanId)) { throw new RuntimeException('Некорректный scan_id.'); }
        $walkRoot = rtrim($privateDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'walks';
        foreach ([$walkRoot . DIRECTORY_SEPARATOR . $scanId . '.jsonl', $walkRoot . DIRECTORY_SEPARATOR . $scanId . '.json'] as $candidate) {
            if (is_link($candidate)) { throw new RuntimeException('Снимок обхода содержит небезопасную ссылку.'); }
            if (is_file($candidate)) { @unlink($candidate); }
        }
        return ['scan_id' => $scanId, 'closed' => true];
    }
    $path = in_array($op, $pathlessOps, true) ? '' : dch_fs_normalize_path($payload['path'] ?? ($op === 'backup_restore' ? '' : null), in_array($op, ['list', 'walk', 'zip_create'], true));
    $base = dch_fs_base($baseDir);

    if ($op === 'list') {
        $dir = dch_fs_resolve($baseDir, $path, true, false);
        if (!is_dir($dir) || is_link($dir)) {
            throw new RuntimeException('Путь не является доступной папкой.');
        }
        $limit = $payload['limit'] ?? 200;
        $cursor = $payload['cursor'] ?? 0;
        if (!is_int($limit) || $limit < 1 || $limit > 1000 || !is_int($cursor) || $cursor < 0) {
            throw new RuntimeException('Лимит списка должен быть 1–1000, cursor — неотрицательное целое число.');
        }
        $eligible = [];
        foreach (scandir($dir) ?: [] as $name) {
            if ($name === '.' || $name === '..') { continue; }
            $relative = ($path === '' ? $name : $path . '/' . $name);
            if (dch_fs_is_protected_path($relative)) { continue; }
            $full = $dir . DIRECTORY_SEPARATOR . $name;
            if (is_link($full)) { continue; }
            $isFile = is_file($full);
            $isDir = is_dir($full);
            if (!$isFile && !$isDir) { continue; }
            $eligible[] = [
                'name' => $name, 'path' => $relative,
                'type' => $isDir ? 'directory' : 'file',
                'size' => $isFile ? (int) @filesize($full) : null,
                'modified' => (int) @filemtime($full),
            ];
        }
        $total = count($eligible);
        $items = array_slice($eligible, $cursor, $limit);
        $next = $cursor + count($items);
        $hasMore = $next < $total;
        return ['path' => $path, 'items' => $items, 'count' => count($items), 'total' => $total,
                'limit' => $limit, 'cursor' => $cursor, 'next_cursor' => ($hasMore ? $next : null),
                'has_more' => $hasMore];
    }

    if ($op === 'read') {
        $full = dch_fs_resolve($baseDir, $path);
        if (!file_exists($full)) { throw new DchFileNotFoundException($path); }
        if (!is_file($full) || is_link($full)) { throw new RuntimeException('Путь существует, но не является обычным файлом.'); }
        $offset = $payload['offset'] ?? 0;
        $limit = $payload['limit'] ?? (96 * 1024);
        if (!is_int($offset) || $offset < 0 || !is_int($limit) || $limit < 1 || $limit > 1024 * 1024) {
            throw new RuntimeException('Некорректный диапазон чтения (максимум 1 МиБ).');
        }
        $size = (int) @filesize($full);
        if ($offset > $size) { throw new RuntimeException('Смещение чтения превышает размер файла.'); }
        $handle = @fopen($full, 'rb');
        if (!is_resource($handle)) { throw new RuntimeException('Не удалось открыть файл для чтения.'); }
        try {
            if ($offset > 0 && fseek($handle, $offset) !== 0) { throw new RuntimeException('Не удалось перейти к смещению файла.'); }
            $bytes = fread($handle, $limit);
            if ($bytes === false) { throw new RuntimeException('Ошибка чтения файла.'); }
        } finally { fclose($handle); }
        return [
            'path' => $path, 'offset' => $offset, 'size' => $size,
            'bytes_read' => strlen($bytes), 'eof' => ($offset + strlen($bytes) >= $size),
            'content_base64' => base64_encode($bytes),
        ];
    }

    if ($op === 'write') {
        $encoded = $payload['content_base64'] ?? null;
        if (!is_string($encoded) || strlen($encoded) > 1400000) { throw new RuntimeException('Содержимое отсутствует или слишком велико.'); }
        $bytes = base64_decode($encoded, true);
        if (!is_string($bytes) || strlen($bytes) > 1024 * 1024) { throw new RuntimeException('Некорректное содержимое или превышен лимит 1 МиБ.'); }
        $createParents = $payload['create_parents'] ?? true;
        if (!is_bool($createParents)) { throw new RuntimeException('create_parents должен быть логическим значением.'); }
        $target = dch_fs_resolve($baseDir, $path, false, $createParents);
        if (file_exists($target) && (!is_file($target) || is_link($target))) { throw new RuntimeException('Цель записи не является обычным файлом.'); }
        $backup = null;
        if (file_exists($target) && $backupCallback !== null) {
            $backup = $backupCallback($target);
            if ($backup === null) { throw new RuntimeException('Не удалось создать резервную копию; исходный файл не изменён.'); }
        }
        $dir = dirname($target);
        $tmp = @tempnam($dir, '.dch-sitefs-');
        if ($tmp === false) { throw new RuntimeException('Не удалось создать временный файл записи.'); }
        try {
            if (@file_put_contents($tmp, $bytes, LOCK_EX) !== strlen($bytes)) { throw new RuntimeException('Не удалось полностью записать временный файл.'); }
            $mode = file_exists($target) ? ((@fileperms($target) ?: 0644) & 0777) : 0644;
            if (!@chmod($tmp, $mode)) { throw new RuntimeException('Не удалось установить права файла.'); }
            if (is_link($target)) { throw new RuntimeException('Целевой файл стал символической ссылкой; запись отменена.'); }
            if (!@rename($tmp, $target)) { throw new RuntimeException('Не удалось атомарно установить новый файл.'); }
        } finally { if (is_file($tmp)) { @unlink($tmp); } }
        clearstatcache(true, $target);
        return ['path' => $path, 'operation' => 'write', 'bytes' => strlen($bytes),
                'sha256' => hash_file('sha256', $target), 'backup' => $backup];
    }

    if ($op === 'delete') {
        $full = dch_fs_resolve($baseDir, $path);
        if (!file_exists($full)) { throw new DchFileNotFoundException($path); }
        if (!is_file($full) || is_link($full)) { throw new RuntimeException('Удалять разрешено только обычные файлы.'); }
        $backup = $backupCallback ? $backupCallback($full) : null;
        if ($backup === null) { throw new RuntimeException('Не удалось создать резервную копию; файл не удалён.'); }
        if (!@unlink($full)) { throw new RuntimeException('Не удалось удалить файл.'); }
        return ['path' => $path, 'operation' => 'delete', 'backup' => $backup];
    }

    if ($op === 'mkdir') {
        $parents = $payload['parents'] ?? true;
        if (!is_bool($parents)) { throw new RuntimeException('parents должен быть логическим значением.'); }
        if ($parents) {
            $dir = dch_fs_mkdir_parents($baseDir, $path);
        } else {
            $parentRel = dirname($path);
            $parent = ($parentRel === '.' ? $base : dch_fs_resolve($baseDir, $parentRel));
            if (!is_dir($parent)) { throw new RuntimeException('Родительская папка отсутствует.'); }
            $leaf = basename($path);
            $dir = $parent . DIRECTORY_SEPARATOR . $leaf;
            if (is_link($dir) || file_exists($dir) || !@mkdir($dir, 0755, false)) { throw new RuntimeException('Не удалось создать папку.'); }
        }
        return ['path' => $path, 'operation' => 'mkdir', 'created' => is_dir($dir)];
    }

    if ($op === 'rmdir') {
        $full = dch_fs_resolve($baseDir, $path);
        if (!is_dir($full) || is_link($full) || $full === $base) { throw new RuntimeException('Удалить можно только обычную непустую по назначению (не корневую) папку.'); }
        $entries = array_values(array_diff(scandir($full) ?: [], ['.', '..']));
        if ($entries) { throw new RuntimeException('Папка не пуста; сначала удалите или переместите её содержимое.'); }
        if (!@rmdir($full)) { throw new RuntimeException('Не удалось удалить папку.'); }
        return ['path' => $path, 'operation' => 'rmdir'];
    }

    if ($op === 'copy' || $op === 'move') {
        $destination = dch_fs_normalize_path($payload['destination'] ?? null, false);
        $source = dch_fs_resolve($baseDir, $path);
        if (!file_exists($source)) { throw new DchFileNotFoundException($path); }
        if (!is_file($source) || is_link($source)) { throw new RuntimeException('Источник должен быть обычным файлом.'); }
        $createParents = $payload['create_parents'] ?? true;
        if (!is_bool($createParents)) { throw new RuntimeException('create_parents должен быть логическим значением.'); }
        $target = dch_fs_resolve($baseDir, $destination, false, $createParents);
        if (file_exists($target) || is_link($target)) { throw new RuntimeException('Целевой файл уже существует; перезапись запрещена для copy/move.'); }
        if (!is_writable(dirname($target))) { throw new RuntimeException('Нет прав на запись в целевую папку.'); }
        $ok = ($op === 'copy') ? @copy($source, $target) : @rename($source, $target);
        if (!$ok) { throw new RuntimeException('Операция с файлом не выполнена.'); }
        return ['path' => $path, 'destination' => $destination, 'operation' => $op];
    }

    if ($op === 'stat') {
        $full = dch_fs_resolve($baseDir, $path);
        if (!file_exists($full)) { throw new DchFileNotFoundException($path); }
        if (is_link($full) || (!is_file($full) && !is_dir($full))) { throw new RuntimeException('Путь имеет неподдерживаемый тип.'); }
        return ['path' => $path, 'type' => is_dir($full) ? 'directory' : 'file',
                'size' => is_file($full) ? (int) @filesize($full) : null,
                'modified' => (int) @filemtime($full), 'permissions' => substr(sprintf('%o', @fileperms($full) & 0777), -4)];
    }
    if ($op === 'hash') {
        $full = dch_fs_resolve($baseDir, $path);
        if (!file_exists($full)) { throw new DchFileNotFoundException($path); }
        if (!is_file($full) || is_link($full)) { throw new RuntimeException('Хешировать разрешено только обычный файл.'); }
        $sha256 = @hash_file('sha256', $full);
        if (!is_string($sha256)) { throw new RuntimeException('Не удалось вычислить SHA-256 файла.'); }
        return ['path' => $path, 'size' => (int) filesize($full), 'sha256' => $sha256];
    }

    if ($op === 'walk') {
        $limit = $payload['limit'] ?? 200;
        $cursor = $payload['cursor'] ?? 0;
        $maxDepth = $payload['max_depth'] ?? 64;
        $maxEntries = $payload['max_entries'] ?? 500000;
        $includeHidden = $payload['include_hidden'] ?? true;
        $scanId = strtolower((string) ($payload['scan_id'] ?? ''));
        if (!is_int($limit) || $limit < 1 || $limit > 500 || !is_int($cursor) || $cursor < 0
            || !is_int($maxDepth) || $maxDepth < 0 || $maxDepth > 128
            || !is_int($maxEntries) || $maxEntries < 1 || $maxEntries > 500000
            || !is_bool($includeHidden)) {
            throw new RuntimeException('Некорректные параметры рекурсивного обхода.');
        }
        if ($scanId === '') {
            $root = dch_fs_resolve($baseDir, $path, true, false);
            if (!is_dir($root) || is_link($root)) { throw new RuntimeException('Путь обхода не является обычной папкой.'); }
            $found = []; $stack = [[$root, $path, 0]]; $truncated = false;
            while ($stack) {
                [$currentDir, $relativeDir, $depth] = array_pop($stack);
                $names = scandir($currentDir);
                if ($names === false) { throw new RuntimeException('Не удалось прочитать одну из папок при рекурсивном обходе: ' . $relativeDir); }
                sort($names, SORT_STRING);
                foreach ($names as $name) {
                    if ($name === '.' || $name === '..') { continue; }
                    if (!$includeHidden && str_starts_with($name, '.')) { continue; }
                    $relative = ($relativeDir === '' ? $name : $relativeDir . '/' . $name);
                    if (dch_fs_is_protected_path($relative)) { continue; }
                    $full = $currentDir . DIRECTORY_SEPARATOR . $name;
                    if (is_link($full)) { continue; }
                    $isDir = is_dir($full); $isFile = is_file($full);
                    if (!$isDir && !$isFile) { continue; }
                    $found[] = ['name' => $name, 'path' => $relative, 'type' => ($isDir ? 'directory' : 'file'),
                        'size' => ($isFile ? (int) @filesize($full) : null), 'modified' => (int) @filemtime($full), 'depth' => $depth + 1];
                    if (count($found) >= $maxEntries) { $truncated = true; break 2; }
                    if ($isDir && $depth < $maxDepth) { $stack[] = [$full, $relative, $depth + 1]; }
                }
            }
            usort($found, static fn($a, $b) => strcmp($a['path'], $b['path']));
            if ($privateDir !== '' && is_dir($privateDir) && !is_link($privateDir)) {
                $walkRoot = rtrim($privateDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'walks';
                if (is_link($walkRoot) || (!is_dir($walkRoot) && !@mkdir($walkRoot, 0700, true) && !is_dir($walkRoot))) {
                    throw new RuntimeException('Не удалось создать закрытый каталог снимков обхода.');
                }
                @chmod($walkRoot, 0700); $scanId = bin2hex(random_bytes(16));
                $snapshot = $walkRoot . DIRECTORY_SEPARATOR . $scanId . '.jsonl';
                $metaPath = $walkRoot . DIRECTORY_SEPARATOR . $scanId . '.json';
                $out = @fopen($snapshot, 'xb'); if (!is_resource($out)) { throw new RuntimeException('Не удалось создать снимок обхода.'); }
                try {
                    foreach ($found as $entry) {
                        $line = json_encode($entry, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR) . "\n";
                        if (fwrite($out, $line) !== strlen($line)) { throw new RuntimeException('Не удалось полностью записать снимок обхода.'); }
                    }
                    fflush($out); if (function_exists('fsync')) { @fsync($out); }
                } catch (Throwable $e) { fclose($out); @unlink($snapshot); throw $e; }
                fclose($out); @chmod($snapshot, 0600);
                $meta = ['scan_id' => $scanId, 'path' => $path, 'total' => count($found), 'truncated' => $truncated,
                    'created_at' => time(), 'expires_at' => time() + 3600, 'max_depth' => $maxDepth,
                    'max_entries' => $maxEntries, 'include_hidden' => $includeHidden];
                $json = json_encode($meta, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
                if (@file_put_contents($metaPath, $json, LOCK_EX) !== strlen($json)) { @unlink($snapshot); throw new RuntimeException('Не удалось сохранить манифест снимка обхода.'); }
                @chmod($metaPath, 0600);
            } else {
                $total = count($found); $items = array_slice($found, 0, $limit); $next = count($items);
                return ['path' => $path, 'items' => $items, 'count' => count($items), 'scanned_entries' => $total,
                    'cursor' => 0, 'next_cursor' => ($next < $total ? $next : null), 'has_more' => ($next < $total),
                    'scan_truncated' => $truncated, 'scan_id' => null,
                    'notice' => 'Закрытое хранилище недоступно: продолжение обхода через снимок не поддерживается.'];
            }
        }
        if (!preg_match('/^[a-f0-9]{32}$/D', $scanId) || $privateDir === '' || !is_dir($privateDir) || is_link($privateDir)) {
            throw new RuntimeException('Для продолжения обхода требуется действительный scan_id и закрытое хранилище.');
        }
        $walkRoot = rtrim($privateDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'walks';
        $snapshot = $walkRoot . DIRECTORY_SEPARATOR . $scanId . '.jsonl'; $metaPath = $walkRoot . DIRECTORY_SEPARATOR . $scanId . '.json';
        if (is_link($walkRoot) || is_link($snapshot) || is_link($metaPath) || !is_file($snapshot) || !is_file($metaPath)) {
            throw new RuntimeException('Снимок обхода не найден или повреждён.');
        }
        $meta = json_decode((string) @file_get_contents($metaPath), true, 16, JSON_THROW_ON_ERROR);
        if (!is_array($meta) || ($meta['scan_id'] ?? '') !== $scanId || ($meta['path'] ?? null) !== $path
            || (int) ($meta['expires_at'] ?? 0) < time()) {
            @unlink($snapshot); @unlink($metaPath); throw new RuntimeException('Снимок обхода истёк или не соответствует указанной папке.');
        }
        $handle = @fopen($snapshot, 'rb'); if (!is_resource($handle)) { throw new RuntimeException('Не удалось открыть снимок обхода.'); }
        $items = []; $lineNumber = 0;
        try {
            while (!feof($handle)) {
                $line = fgets($handle); if ($line === false) { break; }
                if ($lineNumber++ < $cursor) { continue; }
                $entry = json_decode($line, true);
                if (!is_array($entry)) { throw new RuntimeException('Снимок обхода содержит повреждённую запись.'); }
                $items[] = $entry; if (count($items) >= $limit) { break; }
            }
        } finally { fclose($handle); }
        $total = (int) ($meta['total'] ?? 0); $next = $cursor + count($items);
        if ($cursor > $total) { throw new RuntimeException('Курсор выходит за пределы снимка обхода.'); }
        return ['path' => $path, 'items' => $items, 'count' => count($items), 'scanned_entries' => $total,
            'cursor' => $cursor, 'next_cursor' => ($next < $total ? $next : null), 'has_more' => ($next < $total),
            'scan_truncated' => (bool) ($meta['truncated'] ?? false), 'scan_id' => $scanId,
            'snapshot_expires_at' => (int) $meta['expires_at']];
    }

    if ($op === 'upload_begin') {
        if ($privateDir === '' || !is_dir($privateDir) || is_link($privateDir)) {
            throw new RuntimeException('Закрытое хранилище недоступно для возобновляемой загрузки.');
        }
        $totalBytes = $payload['total_bytes'] ?? null;
        $expectedHash = strtolower((string) ($payload['sha256'] ?? ''));
        $createParents = $payload['create_parents'] ?? true;
        $overwrite = $payload['overwrite'] ?? false;
        $expectedTargetHash = strtolower((string) ($payload['expected_target_sha256'] ?? ''));
        if (!is_int($totalBytes) || $totalBytes < 0 || !preg_match('/^[a-f0-9]{64}$/D', $expectedHash)
            || !is_bool($createParents) || !is_bool($overwrite)
            || ($expectedTargetHash !== '' && !preg_match('/^[a-f0-9]{64}$/D', $expectedTargetHash))) {
            throw new RuntimeException('Некорректные параметры начала загрузки.');
        }
        $target = dch_fs_resolve($baseDir, $path, false, $createParents);
        $exists = file_exists($target);
        if ($exists && (!is_file($target) || is_link($target))) { throw new RuntimeException('Целевой путь занят не обычным файлом.'); }
        if ($exists && !$overwrite) { throw new RuntimeException('Целевой файл уже существует; для замены укажите overwrite=true и его текущий SHA-256.'); }
        if ($exists) {
            $currentHash = hash_file('sha256', $target);
            if ($expectedTargetHash === '' || !hash_equals($currentHash, $expectedTargetHash)) {
                throw new RuntimeException('Целевой файл изменился или не передан ожидаемый SHA-256; загрузка не начата.');
            }
        } elseif ($expectedTargetHash !== '') {
            throw new RuntimeException('Передан SHA-256 существующего файла, но целевого файла нет.');
        }
        $uploadDir = rtrim($privateDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'uploads';
        if (is_link($uploadDir) || (!is_dir($uploadDir) && !@mkdir($uploadDir, 0700, true) && !is_dir($uploadDir))) {
            throw new RuntimeException('Не удалось создать закрытый каталог временных загрузок.');
        }
        @chmod($uploadDir, 0700);
        $activeSessions = 0;
        foreach (glob($uploadDir . DIRECTORY_SEPARATOR . '*.json') ?: [] as $oldMetaPath) {
            if (is_link($oldMetaPath) || !is_file($oldMetaPath)) { continue; }
            $oldMeta = json_decode((string) @file_get_contents($oldMetaPath), true);
            $oldId = basename($oldMetaPath, '.json');
            $oldLockPath = $uploadDir . DIRECTORY_SEPARATOR . $oldId . '.lock';
            if (!preg_match('/^[a-f0-9]{32}$/D', $oldId) || !is_array($oldMeta)) { continue; }
            if (time() - (int) ($oldMeta['updated_at'] ?? 0) > 86400) {
                $oldLock = @fopen($oldLockPath, 'c');
                if (is_resource($oldLock) && @flock($oldLock, LOCK_EX | LOCK_NB)) {
                    @unlink($uploadDir . DIRECTORY_SEPARATOR . $oldId . '.part'); @unlink($oldMetaPath);
                    @flock($oldLock, LOCK_UN); fclose($oldLock); @unlink($oldLockPath);
                } elseif (is_resource($oldLock)) { fclose($oldLock); }
            } else { $activeSessions++; }
        }
        if ($activeSessions >= 64) { throw new RuntimeException('Достигнут лимит 64 незавершённых загрузок. Завершите или отмените старые сессии.'); }
        $free = @disk_free_space(dirname($target));
        if ($free !== false && $totalBytes > max(0, (int) $free - 16 * 1024 * 1024)) {
            throw new RuntimeException('Недостаточно свободного места в каталоге сайта для установки файла.');
        }
        $uploadId = bin2hex(random_bytes(16));
        $partPath = $uploadDir . DIRECTORY_SEPARATOR . $uploadId . '.part';
        $metaPath = $uploadDir . DIRECTORY_SEPARATOR . $uploadId . '.json';
        $handle = @fopen($partPath, 'xb');
        if (!is_resource($handle)) { throw new RuntimeException('Не удалось создать временный файл загрузки.'); }
        fclose($handle); @chmod($partPath, 0600);
        $meta = ['upload_id' => $uploadId, 'path' => $path, 'total_bytes' => $totalBytes,
            'sha256' => $expectedHash, 'next_offset' => 0, 'created_at' => time(), 'updated_at' => time(),
            'overwrite' => $overwrite, 'expected_target_sha256' => $expectedTargetHash, 'create_parents' => $createParents];
        if (file_put_contents($metaPath, json_encode($meta, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), LOCK_EX) === false) {
            @unlink($partPath); throw new RuntimeException('Не удалось сохранить состояние загрузки.');
        }
        @chmod($metaPath, 0600);
        return ['upload_id' => $uploadId, 'path' => $path, 'total_bytes' => $totalBytes,
            'next_offset' => 0, 'chunk_bytes' => 1024 * 1024, 'expires_in_seconds' => 86400];
    }

    if (in_array($op, ['upload_chunk', 'upload_status', 'upload_commit', 'upload_abort'], true)) {
        if ($privateDir === '' || !is_dir($privateDir) || is_link($privateDir)) {
            throw new RuntimeException('Закрытое хранилище загрузок недоступно.');
        }
        $uploadId = strtolower((string) ($payload['upload_id'] ?? ''));
        if (!preg_match('/^[a-f0-9]{32}$/D', $uploadId)) { throw new RuntimeException('Некорректный upload_id.'); }
        $uploadDir = rtrim($privateDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'uploads';
        $metaPath = $uploadDir . DIRECTORY_SEPARATOR . $uploadId . '.json';
        $partPath = $uploadDir . DIRECTORY_SEPARATOR . $uploadId . '.part';
        $lockPath = $uploadDir . DIRECTORY_SEPARATOR . $uploadId . '.lock';
        $lock = @fopen($lockPath, 'c');
        if (!is_resource($lock) || !flock($lock, LOCK_EX)) { throw new RuntimeException('Не удалось заблокировать сессию загрузки.'); }
        try {
            if (!is_file($metaPath) || is_link($metaPath) || !is_file($partPath) || is_link($partPath)) {
                throw new RuntimeException('Сессия загрузки не найдена или истекла.');
            }
            $meta = json_decode((string) file_get_contents($metaPath), true, 16, JSON_THROW_ON_ERROR);
            if (!is_array($meta) || ($meta['upload_id'] ?? '') !== $uploadId || time() - (int) ($meta['updated_at'] ?? 0) > 86400) {
                throw new RuntimeException('Сессия загрузки повреждена или истекла.');
            }
            if ($op === 'upload_status') {
                return ['upload_id' => $uploadId, 'path' => $meta['path'],
                    'received_bytes' => (int) $meta['next_offset'], 'total_bytes' => (int) $meta['total_bytes'],
                    'complete' => ((int) $meta['next_offset'] === (int) $meta['total_bytes']),
                    'sha256' => (string) ($meta['sha256'] ?? ''),
                    'updated_at' => (int) $meta['updated_at']];
            }
            if ($op === 'upload_chunk') {
                $offset = $payload['offset'] ?? null;
                $encoded = $payload['content_base64'] ?? null;
                if (!is_int($offset) || $offset !== (int) $meta['next_offset'] || !is_string($encoded) || strlen($encoded) > 1400000) {
                    throw new RuntimeException('Неверное смещение или размер фрагмента загрузки.');
                }
                $bytes = base64_decode($encoded, true);
                if (!is_string($bytes) || strlen($bytes) < 1 || strlen($bytes) > 1024 * 1024
                    || $offset + strlen($bytes) > (int) $meta['total_bytes']) {
                    throw new RuntimeException('Фрагмент загрузки некорректен или превышает остаток файла.');
                }
                $out = @fopen($partPath, 'ab');
                if (!is_resource($out)) { throw new RuntimeException('Не удалось открыть временный файл загрузки.'); }
                try {
                    if (fwrite($out, $bytes) !== strlen($bytes)) { throw new RuntimeException('Не удалось полностью записать фрагмент.'); }
                    fflush($out); if (function_exists('fsync')) { @fsync($out); }
                } finally { fclose($out); }
                $meta['next_offset'] = $offset + strlen($bytes); $meta['updated_at'] = time();
                $tmpMeta = $metaPath . '.' . bin2hex(random_bytes(4)) . '.tmp';
                file_put_contents($tmpMeta, json_encode($meta, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), LOCK_EX);
                @chmod($tmpMeta, 0600);
                if (!@rename($tmpMeta, $metaPath)) { @unlink($tmpMeta); throw new RuntimeException('Не удалось обновить состояние загрузки.'); }
                return ['upload_id' => $uploadId, 'received_bytes' => $meta['next_offset'],
                    'total_bytes' => $meta['total_bytes'], 'complete' => ($meta['next_offset'] === $meta['total_bytes'])];
            }
            if ($op === 'upload_abort') {
                @unlink($metaPath); @unlink($partPath);
                return ['upload_id' => $uploadId, 'aborted' => true];
            }
            if ((int) $meta['next_offset'] !== (int) $meta['total_bytes']
                || (int) @filesize($partPath) !== (int) $meta['total_bytes']) {
                throw new RuntimeException('Загрузка не завершена: получены не все байты.');
            }
            $actualHash = hash_file('sha256', $partPath);
            if (!hash_equals((string) $meta['sha256'], (string) $actualHash)) {
                throw new RuntimeException('SHA-256 загруженного файла не совпадает; исходный файл не изменён.');
            }
            $target = dch_fs_resolve($baseDir, (string) $meta['path'], false, false);
            $exists = file_exists($target);
            if ($exists && (!is_file($target) || is_link($target))) { throw new RuntimeException('Целевой путь изменился и больше не является обычным файлом.'); }
            if ($exists) {
                if (empty($meta['overwrite']) || empty($meta['expected_target_sha256'])
                    || !hash_equals((string) $meta['expected_target_sha256'], (string) hash_file('sha256', $target))) {
                    throw new RuntimeException('Целевой файл изменился после начала загрузки; установка отменена.');
                }
                $backup = $backupCallback ? $backupCallback($target) : null;
                if ($backup === null) { throw new RuntimeException('Не удалось создать резервную копию целевого файла; установка отменена.'); }
            } else {
                if (!empty($meta['overwrite']) && !empty($meta['expected_target_sha256'])) {
                    throw new RuntimeException('Целевой файл исчез во время загрузки; установка отменена.');
                }
                $backup = null;
            }
            $tmp = @tempnam(dirname($target), '.dch-upload-');
            if ($tmp === false) { throw new RuntimeException('Не удалось создать временный файл в целевом каталоге.'); }
            try {
                if (!@copy($partPath, $tmp) || (int) @filesize($tmp) !== (int) $meta['total_bytes']
                    || !hash_equals((string) $meta['sha256'], (string) hash_file('sha256', $tmp))) {
                    throw new RuntimeException('Проверка временной копии перед установкой не пройдена.');
                }
                $mode = $exists ? ((@fileperms($target) ?: 0644) & 0777) : 0644;
                @chmod($tmp, $mode);
                if (is_link($target) || !@rename($tmp, $target)) { throw new RuntimeException('Не удалось атомарно установить загруженный файл.'); }
            } finally { if (is_file($tmp)) { @unlink($tmp); } }
            @unlink($metaPath); @unlink($partPath);
            return ['upload_id' => $uploadId, 'path' => $meta['path'], 'bytes' => (int) $meta['total_bytes'],
                'sha256' => $actualHash, 'backup' => $backup, 'committed' => true];
        } finally {
            flock($lock, LOCK_UN); fclose($lock); @unlink($lockPath);
        }
    }

    if ($op === 'zip_create') {
        if (!class_exists(ZipArchive::class)) { throw new RuntimeException('На хостинге не установлено расширение PHP ZipArchive.'); }
        $sourceRel = $path;
        $destRel = dch_fs_normalize_path($payload['destination'] ?? null, false);
        $overwrite = $payload['overwrite'] ?? false;
        $includeHidden = $payload['include_hidden'] ?? true;
        $exclude = $payload['exclude'] ?? [];
        if (!is_bool($overwrite) || !is_bool($includeHidden) || !is_array($exclude) || count($exclude) > 200) {
            throw new RuntimeException('Некорректные параметры создания ZIP.');
        }
        foreach ($exclude as $pattern) { if (!is_string($pattern) || strlen($pattern) > 256) { throw new RuntimeException('Некорректный шаблон exclude.'); } }
        $source = dch_fs_resolve($baseDir, $sourceRel, $sourceRel === '');
        if (!is_file($source) && !is_dir($source)) { throw new RuntimeException('Источник архива не найден.'); }
        $target = dch_fs_resolve($baseDir, $destRel, false, true);
        if (file_exists($target) && (!$overwrite || !is_file($target) || is_link($target))) {
            throw new RuntimeException('ZIP-файл назначения уже существует или не является обычным файлом.');
        }
        $targetDir = dirname($target);
        $tmp = @tempnam($targetDir, '.dch-zip-');
        if ($tmp === false) { throw new RuntimeException('Не удалось создать временный ZIP.'); }
        $zip = new ZipArchive();
        $opened = $zip->open($tmp, ZipArchive::CREATE | ZipArchive::OVERWRITE);
        if ($opened !== true) { @unlink($tmp); throw new RuntimeException('Не удалось открыть временный ZIP для записи: ' . (string) $opened); }
        $files = 0; $dirs = 0; $totalBytes = 0;
        try {
            $base = dch_fs_base($baseDir);
            $addFile = static function (string $full, string $local) use ($zip, &$files, &$totalBytes, $exclude, $includeHidden, $target): void {
                $local = str_replace('\\', '/', $local);
                if ($local === '' || dch_fs_is_protected_path($local)) { return; }
                $parts = explode('/', $local);
                if (!$includeHidden) { foreach ($parts as $part) { if (str_starts_with($part, '.')) { return; } } }
                foreach ($exclude as $pattern) { if (fnmatch($pattern, $local)) { return; } }
                if (realpath($full) === realpath($target)) { return; }
                if (!$zip->addFile($full, $local)) { throw new RuntimeException('Не удалось добавить файл в ZIP: ' . $local); }
                $files++; $totalBytes += (int) @filesize($full);
            };
            if (is_file($source)) {
                $addFile($source, basename($sourceRel));
            } else {
                $rootPrefix = ($sourceRel === '' ? '' : basename($sourceRel));
                $stack = [[$source, $rootPrefix]];
                while ($stack) {
                    [$dirPath, $relDir] = array_pop($stack);
                    $names = scandir($dirPath);
                    if ($names === false) { throw new RuntimeException('Не удалось прочитать папку при создании ZIP: ' . $relDir); }
                    foreach ($names as $name) {
                        if ($name === '.' || $name === '..') { continue; }
                        $full = $dirPath . DIRECTORY_SEPARATOR . $name;
                        $local = ($relDir === '' ? $name : $relDir . '/' . $name);
                        if (is_link($full) || dch_fs_is_protected_path($local)) { continue; }
                        if (is_dir($full)) { $zip->addEmptyDir($local); $dirs++; $stack[] = [$full, $local]; }
                        elseif (is_file($full)) { $addFile($full, $local); }
                    }
                }
            }
            if (!$zip->close()) { throw new RuntimeException('Не удалось завершить запись ZIP.'); }
            if (file_exists($target)) {
                $backup = $backupCallback ? $backupCallback($target) : null;
                if ($backup === null) { throw new RuntimeException('Не удалось создать резервную копию существующего ZIP.'); }
            } else { $backup = null; }
            if (!@rename($tmp, $target)) { throw new RuntimeException('Не удалось атомарно установить ZIP-файл.'); }
        } catch (Throwable $e) {
            @$zip->close(); @unlink($tmp); throw $e;
        }
        return ['path' => $destRel, 'files' => $files, 'directories' => $dirs, 'source_bytes' => $totalBytes,
            'archive_bytes' => (int) filesize($target), 'sha256' => hash_file('sha256', $target), 'backup' => $backup];
    }

    if (in_array($op, ['zip_list', 'zip_test', 'zip_extract'], true)) {
        if (!class_exists(ZipArchive::class)) { throw new RuntimeException('На хостинге не установлено расширение PHP ZipArchive.'); }
        $archivePath = dch_fs_resolve($baseDir, $path);
        if (!is_file($archivePath) || is_link($archivePath)) { throw new RuntimeException('ZIP-архив не найден.'); }
        $zip = new ZipArchive();
        $opened = $zip->open($archivePath, ($op === 'zip_list' ? 0 : ZipArchive::CHECKCONS));
        if ($opened !== true) { throw new RuntimeException('ZIP-архив не удалось открыть или проверить: ' . (string) $opened); }
        try {
            if ($op === 'zip_list') {
                $limit = $payload['limit'] ?? 200; $cursor = $payload['cursor'] ?? 0;
                if (!is_int($limit) || $limit < 1 || $limit > 1000 || !is_int($cursor) || $cursor < 0) { throw new RuntimeException('Некорректная страница ZIP-оглавления.'); }
                $total = $zip->numFiles; $items = [];
                for ($i = $cursor; $i < min($total, $cursor + $limit); $i++) {
                    $st = $zip->statIndex($i);
                    if ($st === false) { continue; }
                    $items[] = ['name' => $st['name'], 'size' => (int) ($st['size'] ?? 0),
                        'compressed_size' => (int) ($st['comp_size'] ?? 0), 'crc' => $st['crc'] ?? null,
                        'is_directory' => str_ends_with((string) $st['name'], '/')];
                }
                $next = $cursor + count($items); $more = $next < $total;
                return ['path' => $path, 'items' => $items, 'total' => $total, 'cursor' => $cursor,
                    'next_cursor' => ($more ? $next : null), 'has_more' => $more];
            }
            if ($op === 'zip_test') {
                $checked = 0; $bytes = 0;
                for ($i = 0; $i < $zip->numFiles; $i++) {
                    $name = $zip->getNameIndex($i);
                    if ($name === false || str_ends_with($name, '/')) { continue; }
                    $stream = $zip->getStream($name);
                    if (!is_resource($stream)) { throw new RuntimeException('Не удалось прочитать элемент ZIP: ' . $name); }
                    while (!feof($stream)) { $chunk = fread($stream, 1024 * 1024); if ($chunk === false) { fclose($stream); throw new RuntimeException('Ошибка чтения элемента ZIP: ' . $name); } $bytes += strlen($chunk); }
                    fclose($stream); $checked++;
                }
                return ['path' => $path, 'valid' => true, 'entries' => $zip->numFiles, 'files_checked' => $checked, 'uncompressed_bytes_read' => $bytes];
            }
            $destRel = dch_fs_normalize_path($payload['destination'] ?? null, false);
            $overwrite = $payload['overwrite'] ?? false;
            if (!is_bool($overwrite)) { throw new RuntimeException('overwrite должен быть логическим значением.'); }
            if ($privateDir === '' || !is_dir($privateDir) || is_link($privateDir)) {
                throw new RuntimeException('Для атомарной распаковки требуется закрытое временное хранилище обработчика.');
            }
            $destRoot = dch_fs_resolve($baseDir, $destRel, false, false);
            if (!is_dir($destRoot) || is_link($destRoot)) { throw new RuntimeException('Папка назначения не существует или небезопасна.'); }
            $stageRoot = rtrim($privateDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'zip-staging';
            if (is_link($stageRoot) || (!is_dir($stageRoot) && !@mkdir($stageRoot, 0700, true) && !is_dir($stageRoot))) {
                throw new RuntimeException('Не удалось подготовить закрытую временную папку распаковки.');
            }
            @chmod($stageRoot, 0700);
            $stageId = bin2hex(random_bytes(16)); $stageDir = $stageRoot . DIRECTORY_SEPARATOR . $stageId;
            if (!@mkdir($stageDir, 0700, false)) { throw new RuntimeException('Не удалось создать временную папку распаковки.'); }
            $staged = []; $seen = []; $totalBytes = 0; $createdDirs = []; $committed = [];
            $free = @disk_free_space($stageRoot);
            try {
                // Phase 1: validate every entry and unpack into private staging only.
                for ($i = 0; $i < $zip->numFiles; $i++) {
                    $st = $zip->statIndex($i);
                    if ($st === false) { throw new RuntimeException('Не удалось прочитать запись ZIP.'); }
                    $name = str_replace('\\', '/', (string) $st['name']);
                    if ($name === '' || str_starts_with($name, '/') || preg_match('/^[a-zA-Z]:/', $name)) {
                        throw new RuntimeException('В ZIP найден абсолютный путь; распаковка отменена.');
                    }
                    $isDir = str_ends_with($name, '/');
                    $trimmed = rtrim($name, '/');
                    $segments = explode('/', $trimmed);
                    foreach ($segments as $seg) {
                        if ($seg === '' || $seg === '.' || $seg === '..' || strpos($seg, ':') !== false) {
                            throw new RuntimeException('В ZIP найден путь с переходом за пределы папки; распаковка отменена.');
                        }
                    }
                    $relativePath = $destRel . '/' . $trimmed;
                    if (dch_fs_is_protected_path($relativePath)) { continue; }
                    if (isset($seen[$trimmed])) { throw new RuntimeException('В ZIP обнаружены повторяющиеся пути: ' . $trimmed); }
                    $seen[$trimmed] = true;
                    if ($isDir) { continue; }
                    $size = (int) ($st['size'] ?? 0);
                    if ($size < 0 || ($free !== false && $totalBytes + $size > max(0, (int) $free - 16 * 1024 * 1024))) {
                        throw new RuntimeException('Недостаточно свободного места для безопасной распаковки ZIP.');
                    }
                    $totalBytes += $size;
                    $stream = $zip->getStream((string) $st['name']);
                    if (!is_resource($stream)) { throw new RuntimeException('Не удалось открыть элемент ZIP: ' . $trimmed); }
                    $stagePath = $stageDir . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $trimmed);
                    $stageParent = dirname($stagePath);
                    if (!is_dir($stageParent) && !@mkdir($stageParent, 0700, true) && !is_dir($stageParent)) {
                        fclose($stream); throw new RuntimeException('Не удалось создать папку временного файла ZIP.');
                    }
                    $out = @fopen($stagePath, 'xb');
                    if (!is_resource($out)) { fclose($stream); throw new RuntimeException('Не удалось создать временный файл элемента ZIP.'); }
                    $written = 0;
                    try {
                        while (!feof($stream)) {
                            $chunk = fread($stream, 1024 * 1024);
                            if ($chunk === false) { throw new RuntimeException('Ошибка чтения ZIP-потока: ' . $trimmed); }
                            if ($chunk !== '') {
                                $n = fwrite($out, $chunk);
                                if ($n !== strlen($chunk)) { throw new RuntimeException('Ошибка записи временного файла ZIP: ' . $trimmed); }
                                $written += $n;
                            }
                        }
                        fflush($out); if (function_exists('fsync')) { @fsync($out); }
                    } finally { fclose($out); fclose($stream); }
                    if ($written !== $size) { throw new RuntimeException('Размер распакованного файла не совпал с оглавлением ZIP: ' . $trimmed); }
                    @chmod($stagePath, 0600);
                    $staged[] = ['relative' => $relativePath, 'staged' => $stagePath, 'size' => $size,
                        'sha256' => hash_file('sha256', $stagePath)];
                }

                // Phase 2: resolve all targets and create all mandatory backups before publishing any file.
                foreach ($staged as $index => &$entry) {
                    $target = dch_fs_resolve($baseDir, $entry['relative'], false, true);
                    if (file_exists($target) && (!is_file($target) || is_link($target))) {
                        throw new RuntimeException('Целевой путь занят не обычным файлом: ' . $entry['relative']);
                    }
                    $exists = file_exists($target);
                    if ($exists && !$overwrite) { throw new RuntimeException('Файл уже существует при распаковке: ' . $entry['relative']); }
                    $backup = null;
                    if ($exists) {
                        $backup = $backupCallback ? $backupCallback($target) : null;
                        if ($backup === null) { throw new RuntimeException('Не удалось создать резервную копию до распаковки: ' . $entry['relative']); }
                    }
                    $entry['target'] = $target; $entry['existed'] = $exists; $entry['backup'] = $backup;
                }
                unset($entry);

                // Phase 3: publish one by one. A later failure restores every replaced file.
                foreach ($staged as $entry) {
                    $target = $entry['target'];
                    $tmp = @tempnam(dirname($target), '.dch-unzip-');
                    if ($tmp === false) { throw new RuntimeException('Не удалось создать временный файл установки ZIP: ' . $entry['relative']); }
                    try {
                        if (!@copy($entry['staged'], $tmp) || (int) @filesize($tmp) !== (int) $entry['size']
                            || !hash_equals((string) $entry['sha256'], (string) hash_file('sha256', $tmp))) {
                            throw new RuntimeException('Проверка распакованного файла перед установкой не пройдена: ' . $entry['relative']);
                        }
                        @chmod($tmp, $entry['existed'] ? ((@fileperms($target) ?: 0644) & 0777) : 0644);
                        if (is_link($target) || !@rename($tmp, $target)) { throw new RuntimeException('Не удалось установить файл ZIP: ' . $entry['relative']); }
                    } finally { if (is_file($tmp)) { @unlink($tmp); } }
                    $committed[] = $entry;
                }
            } catch (Throwable $e) {
                foreach (array_reverse($committed) as $entry) {
                    try {
                        if (!empty($entry['existed']) && is_string($entry['backup'])) {
                            dch_restore_private_backup_to($privateDir, $entry['backup'], $entry['target']);
                        } else {
                            @unlink($entry['target']);
                        }
                    } catch (Throwable $rollbackError) {
                        error_log('[DCH_ZIP_ROLLBACK] ' . $rollbackError->getMessage());
                    }
                }
                // Empty parent folders may remain after a failed extraction; leave them
                // untouched rather than risking removal of a directory that pre-existed.
                throw $e;
            } finally {
                $removeTree = static function (string $dir) use (&$removeTree): void {
                    if (is_link($dir) || is_file($dir)) { @unlink($dir); return; }
                    if (!is_dir($dir)) { return; }
                    foreach (scandir($dir) ?: [] as $entry) {
                        if ($entry === '.' || $entry === '..') { continue; }
                        $removeTree($dir . DIRECTORY_SEPARATOR . $entry);
                    }
                    @rmdir($dir);
                };
                $removeTree($stageDir);
            }
            return ['archive' => $path, 'destination' => $destRel, 'files_extracted' => count($committed),
                'bytes_extracted' => $totalBytes, 'overwrite' => $overwrite,
                'backups_created' => count(array_filter($committed, static fn($entry) => !empty($entry['backup'])))];
        } finally { $zip->close(); }
    }

    throw new RuntimeException('Неизвестная операция Site Files API.');
}


/** Move a legacy web-root directory into the handler's private store without overwriting data. */
function dch_migrate_private_directory(string $sourceDir, string $targetDir): void
{
    if (!file_exists($sourceDir) && !is_link($sourceDir)) {
        return;
    }
    if (is_link($sourceDir) || !is_dir($sourceDir)) {
        throw new RuntimeException('Legacy service directory is not a regular directory.');
    }
    if (is_link($targetDir) || (file_exists($targetDir) && !is_dir($targetDir))) {
        throw new RuntimeException('Private migration target is not a regular directory.');
    }
    if (!is_dir($targetDir) && !@mkdir($targetDir, 0700, true) && !is_dir($targetDir)) {
        throw new RuntimeException('Cannot create private migration target.');
    }
    @chmod($targetDir, 0700);
    $realTarget = realpath($targetDir);
    if ($realTarget === false) {
        throw new RuntimeException('Cannot resolve private migration target.');
    }
    $moveTree = static function (string $src, string $dst) use (&$moveTree, $realTarget): void {
        if (is_link($src) || !is_dir($src)) {
            throw new RuntimeException('Legacy service directory contains an unsafe entry.');
        }
        if (is_link($dst) || (!is_dir($dst) && file_exists($dst))) {
            throw new RuntimeException('Private migration destination contains an unsafe entry.');
        }
        if (!is_dir($dst) && !@mkdir($dst, 0700, false) && !is_dir($dst)) {
            throw new RuntimeException('Cannot create private directory during migration.');
        }
        @chmod($dst, 0700);
        foreach (scandir($src) ?: [] as $name) {
            if ($name === '.' || $name === '..') { continue; }
            if ($name === '' || strpos($name, "\0") !== false || strpos($name, '/') !== false || strpos($name, '\\') !== false) {
                throw new RuntimeException('Legacy service directory contains an invalid entry name.');
            }
            $source = $src . DIRECTORY_SEPARATOR . $name;
            $target = $dst . DIRECTORY_SEPARATOR . $name;
            if (is_link($source)) {
                throw new RuntimeException('Legacy service directory contains a symbolic link.');
            }
            if (is_dir($source)) {
                $moveTree($source, $target);
                continue;
            }
            if (!is_file($source)) {
                throw new RuntimeException('Legacy service directory contains an unsupported filesystem entry.');
            }
            if (file_exists($target)) {
                $sourceHash = @hash_file('sha256', $source);
                $targetHash = is_file($target) ? @hash_file('sha256', $target) : false;
                if (is_string($sourceHash) && is_string($targetHash) && hash_equals($sourceHash, $targetHash)) {
                    if (!@unlink($source)) { throw new RuntimeException('Cannot remove duplicate legacy private file.'); }
                    continue;
                }
                $target .= '.legacy-' . bin2hex(random_bytes(6));
            }
            if (!@rename($source, $target)) {
                if (!@copy($source, $target) || !@chmod($target, 0600) || !@unlink($source)) {
                    @unlink($target);
                    throw new RuntimeException('Cannot move legacy private file.');
                }
            }
            @chmod($target, 0600);
        }
        if (!@rmdir($src)) {
            throw new RuntimeException('Cannot remove legacy service directory after migration.');
        }
    };
    $moveTree($sourceDir, $realTarget);
}
