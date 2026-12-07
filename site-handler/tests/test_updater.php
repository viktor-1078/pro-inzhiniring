<?php
declare(strict_types=1);

define('DCH_UPDATER_TEST_MODE', true);
require_once __DIR__ . '/../updater/updater.php';

function dchu_test(bool $condition, string $message): void {
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

$domain = 'test.example';
$key = bin2hex(random_bytes(32)) . '.' . base64_encode($domain) . '.' . bin2hex(random_bytes(32));
dchu_test(dchu_validate_key($key) === $domain, 'valid updater key was rejected');
try {
    dchu_validate_key('invalid');
    throw new RuntimeException('invalid updater key was accepted');
} catch (RuntimeException $expected) {
    dchu_test($expected->getMessage() !== 'invalid updater key was accepted', 'unexpected validation result');
}

$firstRoot = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'dchu-key-' . bin2hex(random_bytes(8));
if (!mkdir($firstRoot, 0700, true)) {
    throw new RuntimeException('could not create key test directory');
}
try {
    $first = dchu_create_first_key($firstRoot, $domain);
    $second = dchu_create_first_key($firstRoot, $domain);
    dchu_test($first['created'] === true, 'first key request did not create a key');
    dchu_test($second['created'] === false, 'second key request showed a new key');
    dchu_test(hash_equals($first['key'], $second['key']), 'second request changed the existing key');
    dchu_test(dchu_validate_key($first['key']) === $domain, 'generated key has the wrong domain');
    dchu_test(is_file(dchu_hosting_key_path($firstRoot)), 'first run did not persist the shared hosting key');
    dchu_test(!is_file($firstRoot . DIRECTORY_SEPARATOR . 'dch_updater_api.key'), 'new installation created a second updater-only key');
} finally {
    foreach (glob($firstRoot . DIRECTORY_SEPARATOR . '*') ?: [] as $file) { if (is_file($file)) { unlink($file); } }
    foreach (glob($firstRoot . DIRECTORY_SEPARATOR . '.*') ?: [] as $file) { if (is_file($file)) { unlink($file); } }
    @rmdir($firstRoot);
}
 
$legacyRoot = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'dchu-legacy-keys-' . bin2hex(random_bytes(8));
mkdir($legacyRoot, 0700, true);
$oldHandlerKey = bin2hex(random_bytes(32)) . '.' . base64_encode($domain) . '.' . bin2hex(random_bytes(32));
$oldUpdaterKey = bin2hex(random_bytes(32)) . '.' . base64_encode($domain) . '.' . bin2hex(random_bytes(32));
try {
    file_put_contents($legacyRoot . DIRECTORY_SEPARATOR . 'handler_api.key', $oldHandlerKey);
    file_put_contents($legacyRoot . DIRECTORY_SEPARATOR . 'dch_updater_api.key', $oldUpdaterKey);
    $migrated = dchu_load_hosting_key($legacyRoot, false);
    dchu_test(is_array($migrated), 'legacy hosting keys were not migrated');
    dchu_test($migrated['migrated'] === true, 'legacy key migration was not reported');
    dchu_test(hash_equals($oldUpdaterKey, $migrated['key']), 'migration did not prefer the updater key as the unified key');
    dchu_test(hash_equals($oldUpdaterKey, trim((string) file_get_contents(dchu_hosting_key_path($legacyRoot)))), 'unified key file does not contain the selected key');
    dchu_test(is_file($legacyRoot . DIRECTORY_SEPARATOR . 'handler_api.key'), 'legacy handler key was not retained as a private recovery copy');
} finally {
    foreach (glob($legacyRoot . DIRECTORY_SEPARATOR . '*') ?: [] as $file) { if (is_file($file)) { unlink($file); } }
    foreach (glob($legacyRoot . DIRECTORY_SEPARATOR . '.*') ?: [] as $file) { if (is_file($file)) { unlink($file); } }
    @rmdir($legacyRoot);
}

$previousPrivateDir = getenv('DCH_HANDLER_PRIVATE_DIR');
$storageBase = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'dchu-site-' . bin2hex(random_bytes(8));
$externalStore = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'dchu-external-' . bin2hex(random_bytes(8));
mkdir($storageBase, 0700, true);
putenv('DCH_HANDLER_PRIVATE_DIR=' . $externalStore);
try {
    $resolvedExternal = dchu_private_directory($storageBase);
    dchu_test($resolvedExternal === realpath($externalStore), 'updater did not use the existing external private-store convention');
    $externalMode = fileperms($resolvedExternal);
    dchu_test(($externalMode & 0077) === 0, 'external private storage permissions are too broad');
} finally {
    putenv('DCH_HANDLER_PRIVATE_DIR');
    foreach (glob($externalStore . DIRECTORY_SEPARATOR . '.*') ?: [] as $file) { if (is_file($file)) { unlink($file); } }
    @rmdir($externalStore);
    @rmdir($storageBase);
    if (is_string($previousPrivateDir) && $previousPrivateDir !== '') {
        putenv('DCH_HANDLER_PRIVATE_DIR=' . $previousPrivateDir);
    }
}

$packageRoot = dirname(__DIR__);
$manifest = json_decode((string) file_get_contents($packageRoot . DIRECTORY_SEPARATOR . 'manifest.json'), true);
dchu_test(is_array($manifest) && is_array($manifest['files'] ?? null), 'package manifest could not be read');
dchu_test(count($manifest['files']) === 3, 'final server manifest must contain exactly three files');
$webRoot = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'dchu-deploy-' . bin2hex(random_bytes(8));
$privateRoot = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'dchu-private-' . bin2hex(random_bytes(8));
mkdir($webRoot, 0700, true);
mkdir($privateRoot, 0700, true);
$customRootFiles = [
    'handler.php' => "<?php\n// User-owned handler must not be overwritten by normal installation.\n",
    'handler_security.php' => "<?php\n// User-owned security helper.\n",
    'dch-updater.php' => "<?php\n// User-owned updater.\n",
];
try {
    foreach ($customRootFiles as $name => $source) {
        file_put_contents($webRoot . DIRECTORY_SEPARATOR . $name, $source);
    }

    $files = [];
    foreach ($manifest['files'] as $name => $entry) {
        $relative = (string) ($entry['path'] ?? '');
        $source = (string) file_get_contents($packageRoot . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $relative));
        dchu_test($source !== '', 'package file is empty: ' . $name);
        dchu_test(dchu_php_syntax_ok($source), 'package file has invalid PHP syntax: ' . $name);
        $files[$name] = [
            'content_base64' => base64_encode($source),
            'sha256' => hash('sha256', $source),
        ];
    }
    $handlerSource = (string) file_get_contents($packageRoot . DIRECTORY_SEPARATOR . 'handler/handler.php');
    $updaterSource = (string) file_get_contents($packageRoot . DIRECTORY_SEPARATOR . 'updater/updater.php');
    dchu_test(dchu_file_version('cloud-agent/handler.php', $handlerSource) === '2.4.1', 'handler version was not detected');
    dchu_test(dchu_file_version('cloud-agent/updater.php', $updaterSource) === '1.3.1', 'updater version was not detected');

    $installed = dchu_stage_package([
        'handler_version' => '2.4.1',
        'updater_version' => '1.3.1',
        'files' => $files,
    ], $webRoot, $privateRoot);

    dchu_test(count(DCH_UPDATER_MANAGED_FILES) === 3, 'updater must manage exactly three files');
    foreach (DCH_UPDATER_MANAGED_FILES as $name) {
        dchu_test(is_file(dchu_managed_path($webRoot, $name)), 'deployment did not create ' . $name);
    }
    $status = dchu_status($webRoot);
    dchu_test(count($status['files']) === 3, 'status must return exactly three managed files');
    foreach (DCH_UPDATER_MANAGED_FILES as $name) {
        dchu_test($status['files'][$name]['exists'] === true, 'status missed installed file ' . $name);
        dchu_test($status['files'][$name]['syntax_ok'] === true, 'status found invalid syntax in ' . $name);
        dchu_test(hash_equals($files[$name]['sha256'], $status['files'][$name]['sha256']), 'status returned wrong hash for ' . $name);
    }
    foreach ($customRootFiles as $name => $source) {
        dchu_test((string) file_get_contents($webRoot . DIRECTORY_SEPARATOR . $name) === $source,
            'normal installation unexpectedly changed a root-level user file: ' . $name);
    }

    // Canonical v1.14 compatibility shims are backed up and removed. No other
    // root-level file is eligible for automatic deletion.
    $bridgeSources = [
        'handler.php' => "<?php\ndeclare(strict_types=1);\nrequire_once __DIR__ . '/cloud-agent/handler.php';\n",
        'handler_security.php' => "<?php\ndeclare(strict_types=1);\nrequire_once __DIR__ . '/cloud-agent/handler_security.php';\n",
        'dch-updater.php' => "<?php\ndeclare(strict_types=1);\nrequire_once __DIR__ . '/cloud-agent/updater.php';\n",
    ];
    foreach ($bridgeSources as $name => $source) {
        file_put_contents($webRoot . DIRECTORY_SEPARATOR . $name, $source);
    }
    $cleanup = dchu_prune_legacy_bridges($webRoot, $privateRoot);
    dchu_test(count($cleanup['removed']) === 3, 'all three known compatibility shims were not removed');
    dchu_test($cleanup['preserved'] === [], 'canonical compatibility shims were unexpectedly preserved');
    foreach ($bridgeSources as $name => $_source) {
        dchu_test(!file_exists($webRoot . DIRECTORY_SEPARATOR . $name), 'root compatibility shim still exists: ' . $name);
    }
    $bridgeBackups = glob($privateRoot . DIRECTORY_SEPARATOR . 'dch-updater-legacy-bridges' . DIRECTORY_SEPARATOR . '*.bak') ?: [];
    dchu_test(count($bridgeBackups) === 3, 'private backups for removed compatibility shims were not retained');

    $customHandler = "<?php\n// Do not delete a non-standard root handler.\n";
    file_put_contents($webRoot . DIRECTORY_SEPARATOR . 'handler.php', $customHandler);
    $secondCleanup = dchu_prune_legacy_bridges($webRoot, $privateRoot);
    dchu_test(in_array('handler.php', $secondCleanup['preserved'], true), 'modified root handler was not preserved');
    dchu_test((string) file_get_contents($webRoot . DIRECTORY_SEPARATOR . 'handler.php') === $customHandler,
        'modified root handler content was changed');

    dchu_restore_backup($webRoot, $privateRoot, $installed['backup_id']);
    foreach (DCH_UPDATER_MANAGED_FILES as $name) {
        dchu_test(!file_exists(dchu_managed_path($webRoot, $name)),
            'rollback did not remove newly installed namespaced file: ' . $name);
    }
    dchu_test((string) file_get_contents($webRoot . DIRECTORY_SEPARATOR . 'handler.php') === $customHandler,
        'rollback changed a user-owned root file');
} finally {
    foreach (glob($webRoot . DIRECTORY_SEPARATOR . '*') ?: [] as $file) { if (is_file($file)) { unlink($file); } }
    $nested = $webRoot . DIRECTORY_SEPARATOR . 'cloud-agent';
    foreach (glob($nested . DIRECTORY_SEPARATOR . '*') ?: [] as $file) { if (is_file($file)) { unlink($file); } }
    @rmdir($nested);
    @rmdir($webRoot);
    foreach ([
        $privateRoot . DIRECTORY_SEPARATOR . 'dch-updater-backups',
        $privateRoot . DIRECTORY_SEPARATOR . 'dch-updater-legacy-bridges',
    ] as $backupRoot) {
        foreach (glob($backupRoot . DIRECTORY_SEPARATOR . '*') ?: [] as $entry) {
            if (is_dir($entry)) {
                foreach (glob($entry . DIRECTORY_SEPARATOR . '*') ?: [] as $file) { if (is_file($file)) { unlink($file); } }
                @rmdir($entry);
            } elseif (is_file($entry)) {
                unlink($entry);
            }
        }
        @rmdir($backupRoot);
    }
    @rmdir($privateRoot);
}

echo "DCH updater three-file installation and migration tests passed.\n";
