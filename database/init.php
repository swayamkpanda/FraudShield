<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('Forbidden');
}

$host = getenv('DB_HOST') ?: getenv('MYSQLHOST') ?: '127.0.0.1';
$port = getenv('DB_PORT') ?: getenv('MYSQLPORT') ?: '3306';
$dbname = getenv('DB_NAME') ?: getenv('MYSQLDATABASE') ?: 'fraudshield';
$username = getenv('DB_USER') ?: getenv('MYSQLUSER') ?: 'root';
$password = getenv('DB_PASSWORD') ?: getenv('MYSQLPASSWORD') ?: '';

$sqlPath = __DIR__ . '/fraudshield.sql';
if (!is_file($sqlPath)) {
    fwrite(STDERR, "[init-db] Schema file not found: {$sqlPath}\n");
    exit(1);
}

$options = [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    PDO::ATTR_EMULATE_PREPARES => false,
];

$pdo = null;
$maxAttempts = 5;
for ($attempt = 1; $attempt <= $maxAttempts; $attempt++) {
    try {
        $dsn = "mysql:host={$host};port={$port};charset=utf8mb4";
        $pdo = new PDO($dsn, $username, $password, $options);
        break;
    } catch (PDOException $e) {
        fwrite(STDERR, "[init-db] Connection attempt {$attempt}/{$maxAttempts} failed ({$host}:{$port}): " . $e->getMessage() . "\n");
        if ($attempt < $maxAttempts) {
            sleep(2);
        }
    }
}

if (!$pdo) {
    exit(1);
}

try {
    $safeDb = str_replace('`', '``', $dbname);
    $pdo->exec("CREATE DATABASE IF NOT EXISTS `{$safeDb}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
    $pdo->exec("USE `{$safeDb}`");

    $existing = $pdo->query("SHOW TABLES LIKE 'users'")->fetchAll();
    if (!empty($existing)) {
        fwrite(STDOUT, "[init-db] Database '{$dbname}' already initialized.\n");
        exit(0);
    }

    $sql = file_get_contents($sqlPath);
    if ($sql === false) {
        fwrite(STDERR, "[init-db] Failed to read {$sqlPath}\n");
        exit(1);
    }

    // Strip USE <db>; and SQL line comments so statements run against the target DB.
    $sql = preg_replace('/^\s*USE\s+`?[a-zA-Z0-9_]+`?\s*;\s*$/mi', '', $sql);
    $sql = preg_replace('/^\s*--.*$/m', '', $sql);

    $statements = array_filter(
        array_map('trim', explode(';', $sql)),
        static fn (string $stmt): bool => $stmt !== ''
    );

    foreach ($statements as $statement) {
        $pdo->exec($statement);
    }

    fwrite(STDOUT, "[init-db] Initialized " . count($statements) . " statements in '{$dbname}'.\n");
} catch (Throwable $e) {
    fwrite(STDERR, "[init-db] Schema initialization error: " . $e->getMessage() . "\n");
    exit(1);
}
