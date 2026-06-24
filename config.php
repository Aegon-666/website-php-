<?php
declare(strict_types=1);

/**
 * Security Configuration
 * NEVER commit real credentials to version control.
 * Use environment variables or a separate secrets file outside web root.
 */

require_once __DIR__ . '/functions.php';

// Load credentials from environment or secure file
function loadEnv(string $file): array {
    if (!file_exists($file)) {
        error_log('Security: Environment file missing');
        return [];
    }
    $vars = [];
    $lines = file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    foreach ($lines as $line) {
        if (str_starts_with(trim($line), '#')) continue;
        if (str_contains($line, '=')) {
            [$key, $value] = explode('=', $line, 2);
            $vars[trim($key)] = trim($value, '"\'');
        }
    }
    return $vars;
}

// Load from .env file outside web root if available
$env = loadEnv(__DIR__ . '/../.env');

// Fallback to constants ONLY for demo (replace with DB in production)
define('ADMIN_USER', $env['ADMIN_USER'] ?? 'admin');
define('ADMIN_PASS_HASH', $env['ADMIN_HASH'] ?? '$2y$12$YourStrongHashHere...');

// Session security constants
define('SESSION_NAME', '__Secure-PHPSESSID');
define('CSRF_TOKEN_NAME', 'csrf_token');
define('MAX_LOGIN_ATTEMPTS', 5);
define('LOCKOUT_DURATION', 900); // 15 minutes
define('SESSION_LIFETIME', 3600); // 1 hour