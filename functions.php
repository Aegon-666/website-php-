<?php
declare(strict_types=1);

/**
 * Security Functions Library
 */

function initSecureSession(): void {
    if (session_status() === PHP_SESSION_NONE) {
        ini_set('session.cookie_httponly', '1');
        ini_set('session.cookie_secure', '1');
        ini_set('session.cookie_samesite', 'Strict');
        ini_set('session.use_strict_mode', '1');
        ini_set('session.gc_maxlifetime', SESSION_LIFETIME);
        ini_set('session.cookie_lifetime', 0); // Session cookie
        
        session_name(SESSION_NAME);
        session_start();
        
        // Regenerate session ID periodically to prevent fixation
        if (!isset($_SESSION['created'])) {
            $_SESSION['created'] = time();
        } else if (time() - $_SESSION['created'] > 300) { // Every 5 minutes
            session_regenerate_id(true);
            $_SESSION['created'] = time();
        }
    }
}

function generateCsrfToken(): string {
    if (empty($_SESSION[CSRF_TOKEN_NAME])) {
        $_SESSION[CSRF_TOKEN_NAME] = bin2hex(random_bytes(32));
    }
    return $_SESSION[CSRF_TOKEN_NAME];
}

function validateCsrfToken(string $token): bool {
    return isset($_SESSION[CSRF_TOKEN_NAME]) 
        && hash_equals($_SESSION[CSRF_TOKEN_NAME], $token);
}

function regenerateCsrfToken(): void {
    $_SESSION[CSRF_TOKEN_NAME] = bin2hex(random_bytes(32));
}

function setSecurityHeaders(): void {
    // Prevent clickjacking
    header('X-Frame-Options: DENY');
    // Prevent MIME-sniffing
    header('X-Content-Type-Options: nosniff');
    // XSS Protection (legacy, but defense in depth)
    header('X-XSS-Protection: 1; mode=block');
    // Referrer policy
    header('Referrer-Policy: strict-origin-when-cross-origin');
    // Content Security Policy
    header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self';");
    // Remove PHP version fingerprint
    header_remove('X-Powered-By');
}

function checkRateLimit(string $identifier): bool {
    $key = 'login_attempts_' . md5($identifier);
    $now = time();
    
    if (!isset($_SESSION[$key])) {
        $_SESSION[$key] = ['count' => 0, 'first_attempt' => $now];
    }
    
    $attempts = &$_SESSION[$key];
    
    // Reset if lockout duration has passed
    if ($attempts['count'] >= MAX_LOGIN_ATTEMPTS && ($now - $attempts['first_attempt']) > LOCKOUT_DURATION) {
        $attempts = ['count' => 0, 'first_attempt' => $now];
    }
    
    if ($attempts['count'] >= MAX_LOGIN_ATTEMPTS) {
        return false; // Locked out
    }
    
    return true;
}

function recordFailedAttempt(string $identifier): void {
    $key = 'login_attempts_' . md5($identifier);
    if (!isset($_SESSION[$key])) {
        $_SESSION[$key] = ['count' => 0, 'first_attempt' => time()];
    }
    $_SESSION[$key]['count']++;
}

function clearRateLimit(string $identifier): void {
    $key = 'login_attempts_' . md5($identifier);
    unset($_SESSION[$key]);
}

function sanitizeInput(string $input): string {
    return htmlspecialchars(trim($input), ENT_QUOTES, 'UTF-8');
}

function requireAuth(): void {
    if (empty($_SESSION['auth']) || empty($_SESSION['auth_time']) || 
        (time() - $_SESSION['auth_time']) > SESSION_LIFETIME) {
        logout();
        header('Location: login.php');
        exit;
    }
    
    // Validate session binding to IP/User-Agent (optional, strict mode)
    if (isset($_SESSION['ip']) && $_SESSION['ip'] !== $_SERVER['REMOTE_ADDR'] ?? '') {
        logout();
        header('Location: login.php');
        exit;
    }
}

function logout(): void {
    $_SESSION = [];
    if (isset($_COOKIE[SESSION_NAME])) {
        setcookie(SESSION_NAME, '', [
            'expires' => time() - 3600,
            'path' => '/',
            'secure' => true,
            'httponly' => true,
            'samesite' => 'Strict'
        ]);
    }
    session_destroy();
}