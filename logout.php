<?php
declare(strict_types=1);

require_once __DIR__ . '/config.php';

initSecureSession();

// Validate CSRF even for logout to prevent logout CSRF attacks
if ($_SERVER['REQUEST_METHOD'] === 'GET' && !validateCsrfToken($_GET['csrf_token'] ?? '')) {
    http_response_code(403);
    die('Invalid logout token');
}

// Clear all session data
logout();

// Redirect to login
header('Location: login.php');
exit;