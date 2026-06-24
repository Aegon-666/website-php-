<?php
declare(strict_types=1);

require_once __DIR__ . '/config.php';

initSecureSession();
setSecurityHeaders();

// Generate CSRF token
$csrfToken = generateCsrfToken();

$error = '';
$locked = false;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Validate CSRF
    if (!validateCsrfToken($_POST['csrf_token'] ?? '')) {
        http_response_code(403);
        $error = 'Invalid security token. Please refresh the page.';
    } else {
        // Rate limiting by IP (or username if you want per-account)
        $clientId = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
        
        if (!checkRateLimit($clientId)) {
            $locked = true;
            $error = 'Too many failed attempts. Please try again in 15 minutes.';
            http_response_code(429);
        } else {
            $user = trim($_POST['user'] ?? '');
            $pass = $_POST['pass'] ?? '';
            
            // Input validation
            if (empty($user) || empty($pass)) {
                $error = 'Please provide both username and password.';
            } elseif (strlen($user) > 100 || strlen($pass) > 100) {
                $error = 'Input too long.';
            } else {
                // Constant-time comparison to prevent timing attacks
                $userValid = hash_equals(ADMIN_USER, $user);
                $passValid = password_verify($pass, ADMIN_PASS_HASH);
                
                if ($userValid && $passValid) {
                    // SUCCESS: Regenerate session ID to prevent fixation
                    session_regenerate_id(true);
                    
                    // Set auth data
                    $_SESSION['auth'] = true;
                    $_SESSION['auth_time'] = time();
                    $_SESSION['ip'] = $_SERVER['REMOTE_ADDR'] ?? '';
                    $_SESSION['user_agent'] = $_SERVER['HTTP_USER_AGENT'] ?? '';
                    
                    // Clear rate limit on success
                    clearRateLimit($clientId);
                    
                    // Regenerate CSRF token for new session
                    regenerateCsrfToken();
                    
                    // Redirect with proper headers
                    header('Location: dashboard.php');
                    exit;
                } else {
                    // Generic error to prevent user enumeration
                    $error = 'Invalid credentials.';
                    recordFailedAttempt($clientId);
                }
            }
        }
    }
    
    // Regenerate CSRF token after POST to prevent replay
    if (!empty($error)) {
        regenerateCsrfToken();
        $csrfToken = $_SESSION[CSRF_TOKEN_NAME];
    }
}
?>
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>دخول خاص - Secure Portal</title>
    <style>
        /* Embedded critical CSS only - move to external file for production */
        body { font-family: 'Segoe UI', Tahoma, Arial, sans-serif; background: #f4f4f4; direction: rtl; margin: 0; }
        .container { max-width: 400px; background: white; margin: 80px auto; padding: 30px; border-radius: 12px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }
        h2 { color: #333; margin-bottom: 20px; text-align: center; }
        input { width: 100%; padding: 12px; margin: 8px 0; border: 1px solid #ddd; border-radius: 6px; box-sizing: border-box; font-size: 16px; }
        input:focus { border-color: #007bff; outline: none; }
        button { width: 100%; padding: 12px; margin: 16px 0; background: #007bff; color: white; border: none; border-radius: 6px; cursor: pointer; font-size: 16px; font-weight: bold; transition: background 0.2s; }
        button:hover:not(:disabled) { background: #0056b3; }
        button:disabled { background: #ccc; cursor: not-allowed; }
        .err { color: #dc3545; background: #f8d7da; padding: 10px; border-radius: 4px; margin: 10px 0; font-size: 14px; text-align: center; }
        .info { color: #856404; background: #fff3cd; padding: 10px; border-radius: 4px; margin: 10px 0; font-size: 14px; text-align: center; }
    </style>
</head>
<body>
    <div class="container">
        <h2>🔒 دخول خاص</h2>
        
        <?php if ($error): ?>
            <p class="err"><?= sanitizeInput($error) ?></p>
        <?php endif; ?>
        
        <?php if ($locked): ?>
            <p class="info">Account temporarily locked due to multiple failed attempts.</p>
        <?php endif; ?>
        
        <form method="post" action="" autocomplete="off">
            <input type="text" name="user" placeholder="Username" required 
                   maxlength="100" autocomplete="username" 
                   <?php if ($locked) echo 'disabled'; ?>>
            
            <input type="password" name="pass" placeholder="Password" required 
                   maxlength="100" autocomplete="current-password"
                   <?php if ($locked) echo 'disabled'; ?>>
            
            <input type="hidden" name="csrf_token" value="<?= sanitizeInput($csrfToken) ?>">
            
            <button type="submit" <?php if ($locked) echo 'disabled'; ?>>دخول</button>
        </form>
    </div>
</body>
</html>