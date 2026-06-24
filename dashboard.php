<?php
declare(strict_types=1);

require_once __DIR__ . '/config.php';

initSecureSession();
setSecurityHeaders();
requireAuth();

// Optional: Regenerate CSRF for actions within dashboard
$csrfToken = generateCsrfToken();
?>
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dashboard - معلومات خاصة</title>
    <style>
        body { font-family: 'Segoe UI', Tahoma, Arial, sans-serif; background: #f4f4f4; direction: rtl; margin: 0; }
        .container { max-width: 800px; background: white; margin: 40px auto; padding: 30px; border-radius: 12px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }
        .header { display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid #007bff; padding-bottom: 15px; margin-bottom: 20px; }
        h1 { color: #333; margin: 0; }
        .logout-btn { background: #dc3545; color: white; padding: 10px 20px; text-decoration: none; border-radius: 6px; font-weight: bold; }
        .logout-btn:hover { background: #c82333; }
        .info-box { background: #e7f3ff; border-right: 4px solid #007bff; padding: 15px; margin: 15px 0; border-radius: 4px; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>📊 معلومات خاصة</h1>
            <a href="logout.php?csrf_token=<?= sanitizeInput($csrfToken) ?>" class="logout-btn">Logout</a>
        </div>
        
        <div class="info-box">
            <strong>Session Security:</strong> Your session is secured with HTTP-only, Secure, SameSite=Strict cookies and automatic ID regeneration.
        </div>
        
        <p>Welcome, <?= sanitizeInput(ADMIN_USER) ?>! You have successfully authenticated.</p>
        
        <input type="hidden" id="csrf-token" value="<?= sanitizeInput($csrfToken) ?>">
    </div>
</body>
</html>