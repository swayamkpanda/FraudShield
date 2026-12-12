
<?php

require_once __DIR__ . '/config/database.php';
require_once __DIR__ . '/config/session.php';

if (!empty($_SESSION['user_id'])) {
    $destination = match ($_SESSION['role'] ?? '') {
        'admin' => 'admin/dashboard.php',
        'analyst' => 'analyst/dashboard.php',
        'customer' => 'customer/dashboard.php',
        default => 'login.php'
    };

    if ($destination !== 'login.php') {
        header("Location: $destination");
        exit;
    }
}

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$error = $_SESSION['auth_error'] ?? '';
$success = $_SESSION['auth_success'] ?? '';
$activePanel = $_SESSION['auth_panel'] ?? 'login';

unset(
    $_SESSION['auth_error'],
    $_SESSION['auth_success'],
    $_SESSION['auth_panel']
);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = $_POST['csrf_token'] ?? '';

    if (!is_string($token) || !hash_equals($_SESSION['csrf_token'], $token)) {
        $error = 'Your session expired. Please refresh and try again.';
    } else {
        $email = strtolower(trim($_POST['email'] ?? ''));
        $password = $_POST['password'] ?? '';

        if (!filter_var($email, FILTER_VALIDATE_EMAIL) || !is_string($password)) {
            $error = 'Enter a valid email and password.';
        } else {
            $stmt = $pdo->prepare(
                "SELECT id, full_name, email, password_hash, role, status
                 FROM users WHERE email = ? LIMIT 1"
            );
            $stmt->execute([$email]);
            $user = $stmt->fetch();

            if (
                !$user ||
                !password_verify($password, $user['password_hash'])
            ) {
                $error = 'Invalid email or password.';
            } elseif ($user['status'] !== 'active') {
                $error = 'Your account is not active. Contact an administrator.';
            } else {
                session_regenerate_id(true);

                $_SESSION['user_id'] = (int) $user['id'];
                $_SESSION['full_name'] = $user['full_name'];
                $_SESSION['email'] = $user['email'];
                $_SESSION['role'] = $user['role'];

                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

                $update = $pdo->prepare(
                    "UPDATE users SET last_login_at = NOW() WHERE id = ?"
                );
                $update->execute([$user['id']]);

                $destination = match ($user['role']) {
                    'admin' => 'admin/dashboard.php',
                    'analyst' => 'analyst/dashboard.php',
                    'customer' => 'customer/dashboard.php',
                    default => null
                };

                if ($destination === null) {
                    session_unset();
                    session_destroy();
                    $error = 'Your account role is not configured.';
                } else {
                    header("Location: $destination");
                    exit;
                }
            }
        }
    }
}

$csrfToken = $_SESSION['csrf_token'];
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="theme-color" content="#07111f">

    <title>FraudShield | Secure Access</title>

    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Space+Grotesk:wght@400;500;600;700&display=swap" rel="stylesheet">

    <link rel="stylesheet" href="assets/css/auth.css">
</head>

<body>

<div class="ambient ambient-one"></div>
<div class="ambient ambient-two"></div>
<div class="grid-overlay"></div>

<main class="auth-shell">

    <section class="visual-panel">
        <a class="brand" href="login.php">
            <span class="brand-icon">
                <i class="shield-shape"></i>
            </span>
            <span>FRAUD<span class="brand-accent">SHIELD</span></span>
        </a>

        <div class="visual-content">
            <div class="security-orbit">
                <div class="orbit orbit-one"></div>
                <div class="orbit orbit-two"></div>
                <div class="orbit orbit-three"></div>

                <div class="orbit-core">
                    <div class="core-glow"></div>
                    <svg viewBox="0 0 100 100" aria-hidden="true">
                        <path d="M50 7 L84 20 V46 C84 68 69 85 50 94 C31 85 16 68 16 46 V20 Z"
                              fill="none" stroke="currentColor" stroke-width="4"/>
                        <path d="M33 50 L44 61 L68 37"
                              fill="none" stroke="currentColor" stroke-width="5"
                              stroke-linecap="round" stroke-linejoin="round"/>
                    </svg>
                </div>

                <span class="orbit-dot dot-one"></span>
                <span class="orbit-dot dot-two"></span>
                <span class="orbit-dot dot-three"></span>
            </div>

            <p class="eyebrow">INTELLIGENT FINANCIAL SECURITY</p>

            <h1>Detect early.<br>
                <span>Prevent instantly.</span>
            </h1>

            <p class="visual-description">
                A smarter way to monitor transactions, identify suspicious
                activity and protect every simulated transfer.
            </p>

            <div class="security-status">
                <span class="status-indicator"></span>
                FRAUD DETECTION SYSTEM
                <span class="status-active">ACTIVE</span>
            </div>
        </div>

        <div class="visual-footer">
            <span>BUILT FOR A SAFER DIGITAL FINANCIAL WORLD</span>
            <span>FRAUDSHIELD © 2026</span>
        </div>
    </section>

    <section class="form-panel">

        <div class="mobile-brand">
            <span class="brand-icon"><i class="shield-shape"></i></span>
            <span>FRAUD<span class="brand-accent">SHIELD</span></span>
        </div>

        <div class="form-container">

            <div class="form-heading">
                <span class="eyebrow">SECURE AUTHENTICATION</span>
                <h2 id="formTitle">Welcome back.</h2>
                <p id="formSubtitle">Sign in to access your secure workspace.</p>
            </div>

            <?php if ($error): ?>
                <div class="message message-error">
                    <?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?>
                </div>
            <?php endif; ?>

            <?php if ($success): ?>
                <div class="message message-success">
                    <?= htmlspecialchars($success, ENT_QUOTES, 'UTF-8') ?>
                </div>
            <?php endif; ?>

            <div class="form-switch" role="tablist" aria-label="Authentication">
                <button type="button" class="switch-button active"
                        data-panel="login" role="tab" aria-selected="true">
                    Sign In
                </button>

                <button type="button" class="switch-button"
                        data-panel="register" role="tab" aria-selected="false">
                    Create Account
                </button>

                <span class="switch-indicator"></span>
            </div>

            <div class="form-viewport">

                <!-- LOGIN FORM -->
                <form class="auth-form login-form" method="POST"
                      action="login.php" novalidate>

                    <input type="hidden" name="csrf_token"
                           value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">

                    <div class="field">
                        <label for="loginEmail">Email address</label>
                        <input type="email" id="loginEmail" name="email"
                               placeholder="you@example.com" required
                               autocomplete="email">
                    </div>

                    <div class="field">
                        <div class="field-heading">
                            <label for="loginPassword">Password</label>
                        </div>

                        <div class="password-wrap">
                            <input type="password" id="loginPassword"
                                   name="password" placeholder="Enter your password"
                                   required autocomplete="current-password">

                            <button type="button" class="password-toggle"
                                    data-target="loginPassword"
                                    aria-label="Show password">SHOW</button>
                        </div>
                    </div>

                    <button class="submit-button" type="submit">
                        <span>Access Secure Account</span>
                        <span class="button-arrow">→</span>
                    </button>

                    <p class="form-bottom">
                        New to FraudShield?
                        <button type="button" class="text-switch"
                                data-panel="register">Create an account</button>
                    </p>
                </form>

                <!-- REGISTER FORM -->
                <form class="auth-form register-form" method="POST"
                      action="register.php" novalidate>

                    <input type="hidden" name="csrf_token"
                           value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">

                    <div class="field">
                        <label for="registerName">Full name</label>
                        <input type="text" id="registerName" name="full_name"
                               placeholder="Enter your full name"
                               maxlength="120" required autocomplete="name">
                    </div>

                    <div class="field">
                        <label for="registerEmail">Email address</label>
                        <input type="email" id="registerEmail" name="email"
                               placeholder="you@example.com"
                               maxlength="150" required autocomplete="email">
                    </div>

                    <div class="field">
                        <label for="registerPhone">Phone number <span class="optional">(optional)</span></label>
                        <input type="tel" id="registerPhone" name="phone"
                               placeholder="Enter phone number"
                               maxlength="20" autocomplete="tel">
                    </div>

                    <div class="field">
                        <label for="registerPassword">Create password</label>

                        <div class="password-wrap">
                            <input type="password" id="registerPassword"
                                   name="password" placeholder="Minimum 10 characters"
                                   required autocomplete="new-password">

                            <button type="button" class="password-toggle"
                                    data-target="registerPassword"
                                    aria-label="Show password">SHOW</button>
                        </div>
                    </div>

                    <div class="field">
                        <label for="confirmPassword">Confirm password</label>

                        <div class="password-wrap">
                            <input type="password" id="confirmPassword"
                                   name="confirm_password"
                                   placeholder="Re-enter your password"
                                   required autocomplete="new-password">

                            <button type="button" class="password-toggle"
                                    data-target="confirmPassword"
                                    aria-label="Show password">SHOW</button>
                        </div>
                    </div>

                    <button class="submit-button" type="submit">
                        <span>Create Secure Account</span>
                        <span class="button-arrow">→</span>
                    </button>

                    <p class="form-bottom">
                        Already registered?
                        <button type="button" class="text-switch"
                                data-panel="login">Sign in</button>
                    </p>
                </form>

            </div>

            <div class="form-security">
                <span class="lock-icon">⌑</span>
                Your credentials are protected with secure authentication.
            </div>

        </div>

        <div class="mobile-footer">FRAUDSHIELD © 2026</div>

    </section>

</main>

<script>
    window.FRAUDSHIELD_ACTIVE_PANEL =
        <?= json_encode($activePanel === 'register' ? 'register' : 'login') ?>;
</script>

<script src="assets/js/auth.js" defer></script>

</body>
</html>
