
<?php
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../config/session.php';
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('Expires: 0');

if (
    isset($_SESSION['user_id']) &&
    ($_SESSION['role'] ?? '') === 'admin'
) {
    header('Location: dashboard.php');
    exit;
}

if (empty($_SESSION['admin_login_csrf'])) {
    $_SESSION['admin_login_csrf'] = bin2hex(random_bytes(32));
}

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $token = $_POST['csrf_token'] ?? '';

    if (
        !is_string($token) ||
        !hash_equals($_SESSION['admin_login_csrf'], $token)
    ) {
        $error = 'Invalid request. Please refresh and try again.';
    } else {

        $email = strtolower(trim($_POST['email'] ?? ''));
        $password = $_POST['password'] ?? '';

        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $error = 'Invalid email or password.';
        } else {
            $stmt = $pdo->prepare("
                SELECT id, full_name, email, password_hash, role, status
                FROM users
                WHERE email = ?
                LIMIT 1
            ");

            $stmt->execute([$email]);
            $user = $stmt->fetch();

            if (
                $user &&
                $user['role'] === 'admin' &&
                $user['status'] === 'active' &&
                is_string($password) &&
                password_verify($password, $user['password_hash'])
            ) {
                session_regenerate_id(true);

                $_SESSION['user_id'] = $user['id'];
                $_SESSION['full_name'] = $user['full_name'];
                $_SESSION['role'] = 'admin';
                $_SESSION['email'] = $user['email'];

                $update = $pdo->prepare("
                    UPDATE users
                    SET last_login_at = NOW()
                    WHERE id = ?
                ");
                $update->execute([$user['id']]);

                unset($_SESSION['admin_login_csrf']);

                header('Location: dashboard.php');
                exit;

            } else {
                $error = 'Invalid Admin credentials or inactive account.';
            }
        }
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Admin Login | FraudShield</title>

    <style>
        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            min-height: 100vh;
            display: flex;
            justify-content: center;
            align-items: center;
            padding: 20px;
            font-family: Arial, sans-serif;
            color: #edf4ff;
            background:
                radial-gradient(circle at 20% 20%, #142c4c, transparent 40%),
                radial-gradient(circle at 80% 80%, #123c3b, transparent 35%),
                #080e1b;
        }

        .login-card {
            width: 100%;
            max-width: 430px;
            padding: 38px;
            background: rgba(17, 28, 47, 0.95);
            border: 1px solid #263d5a;
            border-radius: 18px;
            box-shadow: 0 20px 70px rgba(0,0,0,.4);
        }

        .logo {
            width: 58px;
            height: 58px;
            display: grid;
            place-items: center;
            margin-bottom: 22px;
            border-radius: 16px;
            background: #123d42;
            color: #45e2cf;
            font-size: 28px;
        }

        h1 {
            margin: 0 0 8px;
            font-size: 27px;
        }

        .subtitle {
            color: #9aabc2;
            margin-bottom: 30px;
            line-height: 1.5;
        }

        label {
            display: block;
            margin: 18px 0 8px;
            font-size: 14px;
        }

        input {
            width: 100%;
            padding: 14px;
            border: 1px solid #344a66;
            border-radius: 9px;
            background: #0a1424;
            color: white;
            outline: none;
        }

        input:focus {
            border-color: #27cbb9;
            box-shadow: 0 0 0 3px rgba(39,203,185,.12);
        }

        button {
            width: 100%;
            margin-top: 26px;
            padding: 14px;
            border: none;
            border-radius: 9px;
            background: #20c7b5;
            color: #071b20;
            font-weight: bold;
            font-size: 15px;
            cursor: pointer;
        }

        button:hover {
            background: #42dfcd;
        }

        .error {
            padding: 12px;
            margin-bottom: 18px;
            border-radius: 8px;
            background: #421e2b;
            color: #ff9eaa;
            font-size: 14px;
        }

        .back {
            display: block;
            margin-top: 25px;
            text-align: center;
            color: #a6b8cf;
            text-decoration: none;
            font-size: 13px;
        }

        .back:hover {
            color: #42dfcd;
        }
    </style>
</head>

<body>

<div class="login-card">

    <div class="logo">🛡</div>

    <h1>Administrator Login</h1>

    <p class="subtitle">
        Secure access to the FraudShield control centre.
    </p>

    <?php if ($error): ?>
        <div class="error">
            <?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?>
        </div>
    <?php endif; ?>

    <form method="POST">

        <input
            type="hidden"
            name="csrf_token"
            value="<?= htmlspecialchars($_SESSION['admin_login_csrf']) ?>"
        >

        <label for="email">Admin Email</label>
        <input
            type="email"
            id="email"
            name="email"
            placeholder="Enter admin email"
            required
            autocomplete="username"
        >

        <label for="password">Password</label>
        <input
            type="password"
            id="password"
            name="password"
            placeholder="Enter password"
            required
            autocomplete="current-password"
        >

        <button type="submit">Access Admin Portal</button>

    </form>

    <a class="back" href="../index.php">
        ← Back to FraudShield Home
    </a>

</div>

</body>
</html>
