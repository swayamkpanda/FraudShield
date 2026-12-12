
<?php

require_once __DIR__ . '/config/database.php';
require_once __DIR__ . '/config/session.php';

function redirectWithMessage(string $message, string $type = 'error'): never
{
    $_SESSION['auth_' . $type] = $message;
    $_SESSION['auth_panel'] = 'register';

    header('Location: login.php');
    exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: login.php?panel=register');
    exit;
}


$token = $_POST['csrf_token'] ?? '';

if (
    !is_string($token) ||
    !isset($_SESSION['csrf_token']) ||
    !hash_equals($_SESSION['csrf_token'], $token)
) {
    redirectWithMessage('Your session expired. Please try again.');
}

$name = trim($_POST['full_name'] ?? '');
$email = strtolower(trim($_POST['email'] ?? ''));
$phone = trim($_POST['phone'] ?? '');
$password = $_POST['password'] ?? '';
$confirmPassword = $_POST['confirm_password'] ?? '';

if (
    $name === '' ||
    mb_strlen($name) > 120 ||
    !preg_match("/^[\p{L}\p{M} .'-]+$/u", $name)
) {
    redirectWithMessage('Enter a valid full name.');
}

if (
    !filter_var($email, FILTER_VALIDATE_EMAIL) ||
    strlen($email) > 150
) {
    redirectWithMessage('Enter a valid email address.');
}

if ($phone !== '' && (
    strlen($phone) > 20 ||
    !preg_match('/^[0-9+\-() ]{7,20}$/', $phone)
)) {
    redirectWithMessage('Enter a valid phone number.');
}

if (!is_string($password) || strlen($password) < 10) {
    redirectWithMessage('Password must contain at least 10 characters.');
}

if (strlen($password) > 72) {
    redirectWithMessage('Password must not exceed 72 bytes.');
}

if (!is_string($confirmPassword) || $password !== $confirmPassword) {
    redirectWithMessage('Passwords do not match.');
}

try {
    $pdo->beginTransaction();

    $stmt = $pdo->prepare(
        "INSERT INTO users
            (full_name, email, phone, password_hash, role, status)
         VALUES
            (?, ?, ?, ?, 'customer', 'active')"
    );

    $stmt->execute([
        $name,
        $email,
        $phone !== '' ? $phone : null,
        password_hash($password, PASSWORD_DEFAULT)
    ]);

    $userId = (int) $pdo->lastInsertId();

    $customerStmt = $pdo->prepare(
        "INSERT INTO customers (user_id) VALUES (?)"
    );

    $customerStmt->execute([$userId]);

    $pdo->commit();

    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

    redirectWithMessage(
        'Account created successfully. You can now sign in.',
        'success'
    );

} catch (PDOException $e) {

    if ($pdo->inTransaction()) {
        $pdo->rollBack();
    }

    if ($e->getCode() === '23000') {
        redirectWithMessage(
            'That email address or phone number is already registered.'
        );
    }

    error_log('FraudShield registration error: ' . $e->getMessage());

    redirectWithMessage('Registration failed. Please try again.');
}
