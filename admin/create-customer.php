
<?php

require_once __DIR__ . '/../config/session.php';
require_once __DIR__ . '/../config/database.php';

// Admin authentication
if (
    !isset($_SESSION['user_id']) ||
    ($_SESSION['role'] ?? '') !== 'admin'
) {
    header('Location: login.php');
    exit;
}

// Verify admin is still active
$adminStmt = $pdo->prepare("
    SELECT id
    FROM users
    WHERE id = ? AND role = 'admin' AND status = 'active'
");
$adminStmt->execute([$_SESSION['user_id']]);

if (!$adminStmt->fetch()) {
    session_destroy();
    header('Location: login.php');
    exit;
}

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

function h($value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}

$message = '';
$messageType = 'error';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = $_POST['csrf_token'] ?? '';

    if (
        !is_string($token) ||
        !hash_equals($_SESSION['csrf_token'], $token)
    ) {
        $message = 'Invalid session token. Refresh and try again.';
    } else {
        $name = trim($_POST['full_name'] ?? '');
        $email = strtolower(trim($_POST['email'] ?? ''));
        $phone = trim($_POST['phone'] ?? '');
        $password = $_POST['password'] ?? '';
        $accountType = $_POST['account_type'] ?? '';
        $openingBalance = $_POST['opening_balance'] ?? '';

        if (
            $name === '' ||
            mb_strlen($name) > 120 ||
            !preg_match("/^[\p{L}\p{M} .'-]+$/u", $name)
        ) {
            $message = 'Enter a valid customer name.';
        } elseif (
            !filter_var($email, FILTER_VALIDATE_EMAIL) ||
            strlen($email) > 150
        ) {
            $message = 'Enter a valid email address.';
        } elseif (
            $phone !== '' &&
            (
                strlen($phone) > 20 ||
                !preg_match('/^[0-9+\-() ]{7,20}$/', $phone)
            )
        ) {
            $message = 'Enter a valid phone number.';
        } elseif (
            !is_string($password) ||
            strlen($password) < 10 ||
            strlen($password) > 72
        ) {
            $message = 'Password must be between 10 and 72 bytes.';
        } elseif (!in_array($accountType, ['savings', 'current'], true)) {
            $message = 'Select a valid account type.';
        } elseif (
            !is_numeric($openingBalance) ||
            !preg_match('/^\d{1,13}(\.\d{1,2})?$/', (string)$openingBalance) ||
            (float)$openingBalance < 0
        ) {
            $message = 'Enter a valid opening balance.';
        } elseif ((float)$openingBalance > 9999999999999.99) {
            $message = 'Opening balance is too large.';
        } else {
            try {
                $pdo->beginTransaction();

                // Create customer login
                $userStmt = $pdo->prepare("
                    INSERT INTO users
                        (full_name, email, phone, password_hash, role, status)
                    VALUES
                        (?, ?, ?, ?, 'customer', 'active')
                ");

                $userStmt->execute([
                    $name,
                    $email,
                    $phone !== '' ? $phone : null,
                    password_hash($password, PASSWORD_DEFAULT)
                ]);

                $userId = (int)$pdo->lastInsertId();

                // Create customer profile
                $customerStmt = $pdo->prepare("
                    INSERT INTO customers (user_id)
                    VALUES (?)
                ");

                $customerStmt->execute([$userId]);
                $customerId = (int)$pdo->lastInsertId();

                // Generate a unique account number
                do {
                    $accountNumber = 'FS' . random_int(
                        1000000000000000,
                        9999999999999999
                    );

                    $checkStmt = $pdo->prepare("
                        SELECT id
                        FROM accounts
                        WHERE account_number = ?
                    ");

                    $checkStmt->execute([$accountNumber]);

                } while ($checkStmt->fetch());

                // Create bank account
                $balance = number_format(
                    (float)$openingBalance,
                    2,
                    '.',
                    ''
                );

                $accountStmt = $pdo->prepare("
                    INSERT INTO accounts
                        (customer_id, account_number, account_type,
                         balance, currency, status)
                    VALUES
                        (?, ?, ?, ?, 'INR', 'active')
                ");

                $accountStmt->execute([
                    $customerId,
                    $accountNumber,
                    $accountType,
                    $balance
                ]);

                $accountId = (int)$pdo->lastInsertId();

                // Record opening balance in the ledger
                if ((float)$balance > 0) {
                    $ledgerStmt = $pdo->prepare("
                        INSERT INTO ledger_entries
                            (transaction_id, account_id, entry_type,
                             amount, balance_after)
                        VALUES
                            (NULL, ?, 'credit', ?, ?)
                    ");

                    $ledgerStmt->execute([
                        $accountId,
                        $balance,
                        $balance
                    ]);
                }

                // Record admin audit log
                $auditDetails = json_encode([
                    'customer_name' => $name,
                    'customer_email' => $email,
                    'customer_id' => $customerId,
                    'account_id' => $accountId,
                    'account_number' => $accountNumber,
                    'account_type' => $accountType,
                    'opening_balance' => $balance,
                    'currency' => 'INR'
                ], JSON_THROW_ON_ERROR);

                $auditStmt = $pdo->prepare("
                    INSERT INTO audit_logs
                        (user_id, action, entity_type, entity_id,
                         ip_address, details)
                    VALUES
                        (?, 'customer_and_account_created',
                         'account', ?, ?, ?)
                ");

                $auditStmt->execute([
                    $_SESSION['user_id'],
                    $accountId,
                    $_SERVER['REMOTE_ADDR'] ?? null,
                    $auditDetails
                ]);

                $pdo->commit();

                $message = 'Customer and bank account created successfully. Account Number: ' . $accountNumber;
                $messageType = 'success';

                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

            } catch (PDOException $e) {
                if ($pdo->inTransaction()) {
                    $pdo->rollBack();
                }

                error_log('Admin customer creation error: ' . $e->getMessage());

                if ($e->getCode() === '23000') {
                    $message = 'Email or phone number may already be registered. Check the customer details.';
                } else {
                    $message = 'Unable to create customer. Check the server error log.';
                }

            } catch (Throwable $e) {
                if ($pdo->inTransaction()) {
                    $pdo->rollBack();
                }

                error_log('Admin customer creation error: ' . $e->getMessage());
                $message = 'An unexpected error occurred. Please try again.';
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
    <title>Create Customer | FraudShield Admin</title>
    <link rel="stylesheet" href="../assets/css/admin.css">

    <style>
        .create-wrapper {
            max-width: 850px;
            margin: 35px auto;
            padding: 25px;
        }

        .create-card {
            background: #111827;
            border: 1px solid #263449;
            border-radius: 14px;
            padding: 28px;
        }

        .create-card h1 {
            margin-bottom: 8px;
        }

        .create-card .description {
            color: #94a3b8;
            margin-bottom: 25px;
        }

        .form-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 18px;
        }

        .field {
            display: flex;
            flex-direction: column;
            gap: 8px;
        }

        .field.full {
            grid-column: 1 / -1;
        }

        .field label {
            color: #cbd5e1;
            font-size: 14px;
        }

        .field input,
        .field select {
            width: 100%;
            padding: 12px;
            border: 1px solid #334155;
            border-radius: 8px;
            background: #0b1220;
            color: #fff;
        }

        .submit-btn {
            margin-top: 24px;
            width: 100%;
            padding: 14px;
            border: none;
            border-radius: 8px;
            background: #2563eb;
            color: white;
            font-weight: 700;
            cursor: pointer;
        }

        .notice {
            padding: 13px;
            margin-bottom: 20px;
            border-radius: 8px;
            overflow-wrap: anywhere;
        }

        .notice.success {
            background: #064e3b;
            color: #a7f3d0;
        }

        .notice.error {
            background: #7f1d1d;
            color: #fecaca;
        }

        @media (max-width: 600px) {
            .form-grid {
                grid-template-columns: 1fr;
            }

            .field.full {
                grid-column: auto;
            }

            .create-wrapper {
                padding: 12px;
            }
        }
    </style>
</head>

<body>

<div class="create-wrapper">
    <div class="create-card">

        <h1>Create Customer & Bank Account</h1>

        <p class="description">
            Create a customer login, bank account and opening balance.
        </p>

        <?php if ($message !== ''): ?>
            <div class="notice <?= h($messageType) ?>">
                <?= h($message) ?>
            </div>
        <?php endif; ?>

        <form method="POST">

            <input
                type="hidden"
                name="csrf_token"
                value="<?= h($_SESSION['csrf_token']) ?>"
            >

            <div class="form-grid">

                <div class="field">
                    <label>Customer Full Name</label>
                    <input
                        type="text"
                        name="full_name"
                        maxlength="120"
                        required
                    >
                </div>

                <div class="field">
                    <label>Email Address</label>
                    <input
                        type="email"
                        name="email"
                        maxlength="150"
                        required
                    >
                </div>

                <div class="field">
                    <label>Phone Number</label>
                    <input
                        type="tel"
                        name="phone"
                        maxlength="20"
                    >
                </div>

                <div class="field">
                    <label>Temporary Login Password</label>
                    <input
                        type="password"
                        name="password"
                        minlength="10"
                        maxlength="72"
                        required
                    >
                </div>

                <div class="field">
                    <label>Account Type</label>
                    <select name="account_type" required>
                        <option value="savings">Savings Account</option>
                        <option value="current">Current Account</option>
                    </select>
                </div>

                <div class="field">
                    <label>Opening Balance (INR)</label>
                    <input
                        type="number"
                        name="opening_balance"
                        min="0"
                        max="9999999999999.99"
                        step="0.01"
                        value="0.00"
                        required
                    >
                </div>

            </div>

            <button type="submit" class="submit-btn">
                Create Customer & Account
            </button>

        </form>

        <p style="margin-top:20px;">
            <a href="dashboard.php" style="color:#60a5fa;">
                ← Back to Admin Dashboard
            </a>
        </p>

    </div>
</div>

</body>
</html>
