
<?php
require_once __DIR__ . '/../config/session.php';
require_once __DIR__ . '/../config/database.php';

if (
    !isset($_SESSION['user_id']) ||
    ($_SESSION['role'] ?? '') !== 'admin'
) {
    header('Location: login.php');
    exit;
}
// Generate CSRF token.
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// Retrieve one-time action message.
$flash = $_SESSION['admin_flash'] ?? null;
unset($_SESSION['admin_flash']);
$customerId = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);

if (!$customerId || $customerId < 1) {
    http_response_code(400);
    exit('Invalid customer ID.');
}

// Fetch customer profile
$stmt = $pdo->prepare("
    SELECT
        c.id AS customer_id,
        c.date_of_birth,
        c.address,
        c.city,
        c.state,
        c.postal_code,
        c.occupation,
        c.created_at AS profile_created_at,
        u.id AS user_id,
        u.full_name,
        u.email,
        u.phone,
        u.status,
        u.created_at AS registered_at,
        u.last_login_at
    FROM customers c
    INNER JOIN users u ON u.id = c.user_id
    WHERE c.id = ? AND u.role = 'customer'
    LIMIT 1
");

$stmt->execute([$customerId]);
$customer = $stmt->fetch();

if (!$customer) {
    http_response_code(404);
    exit('Customer not found.');
}

// Fetch linked bank accounts
$stmt = $pdo->prepare("
    SELECT
        id,
        account_number,
        account_type,
        balance,
        currency,
        status,
        created_at
    FROM accounts
    WHERE customer_id = ?
    ORDER BY created_at DESC
");

$stmt->execute([$customerId]);
$accounts = $stmt->fetchAll();

$totalBalance = 0;

foreach ($accounts as $account) {
    $totalBalance += (float)$account['balance'];
}

function e($value): string {
    return htmlspecialchars((string)($value ?? '—'), ENT_QUOTES, 'UTF-8');
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>Customer Profile | FraudShield</title>

<style>
* { box-sizing: border-box; }

body {
    margin: 0;
    background: #080e1b;
    color: #f1f5ff;
    font-family: Arial, sans-serif;
}

.container {
    max-width: 1150px;
    margin: auto;
    padding: 35px 22px;
}

a {
    color: #12d6c5;
    text-decoration: none;
}

.header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 15px;
    margin-bottom: 30px;
}

.muted { color: #91a6c5; }

.panel {
    background: #111d31;
    border: 1px solid #263951;
    border-radius: 13px;
    padding: 24px;
    margin-bottom: 22px;
}

.profile-grid {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 24px;
}

.field small {
    display: block;
    color: #91a6c5;
    margin-bottom: 8px;
}

.field strong {
    overflow-wrap: anywhere;
}

.status {
    display: inline-block;
    padding: 6px 11px;
    border-radius: 20px;
    font-size: 12px;
    text-transform: capitalize;
}

.active { background: #10372f; color: #40e6ad; }
.inactive { background: #3b2c16; color: #ffc56c; }
.locked { background: #421e28; color: #ff8181; }

.table-wrap { overflow-x: auto; }

table {
    width: 100%;
    border-collapse: collapse;
    min-width: 650px;
}

th, td {
    text-align: left;
    padding: 15px 12px;
    border-bottom: 1px solid #263951;
}

th {
    color: #91a6c5;
    font-size: 13px;
}

.empty {
    text-align: center;
    padding: 30px;
    color: #91a6c5;
}
.flash {
    padding: 14px 18px;
    border-radius: 8px;
    margin-bottom: 20px;
}

.flash.success {
    background: #10372f;
    color: #40e6ad;
}

.flash.error {
    background: #421e28;
    color: #ff8181;
}

.action-form {
    display: flex;
    flex-direction: column;
    gap: 9px;
    min-width: 190px;
}

.action-form input {
    background: #080e1b;
    border: 1px solid #344963;
    border-radius: 6px;
    padding: 9px;
    color: white;
    width: 100%;
}

.action-form button {
    border: 0;
    border-radius: 6px;
    padding: 9px 13px;
    cursor: pointer;
    font-weight: bold;
}

.freeze-btn {
    background: #8b3030;
    color: white;
}

.unfreeze-btn {
    background: #087b62;
    color: white;
}
@media(max-width: 700px) {
    .profile-grid { grid-template-columns: repeat(2, 1fr); }
}

@media(max-width: 450px) {
    .profile-grid { grid-template-columns: 1fr; }
}
</style>
</head>

<body>

<div class="container">

    <div class="header">
        <div>
            <h2>Customer Profile</h2>
            <span class="muted">FraudShield / Customer Management</span>
        </div>

        <a href="customers.php">← Back to Customers</a>
    </div>
    <?php if ($flash): ?>
    <div class="flash <?= e($flash['type']) ?>">
        <?= e($flash['message']) ?>
    </div>
<?php endif; ?>

    <div class="panel">
        <h2><?= e($customer['full_name']) ?></h2>

        <p class="muted">
            Customer ID: #<?= (int)$customer['customer_id'] ?>
        </p>

        <span class="status <?= e($customer['status']) ?>">
            <?= e($customer['status']) ?>
        </span>
    </div>

    <div class="panel">
        <h3>Personal Information</h3>

        <div class="profile-grid">

            <div class="field">
                <small>Full Name</small>
                <strong><?= e($customer['full_name']) ?></strong>
            </div>

            <div class="field">
                <small>Email</small>
                <strong><?= e($customer['email']) ?></strong>
            </div>

            <div class="field">
                <small>Phone</small>
                <strong><?= e($customer['phone']) ?></strong>
            </div>

            <div class="field">
                <small>Date of Birth</small>
                <strong><?= e($customer['date_of_birth']) ?></strong>
            </div>

            <div class="field">
                <small>Occupation</small>
                <strong><?= e($customer['occupation']) ?></strong>
            </div>

            <div class="field">
                <small>Registration Date</small>
                <strong><?= e($customer['registered_at']) ?></strong>
            </div>

            <div class="field">
                <small>Address</small>
                <strong><?= e($customer['address']) ?></strong>
            </div>

            <div class="field">
                <small>City / State</small>
                <strong>
                    <?= e($customer['city']) ?> /
                    <?= e($customer['state']) ?>
                </strong>
            </div>

            <div class="field">
                <small>Postal Code</small>
                <strong><?= e($customer['postal_code']) ?></strong>
            </div>

            <div class="field">
                <small>Last Login</small>
                <strong><?= e($customer['last_login_at']) ?></strong>
            </div>

        </div>
    </div>

    <div class="panel">
        <h3>Banking Overview</h3>

        <p class="muted">
            Linked Accounts: <strong><?= count($accounts) ?></strong>
        </p>

        <p class="muted">
            Combined Balance:
            <strong><?= number_format($totalBalance, 2) ?></strong>
        </p>
    </div>

    <div class="panel">
        <h3>Linked Bank Accounts</h3>

        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>Account Number</th>
                        <th>Type</th>
                        <th>Balance</th>
                        <th>Status</th>
                        <th>Created</th>
                        <th>Account Action</th>
                    </tr>
                </thead>

                <tbody>

                <?php if (!$accounts): ?>
                    <tr>
                        <td colspan="6" class="empty">
                            No bank accounts linked to this customer yet.
                        </td>
                    </tr>
                <?php else: ?>

                    <?php foreach ($accounts as $account): ?>
                    <tr>
                        <td><?= e($account['account_number']) ?></td>
                        <td><?= e($account['account_type']) ?></td>
                        <td>
                            <?= e($account['currency']) ?>
                            <?= number_format((float)$account['balance'], 2) ?>
                        </td>
                        <td>
                            <span class="status <?= e($account['status']) ?>">
                                <?= e($account['status']) ?>
                            </span>
                        </td>
                        <td><?= e($account['created_at']) ?></td>
                        <td>
    <?php if ($account['status'] === 'active'): ?>

        <form method="POST" action="customer-action.php" class="action-form">

            <input type="hidden" name="customer_id"
                   value="<?= (int)$customer['customer_id'] ?>">

            <input type="hidden" name="account_id"
                   value="<?= (int)$account['id'] ?>">

            <input type="hidden" name="csrf_token"
                   value="<?= e($_SESSION['csrf_token']) ?>">

            <input type="hidden" name="action" value="freeze">

            <input type="text" name="reason"
                   placeholder="Reason for freezing"
                   minlength="5" maxlength="500" required>

            <button type="submit" class="freeze-btn">
                Freeze Account
            </button>

        </form>

    <?php elseif ($account['status'] === 'frozen'): ?>

        <form method="POST" action="customer-action.php" class="action-form">

            <input type="hidden" name="customer_id"
                   value="<?= (int)$customer['customer_id'] ?>">

            <input type="hidden" name="account_id"
                   value="<?= (int)$account['id'] ?>">

            <input type="hidden" name="csrf_token"
                   value="<?= e($_SESSION['csrf_token']) ?>">

            <input type="hidden" name="action" value="unfreeze">

            <input type="text" name="reason"
                   placeholder="Reason for unfreezing"
                   minlength="5" maxlength="500" required>

            <button type="submit" class="unfreeze-btn">
                Unfreeze Account
            </button>

        </form>

    <?php else: ?>

        <span class="muted">No actions available</span>

    <?php endif; ?>
</td>
                    </tr>
                    <?php endforeach; ?>

                <?php endif; ?>

                </tbody>
            </table>
        </div>
    </div>

</div>

</body>
</html>
