
<?php
require_once __DIR__ . '/../config/session.php';
require_once __DIR__ . '/../config/database.php';

if (
    empty($_SESSION['user_id']) ||
    ($_SESSION['role'] ?? '') !== 'admin'
) {
    header('Location: login.php');
    exit;
}

$adminStmt = $pdo->prepare("
    SELECT id
    FROM users
    WHERE id = ? AND role = 'admin' AND status = 'active'
    LIMIT 1
");
$adminStmt->execute([$_SESSION['user_id']]);
$admin = $adminStmt->fetch();

if (!$admin) {
    session_destroy();
    header('Location: login.php');
    exit;
}

$adminId = (int)$admin['id'];

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

function h($value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}

function redirectAccounts(): never
{
    header('Location: accounts.php');
    exit;
}

$error = null;

/*
 * Freeze / unfreeze account.
 */
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        if (
            !hash_equals(
                $_SESSION['csrf_token'],
                $_POST['csrf_token'] ?? ''
            )
        ) {
            throw new RuntimeException('Invalid security token. Refresh and try again.');
        }

        $accountId = filter_var(
            $_POST['account_id'] ?? null,
            FILTER_VALIDATE_INT
        );

        $action = $_POST['action'] ?? '';
        $reason = trim($_POST['reason'] ?? '');

        if (!$accountId || !in_array($action, ['freeze', 'unfreeze'], true)) {
            throw new InvalidArgumentException('Invalid account action.');
        }

        if (strlen($reason) < 5 || strlen($reason) > 500) {
            throw new InvalidArgumentException(
                'Reason must contain between 5 and 500 characters.'
            );
        }

        $pdo->beginTransaction();

        $stmt = $pdo->prepare("
            SELECT id, account_number, status
            FROM accounts
            WHERE id = ?
            FOR UPDATE
        ");
        $stmt->execute([$accountId]);
        $account = $stmt->fetch();

        if (!$account) {
            throw new RuntimeException('Account not found.');
        }

        $oldStatus = $account['status'];

        if ($action === 'freeze' && $oldStatus !== 'active') {
            throw new RuntimeException('Only active accounts can be frozen.');
        }

        if ($action === 'unfreeze' && $oldStatus !== 'frozen') {
            throw new RuntimeException('Only frozen accounts can be unfrozen.');
        }

        $newStatus = $action === 'freeze' ? 'frozen' : 'active';

        $update = $pdo->prepare("
            UPDATE accounts
            SET status = ?
            WHERE id = ?
        ");
        $update->execute([$newStatus, $accountId]);

        $audit = $pdo->prepare("
            INSERT INTO audit_logs (
                user_id,
                action,
                entity_type,
                entity_id,
                ip_address,
                details
            )
            VALUES (?, ?, 'account', ?, ?, ?)
        ");

        $audit->execute([
            $adminId,
            $action === 'freeze' ? 'account_frozen' : 'account_unfrozen',
            $accountId,
            $_SERVER['REMOTE_ADDR'] ?? null,
            json_encode([
                'account_number' => $account['account_number'],
                'old_status' => $oldStatus,
                'new_status' => $newStatus,
                'reason' => $reason
            ])
        ]);

        $pdo->commit();

        $_SESSION['accounts_flash'] = 'Account status updated successfully.';
        redirectAccounts();

    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }

        $error = $e->getMessage();
    }
}

/*
 * Search and filters.
 */
$search = trim($_GET['search'] ?? '');
$statusFilter = $_GET['status'] ?? 'all';

$allowedStatuses = ['all', 'active', 'frozen', 'closed'];

if (!in_array($statusFilter, $allowedStatuses, true)) {
    $statusFilter = 'all';
}

$sql = "
    SELECT
        a.id AS account_id,
        a.account_number,
        a.account_type,
        a.balance,
        a.currency,
        a.status AS account_status,
        a.created_at,
        c.id AS customer_id,
        u.full_name,
        u.email,
        u.phone
    FROM accounts a
    INNER JOIN customers c ON c.id = a.customer_id
    INNER JOIN users u ON u.id = c.user_id
    WHERE u.role = 'customer'
";

$params = [];

if ($statusFilter !== 'all') {
    $sql .= " AND a.status = ?";
    $params[] = $statusFilter;
}

if ($search !== '') {
    $sql .= "
        AND (
            a.account_number LIKE ?
            OR u.full_name LIKE ?
            OR u.email LIKE ?
            OR u.phone LIKE ?
        )
    ";

    $searchTerm = '%' . $search . '%';

    $params[] = $searchTerm;
    $params[] = $searchTerm;
    $params[] = $searchTerm;
    $params[] = $searchTerm;
}

$sql .= " ORDER BY a.created_at DESC";

$accountsStmt = $pdo->prepare($sql);
$accountsStmt->execute($params);
$accounts = $accountsStmt->fetchAll();

/*
 * Summary counts.
 */
$statsStmt = $pdo->query("
    SELECT
        COUNT(*) AS total,
        SUM(status = 'active') AS active,
        SUM(status = 'frozen') AS frozen,
        SUM(status = 'closed') AS closed
    FROM accounts
");
$stats = $statsStmt->fetch();

$flash = $_SESSION['accounts_flash'] ?? null;
unset($_SESSION['accounts_flash']);
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Account Management | FraudShield</title>

    <link rel="stylesheet" href="../assets/css/admin.css">

    <style>
        .accounts-page {
            max-width: 1300px;
            margin: auto;
        }

        .accounts-heading {
            margin-bottom: 25px;
        }

        .accounts-heading p {
            color: #9ba9bd;
        }

        .account-stats {
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 15px;
            margin-bottom: 25px;
        }

        .account-stat,
        .account-table-wrap,
        .account-filter {
            background: var(--card-bg, #151c2c);
            border: 1px solid var(--border-color, #273247);
            border-radius: 12px;
            padding: 18px;
        }

        .account-stat span {
            color: #9ba9bd;
            font-size: 13px;
        }

        .account-stat h2 {
            margin: 8px 0 0;
            font-size: 25px;
        }

        .account-filter {
            display: flex;
            align-items: end;
            gap: 12px;
            flex-wrap: wrap;
            margin-bottom: 20px;
        }

        .account-filter label {
            display: block;
            color: #aab8cb;
            font-size: 13px;
            margin-bottom: 7px;
        }

        .account-filter input,
        .account-filter select,
        .account-action-form input {
            padding: 10px 12px;
            border-radius: 8px;
            border: 1px solid #344258;
            background: #0d1422;
            color: white;
            font: inherit;
        }

        .account-filter input {
            min-width: 230px;
        }

        .account-filter select {
            min-width: 150px;
        }

        .account-btn {
            border: 0;
            border-radius: 8px;
            padding: 10px 14px;
            cursor: pointer;
            font-weight: 600;
            text-decoration: none;
            display: inline-block;
            font-size: 13px;
        }

        .account-btn.primary {
            background: #2563eb;
            color: white;
        }

        .account-btn.secondary {
            background: #334155;
            color: white;
        }

        .account-btn.freeze {
            background: #7f1d1d;
            color: #fecaca;
        }

        .account-btn.unfreeze {
            background: #14532d;
            color: #bbf7d0;
        }

        .account-table-wrap {
            overflow-x: auto;
        }

        .account-table {
            width: 100%;
            min-width: 1050px;
            border-collapse: collapse;
        }

        .account-table th,
        .account-table td {
            padding: 14px 12px;
            text-align: left;
            border-bottom: 1px solid #293449;
            font-size: 13px;
        }

        .account-table th {
            color: #9ba9bd;
        }

        .account-number {
            color: #93c5fd;
            font-family: monospace;
        }

        .account-status {
            display: inline-block;
            padding: 5px 9px;
            border-radius: 20px;
            font-size: 11px;
            font-weight: 700;
        }

        .account-status.active {
            background: #123c2d;
            color: #86efac;
        }

        .account-status.frozen {
            background: #493619;
            color: #fcd34d;
        }

        .account-status.closed {
            background: #3c2930;
            color: #fca5a5;
        }

        .account-action-form {
            display: flex;
            flex-direction: column;
            gap: 7px;
            min-width: 180px;
        }

        .account-action-form input {
            width: 100%;
            box-sizing: border-box;
        }

        .account-message {
            padding: 12px 15px;
            border-radius: 8px;
            margin-bottom: 18px;
            background: #173b2d;
            color: #a7f3d0;
        }

        .account-message.error {
            background: #481f29;
            color: #fecaca;
        }

        .account-empty {
            padding: 25px;
            text-align: center;
            color: #9ba9bd;
        }

        @media(max-width: 850px) {
            .account-stats {
                grid-template-columns: repeat(2, minmax(0, 1fr));
            }
        }

        @media(max-width: 500px) {
            .account-stats {
                grid-template-columns: 1fr;
            }

            .account-filter {
                align-items: stretch;
                flex-direction: column;
            }

            .account-filter input,
            .account-filter select {
                width: 100%;
                box-sizing: border-box;
            }
        }
    </style>
</head>

<body>

<div class="main-content">
    <main class="accounts-page">

        <div class="accounts-heading">
            <h1>Account Management</h1>
            <p>Monitor customer bank accounts and manage account protection.</p>
        </div>

        <?php if ($flash): ?>
            <div class="account-message"><?= h($flash) ?></div>
        <?php endif; ?>

        <?php if ($error): ?>
            <div class="account-message error"><?= h($error) ?></div>
        <?php endif; ?>

        <section class="account-stats">
            <div class="account-stat">
                <span>Total Accounts</span>
                <h2><?= (int)$stats['total'] ?></h2>
            </div>

            <div class="account-stat">
                <span>Active Accounts</span>
                <h2><?= (int)$stats['active'] ?></h2>
            </div>

            <div class="account-stat">
                <span>Frozen Accounts</span>
                <h2><?= (int)$stats['frozen'] ?></h2>
            </div>

            <div class="account-stat">
                <span>Closed Accounts</span>
                <h2><?= (int)$stats['closed'] ?></h2>
            </div>
        </section>

        <form method="GET" class="account-filter">

            <div>
                <label for="search">Search accounts</label>
                <input
                    type="text"
                    name="search"
                    id="search"
                    placeholder="Account number, customer, email..."
                    value="<?= h($search) ?>"
                >
            </div>

            <div>
                <label for="status">Account status</label>
                <select name="status" id="status">
                    <option value="all" <?= $statusFilter === 'all' ? 'selected' : '' ?>>All Statuses</option>
                    <option value="active" <?= $statusFilter === 'active' ? 'selected' : '' ?>>Active</option>
                    <option value="frozen" <?= $statusFilter === 'frozen' ? 'selected' : '' ?>>Frozen</option>
                    <option value="closed" <?= $statusFilter === 'closed' ? 'selected' : '' ?>>Closed</option>
                </select>
            </div>

            <button type="submit" class="account-btn primary">Apply Filters</button>

            <a href="accounts.php" class="account-btn secondary">Reset</a>

        </form>

        <section class="account-table-wrap">

            <h2>Customer Bank Accounts</h2>

            <table class="account-table">

                <thead>
                    <tr>
                        <th>Account ID</th>
                        <th>Account Number</th>
                        <th>Customer</th>
                        <th>Account Type</th>
                        <th>Balance</th>
                        <th>Status</th>
                        <th>Created</th>
                        <th>Protection Action</th>
                    </tr>
                </thead>

                <tbody>

                    <?php if (!$accounts): ?>
                        <tr>
                            <td colspan="8" class="account-empty">
                                No accounts found.
                            </td>
                        </tr>
                    <?php endif; ?>

                    <?php foreach ($accounts as $account): ?>

                        <tr>
                            <td><?= (int)$account['account_id'] ?></td>

                            <td class="account-number">
                                <?= h($account['account_number']) ?>
                            </td>

                            <td>
                                <strong><?= h($account['full_name']) ?></strong><br>
                                <small><?= h($account['email']) ?></small><br>
                                <small>Customer ID: <?= (int)$account['customer_id'] ?></small>
                            </td>

                            <td><?= h(ucfirst($account['account_type'])) ?></td>

                            <td>
                                <?= h($account['currency']) ?>
                                <?= number_format((float)$account['balance'], 2) ?>
                            </td>

                            <td>
                                <span class="account-status <?= h($account['account_status']) ?>">
                                    <?= h(strtoupper($account['account_status'])) ?>
                                </span>
                            </td>

                            <td><?= h($account['created_at']) ?></td>

                            <td>
                                <?php if ($account['account_status'] === 'active'): ?>

                                    <form method="POST" class="account-action-form"
                                          onsubmit="return confirm('Freeze this account?');">

                                        <input type="hidden" name="csrf_token" value="<?= h($_SESSION['csrf_token']) ?>">
                                        <input type="hidden" name="account_id" value="<?= (int)$account['account_id'] ?>">
                                        <input type="hidden" name="action" value="freeze">

                                        <input
                                            type="text"
                                            name="reason"
                                            placeholder="Reason for freezing"
                                            minlength="5"
                                            maxlength="500"
                                            required
                                        >

                                        <button type="submit" class="account-btn freeze">
                                            Freeze Account
                                        </button>
                                    </form>

                                <?php elseif ($account['account_status'] === 'frozen'): ?>

                                    <form method="POST" class="account-action-form"
                                          onsubmit="return confirm('Unfreeze this account?');">

                                        <input type="hidden" name="csrf_token" value="<?= h($_SESSION['csrf_token']) ?>">
                                        <input type="hidden" name="account_id" value="<?= (int)$account['account_id'] ?>">
                                        <input type="hidden" name="action" value="unfreeze">

                                        <input
                                            type="text"
                                            name="reason"
                                            placeholder="Reason for unfreezing"
                                            minlength="5"
                                            maxlength="500"
                                            required
                                        >

                                        <button type="submit" class="account-btn unfreeze">
                                            Unfreeze Account
                                        </button>
                                    </form>

                                <?php else: ?>

                                    <span>Account closed</span>

                                <?php endif; ?>
                            </td>
                        </tr>

                    <?php endforeach; ?>

                </tbody>
            </table>

        </section>

    </main>
</div>

</body>
</html>
