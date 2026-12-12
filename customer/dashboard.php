
<?php
require_once __DIR__ . '/../config/session.php';
require_once __DIR__ . '/../config/database.php';

// Protect this page
if (!isset($_SESSION['user_id']) || $_SESSION['role'] !== 'customer') {
    header('Location: ../login.php');
    exit;
}

$userName = $_SESSION['user_name'] ?? 'Customer';
$userId = (int) $_SESSION['user_id'];

// Fetch customer accounts
$stmt = $pdo->prepare("
    SELECT a.account_number, a.account_type, a.balance, a.status
    FROM accounts a
    INNER JOIN customers c ON c.id = a.customer_id
    WHERE c.user_id = ?
    ORDER BY a.id DESC
");
$stmt->execute([$userId]);
$accounts = $stmt->fetchAll();

$totalBalance = array_sum(array_map(
    fn($account) => (float) $account['balance'],
    $accounts
));

// Recent transactions

// Recent transactions
$stmt = $pdo->prepare("
    SELECT
        t.transaction_reference,
        t.amount,
        t.currency,
        t.status,
        t.source,
        t.description,
        t.created_at,
        CASE
            WHEN sender.customer_id = c.id THEN 'Sent'
            ELSE 'Received'
        END AS direction
    FROM transactions t
    INNER JOIN accounts sender
        ON sender.id = t.sender_account_id
    INNER JOIN accounts receiver
        ON receiver.id = t.receiver_account_id
    INNER JOIN customers c
        ON c.user_id = ?
    WHERE sender.customer_id = c.id
       OR receiver.customer_id = c.id
    ORDER BY t.created_at DESC
    LIMIT 5
");
$stmt->execute([$userId]);
$transactions = $stmt->fetchAll();

?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>FraudShield | Customer Dashboard</title>
    <link rel="stylesheet" href="../assets/css/dashboard.css">
</head>
<body>

<aside class="sidebar">
    <h2>🛡 FraudShield</h2>
    <p class="role">CUSTOMER PORTAL</p>

    <nav>
        <a class="active" href="dashboard.php">Dashboard</a>
        <a href="accounts.php">My Accounts</a>
        <a href="transfer.php">Transfer Money</a>
        <a href="#">Transaction History</a>
        <a href="#">Security & Alerts</a>
        <a href="#">Fraud Awareness</a>
    </nav>

    <a class="logout" href="../logout.php">Logout</a>
</aside>

<main class="main">
    <header>
        <div>
            <p class="eyebrow">CUSTOMER OVERVIEW</p>
            <h1>Welcome, <?= htmlspecialchars($userName) ?></h1>
            <p>Monitor your simulated banking activity and security.</p>
        </div>
        <span class="status">● System Online</span>
    </header>

    <section class="stats">
        <article class="stat-card">
            <span>Total Balance</span>
            <h2>₹<?= number_format($totalBalance, 2) ?></h2>
            <small>Across your simulated accounts</small>
        </article>

        <article class="stat-card">
            <span>Active Accounts</span>
            <h2><?= count(array_filter($accounts, fn($a) => $a['status'] === 'active')) ?></h2>
            <small>Available accounts</small>
        </article>

        <article class="stat-card">
            <span>Recent Transactions</span>
            <h2><?= count($transactions) ?></h2>
            <small>Latest five records</small>
        </article>

        <article class="stat-card">
            <span>Security Status</span>
            <h2 class="safe">Protected</h2>
            <small>Fraud monitoring portal</small>
        </article>
    </section>

    <section class="panel">
        <div class="panel-heading">
            <h2>My Accounts</h2>
        </div>

        <?php if (!$accounts): ?>
            <p class="empty">No accounts found. An administrator must create a simulated account for you.</p>
        <?php else: ?>
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th>Account Number</th>
                            <th>Type</th>
                            <th>Balance</th>
                            <th>Status</th>
                        </tr>
                    </thead>
                    <tbody>
                    <?php foreach ($accounts as $account): ?>
                        <tr>
                            <td><?= htmlspecialchars($account['account_number']) ?></td>
                            <td><?= htmlspecialchars($account['account_type']) ?></td>
                            <td>₹<?= number_format((float)$account['balance'], 2) ?></td>
                            <td><?= htmlspecialchars(ucfirst($account['status'])) ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </section>

    <section class="panel">
        <div class="panel-heading">
            <h2>Recent Transactions</h2>
        </div>

        <?php if (!$transactions): ?>
            <p class="empty">No transactions yet.</p>
        <?php else: ?>
          
<div class="table-wrap">
    <table>
        <thead>
            <tr>
                <th>Reference</th>
                <th>Direction</th>
                <th>Amount</th>
                <th>Source</th>
                <th>Status</th>
                <th>Date</th>
            </tr>
        </thead>
        <tbody>
            <?php foreach ($transactions as $transaction): ?>
                <tr>
                    <td><?= htmlspecialchars($transaction['transaction_reference']) ?></td>
                    <td><?= htmlspecialchars($transaction['direction']) ?></td>
                    <td>
                        <?= htmlspecialchars($transaction['currency']) ?>
                        <?= number_format((float)$transaction['amount'], 2) ?>
                    </td>
                    <td><?= htmlspecialchars(ucfirst($transaction['source'])) ?></td>
                    <td><?= htmlspecialchars(ucfirst($transaction['status'])) ?></td>
                    <td><?= htmlspecialchars($transaction['created_at']) ?></td>
                </tr>
            <?php endforeach; ?>
        </tbody>
    </table>
</div>

        <?php endif; ?>
    </section>
</main>

</body>
</html>
