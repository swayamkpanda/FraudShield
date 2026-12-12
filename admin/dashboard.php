
<?php
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../config/session.php';

if (
    !isset($_SESSION['user_id']) ||
    ($_SESSION['role'] ?? '') !== 'admin'
) {
    header('Location: login.php');
    exit;
}

$stmt = $pdo->prepare("
    SELECT id, full_name, email
    FROM users
    WHERE id = ?
      AND role = 'admin'
      AND status = 'active'
    LIMIT 1
");
$stmt->execute([$_SESSION['user_id']]);
$admin = $stmt->fetch();

if (!$admin) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php');
    exit;
}

// Dashboard statistics
$totalCustomers = (int) $pdo->query(
    "SELECT COUNT(*) FROM users WHERE role = 'customer'"
)->fetchColumn();

$totalAnalysts = (int) $pdo->query(
    "SELECT COUNT(*) FROM users WHERE role = 'analyst'"
)->fetchColumn();

$totalTransactions = (int) $pdo->query(
    "SELECT COUNT(*) FROM transactions"
)->fetchColumn();

$totalAlerts = (int) $pdo->query(
    "SELECT COUNT(*) FROM fraud_alerts"
)->fetchColumn();

// Recent transactions
$recentTransactions = $pdo->query("
    SELECT transaction_reference, amount, currency, status, created_at
    FROM transactions
    ORDER BY created_at DESC
    LIMIT 5
")->fetchAll();

$initial = strtoupper(substr($admin['full_name'], 0, 1));

function e($value) {
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Admin Control Centre | FraudShield</title>

    <link rel="stylesheet" href="../assets/css/admin.css">
</head>

<body>

<div class="admin-layout">

    <!-- SIDEBAR -->
    <aside side class="sidebar">

        <div class="brand">
            <div class="brand-icon">🛡</div>
            <div>
                <h2>FraudShield</h2>
                <span>ADMIN CONTROL</span>
            </div>
        </div>

        <div class="nav-heading">MAIN MENU</div>

        <nav>
            <a href="dashboard.php" class="nav-link active">
                <span class="nav-icon">▦</span>
                <span class="nav-text">Overview</span>
            </a>

           <a href="customers.php" class="nav-link">
    <span class="nav-icon">♟</span>
    <span class="nav-text">Customer Management</span>
</a>
<a href="create-customer.php" class="nav-link">
    <span>Create Customer</span>
</a>

            <a href="analysts.php" class="nav-link">Analyst Management</a>

           <a href="accounts.php" class="nav-link">
    <span>Account Management</span>
</a>

           <a href="cards.php" class="nav-link">Card Management</a>
        </nav>

        <div class="nav-heading">FRAUD OPERATIONS</div>

        <nav>
           <a href="transactions.php" class="nav-link">Transactions</a>

           <a href="fraud-alerts.php" class="nav-link">
    <span class="nav-icon">⚠</span>
    <span class="nav-text">Fraud Alerts</span>
</a>

            <a href="fraud-rules.php" class="nav-link">
    <span>Fraud Rules</span>
</a>
        </nav>

        <div class="nav-heading">SYSTEM</div>

        <nav>
            <a href="reports.php" class="nav-link">▥ Reports & Analytics</a>

            <a href="audit-logs.php" class="nav-link">☷ Audit Logs</a>

            
                
               <a href="settings.php" class="nav-link">⚙ Settings</a>
        </nav>

        <div class="sidebar-bottom">
            <a href="logout.php" class="nav-link">
                <span class="nav-icon">↪</span>
                <span class="nav-text">Logout</span>
            </a>
        </div>

    </aside>

    <!-- MAIN CONTENT -->
    <main class="main-content">

        <header class="topbar">

            <div>
                <h2>Admin Overview</h2>
                <p>FraudShield / Control Centre</p>
            </div>

            <div class="admin-profile">

                <div class="avatar">
                    <?= e($initial) ?>
                </div>

                <div>
                    <div class="profile-name">
                        <?= e($admin['full_name']) ?>
                    </div>
                    <div class="profile-role">System Administrator</div>
                </div>

                <a href="logout.php" class="logout-btn">Logout</a>

            </div>

        </header>

        <section class="welcome-section">
            <h1>Welcome back, <?= e($admin['full_name']) ?></h1>
            <p>Monitor transactions, manage users and oversee fraud prevention operations.</p>
        </section>

        <!-- STATISTICS -->
        <section class="stats-grid">

            <div class="stat-card">
                <div class="stat-top">
                    <span class="stat-label">Total Customers</span>
                    <span class="stat-icon">♙</span>
                </div>
                <div class="stat-value"><?= $totalCustomers ?></div>
                <div class="stat-description">Registered customer accounts</div>
            </div>

            <div class="stat-card">
                <div class="stat-top">
                    <span class="stat-label">Total Analysts</span>
                    <span class="stat-icon">♟</span>
                </div>
                <div class="stat-value"><?= $totalAnalysts ?></div>
                <div class="stat-description">Fraud investigation team</div>
            </div>

            <div class="stat-card">
                <div class="stat-top">
                    <span class="stat-label">Total Transactions</span>
                    <span class="stat-icon">⇄</span>
                </div>
                <div class="stat-value"><?= $totalTransactions ?></div>
                <div class="stat-description">Recorded system transactions</div>
            </div>

            <div class="stat-card">
                <div class="stat-top">
                    <span class="stat-label">Fraud Alerts</span>
                    <span class="stat-icon">⚠</span>
                </div>
                <div class="stat-value"><?= $totalAlerts ?></div>
                <div class="stat-description">Recorded fraud alerts</div>
            </div>

        </section>

        <!-- RECENT TRANSACTIONS AND QUICK ACTIONS -->
        <section class="content-grid">

            <div class="panel">

                <div class="panel-header">
                    <h3>Recent Transactions</h3>
                    <span>Latest 5 records</span>
                </div>

                <?php if ($recentTransactions): ?>

                    <div class="table-wrap">
                        <table>
                            <thead>
                                <tr>
                                    <th>Reference</th>
                                    <th>Amount</th>
                                    <th>Status</th>
                                    <th>Date</th>
                                </tr>
                            </thead>

                            <tbody>
                                <?php foreach ($recentTransactions as $transaction): ?>
                                    <tr>
                                        <td><?= e($transaction['transaction_reference']) ?></td>

                                        <td>
                                            <?= e($transaction['currency']) ?>
                                            <?= number_format((float)$transaction['amount'], 2) ?>
                                        </td>

                                        <td>
                                            <span class="status">
                                                <?= e($transaction['status']) ?>
                                            </span>
                                        </td>

                                        <td><?= e($transaction['created_at']) ?></td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>

                <?php else: ?>

                    <div class="empty-state">
                        No transactions recorded yet.
                    </div>

                <?php endif; ?>

            </div>

            <div class="panel">

                <div class="panel-header">
                    <h3>Quick Actions</h3>
                    <span>Admin tools</span>
                </div>

                <div class="quick-actions">

                    <div class="quick-action">
                        <span class="quick-action-icon">♙</span>
                        <span>Manage Customers</span>
                        <span class="coming-soon">SOON</span>
                    </div>

                    <div class="quick-action">
                        <span class="quick-action-icon">♟</span>
                        <span>Create Analyst</span>
                        <span class="coming-soon">SOON</span>
                    </div>

                    <div class="quick-action">
                        <span class="quick-action-icon">⚠</span>
                        <span>Review Fraud Alerts</span>
                        <span class="coming-soon">SOON</span>
                    </div>

                    <div class="quick-action">
                        <span class="quick-action-icon">⌁</span>
                        <span>Configure Fraud Rules</span>
                        <span class="coming-soon">SOON</span>
                    </div>

                </div>

            </div>

        </section>

        <footer class="footer-note">
            FraudShield · Real-Time Banking Fraud Detection & Prevention System
            <br><br>
            Demonstration environment — all transactions are simulated.
        </footer>

    </main>

</div>

</body>
</html>
