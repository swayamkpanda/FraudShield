
<?php
require_once __DIR__ . '/../config/session.php';
require_once __DIR__ . '/../config/database.php';

// Customer-only access
if (
    !isset($_SESSION['user_id']) ||
    ($_SESSION['role'] ?? '') !== 'customer'
) {
    header('Location: ../login.php');
    exit;
}

$userId = (int) $_SESSION['user_id'];
$userName = $_SESSION['user_name'] ?? 'Customer';

// Fetch only accounts belonging to this customer
$stmt = $pdo->prepare("
    SELECT
        a.id,
        a.account_number,
        a.account_type,
        a.balance,
        a.currency,
        a.status,
        a.created_at
    FROM accounts a
    INNER JOIN customers c ON c.id = a.customer_id
    WHERE c.user_id = ?
    ORDER BY a.created_at DESC
");

$stmt->execute([$userId]);
$accounts = $stmt->fetchAll();

$totalBalance = 0;
$activeAccounts = 0;

foreach ($accounts as $account) {
    $totalBalance += (float) $account['balance'];

    if ($account['status'] === 'active') {
        $activeAccounts++;
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>My Accounts | FraudShield</title>

    <link rel="stylesheet" href="../assets/css/dashboard.css">

    <style>
        .account-summary {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 18px;
            margin-bottom: 28px;
        }

        .account-card {
            background: #101a2c;
            border: 1px solid #263650;
            border-radius: 14px;
            padding: 25px;
            margin-bottom: 18px;
        }

        .account-top {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 12px;
            flex-wrap: wrap;
        }

        .account-number {
            color: #8795aa;
            margin-top: 12px;
            font-size: 13px;
        }

        .account-balance {
            font-size: 30px;
            font-weight: 700;
            margin: 22px 0;
        }

        .account-details {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 15px;
            border-top: 1px solid #26334a;
            padding-top: 18px;
        }

        .detail-label {
            color: #8795aa;
            font-size: 12px;
            margin-bottom: 7px;
        }

        .detail-value {
            font-size: 14px;
        }

        .account-status {
            padding: 7px 12px;
            border-radius: 20px;
            font-size: 12px;
            text-transform: capitalize;
            background: #243449;
        }

        .account-status.active {
            color: #62e6c4;
        }

        .account-status.frozen {
            color: #ffc76b;
        }

        .account-status.closed {
            color: #ff8585;
        }

        .empty-state {
            text-align: center;
            padding: 55px 20px;
            color: #8795aa;
        }

        @media (max-width: 650px) {
            .account-summary {
                grid-template-columns: 1fr;
            }

            .account-details {
                grid-template-columns: 1fr;
            }
        }
    </style>
</head>

<body>

<aside class="sidebar">
    <h2>🛡 FraudShield</h2>
    <p class="role">CUSTOMER PORTAL</p>

    <nav>
        <a href="dashboard.php">Dashboard</a>
        <a href="accounts.php" class="active">My Accounts</a>
        <a href="#">Transfer Money</a>
        <a href="#">Transaction History</a>
        <a href="#">Security & Alerts</a>
        <a href="#">Fraud Awareness</a>
    </nav>

    <a class="logout" href="../logout.php">Logout</a>
</aside>

<main class="main">

    <header>
        <div>
            <p class="eyebrow">ACCOUNT MANAGEMENT</p>
            <h1>My Accounts</h1>
            <p>View and monitor your simulated banking accounts.</p>
        </div>

        <span class="status">● System Online</span>
    </header>

    <section class="account-summary">

        <article class="stat-card">
            <span>Total Balance</span>

            <h2>
                ₹<?= number_format($totalBalance, 2) ?>
            </h2>

            <small>Across all your accounts</small>
        </article>

        <article class="stat-card">
            <span>Active Accounts</span>

            <h2><?= $activeAccounts ?></h2>

            <small>Currently active accounts</small>
        </article>

    </section>

    <section class="panel">

        <div class="panel-heading">
            <h2>Account Details</h2>
        </div>

        <?php if (empty($accounts)): ?>

            <div class="empty-state">
                <h2>No Accounts Yet</h2>

                <p>
                    You don't have any simulated bank accounts.
                    Please contact the administrator to create one.
                </p>
            </div>

        <?php else: ?>

            <?php foreach ($accounts as $account): ?>

                <article class="account-card">

                    <div class="account-top">

                        <div>
                            <h2>
                                <?= htmlspecialchars(
                                    ucfirst($account['account_type'])
                                ) ?> Account
                            </h2>

                            <p class="account-number">
                                Account Number:
                                <?= htmlspecialchars(
                                    $account['account_number']
                                ) ?>
                            </p>
                        </div>

                        <span class="account-status <?= htmlspecialchars($account['status']) ?>">
                            <?= htmlspecialchars($account['status']) ?>
                        </span>

                    </div>

                    <div class="account-balance">
                        <?= htmlspecialchars($account['currency']) ?>
                        <?= number_format(
                            (float) $account['balance'],
                            2
                        ) ?>
                    </div>

                    <div class="account-details">

                        <div>
                            <p class="detail-label">Account Type</p>
                            <p class="detail-value">
                                <?= htmlspecialchars(
                                    ucfirst($account['account_type'])
                                ) ?>
                            </p>
                        </div>

                        <div>
                            <p class="detail-label">Account ID</p>
                            <p class="detail-value">
                                #<?= (int) $account['id'] ?>
                            </p>
                        </div>

                        <div>
                            <p class="detail-label">Created On</p>
                            <p class="detail-value">
                                <?= htmlspecialchars($account['created_at']) ?>
                            </p>
                        </div>

                    </div>

                </article>

            <?php endforeach; ?>

        <?php endif; ?>

    </section>

</main>

</body>
</html>
