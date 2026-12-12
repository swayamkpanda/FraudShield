
<?php
require_once __DIR__ . '/../config/session.php';
require_once __DIR__ . '/../config/database.php';

if (empty($_SESSION['user_id']) || ($_SESSION['role'] ?? '') !== 'admin') {
    header('Location: login.php');
    exit;
}

$adminId = (int) $_SESSION['user_id'];

$adminStmt = $pdo->prepare("
    SELECT id FROM users
    WHERE id = ? AND role = 'admin' AND status = 'active'
");
$adminStmt->execute([$adminId]);

if (!$adminStmt->fetch()) {
    session_destroy();
    header('Location: login.php');
    exit;
}

function h($value): string {
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}

$search = trim($_GET['search'] ?? '');
$status = $_GET['status'] ?? '';
$risk = $_GET['risk'] ?? '';

$statuses = [
    'pending',
    'verification_required',
    'held',
    'approved',
    'processing',
    'completed',
    'rejected',
    'failed',
    'cancelled'
];

$sql = "
    SELECT
        t.id,
        t.transaction_reference,
        t.amount,
        t.currency,
        t.description,
        t.source,
        t.status,
        t.created_at,
        t.processed_at,

        sender.account_number AS sender_account,
        receiver.account_number AS receiver_account,

        sender_user.full_name AS sender_name,
        receiver_user.full_name AS receiver_name,

        ra.risk_score,
        ra.decision AS fraud_decision,
        ra.explanation

    FROM transactions t

    LEFT JOIN accounts sender
        ON sender.id = t.sender_account_id

    LEFT JOIN customers sender_customer
        ON sender_customer.id = sender.customer_id

    LEFT JOIN users sender_user
        ON sender_user.id = sender_customer.user_id

    LEFT JOIN accounts receiver
        ON receiver.id = t.receiver_account_id

    LEFT JOIN customers receiver_customer
        ON receiver_customer.id = receiver.customer_id

    LEFT JOIN users receiver_user
        ON receiver_user.id = receiver_customer.user_id

    LEFT JOIN risk_assessments ra
        ON ra.transaction_id = t.id

    WHERE 1 = 1
";

$params = [];

if ($search !== '') {
    $sql .= "
        AND (
            t.transaction_reference LIKE ?
            OR sender.account_number LIKE ?
            OR receiver.account_number LIKE ?
            OR sender_user.full_name LIKE ?
            OR receiver_user.full_name LIKE ?
        )
    ";

    $term = "%{$search}%";
    array_push($params, $term, $term, $term, $term, $term);
}

if (in_array($status, $statuses, true)) {
    $sql .= " AND t.status = ?";
    $params[] = $status;
}

if ($risk === 'low') {
    $sql .= " AND ra.risk_score BETWEEN 0 AND 29";
} elseif ($risk === 'medium') {
    $sql .= " AND ra.risk_score BETWEEN 30 AND 59";
} elseif ($risk === 'high') {
    $sql .= " AND ra.risk_score BETWEEN 60 AND 79";
} elseif ($risk === 'critical') {
    $sql .= " AND ra.risk_score BETWEEN 80 AND 100";
} elseif ($risk === 'unassessed') {
    $sql .= " AND ra.id IS NULL";
}

$sql .= " ORDER BY t.created_at DESC LIMIT 200";

$stmt = $pdo->prepare($sql);
$stmt->execute($params);
$transactions = $stmt->fetchAll();

$stats = $pdo->query("
    SELECT
        COUNT(*) AS total,
        SUM(status = 'completed') AS completed,
        SUM(status = 'held') AS held,
        SUM(status = 'rejected') AS rejected,
        SUM(status = 'verification_required') AS verification_required
    FROM transactions
")->fetch();

?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Transaction Management | FraudShield</title>

    <link rel="stylesheet" href="../assets/css/admin.css">

    <style>
        .transaction-page {
            padding: 30px;
            color: #e8edf7;
        }

        .transaction-header {
            margin-bottom: 25px;
        }

        .transaction-back {
            color: #aabaff;
            text-decoration: none;
        }

        .transaction-stats {
            display: grid;
            grid-template-columns: repeat(5, minmax(120px, 1fr));
            gap: 14px;
            margin: 25px 0;
        }

        .transaction-stat,
        .transaction-panel {
            background: #151c2c;
            border: 1px solid #29344a;
            border-radius: 12px;
            padding: 18px;
        }

        .transaction-stat p {
            color: #9aa8bd;
            margin: 0 0 10px;
        }

        .transaction-stat h2 {
            margin: 0;
        }

        .transaction-toolbar {
            display: flex;
            flex-wrap: wrap;
            gap: 12px;
            margin-bottom: 20px;
        }

        .transaction-toolbar input,
        .transaction-toolbar select {
            background: #0e1524;
            border: 1px solid #35415a;
            color: white;
            padding: 11px;
            border-radius: 7px;
        }

        .transaction-toolbar input {
            flex: 1;
            min-width: 220px;
        }

        .transaction-toolbar button {
            background: #5268f5;
            color: white;
            border: 0;
            border-radius: 7px;
            padding: 11px 17px;
            cursor: pointer;
        }

        .transaction-table-wrap {
            overflow-x: auto;
        }

        .transaction-table {
            width: 100%;
            min-width: 1150px;
            border-collapse: collapse;
        }

        .transaction-table th,
        .transaction-table td {
            padding: 14px 12px;
            border-bottom: 1px solid #29344a;
            text-align: left;
            vertical-align: top;
        }

        .transaction-table th {
            color: #9aa8bd;
            font-size: 12px;
            text-transform: uppercase;
        }

        .transaction-table small {
            color: #9aa8bd;
        }

        .transaction-status,
        .transaction-risk {
            display: inline-block;
            padding: 5px 9px;
            border-radius: 20px;
            background: #263449;
            font-size: 12px;
            white-space: nowrap;
        }

        .status-completed,
        .risk-low {
            color: #55d69e;
        }

        .status-held,
        .status-verification_required,
        .risk-high {
            color: #f4c56a;
        }

        .status-rejected,
        .status-failed,
        .risk-critical {
            color: #ff7777;
        }

        .risk-medium {
            color: #82b8ff;
        }

        .transaction-count {
            color: #9aa8bd;
            margin-bottom: 15px;
        }

        @media(max-width: 900px) {
            .transaction-stats {
                grid-template-columns: repeat(2, 1fr);
            }
        }

        @media(max-width: 600px) {
            .transaction-page {
                padding: 15px;
            }
        }
    </style>
</head>

<body>

<main class="transaction-page">

    <header class="transaction-header">
        <a href="dashboard.php" class="transaction-back">
            ← Back to Dashboard
        </a>

        <h1>Transaction Management</h1>

        <p>
            Monitor simulated banking transactions and fraud assessment results.
        </p>
    </header>

    <section class="transaction-stats">

        <div class="transaction-stat">
            <p>Total Transactions</p>
            <h2><?= (int)$stats['total'] ?></h2>
        </div>

        <div class="transaction-stat">
            <p>Completed</p>
            <h2><?= (int)$stats['completed'] ?></h2>
        </div>

        <div class="transaction-stat">
            <p>Held</p>
            <h2><?= (int)$stats['held'] ?></h2>
        </div>

        <div class="transaction-stat">
            <p>Rejected</p>
            <h2><?= (int)$stats['rejected'] ?></h2>
        </div>

        <div class="transaction-stat">
            <p>Verification Required</p>
            <h2><?= (int)$stats['verification_required'] ?></h2>
        </div>

    </section>

    <section class="transaction-panel">

        <form method="GET" class="transaction-toolbar">

            <input
                type="text"
                name="search"
                placeholder="Search reference, customer or account"
                value="<?= h($search) ?>"
            >

            <select name="status">
                <option value="">All transaction statuses</option>

                <?php foreach ($statuses as $option): ?>
                    <option value="<?= h($option) ?>"
                        <?= $status === $option ? 'selected' : '' ?>>
                        <?= ucwords(str_replace('_', ' ', $option)) ?>
                    </option>
                <?php endforeach; ?>
            </select>

            <select name="risk">
                <option value="">All risk levels</option>

                <?php
                $riskOptions = [
                    'low' => 'Low (0–29)',
                    'medium' => 'Medium (30–59)',
                    'high' => 'High (60–79)',
                    'critical' => 'Critical (80–100)',
                    'unassessed' => 'Unassessed'
                ];
                ?>

                <?php foreach ($riskOptions as $key => $label): ?>
                    <option value="<?= h($key) ?>"
                        <?= $risk === $key ? 'selected' : '' ?>>
                        <?= h($label) ?>
                    </option>
                <?php endforeach; ?>
            </select>

            <button type="submit">Apply Filters</button>

        </form>

        <p class="transaction-count">
            Showing <?= count($transactions) ?> transactions (maximum 200).
        </p>

        <div class="transaction-table-wrap">

            <table class="transaction-table">

                <thead>
                    <tr>
                        <th>Reference</th>
                        <th>Sender</th>
                        <th>Receiver</th>
                        <th>Amount</th>
                        <th>Source</th>
                        <th>Risk Score</th>
                        <th>Decision</th>
                        <th>Status</th>
                        <th>Date</th>
                    </tr>
                </thead>

                <tbody>

                <?php if (!$transactions): ?>
                    <tr>
                        <td colspan="9">No transactions found.</td>
                    </tr>
                <?php endif; ?>

                <?php foreach ($transactions as $transaction): ?>

                    <?php
                    $score = $transaction['risk_score'];

                    if ($score === null) {
                        $riskLabel = 'Unassessed';
                        $riskClass = '';
                    } elseif ($score >= 80) {
                        $riskLabel = 'Critical';
                        $riskClass = 'risk-critical';
                    } elseif ($score >= 60) {
                        $riskLabel = 'High';
                        $riskClass = 'risk-high';
                    } elseif ($score >= 30) {
                        $riskLabel = 'Medium';
                        $riskClass = 'risk-medium';
                    } else {
                        $riskLabel = 'Low';
                        $riskClass = 'risk-low';
                    }
                    ?>

                    <tr>

                        <td>
                            <strong><?= h($transaction['transaction_reference']) ?></strong><br>
                            <small>ID: <?= (int)$transaction['id'] ?></small>
                        </td>

                        <td>
                            <?= h($transaction['sender_name'] ?: 'Unknown') ?><br>
                            <small><?= h($transaction['sender_account'] ?: '—') ?></small>
                        </td>

                        <td>
                            <?= h($transaction['receiver_name'] ?: 'Unknown') ?><br>
                            <small><?= h($transaction['receiver_account'] ?: '—') ?></small>
                        </td>

                        <td>
                            <strong>
                                <?= h($transaction['currency']) ?>
                                <?= number_format((float)$transaction['amount'], 2) ?>
                            </strong>
                        </td>

                        <td><?= ucfirst(h($transaction['source'])) ?></td>

                        <td>
                            <span class="transaction-risk <?= h($riskClass) ?>">
                                <?= $score === null ? '—' : (int)$score . '/100' ?>
                                <?= h($riskLabel) ?>
                            </span>
                        </td>

                        <td>
                            <?= h(
                                $transaction['fraud_decision']
                                    ? ucfirst($transaction['fraud_decision'])
                                    : 'Pending assessment'
                            ) ?>
                        </td>

                        <td>
                            <span class="transaction-status status-<?= h($transaction['status']) ?>">
                                <?= ucwords(str_replace('_', ' ', h($transaction['status']))) ?>
                            </span>
                        </td>

                        <td><?= h($transaction['created_at']) ?></td>

                    </tr>

                <?php endforeach; ?>

                </tbody>

            </table>

        </div>

    </section>

</main>

</body>
</html>
