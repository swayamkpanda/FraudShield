
<?php
require_once __DIR__ . '/../config/session.php';
require_once __DIR__ . '/../config/database.php';

if (empty($_SESSION['user_id']) || ($_SESSION['role'] ?? '') !== 'admin') {
    header('Location: login.php');
    exit;
}

$adminId = (int)$_SESSION['user_id'];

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

function validDate(string $date): bool {
    $parsed = DateTime::createFromFormat('!Y-m-d', $date);
    return $parsed && $parsed->format('Y-m-d') === $date;
}

$today = date('Y-m-d');
$defaultStart = date('Y-m-d', strtotime('-29 days'));

$startDate = $_GET['start_date'] ?? $defaultStart;
$endDate = $_GET['end_date'] ?? $today;

if (!validDate($startDate) || !validDate($endDate) || $startDate > $endDate) {
    $startDate = $defaultStart;
    $endDate = $today;
}

$startDateTime = $startDate . ' 00:00:00';
$endDateTime = date('Y-m-d', strtotime($endDate . ' +1 day')) . ' 00:00:00';

/*
 * Overall transaction statistics.
 */
$statsStmt = $pdo->prepare("
    SELECT
        COUNT(*) AS total_transactions,

        COALESCE(SUM(amount), 0) AS total_value,

        SUM(status = 'completed') AS completed,
        SUM(status = 'held') AS held,
        SUM(status = 'rejected') AS rejected,
        SUM(status = 'verification_required') AS verification_required,
        SUM(status = 'failed') AS failed,

        SUM(source = 'manual') AS manual_transactions,
        SUM(source = 'simulator') AS simulator_transactions

    FROM transactions
    WHERE created_at >= ? AND created_at < ?
");

$statsStmt->execute([$startDateTime, $endDateTime]);
$stats = $statsStmt->fetch();

/*
 * Fraud assessment statistics.
 */
$riskStmt = $pdo->prepare("
    SELECT
        COUNT(*) AS assessed,

        SUM(decision = 'approve') AS approved_decisions,
        SUM(decision = 'verify') AS verify_decisions,
        SUM(decision = 'hold') AS hold_decisions,
        SUM(decision = 'reject') AS reject_decisions,

        SUM(risk_score BETWEEN 0 AND 29) AS low_risk,
        SUM(risk_score BETWEEN 30 AND 59) AS medium_risk,
        SUM(risk_score BETWEEN 60 AND 79) AS high_risk,
        SUM(risk_score BETWEEN 80 AND 100) AS critical_risk

    FROM risk_assessments ra
    INNER JOIN transactions t ON t.id = ra.transaction_id
    WHERE t.created_at >= ? AND t.created_at < ?
");

$riskStmt->execute([$startDateTime, $endDateTime]);
$riskStats = $riskStmt->fetch();

/*
 * Demo fraud detection rate:
 * (Hold + Reject decisions) / assessed transactions * 100.
 */
$assessed = (int)$riskStats['assessed'];

$flagged = (int)$riskStats['hold_decisions']
         + (int)$riskStats['reject_decisions'];

$detectionRate = $assessed > 0
    ? round(($flagged / $assessed) * 100, 2)
    : 0;

/*
 * Daily transaction trend.
 */
$trendStmt = $pdo->prepare("
    SELECT
        DATE(created_at) AS transaction_date,
        COUNT(*) AS transaction_count,
        COALESCE(SUM(amount), 0) AS transaction_value
    FROM transactions
    WHERE created_at >= ? AND created_at < ?
    GROUP BY DATE(created_at)
    ORDER BY transaction_date ASC
");

$trendStmt->execute([$startDateTime, $endDateTime]);
$trendRows = $trendStmt->fetchAll();

$trendLabels = [];
$trendCounts = [];
$trendValues = [];

foreach ($trendRows as $row) {
    $trendLabels[] = $row['transaction_date'];
    $trendCounts[] = (int)$row['transaction_count'];
    $trendValues[] = (float)$row['transaction_value'];
}

$riskLabels = ['Low', 'Medium', 'High', 'Critical'];

$riskValues = [
    (int)$riskStats['low_risk'],
    (int)$riskStats['medium_risk'],
    (int)$riskStats['high_risk'],
    (int)$riskStats['critical_risk']
];

$decisionLabels = ['Approve', 'Verify', 'Hold', 'Reject'];

$decisionValues = [
    (int)$riskStats['approved_decisions'],
    (int)$riskStats['verify_decisions'],
    (int)$riskStats['hold_decisions'],
    (int)$riskStats['reject_decisions']
];

$chartFlags = JSON_HEX_TAG
            | JSON_HEX_APOS
            | JSON_HEX_AMP
            | JSON_HEX_QUOT;

?>

<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Reports & Analytics | FraudShield</title>

    <link rel="stylesheet" href="../assets/css/admin.css">

    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>

    <style>
        .reports-page {
            padding: 30px;
            color: #e8edf7;
        }

        .reports-header {
            margin-bottom: 25px;
        }

        .reports-back {
            color: #aabaff;
            text-decoration: none;
        }

        .reports-filter,
        .report-card,
        .report-chart {
            background: #151c2c;
            border: 1px solid #29344a;
            border-radius: 12px;
            padding: 20px;
        }

        .reports-filter {
            margin: 25px 0;
        }

        .reports-filter form {
            display: flex;
            flex-wrap: wrap;
            align-items: end;
            gap: 15px;
        }

        .reports-filter label {
            display: block;
            color: #9aa8bd;
            margin-bottom: 7px;
            font-size: 13px;
        }

        .reports-filter input {
            background: #0e1524;
            color: white;
            border: 1px solid #35415a;
            padding: 11px;
            border-radius: 7px;
        }

        .reports-filter button {
            background: #5268f5;
            color: white;
            border: 0;
            border-radius: 7px;
            padding: 12px 18px;
            cursor: pointer;
        }

        .report-grid {
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 15px;
            margin-bottom: 22px;
        }

        .report-card p {
            color: #9aa8bd;
            margin: 0 0 12px;
        }

        .report-card h2 {
            margin: 0;
            font-size: 25px;
        }

        .report-card small {
            display: block;
            margin-top: 8px;
            color: #9aa8bd;
        }

        .report-section-title {
            margin: 30px 0 15px;
        }

        .report-charts {
            display: grid;
            grid-template-columns: 1.5fr 1fr;
            gap: 18px;
            margin-bottom: 22px;
        }

        .report-chart h3 {
            margin-top: 0;
        }

        .chart-container {
            position: relative;
            height: 300px;
        }

        .report-note {
            color: #9aa8bd;
            font-size: 13px;
            line-height: 1.6;
            margin-top: 18px;
        }

        .report-table {
            width: 100%;
            border-collapse: collapse;
        }

        .report-table td {
            padding: 13px;
            border-bottom: 1px solid #29344a;
        }

        .report-table td:last-child {
            text-align: right;
            font-weight: 600;
        }

        @media(max-width: 1000px) {
            .report-grid {
                grid-template-columns: repeat(2, 1fr);
            }

            .report-charts {
                grid-template-columns: 1fr;
            }
        }

        @media(max-width: 600px) {
            .reports-page {
                padding: 15px;
            }

            .report-grid {
                grid-template-columns: 1fr;
            }
        }
    </style>
</head>

<body>

<main class="reports-page">

    <header class="reports-header">
        <a href="dashboard.php" class="reports-back">
            ← Back to Dashboard
        </a>

        <h1>Reports & Analytics</h1>

        <p>
            Transaction performance and fraud detection insights.
        </p>
    </header>

    <section class="reports-filter">

        <form method="GET">

            <div>
                <label for="start_date">Start Date</label>
                <input
                    type="date"
                    id="start_date"
                    name="start_date"
                    value="<?= h($startDate) ?>"
                    max="<?= h($today) ?>"
                    required
                >
            </div>

            <div>
                <label for="end_date">End Date</label>
                <input
                    type="date"
                    id="end_date"
                    name="end_date"
                    value="<?= h($endDate) ?>"
                    max="<?= h($today) ?>"
                    required
                >
            </div>

            <button type="submit">Generate Report</button>

        </form>

        <p class="report-note">
            Report period: <?= h($startDate) ?> to <?= h($endDate) ?>.
        </p>

    </section>

    <h2 class="report-section-title">Transaction Overview</h2>

    <section class="report-grid">

        <div class="report-card">
            <p>Total Transactions</p>
            <h2><?= number_format((int)$stats['total_transactions']) ?></h2>
        </div>

        <div class="report-card">
            <p>Total Transaction Value</p>
            <h2>₹<?= number_format((float)$stats['total_value'], 2) ?></h2>
        </div>

        <div class="report-card">
            <p>Completed Transactions</p>
            <h2><?= number_format((int)$stats['completed']) ?></h2>
        </div>

        <div class="report-card">
            <p>Fraud Detection Rate</p>
            <h2><?= number_format($detectionRate, 2) ?>%</h2>
            <small>
                <?= $flagged ?> held/rejected out of <?= $assessed ?> assessed
            </small>
        </div>

    </section>

    <h2 class="report-section-title">Transaction Status</h2>

    <section class="report-grid">

        <div class="report-card">
            <p>Held</p>
            <h2><?= number_format((int)$stats['held']) ?></h2>
        </div>

        <div class="report-card">
            <p>Rejected</p>
            <h2><?= number_format((int)$stats['rejected']) ?></h2>
        </div>

        <div class="report-card">
            <p>Verification Required</p>
            <h2><?= number_format((int)$stats['verification_required']) ?></h2>
        </div>

        <div class="report-card">
            <p>Failed</p>
            <h2><?= number_format((int)$stats['failed']) ?></h2>
        </div>

    </section>

    <h2 class="report-section-title">Transaction Trends</h2>

    <section class="report-charts">

        <div class="report-chart">
            <h3>Daily Transaction Volume</h3>
            <div class="chart-container">
                <canvas id="volumeChart"></canvas>
            </div>
        </div>

        <div class="report-chart">
            <h3>Daily Transaction Value (₹)</h3>
            <div class="chart-container">
                <canvas id="valueChart"></canvas>
            </div>
        </div>

    </section>

    <h2 class="report-section-title">Fraud Risk Analytics</h2>

    <section class="report-charts">

        <div class="report-chart">
            <h3>Risk Distribution</h3>
            <div class="chart-container">
                <canvas id="riskChart"></canvas>
            </div>
        </div>

        <div class="report-chart">
            <h3>Fraud Engine Decisions</h3>
            <div class="chart-container">
                <canvas id="decisionChart"></canvas>
            </div>
        </div>

    </section>

    <h2 class="report-section-title">Transaction Source</h2>

    <section class="report-grid">

        <div class="report-card">
            <p>Manual Transactions</p>
            <h2><?= number_format((int)$stats['manual_transactions']) ?></h2>
        </div>

        <div class="report-card">
            <p>Simulator Transactions</p>
            <h2><?= number_format((int)$stats['simulator_transactions']) ?></h2>
        </div>

        <div class="report-card">
            <p>Approved Fraud Decisions</p>
            <h2><?= number_format((int)$riskStats['approved_decisions']) ?></h2>
        </div>

        <div class="report-card">
            <p>Assessed Transactions</p>
            <h2><?= number_format($assessed) ?></h2>
        </div>

    </section>

    <section class="report-card">
        <h3>Risk Score Breakdown</h3>

        <table class="report-table">
            <tr>
                <td>Low Risk (0–29)</td>
                <td><?= (int)$riskStats['low_risk'] ?></td>
            </tr>

            <tr>
                <td>Medium Risk (30–59)</td>
                <td><?= (int)$riskStats['medium_risk'] ?></td>
            </tr>

            <tr>
                <td>High Risk (60–79)</td>
                <td><?= (int)$riskStats['high_risk'] ?></td>
            </tr>

            <tr>
                <td>Critical Risk (80–100)</td>
                <td><?= (int)$riskStats['critical_risk'] ?></td>
            </tr>
        </table>

        <p class="report-note">
            The detection rate is a system activity metric based on
            held and rejected assessments. It does not represent
            confirmed fraud cases or model accuracy.
        </p>
    </section>

</main>

<script>
const trendLabels = <?= json_encode($trendLabels, $chartFlags) ?>;
const trendCounts = <?= json_encode($trendCounts, $chartFlags) ?>;
const trendValues = <?= json_encode($trendValues, $chartFlags) ?>;

const riskLabels = <?= json_encode($riskLabels, $chartFlags) ?>;
const riskValues = <?= json_encode($riskValues, $chartFlags) ?>;

const decisionLabels = <?= json_encode($decisionLabels, $chartFlags) ?>;
const decisionValues = <?= json_encode($decisionValues, $chartFlags) ?>;

if (typeof Chart !== 'undefined') {

    new Chart(document.getElementById('volumeChart'), {
        type: 'line',
        data: {
            labels: trendLabels,
            datasets: [{
                label: 'Transactions',
                data: trendCounts,
                tension: 0.3,
                fill: false
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: { precision: 0 }
                }
            }
        }
    });

    new Chart(document.getElementById('valueChart'), {
        type: 'bar',
        data: {
            labels: trendLabels,
            datasets: [{
                label: 'Transaction Value (₹)',
                data: trendValues
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                y: { beginAtZero: true }
            }
        }
    });

    new Chart(document.getElementById('riskChart'), {
        type: 'doughnut',
        data: {
            labels: riskLabels,
            datasets: [{
                data: riskValues
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false
        }
    });

    new Chart(document.getElementById('decisionChart'), {
        type: 'bar',
        data: {
            labels: decisionLabels,
            datasets: [{
                label: 'Risk Assessments',
                data: decisionValues
            }]
        },
        options: {
            indexAxis: 'y',
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: { beginAtZero: true }
            }
        }
    });
}
</script>

</body>
</html>
