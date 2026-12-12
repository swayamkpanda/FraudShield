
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
$stmt = $pdo->prepare("
    SELECT id, full_name
    FROM users
    WHERE id = ? AND role = 'admin' AND status = 'active'
");
$stmt->execute([$_SESSION['user_id']]);
$admin = $stmt->fetch();

if (!$admin) {
    session_destroy();
    header('Location: login.php');
    exit;
}

// CSRF token
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

function e($value): string {
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}

// Update alert status
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = $_POST['csrf_token'] ?? '';
    $alertId = filter_input(INPUT_POST, 'alert_id', FILTER_VALIDATE_INT);
    $newStatus = $_POST['status'] ?? '';

    $allowedStatuses = [
        'open',
        'investigating',
        'resolved',
        'dismissed'
    ];

    if (
        !hash_equals($_SESSION['csrf_token'], $token) ||
        !$alertId ||
        !in_array($newStatus, $allowedStatuses, true)
    ) {
        $_SESSION['alert_flash'] = 'Invalid request.';
        header('Location: fraud-alerts.php');
        exit;
    }

    try {
        $pdo->beginTransaction();

        $stmt = $pdo->prepare("
            SELECT id, status
            FROM fraud_alerts
            WHERE id = ?
            FOR UPDATE
        ");
        $stmt->execute([$alertId]);
        $alert = $stmt->fetch();

        if (!$alert) {
            throw new RuntimeException('Alert not found.');
        }

        $oldStatus = $alert['status'];

        if ($oldStatus !== $newStatus) {
            $stmt = $pdo->prepare("
                UPDATE fraud_alerts
                SET status = ?
                WHERE id = ?
            ");
            $stmt->execute([$newStatus, $alertId]);

            $details = json_encode([
                'old_status' => $oldStatus,
                'new_status' => $newStatus
            ]);

            $stmt = $pdo->prepare("
                INSERT INTO audit_logs
                (user_id, action, entity_type, entity_id, ip_address, details)
                VALUES (?, ?, 'fraud_alert', ?, ?, ?)
            ");

            $stmt->execute([
                $admin['id'],
                'fraud_alert_status_updated',
                $alertId,
                $_SERVER['REMOTE_ADDR'] ?? null,
                $details
            ]);
        }

        $pdo->commit();

        $_SESSION['alert_flash'] = 'Alert status updated successfully.';

    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }

        error_log('Fraud alert update error: ' . $e->getMessage());
        $_SESSION['alert_flash'] = 'Unable to update alert status.';
    }

    header('Location: fraud-alerts.php');
    exit;
}

// Filters
$statusFilter = $_GET['status'] ?? '';
$severityFilter = $_GET['severity'] ?? '';

$validStatuses = ['open', 'investigating', 'resolved', 'dismissed'];
$validSeverities = ['low', 'medium', 'high', 'critical'];

$sql = "
    SELECT
        fa.id,
        fa.transaction_id,
        fa.severity,
        fa.status,
        fa.alert_message,
        fa.created_at,
        t.transaction_reference,
        t.amount,
        t.currency,
        t.source,
        t.description,
        t.status AS transaction_status,
        ra.risk_score,
        ra.decision,
        u.full_name AS customer_name,
        u.email AS customer_email
    FROM fraud_alerts fa
    INNER JOIN transactions t ON t.id = fa.transaction_id
    INNER JOIN risk_assessments ra ON ra.id = fa.risk_assessment_id
    INNER JOIN accounts a ON a.id = t.sender_account_id
    INNER JOIN customers c ON c.id = a.customer_id
    INNER JOIN users u ON u.id = c.user_id
    WHERE 1 = 1
";

$params = [];

if (in_array($statusFilter, $validStatuses, true)) {
    $sql .= " AND fa.status = ?";
    $params[] = $statusFilter;
}

if (in_array($severityFilter, $validSeverities, true)) {
    $sql .= " AND fa.severity = ?";
    $params[] = $severityFilter;
}

$sql .= " ORDER BY fa.created_at DESC";

$stmt = $pdo->prepare($sql);
$stmt->execute($params);
$alerts = $stmt->fetchAll();

// Summary counts
$summary = $pdo->query("
    SELECT
        COUNT(*) AS total,
        SUM(status = 'open') AS open_count,
        SUM(status = 'investigating') AS investigating_count,
        SUM(severity = 'critical' AND status != 'dismissed') AS critical_count
    FROM fraud_alerts
")->fetch();

$flash = $_SESSION['alert_flash'] ?? '';
unset($_SESSION['alert_flash']);
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Fraud Alerts | FraudShield Admin</title>
    <link rel="stylesheet" href="../assets/css/admin.css">

    <style>
        .alert-page {
            padding: 28px;
            color: #e5e7eb;
        }

        .alert-heading {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 15px;
            flex-wrap: wrap;
            margin-bottom: 25px;
        }

        .alert-heading h1 {
            margin: 0 0 7px;
            font-size: 27px;
        }

        .alert-heading p {
            color: #94a3b8;
            margin: 0;
        }

        .alert-stats {
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 16px;
            margin-bottom: 25px;
        }

        .alert-stat, .alert-table-card {
            background: #111827;
            border: 1px solid #263449;
            border-radius: 12px;
            padding: 19px;
        }

        .alert-stat span {
            display: block;
            color: #94a3b8;
            font-size: 13px;
            margin-bottom: 10px;
        }

        .alert-stat strong {
            font-size: 27px;
        }

        .alert-filters {
            display: flex;
            gap: 12px;
            flex-wrap: wrap;
            margin-bottom: 20px;
        }

        .alert-filters select,
        .alert-filters button {
            background: #0b1220;
            border: 1px solid #334155;
            border-radius: 7px;
            padding: 10px 13px;
            color: #e5e7eb;
        }

        .alert-filters button {
            background: #0891b2;
            border: 0;
            cursor: pointer;
        }

        .alert-table-card {
            overflow-x: auto;
        }

        .alert-table {
            width: 100%;
            border-collapse: collapse;
            min-width: 1000px;
        }

        .alert-table th {
            color: #94a3b8;
            text-align: left;
            font-size: 12px;
            text-transform: uppercase;
            padding: 14px 12px;
            border-bottom: 1px solid #334155;
        }

        .alert-table td {
            padding: 16px 12px;
            border-bottom: 1px solid #253247;
            font-size: 13px;
            vertical-align: middle;
        }

        .alert-table tr:last-child td {
            border-bottom: 0;
        }

        .severity, .status-badge {
            display: inline-block;
            padding: 5px 9px;
            border-radius: 20px;
            font-size: 11px;
            font-weight: 700;
            text-transform: uppercase;
        }

        .critical { background: #7f1d1d; color: #fecaca; }
        .high { background: #7c2d12; color: #fed7aa; }
        .medium { background: #713f12; color: #fde68a; }
        .low { background: #164e63; color: #a5f3fc; }

        .open { background: #7f1d1d; color: #fecaca; }
        .investigating { background: #713f12; color: #fde68a; }
        .resolved { background: #14532d; color: #bbf7d0; }
        .dismissed { background: #334155; color: #cbd5e1; }

        .alert-message {
            max-width: 240px;
            color: #cbd5e1;
        }

        .alert-action-form {
            display: flex;
            gap: 6px;
            align-items: center;
        }

        .alert-action-form select {
            background: #0b1220;
            color: #e5e7eb;
            border: 1px solid #334155;
            border-radius: 6px;
            padding: 7px;
        }

        .alert-action-form button {
            background: #0891b2;
            color: white;
            border: 0;
            border-radius: 6px;
            padding: 8px 10px;
            cursor: pointer;
        }

        .alert-flash {
            padding: 12px 15px;
            background: #164e63;
            color: #cffafe;
            border-radius: 8px;
            margin-bottom: 20px;
        }

        .empty-alerts {
            text-align: center;
            padding: 40px !important;
            color: #94a3b8;
        }

        @media(max-width: 900px) {
            .alert-stats {
                grid-template-columns: repeat(2, 1fr);
            }

            .alert-page {
                padding: 16px;
            }
        }

        @media(max-width: 480px) {
            .alert-stats {
                grid-template-columns: 1fr 1fr;
            }
        }
    </style>
</head>

<body>

<?php
// Reuse the existing admin sidebar if your dashboard uses a shared include.
?>

<div class="alert-page">

    <div class="alert-heading">
        <div>
            <h1>Fraud Alerts</h1>
            <p>Monitor, review and manage suspicious banking transactions.</p>
        </div>
    </div>

    <?php if ($flash): ?>
        <div class="alert-flash"><?= e($flash) ?></div>
    <?php endif; ?>

    <div class="alert-stats">
        <div class="alert-stat">
            <span>Total Alerts</span>
            <strong><?= (int)($summary['total'] ?? 0) ?></strong>
        </div>

        <div class="alert-stat">
            <span>Open Alerts</span>
            <strong><?= (int)($summary['open_count'] ?? 0) ?></strong>
        </div>

        <div class="alert-stat">
            <span>Investigating</span>
            <strong><?= (int)($summary['investigating_count'] ?? 0) ?></strong>
        </div>

        <div class="alert-stat">
            <span>Critical Alerts</span>
            <strong><?= (int)($summary['critical_count'] ?? 0) ?></strong>
        </div>
    </div>

    <form method="GET" class="alert-filters">

        <select name="status">
            <option value="">All Statuses</option>
            <?php foreach ($validStatuses as $status): ?>
                <option value="<?= e($status) ?>"
                    <?= $statusFilter === $status ? 'selected' : '' ?>>
                    <?= ucfirst($status) ?>
                </option>
            <?php endforeach; ?>
        </select>

        <select name="severity">
            <option value="">All Severities</option>
            <?php foreach ($validSeverities as $severity): ?>
                <option value="<?= e($severity) ?>"
                    <?= $severityFilter === $severity ? 'selected' : '' ?>>
                    <?= ucfirst($severity) ?>
                </option>
            <?php endforeach; ?>
        </select>

        <button type="submit">Apply Filters</button>
    </form>

    <div class="alert-table-card">

        <table class="alert-table">
            <thead>
                <tr>
                    <th>Alert</th>
                    <th>Customer</th>
                    <th>Transaction</th>
                    <th>Amount</th>
                    <th>Risk Score</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>Created</th>
                    <th>Action</th>
                </tr>
            </thead>

            <tbody>
            <?php if (!$alerts): ?>
                <tr>
                    <td colspan="9" class="empty-alerts">
                        No fraud alerts found. Alerts will appear here when the fraud engine generates them.
                    </td>
                </tr>
            <?php else: ?>

                <?php foreach ($alerts as $alert): ?>
                    <tr>
                        <td>
                            <strong>#<?= (int)$alert['id'] ?></strong>
                            <div class="alert-message">
                                <?= e($alert['alert_message']) ?>
                            </div>
                        </td>

                        <td>
                            <?= e($alert['customer_name']) ?>
                            <br>
                            <small><?= e($alert['customer_email']) ?></small>
                        </td>

                        <td>
                            <?= e($alert['transaction_reference']) ?>
                            <br>
                            <small><?= e($alert['transaction_status']) ?></small>
                        </td>

                        <td>
                            <?= e($alert['currency']) ?>
                            <?= number_format((float)$alert['amount'], 2) ?>
                        </td>

                        <td>
                            <strong><?= (int)$alert['risk_score'] ?>/100</strong>
                        </td>

                        <td>
                            <span class="severity <?= e($alert['severity']) ?>">
                                <?= e($alert['severity']) ?>
                            </span>
                        </td>

                        <td>
                            <span class="status-badge <?= e($alert['status']) ?>">
                                <?= e($alert['status']) ?>
                            </span>
                        </td>

                        <td>
                            <?= e(date('d M Y', strtotime($alert['created_at']))) ?>
                            <br>
                            <small><?= e(date('h:i A', strtotime($alert['created_at']))) ?></small>
                        </td>

                        <td>
                            <form method="POST" class="alert-action-form">
                                <input type="hidden" name="csrf_token"
                                    value="<?= e($_SESSION['csrf_token']) ?>">

                                <input type="hidden" name="alert_id"
                                    value="<?= (int)$alert['id'] ?>">

                                <select name="status">
                                    <?php foreach ($validStatuses as $status): ?>
                                        <option value="<?= e($status) ?>"
                                            <?= $alert['status'] === $status ? 'selected' : '' ?>>
                                            <?= ucfirst($status) ?>
                                        </option>
                                    <?php endforeach; ?>
                                </select>

                                <button type="submit">Save</button>
                            </form>
                        </td>
                    </tr>
                <?php endforeach; ?>

            <?php endif; ?>
            </tbody>
        </table>

    </div>

</div>

</body>
</html>
