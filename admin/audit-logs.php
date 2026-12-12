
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

$adminId = (int) $_SESSION['user_id'];

$adminStmt = $pdo->prepare("
    SELECT id, full_name
    FROM users
    WHERE id = ? AND role = 'admin' AND status = 'active'
    LIMIT 1
");
$adminStmt->execute([$adminId]);
$admin = $adminStmt->fetch();

if (!$admin) {
    session_destroy();
    header('Location: login.php');
    exit;
}

function h($value): string {
    return htmlspecialchars((string)($value ?? ''), ENT_QUOTES, 'UTF-8');
}

$search = trim($_GET['search'] ?? '');
$actionFilter = trim($_GET['action'] ?? '');
$entityFilter = trim($_GET['entity'] ?? '');
$dateFrom = trim($_GET['from'] ?? '');
$dateTo = trim($_GET['to'] ?? '');

$where = [];
$params = [];

if ($search !== '') {
    $where[] = "(
        al.action LIKE ?
        OR al.entity_type LIKE ?
        OR al.entity_id LIKE ?
        OR al.ip_address LIKE ?
        OR al.details LIKE ?
        OR u.full_name LIKE ?
        OR u.email LIKE ?
    )";

    $term = "%{$search}%";
    array_push($params, $term, $term, $term, $term, $term, $term, $term);
}

if ($actionFilter !== '') {
    $where[] = "al.action = ?";
    $params[] = $actionFilter;
}

if ($entityFilter !== '') {
    $where[] = "al.entity_type = ?";
    $params[] = $entityFilter;
}

if ($dateFrom !== '') {
    $where[] = "al.created_at >= ?";
    $params[] = $dateFrom . ' 00:00:00';
}

if ($dateTo !== '') {
    $where[] = "al.created_at <= ?";
    $params[] = $dateTo . ' 23:59:59';
}

$sql = "
    SELECT
        al.id,
        al.user_id,
        al.action,
        al.entity_type,
        al.entity_id,
        al.ip_address,
        al.details,
        al.created_at,
        u.full_name,
        u.email,
        u.role
    FROM audit_logs al
    LEFT JOIN users u ON u.id = al.user_id
";

if ($where) {
    $sql .= " WHERE " . implode(" AND ", $where);
}

$sql .= " ORDER BY al.created_at DESC LIMIT 200";

$stmt = $pdo->prepare($sql);
$stmt->execute($params);
$logs = $stmt->fetchAll();

$actionOptions = $pdo->query("
    SELECT DISTINCT action
    FROM audit_logs
    WHERE action IS NOT NULL
    ORDER BY action
")->fetchAll(PDO::FETCH_COLUMN);

$entityOptions = $pdo->query("
    SELECT DISTINCT entity_type
    FROM audit_logs
    WHERE entity_type IS NOT NULL
    ORDER BY entity_type
")->fetchAll(PDO::FETCH_COLUMN);

$totalLogs = (int) $pdo->query("
    SELECT COUNT(*) FROM audit_logs
")->fetchColumn();

$todayLogs = (int) $pdo->query("
    SELECT COUNT(*)
    FROM audit_logs
    WHERE DATE(created_at) = CURDATE()
")->fetchColumn();
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Audit Logs | FraudShield Admin</title>
    <link rel="stylesheet" href="../assets/css/admin.css">

    <style>
        .audit-page { padding: 28px; }
        .audit-header { margin-bottom: 24px; }
        .audit-header h1 { margin-bottom: 7px; }
        .audit-stats {
            display: grid;
            grid-template-columns: repeat(2, minmax(180px, 1fr));
            gap: 16px;
            margin-bottom: 22px;
        }
        .audit-stat, .audit-panel {
            background: #151a27;
            border: 1px solid #293044;
            border-radius: 12px;
            padding: 20px;
        }
        .audit-stat span { color: #9ba6bd; font-size: 13px; }
        .audit-stat h2 { margin: 9px 0 0; font-size: 27px; }
        .audit-filters {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 12px;
            margin-bottom: 20px;
        }
        .audit-filters input, .audit-filters select {
            width: 100%;
            min-width: 0;
            padding: 11px;
            border-radius: 7px;
            border: 1px solid #343d52;
            background: #0e1320;
            color: #fff;
        }
        .audit-filters button, .audit-reset {
            padding: 11px 16px;
            border: 0;
            border-radius: 7px;
            cursor: pointer;
            text-decoration: none;
            text-align: center;
        }
        .audit-filters button {
            background: #6478ff;
            color: white;
        }
        .audit-reset {
            background: #293044;
            color: white;
        }
        .audit-table-wrap { overflow-x: auto; }
        .audit-table {
            width: 100%;
            border-collapse: collapse;
            min-width: 950px;
        }
        .audit-table th, .audit-table td {
            padding: 13px 12px;
            text-align: left;
            border-bottom: 1px solid #293044;
            font-size: 13px;
            vertical-align: top;
        }
        .audit-table th { color: #aab4ca; }
        .audit-table td { color: #e0e5f0; }
        .audit-muted { color: #9ba6bd; }
        .audit-details {
            max-width: 280px;
            white-space: pre-wrap;
            overflow-wrap: anywhere;
            color: #aebbd3;
            font-size: 12px;
        }
        .audit-count { color: #aab4ca; margin-bottom: 14px; }
        @media(max-width: 600px) {
            .audit-page { padding: 16px; }
            .audit-stats { grid-template-columns: 1fr; }
        }
    </style>
</head>

<body>
<main class="audit-page">

    <header class="audit-header">
        <h1>Audit Logs</h1>
        <p class="audit-muted">
            Monitor administrative actions and security-related activity.
        </p>
    </header>

    <section class="audit-stats">
        <div class="audit-stat">
            <span>Total Recorded Events</span>
            <h2><?= number_format($totalLogs) ?></h2>
        </div>

        <div class="audit-stat">
            <span>Events Today</span>
            <h2><?= number_format($todayLogs) ?></h2>
        </div>
    </section>

    <section class="audit-panel">

        <form method="GET" class="audit-filters">
            <input
                type="text"
                name="search"
                placeholder="Search user, action, IP..."
                value="<?= h($search) ?>"
            >

            <select name="action">
                <option value="">All Actions</option>
                <?php foreach ($actionOptions as $option): ?>
                    <option value="<?= h($option) ?>"
                        <?= $actionFilter === $option ? 'selected' : '' ?>>
                        <?= h($option) ?>
                    </option>
                <?php endforeach; ?>
            </select>

            <select name="entity">
                <option value="">All Entities</option>
                <?php foreach ($entityOptions as $option): ?>
                    <option value="<?= h($option) ?>"
                        <?= $entityFilter === $option ? 'selected' : '' ?>>
                        <?= h($option) ?>
                    </option>
                <?php endforeach; ?>
            </select>

            <input type="date" name="from" value="<?= h($dateFrom) ?>">
            <input type="date" name="to" value="<?= h($dateTo) ?>">

            <button type="submit">Apply Filters</button>
            <a class="audit-reset" href="audit-logs.php">Reset</a>
        </form>

        <p class="audit-count">
            Showing <?= count($logs) ?> records (maximum 200 per search).
        </p>

        <div class="audit-table-wrap">
            <table class="audit-table">
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>Actor</th>
                        <th>Action</th>
                        <th>Entity</th>
                        <th>IP Address</th>
                        <th>Details</th>
                        <th>Date & Time</th>
                    </tr>
                </thead>

                <tbody>
                <?php if (!$logs): ?>
                    <tr>
                        <td colspan="7" class="audit-muted">
                            No audit records found.
                        </td>
                    </tr>
                <?php else: ?>
                    <?php foreach ($logs as $log): ?>
                        <?php
                            $details = $log['details'] ?? '';
                            $decoded = json_decode($details, true);

                            if (json_last_error() === JSON_ERROR_NONE) {
                                $details = json_encode(
                                    $decoded,
                                    JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES
                                );
                            }
                        ?>
                        <tr>
                            <td>#<?= (int)$log['id'] ?></td>

                            <td>
                                <strong><?= h($log['full_name'] ?: 'System / Unknown') ?></strong>
                                <br>
                                <span class="audit-muted">
                                    <?= h($log['email'] ?? '—') ?>
                                </span>
                            </td>

                            <td><?= h($log['action']) ?></td>

                            <td>
                                <?= h($log['entity_type']) ?>
                                <br>
                                <span class="audit-muted">
                                    ID: <?= h($log['entity_id']) ?>
                                </span>
                            </td>

                            <td><?= h($log['ip_address'] ?: '—') ?></td>

                            <td>
                                <div class="audit-details"><?= h($details) ?></div>
                            </td>

                            <td><?= h($log['created_at']) ?></td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
                </tbody>
            </table>
        </div>

    </section>

</main>
</body>
</html>
