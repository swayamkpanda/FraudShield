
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

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

function h($value): string {
    return htmlspecialchars((string) $value, ENT_QUOTES, 'UTF-8');
}

function redirectCards(): void {
    header('Location: cards.php');
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        if (!hash_equals(
            $_SESSION['csrf_token'],
            $_POST['csrf_token'] ?? ''
        )) {
            throw new RuntimeException('Invalid security token.');
        }

        $cardId = filter_input(INPUT_POST, 'card_id', FILTER_VALIDATE_INT);
        $action = $_POST['action'] ?? '';
        $reason = trim($_POST['reason'] ?? '');

        if (!$cardId || !in_array($action, ['block', 'unblock'], true)) {
            throw new RuntimeException('Invalid card action.');
        }

        if (strlen($reason) < 5 || strlen($reason) > 500) {
            throw new RuntimeException('Reason must be between 5 and 500 characters.');
        }

        $pdo->beginTransaction();

        $stmt = $pdo->prepare("
            SELECT id, card_last_four, status
            FROM cards
            WHERE id = ?
            FOR UPDATE
        ");
        $stmt->execute([$cardId]);
        $card = $stmt->fetch();

        if (!$card) {
            throw new RuntimeException('Card not found.');
        }

        $oldStatus = $card['status'];

        if ($action === 'block' && $oldStatus !== 'active') {
            throw new RuntimeException('Only active cards can be blocked.');
        }

        if ($action === 'unblock' && $oldStatus !== 'blocked') {
            throw new RuntimeException('Only blocked cards can be unblocked.');
        }

        $newStatus = $action === 'block' ? 'blocked' : 'active';

        $update = $pdo->prepare("
            UPDATE cards SET status = ? WHERE id = ?
        ");
        $update->execute([$newStatus, $cardId]);

        $audit = $pdo->prepare("
            INSERT INTO audit_logs (
                user_id,
                action,
                entity_type,
                entity_id,
                ip_address,
                details
            ) VALUES (?, ?, 'card', ?, ?, ?)
        ");

        $audit->execute([
            $adminId,
            $action === 'block' ? 'card_blocked' : 'card_unblocked',
            $cardId,
            $_SERVER['REMOTE_ADDR'] ?? null,
            json_encode([
                'card_last_four' => $card['card_last_four'],
                'old_status' => $oldStatus,
                'new_status' => $newStatus,
                'reason' => $reason
            ])
        ]);

        $pdo->commit();

        $_SESSION['card_message'] = 'Card status updated successfully.';
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }

        $_SESSION['card_error'] = $e instanceof RuntimeException
            ? $e->getMessage()
            : 'Unable to update card. Please try again.';

        error_log('Card management error: ' . $e->getMessage());
    }

    redirectCards();
}

$message = $_SESSION['card_message'] ?? '';
$error = $_SESSION['card_error'] ?? '';
unset($_SESSION['card_message'], $_SESSION['card_error']);

$search = trim($_GET['search'] ?? '');
$status = $_GET['status'] ?? '';

$allowedStatuses = ['active', 'blocked', 'expired'];

$sql = "
    SELECT
        c.id,
        c.card_last_four,
        c.card_type,
        c.expiry_month,
        c.expiry_year,
        c.status,
        c.created_at,
        a.account_number,
        u.full_name,
        u.email
    FROM cards c
    INNER JOIN accounts a ON a.id = c.account_id
    INNER JOIN customers cu ON cu.id = a.customer_id
    INNER JOIN users u ON u.id = cu.user_id
    WHERE u.role = 'customer'
";

$params = [];

if ($search !== '') {
    $sql .= "
        AND (
            u.full_name LIKE ?
            OR u.email LIKE ?
            OR a.account_number LIKE ?
            OR c.card_last_four LIKE ?
        )
    ";

    $term = "%{$search}%";
    array_push($params, $term, $term, $term, $term);
}

if (in_array($status, $allowedStatuses, true)) {
    $sql .= " AND c.status = ?";
    $params[] = $status;
}

$sql .= " ORDER BY c.created_at DESC";

$stmt = $pdo->prepare($sql);
$stmt->execute($params);
$cards = $stmt->fetchAll();

$stats = $pdo->query("
    SELECT
        COUNT(*) AS total,
        SUM(status = 'active') AS active,
        SUM(status = 'blocked') AS blocked,
        SUM(status = 'expired') AS expired
    FROM cards
")->fetch();

?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Card Management | FraudShield</title>
    <link rel="stylesheet" href="../assets/css/admin.css">

    <style>
        .cards-page {
            padding: 30px;
            color: #e8edf7;
        }

        .cards-header {
            margin-bottom: 25px;
        }

        .cards-header h1 {
            margin-bottom: 8px;
        }

        .cards-stats {
            display: grid;
            grid-template-columns: repeat(4, minmax(140px, 1fr));
            gap: 15px;
            margin: 25px 0;
        }

        .cards-stat, .cards-panel {
            background: #151c2c;
            border: 1px solid #29344a;
            border-radius: 12px;
            padding: 20px;
        }

        .cards-stat p {
            color: #9aa8bd;
            margin: 0 0 10px;
        }

        .cards-stat h2 {
            margin: 0;
        }

        .cards-toolbar {
            display: flex;
            gap: 12px;
            flex-wrap: wrap;
            margin-bottom: 20px;
        }

        .cards-toolbar input,
        .cards-toolbar select,
        .card-action input {
            background: #0e1524;
            border: 1px solid #35415a;
            color: white;
            padding: 11px;
            border-radius: 7px;
        }

        .cards-toolbar input {
            flex: 1;
            min-width: 200px;
        }

        .cards-toolbar button,
        .card-action button {
            padding: 10px 15px;
            border: 0;
            border-radius: 7px;
            cursor: pointer;
            font-weight: 600;
        }

        .cards-toolbar button {
            background: #5268f5;
            color: white;
        }

        .cards-table-wrap {
            overflow-x: auto;
        }

        .cards-table {
            width: 100%;
            border-collapse: collapse;
            min-width: 900px;
        }

        .cards-table th,
        .cards-table td {
            padding: 14px 12px;
            border-bottom: 1px solid #29344a;
            text-align: left;
        }

        .cards-table th {
            color: #9aa8bd;
            font-size: 12px;
            text-transform: uppercase;
        }

        .card-status {
            display: inline-block;
            padding: 5px 10px;
            border-radius: 20px;
            font-size: 12px;
            background: #263449;
        }

        .status-active {
            color: #55d69e;
        }

        .status-blocked {
            color: #ff7777;
        }

        .status-expired {
            color: #f4c56a;
        }

        .card-action {
            display: flex;
            gap: 7px;
            min-width: 230px;
        }

        .card-action input {
            width: 145px;
        }

        .block-btn {
            background: #c94050;
            color: white;
        }

        .unblock-btn {
            background: #16865e;
            color: white;
        }

        .cards-message {
            padding: 12px;
            margin-bottom: 15px;
            border-radius: 7px;
            background: #173d31;
            color: #7ce0ae;
        }

        .cards-error {
            background: #48232b;
            color: #ffaaaa;
        }

        .cards-back {
            color: #aabaff;
            text-decoration: none;
        }

        @media(max-width: 750px) {
            .cards-page { padding: 15px; }
            .cards-stats { grid-template-columns: repeat(2, 1fr); }
        }
    </style>
</head>

<body>

<main class="cards-page">

    <div class="cards-header">
        <a class="cards-back" href="dashboard.php">← Back to Dashboard</a>
        <h1>Card Management</h1>
        <p>Monitor customer cards and manage card protection.</p>
    </div>

    <?php if ($message): ?>
        <div class="cards-message"><?= h($message) ?></div>
    <?php endif; ?>

    <?php if ($error): ?>
        <div class="cards-message cards-error"><?= h($error) ?></div>
    <?php endif; ?>

    <section class="cards-stats">
        <div class="cards-stat">
            <p>Total Cards</p>
            <h2><?= (int) $stats['total'] ?></h2>
        </div>

        <div class="cards-stat">
            <p>Active Cards</p>
            <h2><?= (int) $stats['active'] ?></h2>
        </div>

        <div class="cards-stat">
            <p>Blocked Cards</p>
            <h2><?= (int) $stats['blocked'] ?></h2>
        </div>

        <div class="cards-stat">
            <p>Expired Cards</p>
            <h2><?= (int) $stats['expired'] ?></h2>
        </div>
    </section>

    <section class="cards-panel">

        <form method="GET" class="cards-toolbar">
            <input
                type="text"
                name="search"
                placeholder="Search customer, email, account or last four digits"
                value="<?= h($search) ?>"
            >

            <select name="status">
                <option value="">All statuses</option>
                <?php foreach ($allowedStatuses as $option): ?>
                    <option value="<?= h($option) ?>"
                        <?= $status === $option ? 'selected' : '' ?>>
                        <?= ucfirst($option) ?>
                    </option>
                <?php endforeach; ?>
            </select>

            <button type="submit">Search</button>
        </form>

        <div class="cards-table-wrap">
            <table class="cards-table">
                <thead>
                    <tr>
                        <th>Card ID</th>
                        <th>Customer</th>
                        <th>Account</th>
                        <th>Card</th>
                        <th>Expiry</th>
                        <th>Status</th>
                        <th>Action</th>
                    </tr>
                </thead>

                <tbody>
                <?php if (!$cards): ?>
                    <tr>
                        <td colspan="7">No cards found.</td>
                    </tr>
                <?php endif; ?>

                <?php foreach ($cards as $card): ?>
                    <tr>
                        <td>#<?= (int) $card['id'] ?></td>

                        <td>
                            <strong><?= h($card['full_name']) ?></strong><br>
                            <small><?= h($card['email']) ?></small>
                        </td>

                        <td><?= h($card['account_number']) ?></td>

                        <td>
                            <?= ucfirst(h($card['card_type'])) ?>
                            •••• <?= h($card['card_last_four']) ?>
                        </td>

                        <td>
                            <?= sprintf(
                                '%02d/%04d',
                                $card['expiry_month'],
                                $card['expiry_year']
                            ) ?>
                        </td>

                        <td>
                            <span class="card-status status-<?= h($card['status']) ?>">
                                <?= ucfirst(h($card['status'])) ?>
                            </span>
                        </td>

                        <td>
                            <?php if (in_array($card['status'], ['active', 'blocked'], true)): ?>
                                <form method="POST" class="card-action"
                                    onsubmit="return confirm('Confirm this card status change?');">

                                    <input type="hidden" name="csrf_token"
                                        value="<?= h($_SESSION['csrf_token']) ?>">

                                    <input type="hidden" name="card_id"
                                        value="<?= (int) $card['id'] ?>">

                                    <input type="text" name="reason"
                                        placeholder="Reason (required)"
                                        minlength="5" maxlength="500" required>

                                    <?php if ($card['status'] === 'active'): ?>
                                        <button class="block-btn" name="action"
                                            value="block">Block</button>
                                    <?php else: ?>
                                        <button class="unblock-btn" name="action"
                                            value="unblock">Unblock</button>
                                    <?php endif; ?>
                                </form>
                            <?php else: ?>
                                <span>Action unavailable</span>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>

    </section>

</main>

</body>
</html>
