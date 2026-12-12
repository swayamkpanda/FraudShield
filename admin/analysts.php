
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
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}

function redirectAnalysts(): void {
    header('Location: analysts.php');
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

        $action = $_POST['action'] ?? '';

        if ($action === 'create') {
            $name = trim($_POST['full_name'] ?? '');
            $email = strtolower(trim($_POST['email'] ?? ''));
            $phone = trim($_POST['phone'] ?? '');
            $password = $_POST['password'] ?? '';

            if ($name === '' || strlen($name) > 120) {
                throw new RuntimeException('Enter a valid analyst name.');
            }

            if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 150) {
                throw new RuntimeException('Enter a valid email address.');
            }

            if ($phone !== '' && strlen($phone) > 20) {
                throw new RuntimeException('Phone number is too long.');
            }

            if (strlen($password) < 10 || strlen($password) > 72) {
                throw new RuntimeException('Password must be 10–72 characters.');
            }

            $check = $pdo->prepare("SELECT id FROM users WHERE email = ?");
            $check->execute([$email]);

            if ($check->fetch()) {
                throw new RuntimeException('This email is already registered.');
            }

            $pdo->beginTransaction();

            $insert = $pdo->prepare("
                INSERT INTO users (
                    full_name,
                    email,
                    phone,
                    password_hash,
                    role,
                    status
                ) VALUES (?, ?, ?, ?, 'analyst', 'active')
            ");

            $insert->execute([
                $name,
                $email,
                $phone !== '' ? $phone : null,
                password_hash($password, PASSWORD_DEFAULT)
            ]);

            $analystId = (int)$pdo->lastInsertId();

            $audit = $pdo->prepare("
                INSERT INTO audit_logs (
                    user_id,
                    action,
                    entity_type,
                    entity_id,
                    ip_address,
                    details
                ) VALUES (?, 'analyst_created', 'user', ?, ?, ?)
            ");

            $audit->execute([
                $adminId,
                $analystId,
                $_SERVER['REMOTE_ADDR'] ?? null,
                json_encode([
                    'name' => $name,
                    'email' => $email,
                    'role' => 'analyst'
                ])
            ]);

            $pdo->commit();

            $_SESSION['analyst_message'] = 'Analyst account created successfully.';
            redirectAnalysts();
        }

        if ($action === 'toggle_status') {
            $analystId = filter_input(
                INPUT_POST,
                'analyst_id',
                FILTER_VALIDATE_INT
            );

            $newStatus = $_POST['new_status'] ?? '';
            $reason = trim($_POST['reason'] ?? '');

            if (!$analystId || !in_array($newStatus, ['active', 'inactive'], true)) {
                throw new RuntimeException('Invalid analyst status action.');
            }

            if (strlen($reason) < 5 || strlen($reason) > 500) {
                throw new RuntimeException('Reason must be between 5 and 500 characters.');
            }

            if ($analystId === $adminId) {
                throw new RuntimeException('You cannot change your own admin account here.');
            }

            $pdo->beginTransaction();

            $stmt = $pdo->prepare("
                SELECT id, full_name, email, status
                FROM users
                WHERE id = ? AND role = 'analyst'
                FOR UPDATE
            ");
            $stmt->execute([$analystId]);
            $analyst = $stmt->fetch();

            if (!$analyst) {
                throw new RuntimeException('Analyst not found.');
            }

            if (!in_array($analyst['status'], ['active', 'inactive'], true)) {
                throw new RuntimeException('Locked accounts cannot be changed through this action.');
            }

            if ($analyst['status'] === $newStatus) {
                throw new RuntimeException('Analyst already has this status.');
            }

            $update = $pdo->prepare("
                UPDATE users SET status = ? WHERE id = ? AND role = 'analyst'
            ");
            $update->execute([$newStatus, $analystId]);

            $audit = $pdo->prepare("
                INSERT INTO audit_logs (
                    user_id,
                    action,
                    entity_type,
                    entity_id,
                    ip_address,
                    details
                ) VALUES (?, ?, 'user', ?, ?, ?)
            ");

            $audit->execute([
                $adminId,
                $newStatus === 'active'
                    ? 'analyst_activated'
                    : 'analyst_deactivated',
                $analystId,
                $_SERVER['REMOTE_ADDR'] ?? null,
                json_encode([
                    'name' => $analyst['full_name'],
                    'email' => $analyst['email'],
                    'old_status' => $analyst['status'],
                    'new_status' => $newStatus,
                    'reason' => $reason
                ])
            ]);

            $pdo->commit();

            $_SESSION['analyst_message'] = 'Analyst status updated successfully.';
            redirectAnalysts();
        }

        throw new RuntimeException('Invalid action.');

    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }

        $_SESSION['analyst_error'] = $e instanceof RuntimeException
            ? $e->getMessage()
            : 'Something went wrong. Please try again.';

        error_log('Analyst management error: ' . $e->getMessage());
        redirectAnalysts();
    }
}

$message = $_SESSION['analyst_message'] ?? '';
$error = $_SESSION['analyst_error'] ?? '';

unset($_SESSION['analyst_message'], $_SESSION['analyst_error']);

$search = trim($_GET['search'] ?? '');
$status = $_GET['status'] ?? '';

$allowedStatuses = ['active', 'inactive', 'locked'];

$sql = "
    SELECT id, full_name, email, phone, status, last_login_at, created_at
    FROM users
    WHERE role = 'analyst'
";

$params = [];

if ($search !== '') {
    $sql .= " AND (full_name LIKE ? OR email LIKE ? OR phone LIKE ?)";
    $term = "%{$search}%";
    array_push($params, $term, $term, $term);
}

if (in_array($status, $allowedStatuses, true)) {
    $sql .= " AND status = ?";
    $params[] = $status;
}

$sql .= " ORDER BY created_at DESC";

$stmt = $pdo->prepare($sql);
$stmt->execute($params);
$analysts = $stmt->fetchAll();

$stats = $pdo->query("
    SELECT
        COUNT(*) AS total,
        SUM(status = 'active') AS active,
        SUM(status = 'inactive') AS inactive,
        SUM(status = 'locked') AS locked
    FROM users
    WHERE role = 'analyst'
")->fetch();

?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Analyst Management | FraudShield</title>
    <link rel="stylesheet" href="../assets/css/admin.css">

    <style>
        .analyst-page {
            padding: 30px;
            color: #e8edf7;
        }

        .analyst-header { margin-bottom: 25px; }

        .analyst-back {
            color: #aabaff;
            text-decoration: none;
        }

        .analyst-stats {
            display: grid;
            grid-template-columns: repeat(4, minmax(130px, 1fr));
            gap: 15px;
            margin: 25px 0;
        }

        .analyst-stat, .analyst-panel {
            background: #151c2c;
            border: 1px solid #29344a;
            border-radius: 12px;
            padding: 20px;
        }

        .analyst-stat p {
            color: #9aa8bd;
            margin: 0 0 10px;
        }

        .analyst-stat h2 { margin: 0; }

        .analyst-panel { margin-bottom: 22px; }

        .analyst-panel h2 { margin-top: 0; }

        .analyst-form-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 14px;
        }

        .analyst-form-grid input,
        .analyst-toolbar input,
        .analyst-toolbar select,
        .analyst-action input {
            width: 100%;
            box-sizing: border-box;
            background: #0e1524;
            border: 1px solid #35415a;
            color: white;
            padding: 11px;
            border-radius: 7px;
        }

        .analyst-form-grid label {
            display: block;
            color: #aab5c9;
            font-size: 13px;
            margin-bottom: 7px;
        }

        .analyst-form-grid button,
        .analyst-toolbar button,
        .analyst-action button {
            padding: 11px 15px;
            border: 0;
            border-radius: 7px;
            cursor: pointer;
            font-weight: 600;
        }

        .create-btn, .analyst-toolbar button {
            background: #5268f5;
            color: white;
        }

        .analyst-toolbar {
            display: flex;
            gap: 12px;
            flex-wrap: wrap;
            margin-bottom: 20px;
        }

        .analyst-toolbar input { flex: 1; min-width: 200px; }
        .analyst-toolbar select { width: auto; }

        .analyst-table-wrap { overflow-x: auto; }

        .analyst-table {
            width: 100%;
            min-width: 850px;
            border-collapse: collapse;
        }

        .analyst-table th, .analyst-table td {
            padding: 14px 12px;
            border-bottom: 1px solid #29344a;
            text-align: left;
        }

        .analyst-table th {
            color: #9aa8bd;
            font-size: 12px;
            text-transform: uppercase;
        }

        .analyst-status {
            display: inline-block;
            padding: 5px 10px;
            border-radius: 20px;
            background: #263449;
            font-size: 12px;
        }

        .status-active { color: #55d69e; }
        .status-inactive { color: #f4c56a; }
        .status-locked { color: #ff7777; }

        .analyst-action {
            display: flex;
            gap: 7px;
            min-width: 240px;
        }

        .analyst-action input { min-width: 120px; }

        .activate-btn { background: #16865e; color: white; }
        .deactivate-btn { background: #c94050; color: white; }

        .analyst-message {
            padding: 12px;
            margin-bottom: 15px;
            border-radius: 7px;
            background: #173d31;
            color: #7ce0ae;
        }

        .analyst-error {
            background: #48232b;
            color: #ffaaaa;
        }

        .analyst-help {
            color: #9aa8bd;
            font-size: 13px;
        }

        @media(max-width: 750px) {
            .analyst-page { padding: 15px; }
            .analyst-stats { grid-template-columns: repeat(2, 1fr); }
            .analyst-form-grid { grid-template-columns: 1fr; }
        }
    </style>
</head>

<body>
<main class="analyst-page">

    <div class="analyst-header">
        <a class="analyst-back" href="dashboard.php">← Back to Dashboard</a>
        <h1>Analyst Management</h1>
        <p>Manage fraud investigation team accounts and access.</p>
    </div>

    <?php if ($message): ?>
        <div class="analyst-message"><?= h($message) ?></div>
    <?php endif; ?>

    <?php if ($error): ?>
        <div class="analyst-message analyst-error"><?= h($error) ?></div>
    <?php endif; ?>

    <section class="analyst-stats">
        <div class="analyst-stat">
            <p>Total Analysts</p>
            <h2><?= (int)$stats['total'] ?></h2>
        </div>
        <div class="analyst-stat">
            <p>Active</p>
            <h2><?= (int)$stats['active'] ?></h2>
        </div>
        <div class="analyst-stat">
            <p>Inactive</p>
            <h2><?= (int)$stats['inactive'] ?></h2>
        </div>
        <div class="analyst-stat">
            <p>Locked</p>
            <h2><?= (int)$stats['locked'] ?></h2>
        </div>
    </section>

    <section class="analyst-panel">
        <h2>Create Analyst Account</h2>
        <p class="analyst-help">
            New analysts receive active portal access. Share their login credentials securely.
        </p>

        <form method="POST">
            <input type="hidden" name="csrf_token"
                value="<?= h($_SESSION['csrf_token']) ?>">
            <input type="hidden" name="action" value="create">

            <div class="analyst-form-grid">
                <div>
                    <label>Full Name</label>
                    <input type="text" name="full_name" maxlength="120" required>
                </div>

                <div>
                    <label>Email Address</label>
                    <input type="email" name="email" maxlength="150" required>
                </div>

                <div>
                    <label>Phone Number (Optional)</label>
                    <input type="text" name="phone" maxlength="20">
                </div>

                <div>
                    <label>Temporary Password</label>
                    <input type="password" name="password"
                        minlength="10" maxlength="72" required>
                </div>

                <div>
                    <button class="create-btn" type="submit">
                        Create Analyst
                    </button>
                </div>
            </div>
        </form>
    </section>

    <section class="analyst-panel">
        <h2>All Analysts</h2>

        <form method="GET" class="analyst-toolbar">
            <input type="text" name="search"
                placeholder="Search name, email or phone"
                value="<?= h($search) ?>">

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

        <div class="analyst-table-wrap">
            <table class="analyst-table">
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>Analyst</th>
                        <th>Phone</th>
                        <th>Status</th>
                        <th>Last Login</th>
                        <th>Created</th>
                        <th>Access Control</th>
                    </tr>
                </thead>

                <tbody>
                <?php if (!$analysts): ?>
                    <tr><td colspan="7">No analysts found.</td></tr>
                <?php endif; ?>

                <?php foreach ($analysts as $analyst): ?>
                    <tr>
                        <td>#<?= (int)$analyst['id'] ?></td>

                        <td>
                            <strong><?= h($analyst['full_name']) ?></strong><br>
                            <small><?= h($analyst['email']) ?></small>
                        </td>

                        <td><?= h($analyst['phone'] ?: '—') ?></td>

                        <td>
                            <span class="analyst-status status-<?= h($analyst['status']) ?>">
                                <?= ucfirst(h($analyst['status'])) ?>
                            </span>
                        </td>

                        <td>
                            <?= h($analyst['last_login_at'] ?: 'Never') ?>
                        </td>

                        <td><?= h($analyst['created_at']) ?></td>

                        <td>
                            <?php if (in_array($analyst['status'], ['active', 'inactive'], true)): ?>
                                <form method="POST" class="analyst-action"
                                    onsubmit="return confirm('Confirm analyst access change?');">

                                    <input type="hidden" name="csrf_token"
                                        value="<?= h($_SESSION['csrf_token']) ?>">

                                    <input type="hidden" name="action"
                                        value="toggle_status">

                                    <input type="hidden" name="analyst_id"
                                        value="<?= (int)$analyst['id'] ?>">

                                    <input type="hidden" name="new_status"
                                        value="<?= $analyst['status'] === 'active' ? 'inactive' : 'active' ?>">

                                    <input type="text" name="reason"
                                        placeholder="Reason (required)"
                                        minlength="5" maxlength="500" required>

                                    <?php if ($analyst['status'] === 'active'): ?>
                                        <button class="deactivate-btn" type="submit">
                                            Deactivate
                                        </button>
                                    <?php else: ?>
                                        <button class="activate-btn" type="submit">
                                            Activate
                                        </button>
                                    <?php endif; ?>
                                </form>
                            <?php else: ?>
                                <span>Locked — action unavailable</span>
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
