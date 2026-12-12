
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

if (!isset($_SESSION['fraud_rule_flash'])) {
    $_SESSION['fraud_rule_flash'] = null;
}

function h($value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}

function redirectRules(): never
{
    header('Location: fraud-rules.php');
    exit;
}

$error = null;

/*
 * Handle rule creation, editing and activation.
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

        $action = $_POST['action'] ?? '';

        $pdo->beginTransaction();

        if ($action === 'toggle') {
            $ruleId = filter_var(
                $_POST['rule_id'] ?? null,
                FILTER_VALIDATE_INT
            );

            if (!$ruleId) {
                throw new InvalidArgumentException('Invalid rule ID.');
            }

            $stmt = $pdo->prepare("
                SELECT id, rule_code, is_active
                FROM fraud_rules
                WHERE id = ?
                FOR UPDATE
            ");
            $stmt->execute([$ruleId]);
            $rule = $stmt->fetch();

            if (!$rule) {
                throw new RuntimeException('Fraud rule not found.');
            }

            $newStatus = (int)$rule['is_active'] === 1 ? 0 : 1;

            $update = $pdo->prepare("
                UPDATE fraud_rules
                SET is_active = ?
                WHERE id = ?
            ");
            $update->execute([$newStatus, $ruleId]);

            $audit = $pdo->prepare("
                INSERT INTO audit_logs (
                    user_id, action, entity_type, entity_id,
                    ip_address, details
                )
                VALUES (?, ?, 'fraud_rule', ?, ?, ?)
            ");

            $audit->execute([
                $adminId,
                $newStatus ? 'fraud_rule_activated' : 'fraud_rule_deactivated',
                $ruleId,
                $_SERVER['REMOTE_ADDR'] ?? null,
                json_encode([
                    'rule_code' => $rule['rule_code'],
                    'new_status' => $newStatus
                ])
            ]);

            $pdo->commit();

            $_SESSION['fraud_rule_flash'] = 'Fraud rule status updated.';
            redirectRules();
        }

        if ($action === 'save') {
            $ruleId = !empty($_POST['rule_id'])
                ? filter_var($_POST['rule_id'], FILTER_VALIDATE_INT)
                : null;

            $ruleCode = strtoupper(trim($_POST['rule_code'] ?? ''));
            $ruleName = trim($_POST['rule_name'] ?? '');
            $description = trim($_POST['description'] ?? '');
            $ruleType = $_POST['rule_type'] ?? '';
            $riskScore = filter_var(
                $_POST['risk_score'] ?? null,
                FILTER_VALIDATE_INT
            );

            if (
                !preg_match('/^[A-Z0-9_]{3,50}$/', $ruleCode) ||
                $ruleName === '' ||
                strlen($ruleName) > 150 ||
                strlen($description) > 1000
            ) {
                throw new InvalidArgumentException('Enter valid rule details.');
            }

            if ($riskScore === false || $riskScore < 1 || $riskScore > 100) {
                throw new InvalidArgumentException('Risk score must be between 1 and 100.');
            }

            $configuration = [];

            switch ($ruleType) {
                case 'amount_threshold':
                    $minimum = filter_var(
                        $_POST['min_amount'] ?? null,
                        FILTER_VALIDATE_FLOAT
                    );

                    if ($minimum === false || $minimum <= 0) {
                        throw new InvalidArgumentException('Enter a valid minimum amount.');
                    }

                    $configuration = [
                        'min_amount' => $minimum
                    ];
                    break;

                case 'transaction_velocity':
                    $maximum = filter_var(
                        $_POST['max_transactions'] ?? null,
                        FILTER_VALIDATE_INT
                    );
                    $window = filter_var(
                        $_POST['window_minutes'] ?? null,
                        FILTER_VALIDATE_INT
                    );

                    if (
                        $maximum === false || $maximum < 1 ||
                        $window === false || $window < 1 || $window > 10080
                    ) {
                        throw new InvalidArgumentException('Enter valid transaction velocity settings.');
                    }

                    $configuration = [
                        'max_transactions' => $maximum,
                        'window_minutes' => $window
                    ];
                    break;

                case 'round_amount':
                    $minimum = filter_var(
                        $_POST['min_amount'] ?? null,
                        FILTER_VALIDATE_FLOAT
                    );
                    $multiple = filter_var(
                        $_POST['multiple'] ?? null,
                        FILTER_VALIDATE_FLOAT
                    );

                    if (
                        $minimum === false || $minimum <= 0 ||
                        $multiple === false || $multiple <= 0
                    ) {
                        throw new InvalidArgumentException('Enter valid round amount settings.');
                    }

                    $configuration = [
                        'min_amount' => $minimum,
                        'multiple' => $multiple
                    ];
                    break;

                default:
                    throw new InvalidArgumentException('Unsupported fraud rule type.');
            }

            $configurationJson = json_encode($configuration);

            if ($configurationJson === false) {
                throw new RuntimeException('Unable to encode rule configuration.');
            }

            if ($ruleId) {
                $check = $pdo->prepare("
                    SELECT id, rule_code
                    FROM fraud_rules
                    WHERE id = ?
                    FOR UPDATE
                ");
                $check->execute([$ruleId]);
                $oldRule = $check->fetch();

                if (!$oldRule) {
                    throw new RuntimeException('Fraud rule not found.');
                }

                $duplicate = $pdo->prepare("
                    SELECT id
                    FROM fraud_rules
                    WHERE rule_code = ? AND id != ?
                    LIMIT 1
                ");
                $duplicate->execute([$ruleCode, $ruleId]);

                if ($duplicate->fetch()) {
                    throw new InvalidArgumentException('This rule code already exists.');
                }

                $stmt = $pdo->prepare("
                    UPDATE fraud_rules
                    SET rule_code = ?,
                        rule_name = ?,
                        description = ?,
                        rule_type = ?,
                        configuration = ?,
                        risk_score = ?
                    WHERE id = ?
                ");

                $stmt->execute([
                    $ruleCode,
                    $ruleName,
                    $description,
                    $ruleType,
                    $configurationJson,
                    $riskScore,
                    $ruleId
                ]);

                $auditAction = 'fraud_rule_updated';
                $entityId = $ruleId;
            } else {
                $duplicate = $pdo->prepare("
                    SELECT id
                    FROM fraud_rules
                    WHERE rule_code = ?
                    LIMIT 1
                ");
                $duplicate->execute([$ruleCode]);

                if ($duplicate->fetch()) {
                    throw new InvalidArgumentException('This rule code already exists.');
                }

                $stmt = $pdo->prepare("
                    INSERT INTO fraud_rules (
                        rule_code,
                        rule_name,
                        description,
                        rule_type,
                        configuration,
                        risk_score,
                        is_active
                    )
                    VALUES (?, ?, ?, ?, ?, ?, 1)
                ");

                $stmt->execute([
                    $ruleCode,
                    $ruleName,
                    $description,
                    $ruleType,
                    $configurationJson,
                    $riskScore
                ]);

                $entityId = (int)$pdo->lastInsertId();
                $auditAction = 'fraud_rule_created';
            }

            $audit = $pdo->prepare("
                INSERT INTO audit_logs (
                    user_id, action, entity_type, entity_id,
                    ip_address, details
                )
                VALUES (?, ?, 'fraud_rule', ?, ?, ?)
            ");

            $audit->execute([
                $adminId,
                $auditAction,
                $entityId,
                $_SERVER['REMOTE_ADDR'] ?? null,
                json_encode([
                    'rule_code' => $ruleCode,
                    'rule_type' => $ruleType,
                    'risk_score' => $riskScore,
                    'configuration' => $configuration
                ])
            ]);

            $pdo->commit();

            $_SESSION['fraud_rule_flash'] = $ruleId
                ? 'Fraud rule updated successfully.'
                : 'New fraud rule created successfully.';

            redirectRules();
        }

        throw new InvalidArgumentException('Invalid action.');

    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }

        $error = $e->getMessage();
    }
}

/*
 * Load rule for editing.
 */
$editRule = null;

if (isset($_GET['edit'])) {
    $editId = filter_var($_GET['edit'], FILTER_VALIDATE_INT);

    if ($editId) {
        $stmt = $pdo->prepare("
            SELECT *
            FROM fraud_rules
            WHERE id = ?
        ");
        $stmt->execute([$editId]);
        $editRule = $stmt->fetch();
    }
}

$editConfig = $editRule
    ? json_decode($editRule['configuration'], true) ?? []
    : [];

$rulesStmt = $pdo->query("
    SELECT *
    FROM fraud_rules
    ORDER BY id DESC
");
$rules = $rulesStmt->fetchAll();

$totalRules = count($rules);
$activeRules = count(array_filter(
    $rules,
    fn($rule) => (int)$rule['is_active'] === 1
));

$flash = $_SESSION['fraud_rule_flash'];
unset($_SESSION['fraud_rule_flash']);
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Fraud Rules | FraudShield Admin</title>

    <link rel="stylesheet" href="../assets/css/admin.css">

    <style>
        .rules-page { max-width: 1250px; margin: auto; }
        .rules-heading { margin-bottom: 25px; }
        .rules-heading h1 { margin-bottom: 7px; }
        .rules-stats {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 16px;
            margin-bottom: 25px;
        }
        .rule-stat, .rule-form, .rules-table-wrap {
            background: var(--card-bg, #151c2c);
            border: 1px solid var(--border-color, #273247);
            border-radius: 13px;
            padding: 20px;
        }
        .rule-stat span { color: #9ba9bd; font-size: 13px; }
        .rule-stat h2 { margin: 8px 0 0; font-size: 27px; }
        .rule-form { margin-bottom: 25px; }
        .rule-form h2, .rules-table-wrap h2 { margin-top: 0; }
        .rule-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 16px;
        }
        .rule-field { display: flex; flex-direction: column; gap: 7px; }
        .rule-field.full { grid-column: 1 / -1; }
        .rule-field label { color: #cbd5e1; font-size: 13px; }
        .rule-field input, .rule-field select, .rule-field textarea {
            width: 100%;
            padding: 11px 12px;
            border: 1px solid #344258;
            border-radius: 8px;
            background: #0d1422;
            color: #fff;
            font: inherit;
        }
        .rule-field textarea { min-height: 75px; resize: vertical; }
        .rule-actions { display: flex; gap: 10px; margin-top: 18px; flex-wrap: wrap; }
        .rule-btn {
            border: 0;
            border-radius: 8px;
            padding: 10px 16px;
            cursor: pointer;
            font-weight: 600;
            text-decoration: none;
            display: inline-block;
        }
        .rule-btn.primary { background: #2563eb; color: white; }
        .rule-btn.secondary { background: #334155; color: white; }
        .rule-btn.toggle { background: #26364c; color: #dbeafe; }
        .rule-alert {
            padding: 12px 15px;
            border-radius: 8px;
            margin-bottom: 18px;
            background: #173b2d;
            color: #a7f3d0;
        }
        .rule-alert.error { background: #481f29; color: #fecaca; }
        .rules-table-wrap { overflow-x: auto; }
        .rules-table { width: 100%; border-collapse: collapse; min-width: 850px; }
        .rules-table th, .rules-table td {
            padding: 13px 12px;
            text-align: left;
            border-bottom: 1px solid #293449;
            font-size: 13px;
        }
        .rules-table th { color: #9ba9bd; }
        .rule-status {
            display: inline-block;
            padding: 5px 9px;
            border-radius: 20px;
            font-size: 11px;
            font-weight: 700;
        }
        .rule-status.active { background: #123c2d; color: #86efac; }
        .rule-status.inactive { background: #3c2930; color: #fca5a5; }
        .rule-code { color: #93c5fd; font-family: monospace; }
        .rule-config { color: #aab8cb; max-width: 250px; overflow-wrap: anywhere; }
        @media(max-width: 650px) {
            .rule-grid, .rules-stats { grid-template-columns: 1fr; }
            .rule-field.full { grid-column: auto; }
        }
    </style>
</head>

<body>

<div class="main-content">
    <main class="rules-page">

        <div class="rules-heading">
            <h1>Fraud Rules Management</h1>
            <p>Configure and manage the rules used by the FraudShield detection engine.</p>
        </div>

        <?php if ($flash): ?>
            <div class="rule-alert"><?= h($flash) ?></div>
        <?php endif; ?>

        <?php if ($error): ?>
            <div class="rule-alert error"><?= h($error) ?></div>
        <?php endif; ?>

        <div class="rules-stats">
            <div class="rule-stat">
                <span>Total Fraud Rules</span>
                <h2><?= $totalRules ?></h2>
            </div>
            <div class="rule-stat">
                <span>Active Fraud Rules</span>
                <h2><?= $activeRules ?></h2>
            </div>
        </div>

        <section class="rule-form">
            <h2><?= $editRule ? 'Edit Fraud Rule' : 'Create New Fraud Rule' ?></h2>

            <form method="POST">
                <input type="hidden" name="csrf_token" value="<?= h($_SESSION['csrf_token']) ?>">
                <input type="hidden" name="action" value="save">

                <?php if ($editRule): ?>
                    <input type="hidden" name="rule_id" value="<?= (int)$editRule['id'] ?>">
                <?php endif; ?>

                <div class="rule-grid">

                    <div class="rule-field">
                        <label>Rule Code</label>
                        <input
                            type="text"
                            name="rule_code"
                            required
                            maxlength="50"
                            placeholder="HIGH_AMOUNT"
                            value="<?= h($editRule['rule_code'] ?? '') ?>"
                        >
                    </div>

                    <div class="rule-field">
                        <label>Rule Name</label>
                        <input
                            type="text"
                            name="rule_name"
                            required
                            maxlength="150"
                            placeholder="High Value Transaction"
                            value="<?= h($editRule['rule_name'] ?? '') ?>"
                        >
                    </div>

                    <div class="rule-field full">
                        <label>Description</label>
                        <textarea name="description" maxlength="1000"><?= h($editRule['description'] ?? '') ?></textarea>
                    </div>

                    <div class="rule-field">
                        <label>Rule Type</label>
                        <select name="rule_type" id="ruleType" required>
                            <option value="amount_threshold" <?= ($editRule['rule_type'] ?? '') === 'amount_threshold' ? 'selected' : '' ?>>
                                Amount Threshold
                            </option>
                            <option value="transaction_velocity" <?= ($editRule['rule_type'] ?? '') === 'transaction_velocity' ? 'selected' : '' ?>>
                                Transaction Velocity
                            </option>
                            <option value="round_amount" <?= ($editRule['rule_type'] ?? '') === 'round_amount' ? 'selected' : '' ?>>
                                Round Amount
                            </option>
                        </select>
                    </div>

                    <div class="rule-field">
                        <label>Risk Score (1–100)</label>
                        <input
                            type="number"
                            name="risk_score"
                            min="1"
                            max="100"
                            required
                            value="<?= h($editRule['risk_score'] ?? '30') ?>"
                        >
                    </div>

                    <div class="rule-field" id="minimumField">
                        <label>Minimum Amount (₹)</label>
                        <input
                            type="number"
                            name="min_amount"
                            min="0.01"
                            step="0.01"
                            value="<?= h($editConfig['min_amount'] ?? '25000') ?>"
                        >
                    </div>

                    <div class="rule-field" id="maximumField">
                        <label>Maximum Transactions</label>
                        <input
                            type="number"
                            name="max_transactions"
                            min="1"
                            value="<?= h($editConfig['max_transactions'] ?? '3') ?>"
                        >
                    </div>

                    <div class="rule-field" id="windowField">
                        <label>Time Window (Minutes)</label>
                        <input
                            type="number"
                            name="window_minutes"
                            min="1"
                            max="10080"
                            value="<?= h($editConfig['window_minutes'] ?? '2') ?>"
                        >
                    </div>

                    <div class="rule-field" id="multipleField">
                        <label>Round Amount Multiple (₹)</label>
                        <input
                            type="number"
                            name="multiple"
                            min="0.01"
                            step="0.01"
                            value="<?= h($editConfig['multiple'] ?? '10000') ?>"
                        >
                    </div>

                </div>

                <div class="rule-actions">
                    <button type="submit" class="rule-btn primary">
                        <?= $editRule ? 'Save Changes' : 'Create Rule' ?>
                    </button>

                    <?php if ($editRule): ?>
                        <a href="fraud-rules.php" class="rule-btn secondary">Cancel Edit</a>
                    <?php endif; ?>
                </div>
            </form>
        </section>

        <section class="rules-table-wrap">
            <h2>Existing Fraud Rules</h2>

            <table class="rules-table">
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>Rule</th>
                        <th>Type</th>
                        <th>Risk Score</th>
                        <th>Configuration</th>
                        <th>Status</th>
                        <th>Actions</th>
                    </tr>
                </thead>

                <tbody>
                    <?php if (!$rules): ?>
                        <tr>
                            <td colspan="7">No fraud rules found.</td>
                        </tr>
                    <?php endif; ?>

                    <?php foreach ($rules as $rule): ?>
                        <tr>
                            <td><?= (int)$rule['id'] ?></td>

                            <td>
                                <strong><?= h($rule['rule_name']) ?></strong><br>
                                <span class="rule-code"><?= h($rule['rule_code']) ?></span>
                            </td>

                            <td><?= h($rule['rule_type']) ?></td>

                            <td><?= (int)$rule['risk_score'] ?></td>

                            <td class="rule-config">
                                <?= h($rule['configuration']) ?>
                            </td>

                            <td>
                                <?php if ((int)$rule['is_active'] === 1): ?>
                                    <span class="rule-status active">ACTIVE</span>
                                <?php else: ?>
                                    <span class="rule-status inactive">INACTIVE</span>
                                <?php endif; ?>
                            </td>

                            <td>
                                <div class="rule-actions">
                                    <a
                                        href="fraud-rules.php?edit=<?= (int)$rule['id'] ?>"
                                        class="rule-btn secondary"
                                    >Edit</a>

                                    <form method="POST">
                                        <input type="hidden" name="csrf_token" value="<?= h($_SESSION['csrf_token']) ?>">
                                        <input type="hidden" name="action" value="toggle">
                                        <input type="hidden" name="rule_id" value="<?= (int)$rule['id'] ?>">

                                        <button type="submit" class="rule-btn toggle">
                                            <?= (int)$rule['is_active'] === 1 ? 'Deactivate' : 'Activate' ?>
                                        </button>
                                    </form>
                                </div>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </section>

    </main>
</div>

<script>
const ruleType = document.getElementById('ruleType');

const minimumField = document.getElementById('minimumField');
const maximumField = document.getElementById('maximumField');
const windowField = document.getElementById('windowField');
const multipleField = document.getElementById('multipleField');

function updateRuleFields() {
    const type = ruleType.value;

    minimumField.style.display =
        type === 'amount_threshold' || type === 'round_amount'
            ? 'flex' : 'none';

    maximumField.style.display =
        type === 'transaction_velocity' ? 'flex' : 'none';

    windowField.style.display =
        type === 'transaction_velocity' ? 'flex' : 'none';

    multipleField.style.display =
        type === 'round_amount' ? 'flex' : 'none';
}

ruleType.addEventListener('change', updateRuleFields);
updateRuleFields();
</script>

</body>
</html>
