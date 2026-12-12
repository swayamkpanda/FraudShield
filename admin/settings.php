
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

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

function h($value): string {
    return htmlspecialchars((string)($value ?? ''), ENT_QUOTES, 'UTF-8');
}

$definitions = [
    'maintenance_mode' => [
        'label' => 'Maintenance Mode',
        'description' => 'Enable or disable the maintenance mode setting.',
        'group' => 'General',
        'type' => 'toggle'
    ],
    'max_transaction_amount' => [
        'label' => 'Maximum Transaction Amount',
        'description' => 'Maximum amount allowed per simulated transaction (INR).',
        'group' => 'Transactions',
        'type' => 'number'
    ],
    'daily_transaction_limit' => [
        'label' => 'Daily Transaction Limit',
        'description' => 'Maximum outgoing amount per account per day (INR).',
        'group' => 'Transactions',
        'type' => 'number'
    ],
    'simulator_enabled' => [
        'label' => 'Transaction Simulator',
        'description' => 'Enable or disable the simulator setting.',
        'group' => 'Simulator',
        'type' => 'toggle'
    ],
    'simulator_default_speed' => [
        'label' => 'Default Simulator Speed',
        'description' => 'Default speed for automated transaction simulation.',
        'group' => 'Simulator',
        'type' => 'speed'
    ]
];

$message = '';
$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = $_POST['csrf_token'] ?? '';

    if (!hash_equals($_SESSION['csrf_token'], $token)) {
        $error = 'Invalid security token. Refresh the page and try again.';
    } else {
        $submitted = $_POST['settings'] ?? [];
        $validated = [];

        foreach ($definitions as $key => $definition) {
            $value = $submitted[$key] ?? null;

            if ($definition['type'] === 'toggle') {
                if (!in_array((string)$value, ['0', '1'], true)) {
                    $error = 'Invalid value for ' . $definition['label'];
                    break;
                }
                $validated[$key] = (string)$value;

            } elseif ($definition['type'] === 'speed') {
                if (!in_array((string)$value, ['1', '3', '5', '10'], true)) {
                    $error = 'Invalid simulator speed.';
                    break;
                }
                $validated[$key] = (string)$value;

            } else {
                if (
                    !is_scalar($value) ||
                    !preg_match('/^\d+(\.\d{1,2})?$/', (string)$value)
                ) {
                    $error = 'Enter a valid positive amount for ' . $definition['label'];
                    break;
                }

                $number = (float)$value;

                if ($number <= 0 || $number > 1000000000) {
                    $error = 'Amount is outside the permitted range.';
                    break;
                }

                $validated[$key] = number_format($number, 2, '.', '');
            }
        }

        if ($error === '') {
            if (
                (float)$validated['max_transaction_amount'] >
                (float)$validated['daily_transaction_limit']
            ) {
                $error = 'Maximum transaction amount cannot exceed the daily transaction limit.';
            }
        }

        if ($error === '') {
            try {
                $pdo->beginTransaction();

                $selectStmt = $pdo->prepare("
                    SELECT setting_value
                    FROM system_settings
                    WHERE setting_key = ?
                    FOR UPDATE
                ");

                $updateStmt = $pdo->prepare("
                    UPDATE system_settings
                    SET setting_value = ?, updated_by = ?
                    WHERE setting_key = ?
                ");

                $auditStmt = $pdo->prepare("
                    INSERT INTO audit_logs (
                        user_id, action, entity_type, entity_id,
                        ip_address, details
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                ");

                foreach ($validated as $key => $newValue) {
                    $selectStmt->execute([$key]);
                    $oldValue = $selectStmt->fetchColumn();

                    if ($oldValue === false) {
                        throw new RuntimeException('Missing setting: ' . $key);
                    }

                    if ((string)$oldValue === (string)$newValue) {
                        continue;
                    }

                    $updateStmt->execute([
                        $newValue,
                        $adminId,
                        $key
                    ]);

                    $details = json_encode([
                        'setting_key' => $key,
                        'old_value' => $oldValue,
                        'new_value' => $newValue
                    ], JSON_UNESCAPED_SLASHES);

                    $auditStmt->execute([
                        $adminId,
                        'system_setting_updated',
                        'system_setting',
                        $key,
                        $_SERVER['REMOTE_ADDR'] ?? null,
                        $details
                    ]);
                }

                $pdo->commit();
                $message = 'System settings saved successfully.';

            } catch (Throwable $e) {
                if ($pdo->inTransaction()) {
                    $pdo->rollBack();
                }

                error_log('Settings update failed: ' . $e->getMessage());
                $error = 'Unable to save settings. Check the server error log.';
            }
        }
    }
}

$stmt = $pdo->query("
    SELECT setting_key, setting_value, setting_group, description
    FROM system_settings
");

$settings = [];

foreach ($stmt->fetchAll() as $row) {
    $settings[$row['setting_key']] = $row['setting_value'];
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>System Settings | FraudShield</title>
    <link rel="stylesheet" href="../assets/css/admin.css">

    <style>
        .settings-page {
            max-width: 1050px;
            padding: 28px;
        }

        .settings-header {
            margin-bottom: 25px;
        }

        .settings-header p,
        .setting-description {
            color: #9ba6bd;
        }

        .settings-panel {
            background: #151a27;
            border: 1px solid #293044;
            border-radius: 12px;
            padding: 22px;
            margin-bottom: 20px;
        }

        .settings-panel h2 {
            margin: 0 0 18px;
            font-size: 18px;
        }

        .setting-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 20px;
            padding: 17px 0;
            border-bottom: 1px solid #293044;
        }

        .setting-row:last-child {
            border-bottom: 0;
        }

        .setting-info {
            flex: 1;
        }

        .setting-info strong {
            display: block;
            margin-bottom: 6px;
        }

        .setting-description {
            font-size: 13px;
        }

        .setting-control {
            width: 220px;
            max-width: 45%;
        }

        .setting-control input,
        .setting-control select {
            width: 100%;
            padding: 11px;
            border: 1px solid #343d52;
            border-radius: 7px;
            background: #0e1320;
            color: white;
        }

        .settings-save {
            background: #6478ff;
            border: 0;
            border-radius: 8px;
            padding: 13px 22px;
            color: white;
            font-weight: 600;
            cursor: pointer;
        }

        .settings-message {
            padding: 13px;
            margin-bottom: 18px;
            border-radius: 8px;
        }

        .settings-success {
            background: #123c2d;
            color: #a7f3d0;
        }

        .settings-error {
            background: #4a2027;
            color: #fecaca;
        }

        .settings-note {
            color: #9ba6bd;
            font-size: 13px;
            margin-top: 18px;
        }

        @media(max-width: 650px) {
            .settings-page { padding: 16px; }
            .setting-row {
                align-items: flex-start;
                flex-direction: column;
            }
            .setting-control {
                width: 100%;
                max-width: 100%;
            }
        }
    </style>
</head>

<body>
<main class="settings-page">

    <header class="settings-header">
        <h1>System Settings</h1>
        <p>Configure FraudShield system preferences and transaction limits.</p>
    </header>

    <?php if ($message): ?>
        <div class="settings-message settings-success">
            <?= h($message) ?>
        </div>
    <?php endif; ?>

    <?php if ($error): ?>
        <div class="settings-message settings-error">
            <?= h($error) ?>
        </div>
    <?php endif; ?>

    <form method="POST">
        <input
            type="hidden"
            name="csrf_token"
            value="<?= h($_SESSION['csrf_token']) ?>"
        >

        <?php
        $groups = [
            'General' => ['maintenance_mode'],
            'Transactions' => [
                'max_transaction_amount',
                'daily_transaction_limit'
            ],
            'Simulator' => [
                'simulator_enabled',
                'simulator_default_speed'
            ]
        ];
        ?>

        <?php foreach ($groups as $groupName => $keys): ?>
            <section class="settings-panel">
                <h2><?= h($groupName) ?> Settings</h2>

                <?php foreach ($keys as $key): ?>
                    <?php
                    $definition = $definitions[$key];
                    $value = $settings[$key] ?? '';
                    ?>

                    <div class="setting-row">
                        <div class="setting-info">
                            <strong><?= h($definition['label']) ?></strong>
                            <div class="setting-description">
                                <?= h($definition['description']) ?>
                            </div>
                        </div>

                        <div class="setting-control">
                            <?php if ($definition['type'] === 'toggle'): ?>
                                <select name="settings[<?= h($key) ?>]">
                                    <option value="1" <?= $value === '1' ? 'selected' : '' ?>>
                                        Enabled
                                    </option>
                                    <option value="0" <?= $value === '0' ? 'selected' : '' ?>>
                                        Disabled
                                    </option>
                                </select>

                            <?php elseif ($definition['type'] === 'speed'): ?>
                                <select name="settings[<?= h($key) ?>]">
                                    <?php foreach (['1', '3', '5', '10'] as $speed): ?>
                                        <option value="<?= $speed ?>"
                                            <?= (string)$value === $speed ? 'selected' : '' ?>>
                                            <?= $speed ?> transactions/min
                                        </option>
                                    <?php endforeach; ?>
                                </select>

                            <?php else: ?>
                                <input
                                    type="number"
                                    name="settings[<?= h($key) ?>]"
                                    value="<?= h($value) ?>"
                                    min="0.01"
                                    max="1000000000"
                                    step="0.01"
                                    required
                                >
                            <?php endif; ?>
                        </div>
                    </div>
                <?php endforeach; ?>
            </section>
        <?php endforeach; ?>

        <button type="submit" class="settings-save">
            Save System Settings
        </button>
    </form>

    <p class="settings-note">
        Changes are recorded in the Audit Logs. These settings are stored
        in the database; transaction and simulator enforcement must be
        connected separately.
    </p>

</main>
</body>
</html>
