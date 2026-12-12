
<?php

require_once __DIR__ . '/../config/session.php';
require_once __DIR__ . '/../config/database.php';

if (
    empty($_SESSION['user_id']) ||
    ($_SESSION['role'] ?? '') !== 'customer'
) {
    header('Location: ../login.php');
    exit;
}

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$stmt = $pdo->prepare("
    SELECT a.id, a.account_number, a.balance, a.currency
    FROM accounts a
    INNER JOIN customers c ON c.id = a.customer_id
    WHERE c.user_id = ?
      AND a.status = 'active'
    ORDER BY a.id DESC
");

$stmt->execute([$_SESSION['user_id']]);
$accounts = $stmt->fetchAll();

function escape($value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Transfer Money | FraudShield</title>

    <style>
        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            padding: 30px 16px;
            background: #080d18;
            color: #e8edf7;
            font-family: Arial, sans-serif;
        }

        .container {
            max-width: 650px;
            margin: 40px auto;
            padding: 30px;
            background: #111a2b;
            border: 1px solid #26344c;
            border-radius: 16px;
        }

        h1 {
            margin-top: 0;
            font-size: 25px;
        }

        .subtitle {
            color: #91a0b8;
            margin-bottom: 28px;
        }

        label {
            display: block;
            margin: 20px 0 8px;
            color: #cbd5e1;
            font-size: 14px;
        }

        input, select {
            width: 100%;
            padding: 13px;
            color: #fff;
            background: #0b1322;
            border: 1px solid #33445f;
            border-radius: 8px;
            outline: none;
        }

        input:focus, select:focus {
            border-color: #38bdf8;
        }

        option {
            background: #111a2b;
        }

        button {
            width: 100%;
            margin-top: 25px;
            padding: 14px;
            border: 0;
            border-radius: 8px;
            background: #0ea5e9;
            color: #fff;
            font-weight: bold;
            cursor: pointer;
        }

        button:disabled {
            opacity: .6;
            cursor: not-allowed;
        }

        #result {
            display: none;
            margin-top: 22px;
            padding: 15px;
            border-radius: 8px;
            background: #0b1322;
            border: 1px solid #33445f;
            white-space: pre-wrap;
            overflow-wrap: anywhere;
            line-height: 1.6;
        }

        .back {
            display: inline-block;
            margin-top: 22px;
            color: #38bdf8;
            text-decoration: none;
        }

        .empty {
            padding: 15px;
            color: #fbbf24;
            background: #292313;
            border-radius: 8px;
        }
    </style>
</head>

<body>

<div class="container">

    <h1>Transfer Money</h1>
    <p class="subtitle">
        Make a simulated bank transfer protected by FraudShield.
    </p>

    <?php if (empty($accounts)): ?>

        <div class="empty">
            No active account found. Contact the administrator.
        </div>

    <?php else: ?>

        <form id="transferForm">

            <label for="sender_account_id">From Account</label>

            <select id="sender_account_id" required>
                <?php foreach ($accounts as $account): ?>
                    <option value="<?= (int)$account['id'] ?>">
                        <?= escape($account['account_number']) ?>
                        — <?= escape($account['currency']) ?>
                        <?= number_format((float)$account['balance'], 2) ?>
                    </option>
                <?php endforeach; ?>
            </select>

            <label for="receiver_account_id">Receiver Account ID</label>
            <input
                type="number"
                id="receiver_account_id"
                min="1"
                required
                placeholder="Enter receiver account ID"
            >

            <label for="amount">Amount (INR)</label>
            <input
                type="number"
                id="amount"
                min="0.01"
                max="100000000"
                step="0.01"
                required
                placeholder="Enter amount"
            >

            <label for="description">Description</label>
            <input
                type="text"
                id="description"
                maxlength="255"
                placeholder="Example: Personal transfer"
            >

            <button type="submit" id="transferButton">
                Process Simulated Transfer
            </button>

        </form>

    <?php endif; ?>

    <div id="result"></div>

    <a class="back" href="dashboard.php">
        ← Back to Dashboard
    </a>

</div>

<script>
const form = document.getElementById('transferForm');

if (form) {
    const button = document.getElementById('transferButton');
    const resultBox = document.getElementById('result');

    form.addEventListener('submit', async function (event) {
        event.preventDefault();

        button.disabled = true;
        button.textContent = 'Processing...';

        resultBox.style.display = 'block';
        resultBox.textContent = 'Running fraud detection...';

        // Generate once for this submission.
        // Reuse this key if retrying the same request.
        const idempotencyKey = crypto.randomUUID();

        const payload = {
            sender_account_id: Number(
                document.getElementById('sender_account_id').value
            ),
            receiver_account_id: Number(
                document.getElementById('receiver_account_id').value
            ),
            amount: document.getElementById('amount').value,
            description: document.getElementById('description').value
        };

        try {
            const response = await fetch('../api/transactions/create.php', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-Token': <?= json_encode($_SESSION['csrf_token']) ?>,
                    'Idempotency-Key': idempotencyKey
                },
                body: JSON.stringify(payload)
            });

            const data = await response.json();

            resultBox.textContent = JSON.stringify(data, null, 2);

        } catch (error) {
            resultBox.textContent =
                'Unable to connect to FraudShield. Please try again.';
        } finally {
            button.disabled = false;
            button.textContent = 'Process Simulated Transfer';
        }
    });
}
</script>

</body>
</html>
