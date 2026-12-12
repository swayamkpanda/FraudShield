
<?php
require_once __DIR__ . '/../config/session.php';
require_once __DIR__ . '/../config/database.php';

// Admin-only access
if (
    !isset($_SESSION['user_id']) ||
    !isset($_SESSION['role']) ||
    $_SESSION['role'] !== 'admin'
) {
    header('Location: login.php');
    exit;
}

$search = trim($_GET['search'] ?? '');

$sql = "
    SELECT
        u.id AS user_id,
        u.full_name,
        u.email,
        u.phone,
        u.status,
        u.created_at,
        c.id AS customer_id,
        c.city,
        c.state,
        COUNT(DISTINCT a.id) AS total_accounts
    FROM users u
    INNER JOIN customers c ON c.user_id = u.id
    LEFT JOIN accounts a ON a.customer_id = c.id
    WHERE u.role = 'customer'
";

$params = [];

if ($search !== '') {
    $sql .= "
        AND (
            u.full_name LIKE ?
            OR u.email LIKE ?
            OR u.phone LIKE ?
            OR u.id = ?
            OR c.id = ?
        )
    ";

    $params[] = "%{$search}%";
    $params[] = "%{$search}%";
    $params[] = "%{$search}%";

    $numericSearch = ctype_digit($search) ? (int)$search : 0;

    $params[] = $numericSearch;
    $params[] = $numericSearch;
}

$sql .= "
    GROUP BY
        u.id, u.full_name, u.email, u.phone,
        u.status, u.created_at, c.id, c.city, c.state
    ORDER BY u.created_at DESC
";

$stmt = $pdo->prepare($sql);
$stmt->execute($params);
$customers = $stmt->fetchAll();

$totalCustomers = count($customers);
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Customer Management | FraudShield</title>

    <style>
        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            background: #080e1b;
            color: #f1f5ff;
            font-family: Arial, sans-serif;
        }

        .container {
            max-width: 1250px;
            margin: auto;
            padding: 35px 25px;
        }

        .topbar {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 15px;
            margin-bottom: 35px;
        }

        .topbar a {
            color: #12d6c5;
            text-decoration: none;
        }

        h1 {
            margin-bottom: 8px;
        }

        .muted {
            color: #91a6c5;
        }

        .stats {
            background: #111d31;
            border: 1px solid #263951;
            padding: 22px;
            border-radius: 13px;
            width: 240px;
            margin: 25px 0;
        }

        .stats strong {
            display: block;
            font-size: 30px;
            margin-top: 10px;
        }

        .panel {
            background: #111d31;
            border: 1px solid #263951;
            border-radius: 14px;
            padding: 22px;
        }

        .search-form {
            display: flex;
            gap: 10px;
            margin: 20px 0;
        }

        input {
            background: #091426;
            border: 1px solid #30435e;
            border-radius: 8px;
            padding: 12px;
            color: white;
            width: 100%;
            max-width: 400px;
        }

        button {
            background: #0fc9b8;
            color: #06131c;
            border: none;
            border-radius: 8px;
            padding: 12px 20px;
            cursor: pointer;
            font-weight: bold;
        }

        .table-wrap {
            overflow-x: auto;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            min-width: 850px;
        }

        th, td {
            padding: 16px 12px;
            border-bottom: 1px solid #263951;
            text-align: left;
            font-size: 14px;
        }

        th {
            color: #91a6c5;
            font-weight: 600;
        }

        .status {
            padding: 6px 10px;
            border-radius: 20px;
            font-size: 12px;
            text-transform: capitalize;
        }

        .active {
            color: #40e6ad;
            background: #10372f;
        }

        .inactive {
            color: #ffc56c;
            background: #3b2c16;
        }

        .locked {
            color: #ff8181;
            background: #421e28;
        }

        .view-link {
            color: #12d6c5;
            text-decoration: none;
            font-weight: bold;
        }

        .empty {
            text-align: center;
            padding: 35px;
            color: #91a6c5;
        }

        @media(max-width: 600px) {
            .container {
                padding: 20px 12px;
            }

            .topbar {
                align-items: flex-start;
            }

            .search-form {
                flex-direction: column;
            }

            .search-form button {
                width: 100%;
            }
        }
    </style>
</head>

<body>

<div class="container">

    <div class="topbar">
        <div>
            <h2>FraudShield / Customers</h2>
            <span class="muted">Customer Management Centre</span>
        </div>

        <a href="dashboard.php">← Back to Dashboard</a>
    </div>

    <h1>Customer Management</h1>
    <p class="muted">
        View and manage registered customer profiles.
    </p>

    <div class="stats">
        <span class="muted">Registered Customers</span>
        <strong><?= $totalCustomers ?></strong>
    </div>

    <div class="panel">

        <h3>Customer Directory</h3>

        <form method="GET" class="search-form">
            <input
                type="text"
                name="search"
                placeholder="Search name, email, phone or user ID..."
                value="<?= htmlspecialchars($search) ?>"
            >

            <button type="submit">Search</button>
        </form>

        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>Customer ID</th>
                        <th>Customer</th>
                        <th>Contact</th>
                        <th>Location</th>
                        <th>Accounts</th>
                        <th>Status</th>
                        <th>Action</th>
                    </tr>
                </thead>

                <tbody>

                <?php if (empty($customers)): ?>

                    <tr>
                        <td colspan="7" class="empty">
                            No customers found.
                        </td>
                    </tr>

                <?php else: ?>

                    <?php foreach ($customers as $customer): ?>

                        <tr>
                            <td>
                                #<?= (int)$customer['customer_id'] ?>
                            </td>

                            <td>
                                <strong>
                                    <?= htmlspecialchars($customer['full_name']) ?>
                                </strong>
                            </td>

                            <td>
                                <?= htmlspecialchars($customer['email']) ?>
                                <br>
                                <span class="muted">
                                    <?= htmlspecialchars($customer['phone'] ?? 'No phone') ?>
                                </span>
                            </td>

                            <td>
                                <?= htmlspecialchars($customer['city'] ?? '—') ?>,
                                <?= htmlspecialchars($customer['state'] ?? '—') ?>
                            </td>

                            <td>
                                <?= (int)$customer['total_accounts'] ?>
                            </td>

                            <td>
                                <span class="status <?= htmlspecialchars($customer['status']) ?>">
                                    <?= htmlspecialchars($customer['status']) ?>
                                </span>
                            </td>

                            <td>
                                <a class="view-link"
                                   href="customer-view.php?id=<?= (int)$customer['customer_id'] ?>">
                                    View Details →
                                </a>
                            </td>
                        </tr>

                    <?php endforeach; ?>

                <?php endif; ?>

                </tbody>
            </table>
        </div>

    </div>

</div>

</body>
</html>
