
<?php

require_once __DIR__ . '/../config/session.php';
require_once __DIR__ . '/../config/database.php';

// Only POST requests are allowed.
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    exit('Method not allowed.');
}

// Verify admin session.
if (
    empty($_SESSION['user_id']) ||
    ($_SESSION['role'] ?? '') !== 'admin'
) {
    header('Location: login.php');
    exit;
}

$adminId = (int) $_SESSION['user_id'];

// Confirm that the admin account is still active.
$adminStmt = $pdo->prepare("
    SELECT id
    FROM users
    WHERE id = ?
      AND role = 'admin'
      AND status = 'active'
    LIMIT 1
");
$adminStmt->execute([$adminId]);

if (!$adminStmt->fetch()) {
    session_destroy();
    header('Location: login.php');
    exit;
}

// Read submitted values.
$customerId = filter_input(INPUT_POST, 'customer_id', FILTER_VALIDATE_INT);
$accountId  = filter_input(INPUT_POST, 'account_id', FILTER_VALIDATE_INT);
$action     = $_POST['action'] ?? '';
$reason     = trim($_POST['reason'] ?? '');
$csrfToken  = $_POST['csrf_token'] ?? '';

// Redirect helper.
function returnToCustomer(int $customerId, string $message, string $type = 'error'): void
{
    $_SESSION['admin_flash'] = [
        'message' => $message,
        'type' => $type
    ];

    header('Location: customer-view.php?id=' . $customerId);
    exit;
}

// Validate customer and account IDs.
if (!$customerId || !$accountId) {
    http_response_code(400);
    exit('Invalid customer or account ID.');
}

// Validate CSRF token.
if (
    empty($_SESSION['csrf_token']) ||
    !is_string($csrfToken) ||
    !hash_equals($_SESSION['csrf_token'], $csrfToken)
) {
    returnToCustomer($customerId, 'Security validation failed. Please try again.');
}

// Validate action.
if (!in_array($action, ['freeze', 'unfreeze'], true)) {
    returnToCustomer($customerId, 'Invalid account action.');
}

// Validate reason.
if (strlen($reason) < 5 || strlen($reason) > 500) {
    returnToCustomer($customerId, 'Please enter a reason between 5 and 500 characters.');
}

try {
    $pdo->beginTransaction();

    // Lock the account row and verify ownership.
    $accountStmt = $pdo->prepare("
        SELECT
            a.id,
            a.status,
            a.account_number,
            c.id AS customer_id
        FROM accounts a
        INNER JOIN customers c
            ON c.id = a.customer_id
        WHERE a.id = ?
          AND c.id = ?
        FOR UPDATE
    ");

    $accountStmt->execute([$accountId, $customerId]);
    $account = $accountStmt->fetch();

    if (!$account) {
        $pdo->rollBack();
        returnToCustomer($customerId, 'Account not found for this customer.');
    }

    $oldStatus = $account['status'];

    // Allow only valid status transitions.
    $newStatus = '';
    $auditAction = '';
    if ($action === 'freeze' && $oldStatus === 'active') {
        $newStatus = 'frozen';
        $auditAction = 'account_frozen';

    } elseif ($action === 'unfreeze' && $oldStatus === 'frozen') {
        $newStatus = 'active';
        $auditAction = 'account_unfrozen';

    } else {
        $pdo->rollBack();
        returnToCustomer(
            $customerId,
            'This action is not allowed for the account’s current status.'
        );
    }

    // Update account status.
    $updateStmt = $pdo->prepare("
        UPDATE accounts
        SET status = ?
        WHERE id = ?
    ");

    $updateStmt->execute([$newStatus, $accountId]);

    // Record the admin action in the audit log.
    $details = json_encode([
        'reason' => $reason,
        'account_number' => $account['account_number'],
        'previous_status' => $oldStatus,
        'new_status' => $newStatus
    ], JSON_UNESCAPED_SLASHES);

    $auditStmt = $pdo->prepare("
        INSERT INTO audit_logs (
            user_id,
            action,
            entity_type,
            entity_id,
            ip_address,
            details
        )
        VALUES (?, ?, ?, ?, ?, ?)
    ");

    $auditStmt->execute([
        $adminId,
        $auditAction,
        'account',
        $accountId,
        $_SERVER['REMOTE_ADDR'] ?? null,
        $details
    ]);

    $pdo->commit();

    $message = $newStatus === 'frozen'
        ? 'Account frozen successfully.'
        : 'Account unfrozen successfully.';

    returnToCustomer($customerId, $message, 'success');

} catch (Throwable $e) {

    if ($pdo->inTransaction()) {
        $pdo->rollBack();
    }

    error_log('Customer account action failed: ' . $e->getMessage());

    returnToCustomer(
        $customerId,
        'Something went wrong. Please try again.'
    );
}
