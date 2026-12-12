
<?php

header('Content-Type: application/json; charset=utf-8');

require_once __DIR__ . '/../../config/session.php';
require_once __DIR__ . '/../../config/database.php';
require_once __DIR__ . '/../../app/services/TransactionService.php';

function respond(int $statusCode, array $data): void
{
    http_response_code($statusCode);
    echo json_encode($data);
    exit;
}

// Only POST requests are allowed.
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    respond(405, [
        'success' => false,
        'message' => 'Method not allowed.'
    ]);
}

// Require an authenticated customer.
if (
    empty($_SESSION['user_id']) ||
    ($_SESSION['role'] ?? '') !== 'customer'
) {
    respond(401, [
        'success' => false,
        'message' => 'Customer authentication required.'
    ]);
}

try {
    // Verify that the customer account is still active.
    $userStmt = $pdo->prepare("
        SELECT id, status
        FROM users
        WHERE id = ? AND role = 'customer'
        LIMIT 1
    ");

    $userStmt->execute([$_SESSION['user_id']]);
    $user = $userStmt->fetch();

    if (!$user || $user['status'] !== 'active') {
        respond(403, [
            'success' => false,
            'message' => 'Your customer account is inactive.'
        ]);
    }

    // Read JSON request body.
    $input = json_decode(
        file_get_contents('php://input'),
        true
    );

    if (!is_array($input)) {
        respond(400, [
            'success' => false,
            'message' => 'Invalid JSON request.'
        ]);
    }

    // Validate CSRF token.
    $csrfToken = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';

    if (
        empty($_SESSION['csrf_token']) ||
        !is_string($csrfToken) ||
        !hash_equals($_SESSION['csrf_token'], $csrfToken)
    ) {
        respond(403, [
            'success' => false,
            'message' => 'Invalid security token. Refresh the page.'
        ]);
    }

    // Read and validate transaction details.
    $senderId = filter_var(
        $input['sender_account_id'] ?? null,
        FILTER_VALIDATE_INT
    );

    $receiverId = filter_var(
        $input['receiver_account_id'] ?? null,
        FILTER_VALIDATE_INT
    );

    $amount = $input['amount'] ?? null;
    $description = trim($input['description'] ?? '');

    $idempotencyKey = $_SERVER['HTTP_IDEMPOTENCY_KEY'] ?? '';

    if (
        !$senderId ||
        !$receiverId ||
        $senderId === $receiverId ||
        !is_numeric($amount) ||
        !is_finite((float)$amount) ||
        (float)$amount <= 0 ||
        (float)$amount > 100000000 ||
        strlen($description) > 255 ||
        !preg_match('/^[a-zA-Z0-9-]{16,100}$/', $idempotencyKey)
    ) {
        respond(400, [
            'success' => false,
            'message' => 'Invalid transaction details.'
        ]);
    }

    // Confirm that the sender account belongs to this customer.
    $ownershipStmt = $pdo->prepare("
        SELECT a.id
        FROM accounts a
        INNER JOIN customers c ON c.id = a.customer_id
        WHERE a.id = ?
          AND c.user_id = ?
        LIMIT 1
    ");

    $ownershipStmt->execute([
        $senderId,
        $_SESSION['user_id']
    ]);

    if (!$ownershipStmt->fetch()) {
        respond(403, [
            'success' => false,
            'message' => 'You cannot use this sender account.'
        ]);
    }

    // Build trusted transaction data.
    // Never accept initiated_by or source from the client.
    $transactionData = [
        'sender_account_id' => $senderId,
        'receiver_account_id' => $receiverId,
        'amount' => (float)$amount,
        'description' => $description,
        'initiated_by' => (int)$_SESSION['user_id'],
        'source' => 'manual',
        'idempotency_key' => $idempotencyKey
    ];

    // Run the transaction through FraudShield.
    $service = new TransactionService($pdo);
    $result = $service->assess($transactionData);

    respond(200, [
        'success' => true,
        'message' => $result['message'] ?? 'Transaction assessed.',
        'transaction' => $result
    ]);

} catch (Throwable $e) {
    error_log('FraudShield transaction API error: ' . $e->getMessage());

    respond(500, [
        'success' => false,
        'message' => 'Transaction processing failed. Please try again.'
    ]);
}
