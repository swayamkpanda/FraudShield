
<?php

class TransactionService
{
    private PDO $pdo;

    public function __construct(PDO $pdo)
    {
        $this->pdo = $pdo;
    }

    /**
     * Assess and process a simulated banking transaction.
     */
    public function assess(array $data): array
    {
        $senderId = filter_var(
            $data['sender_account_id'] ?? null,
            FILTER_VALIDATE_INT
        );

        $receiverId = filter_var(
            $data['receiver_account_id'] ?? null,
            FILTER_VALIDATE_INT
        );

        $initiatedBy = filter_var(
            $data['initiated_by'] ?? null,
            FILTER_VALIDATE_INT
        );

        $rawAmount = $data['amount'] ?? null;

        if (
            !$senderId ||
            !$receiverId ||
            $senderId === $receiverId
        ) {
            throw new InvalidArgumentException(
                'Invalid sender or receiver account.'
            );
        }

        if (!$initiatedBy) {
            throw new InvalidArgumentException(
                'Invalid initiating user.'
            );
        }

        if (
            !is_numeric($rawAmount) ||
            !is_finite((float)$rawAmount) ||
            (float)$rawAmount <= 0
        ) {
            throw new InvalidArgumentException(
                'Invalid transaction amount.'
            );
        }

        $amount = round((float)$rawAmount, 2);

        if ($amount <= 0) {
            throw new InvalidArgumentException(
                'Transaction amount must be greater than zero.'
            );
        }

        $idempotencyKey = trim(
            (string)($data['idempotency_key'] ?? '')
        );

        if (
            !preg_match(
                '/^[a-zA-Z0-9-]{16,100}$/',
                $idempotencyKey
            )
        ) {
            throw new InvalidArgumentException(
                'Invalid idempotency key.'
            );
        }

        $source = $data['source'] ?? 'manual';

        if (!in_array($source, ['manual', 'simulator'], true)) {
            throw new InvalidArgumentException(
                'Invalid transaction source.'
            );
        }

        $description = trim(
            (string)($data['description'] ?? '')
        );

        if (strlen($description) > 255) {
            throw new InvalidArgumentException(
                'Description is too long.'
            );
        }

        if ($description === '') {
            $description = null;
        }

        $this->pdo->beginTransaction();

        try {

            /*
             * 1. Check idempotency.
             */

            $existingStmt = $this->pdo->prepare("
                SELECT
                    t.id,
                    t.transaction_reference,
                    t.status,
                    r.risk_score,
                    r.decision
                FROM transactions t
                LEFT JOIN risk_assessments r
                    ON r.transaction_id = t.id
                WHERE t.idempotency_key = ?
                LIMIT 1
            ");

            $existingStmt->execute([$idempotencyKey]);

            $existing = $existingStmt->fetch(PDO::FETCH_ASSOC);

            if ($existing) {
                $this->pdo->commit();

                return [
                    'success' => true,
                    'duplicate' => true,
                    'transaction_id' => (int)$existing['id'],
                    'reference' => $existing['transaction_reference'],
                    'risk_score' => (int)($existing['risk_score'] ?? 0),
                    'decision' => $existing['decision'] ?? 'unknown',
                    'status' => $existing['status'],
                    'triggered_rules' => [],
                    'message' => 'This transaction was already processed.'
                ];
            }

            /*
             * 2. Lock sender and receiver accounts.
             */

            $accountStmt = $this->pdo->prepare("
                SELECT
                    id,
                    account_number,
                    balance,
                    currency,
                    status
                FROM accounts
                WHERE id IN (?, ?)
                ORDER BY id
                FOR UPDATE
            ");

            $accountStmt->execute([$senderId, $receiverId]);

            $accountRows = $accountStmt->fetchAll(PDO::FETCH_ASSOC);

            $accounts = [];

            foreach ($accountRows as $account) {
                $accounts[(int)$account['id']] = $account;
            }

            if (
                !isset($accounts[$senderId]) ||
                !isset($accounts[$receiverId])
            ) {
                throw new RuntimeException(
                    'Sender or receiver account not found.'
                );
            }

            $sender = $accounts[$senderId];
            $receiver = $accounts[$receiverId];

            /*
             * 3. Validate account conditions.
             */

            if ($sender['status'] !== 'active') {
                throw new RuntimeException(
                    'Sender account is not active.'
                );
            }

            if ($receiver['status'] !== 'active') {
                throw new RuntimeException(
                    'Receiver account is not active.'
                );
            }

            if ($sender['currency'] !== $receiver['currency']) {
                throw new RuntimeException(
                    'Account currencies do not match.'
                );
            }

            if ((float)$sender['balance'] < $amount) {
                throw new RuntimeException(
                    'Insufficient balance.'
                );
            }

/*
 * Enforce Admin System Settings.
 */
$settingsStmt = $this->pdo->query("
    SELECT setting_key, setting_value
    FROM system_settings
");

$systemSettings = [];

foreach ($settingsStmt->fetchAll(PDO::FETCH_ASSOC) as $setting) {
    $systemSettings[$setting['setting_key']] = $setting['setting_value'];
}

// Maintenance mode
if (($systemSettings['maintenance_mode'] ?? '0') === '1') {
    throw new RuntimeException(
        'FraudShield is currently under maintenance.'
    );
}

// Simulator availability
if (
    $source === 'simulator' &&
    ($systemSettings['simulator_enabled'] ?? '1') !== '1'
) {
    throw new RuntimeException(
        'Transaction simulator is currently disabled.'
    );
}

// Maximum transaction amount
$maxAmount = (float)($systemSettings['max_transaction_amount'] ?? 50000);

if ($amount > $maxAmount) {
    throw new RuntimeException(
        'Transaction exceeds the configured maximum amount.'
    );
}

// Daily outgoing transaction limit
$dailyLimit = (float)($systemSettings['daily_transaction_limit'] ?? 100000);

$dailyStmt = $this->pdo->prepare("
    SELECT COALESCE(SUM(amount), 0)
    FROM transactions
    WHERE sender_account_id = ?
      AND status = 'completed'
      AND created_at >= CURDATE()
      AND created_at < CURDATE() + INTERVAL 1 DAY
");

$dailyStmt->execute([$senderId]);

$dailyTotal = (float)$dailyStmt->fetchColumn();

if (($dailyTotal + $amount) > $dailyLimit) {
    throw new RuntimeException(
        'Transaction exceeds the account daily transaction limit.'
    );
}


            /*
             * 4. Load active fraud rules.
             */

            $rulesStmt = $this->pdo->query("
                SELECT
                    id,
                    rule_code,
                    rule_name,
                    rule_type,
                    configuration,
                    risk_score
                FROM fraud_rules
                WHERE is_active = 1
            ");

            $rules = $rulesStmt->fetchAll(PDO::FETCH_ASSOC);

            $riskScore = 0;
            $triggeredRules = [];

            /*
             * 5. Evaluate fraud rules.
             */

            foreach ($rules as $rule) {

                $configuration = json_decode(
                    $rule['configuration'] ?? '',
                    true
                );

                if (!is_array($configuration)) {
                    continue;
                }

                $triggered = $this->ruleTriggered(
                    $rule['rule_type'],
                    $configuration,
                    $amount,
                    $sender
                );

                if ($triggered) {

                    $contribution = max(
                        0,
                        (int)$rule['risk_score']
                    );

                    $riskScore += $contribution;

                    $triggeredRules[] = [
                        'id' => (int)$rule['id'],
                        'code' => $rule['rule_code'],
                        'name' => $rule['rule_name'],
                        'score' => $contribution
                    ];
                }
            }

            $riskScore = min(100, $riskScore);

            /*
             * 6. Determine risk decision.
             */

            if ($riskScore >= 80) {
                $decision = 'reject';
            } elseif ($riskScore >= 60) {
                $decision = 'hold';
            } elseif ($riskScore >= 30) {
                $decision = 'verify';
            } else {
                $decision = 'approve';
            }

            $explanation = $triggeredRules
                ? implode(
                    ', ',
                    array_column($triggeredRules, 'name')
                )
                : 'No configured fraud rules were triggered.';

            $status = $this->transactionStatus($decision);

            $reference = 'FS' . strtoupper(
                bin2hex(random_bytes(8))
            );

            /*
             * 7. Insert transaction.
             */

            $transactionStmt = $this->pdo->prepare("
                INSERT INTO transactions (
                    transaction_reference,
                    idempotency_key,
                    sender_account_id,
                    receiver_account_id,
                    initiated_by,
                    source,
                    amount,
                    currency,
                    description,
                    status
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ");

            $transactionStmt->execute([
                $reference,
                $idempotencyKey,
                $senderId,
                $receiverId,
                $initiatedBy,
                $source,
                number_format($amount, 2, '.', ''),
                $sender['currency'],
                $description,
                $status
            ]);

            $transactionId = (int)$this->pdo->lastInsertId();

            /*
             * 8. Save risk assessment.
             */

            $assessmentStmt = $this->pdo->prepare("
                INSERT INTO risk_assessments (
                    transaction_id,
                    risk_score,
                    decision,
                    explanation
                )
                VALUES (?, ?, ?, ?)
            ");

            $assessmentStmt->execute([
                $transactionId,
                $riskScore,
                $decision,
                $explanation
            ]);

            $assessmentId = (int)$this->pdo->lastInsertId();

/*
 * 9. Generate fraud alerts for suspicious transactions.
 */

if (in_array($decision, ['hold', 'reject'], true)) {

    $severity = $decision === 'reject'
        ? 'critical'
        : 'high';

    $alertMessage = $decision === 'reject'
        ? 'Critical risk detected. Transaction rejected. Triggered rules: ' . $explanation
        : 'High risk detected. Transaction held for investigation. Triggered rules: ' . $explanation;

    $alertStmt = $this->pdo->prepare("
        INSERT INTO fraud_alerts (
            transaction_id,
            risk_assessment_id,
            severity,
            status,
            alert_message
        )
        VALUES (?, ?, ?, 'open', ?)
    ");

    $alertStmt->execute([
        $transactionId,
        $assessmentId,
        $severity,
        $alertMessage
    ]);
}


            /*
             * 9. Link triggered rules.
             */

            $linkStmt = $this->pdo->prepare("
                INSERT INTO risk_assessment_rules (
                    risk_assessment_id,
                    fraud_rule_id,
                    score_contribution
                )
                VALUES (?, ?, ?)
            ");

            foreach ($triggeredRules as $triggered) {

                $linkStmt->execute([
                    $assessmentId,
                    $triggered['id'],
                    $triggered['score']
                ]);
            }

            /*
             * 10. Transfer simulated money only if approved.
             */

            if ($decision === 'approve') {

                $senderBalanceAfter = number_format(
                    (float)$sender['balance'] - $amount,
                    2,
                    '.',
                    ''
                );

                $receiverBalanceAfter = number_format(
                    (float)$receiver['balance'] + $amount,
                    2,
                    '.',
                    ''
                );

                // Update sender balance.
                $debitStmt = $this->pdo->prepare("
                    UPDATE accounts
                    SET balance = ?
                    WHERE id = ?
                      AND status = 'active'
                ");

                $debitStmt->execute([
                    $senderBalanceAfter,
                    $senderId
                ]);

                if ($debitStmt->rowCount() !== 1) {
                    throw new RuntimeException(
                        'Unable to debit sender account.'
                    );
                }

                // Update receiver balance.
                $creditStmt = $this->pdo->prepare("
                    UPDATE accounts
                    SET balance = ?
                    WHERE id = ?
                      AND status = 'active'
                ");

                $creditStmt->execute([
                    $receiverBalanceAfter,
                    $receiverId
                ]);

                if ($creditStmt->rowCount() !== 1) {
                    throw new RuntimeException(
                        'Unable to credit receiver account.'
                    );
                }

                /*
                 * 11. Record balanced ledger entries.
                 */

                $ledgerStmt = $this->pdo->prepare("
                    INSERT INTO ledger_entries (
                        transaction_id,
                        account_id,
                        entry_type,
                        amount,
                        balance_after
                    )
                    VALUES (?, ?, ?, ?, ?)
                ");

                // Sender debit.
                $ledgerStmt->execute([
                    $transactionId,
                    $senderId,
                    'debit',
                    number_format($amount, 2, '.', ''),
                    $senderBalanceAfter
                ]);

                // Receiver credit.
                $ledgerStmt->execute([
                    $transactionId,
                    $receiverId,
                    'credit',
                    number_format($amount, 2, '.', ''),
                    $receiverBalanceAfter
                ]);

                /*
                 * 12. Mark transaction completed.
                 */

                $completeStmt = $this->pdo->prepare("
                    UPDATE transactions
                    SET status = 'completed',
                        processed_at = NOW()
                    WHERE id = ?
                      AND status = 'approved'
                ");

                $completeStmt->execute([$transactionId]);

                if ($completeStmt->rowCount() !== 1) {
                    throw new RuntimeException(
                        'Unable to complete transaction.'
                    );
                }

                $status = 'completed';
            }

            /*
             * 13. Record transaction event.
             */

            $eventStmt = $this->pdo->prepare("
                INSERT INTO transaction_events (
                    transaction_id,
                    previous_status,
                    new_status,
                    changed_by,
                    reason
                )
                VALUES (?, NULL, ?, ?, ?)
            ");

            $eventStmt->execute([
                $transactionId,
                $status,
                $initiatedBy,
                $explanation
            ]);

            /*
             * 14. Commit all changes.
             */

            $this->pdo->commit();

            return [
                'success' => true,
                'duplicate' => false,
                'transaction_id' => $transactionId,
                'reference' => $reference,
                'risk_score' => $riskScore,
                'decision' => $decision,
                'status' => $status,
                'triggered_rules' => $triggeredRules,
                'message' => $this->decisionMessage(
                    $decision,
                    $explanation
                )
            ];

        } catch (Throwable $e) {

            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }

            throw $e;
        }
    }

    /**
     * Evaluate individual fraud rules.
     */
    private function ruleTriggered(
        string $type,
        array $config,
        float $amount,
        array $sender
    ): bool {

        switch ($type) {

            case 'amount_threshold':

                $minimum = (float)(
                    $config['min_amount'] ?? INF
                );

                return $amount >= $minimum;

            case 'transaction_velocity':

                $maxTransactions = (int)(
                    $config['max_transactions'] ?? 0
                );

                $windowMinutes = (int)(
                    $config['window_minutes'] ?? 0
                );

                if (
                    $maxTransactions <= 0 ||
                    $windowMinutes <= 0 ||
                    $windowMinutes > 10080
                ) {
                    return false;
                }

                /*
                 * PDO native prepared statements do not reliably
                 * support a placeholder in MySQL INTERVAL syntax.
                 * Integer validation makes this interpolation safe.
                 */

                $stmt = $this->pdo->prepare("
                    SELECT COUNT(*)
                    FROM transactions
                    WHERE sender_account_id = ?
                      AND created_at >= DATE_SUB(
                          NOW(),
                          INTERVAL {$windowMinutes} MINUTE
                      )
                ");

                $stmt->execute([
                    $sender['id']
                ]);

                return (int)$stmt->fetchColumn()
                    >= $maxTransactions;

            case 'round_amount':

                $minimum = (float)(
                    $config['min_amount'] ?? INF
                );

                $multiple = (float)(
                    $config['multiple'] ?? 0
                );

                if (
                    $multiple <= 0 ||
                    $amount < $minimum
                ) {
                    return false;
                }

                $remainder = fmod($amount, $multiple);

                return min(
                    $remainder,
                    $multiple - $remainder
                ) < 0.001;

            default:
                return false;
        }
    }

    /**
     * Map risk decision to transaction status.
     */
    private function transactionStatus(string $decision): string
    {
        switch ($decision) {

            case 'approve':
                return 'approved';

            case 'verify':
                return 'verification_required';

            case 'hold':
                return 'held';

            case 'reject':
                return 'rejected';

            default:
                return 'pending';
        }
    }

    /**
     * Generate a readable decision message.
     */
    private function decisionMessage(
        string $decision,
        string $explanation
    ): string {

        switch ($decision) {

            case 'approve':
                return 'Transaction completed successfully.';

            case 'verify':
                return 'Additional verification is required. '
                    . $explanation;

            case 'hold':
                return 'Transaction held for investigation. '
                    . $explanation;

            case 'reject':
                return 'Transaction rejected by FraudShield. '
                    . $explanation;

            default:
                return 'Transaction is pending review.';
        }
    }
}
