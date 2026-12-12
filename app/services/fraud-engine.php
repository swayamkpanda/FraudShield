
<?php

/**
 * FraudShield - Rule-Based Fraud Detection Engine
 *
 * Evaluates a pending transaction against active fraud rules.
 * Saves the risk assessment and the rules that were triggered.
 */

function assessTransaction(PDO $pdo, int $transactionId): array
{
    // Fetch transaction and sender account.
    $stmt = $pdo->prepare("
        SELECT
            t.id,
            t.amount,
            t.sender_account_id,
            t.created_at
        FROM transactions t
        WHERE t.id = ?
        LIMIT 1
    ");
    $stmt->execute([$transactionId]);

    $transaction = $stmt->fetch();

    if (!$transaction) {
        throw new RuntimeException('Transaction not found.');
    }

    $amount = (float) $transaction['amount'];
    $senderAccountId = (int) $transaction['sender_account_id'];

    // Load active fraud rules.
    $stmt = $pdo->query("
        SELECT *
        FROM fraud_rules
        WHERE is_active = 1
    ");

    $rules = $stmt->fetchAll();

    $totalRiskScore = 0;
    $triggeredRules = [];

    foreach ($rules as $rule) {
        $config = json_decode(
            $rule['configuration'] ?? '{}',
            true
        );

        if (!is_array($config)) {
            continue;
        }

        $triggered = false;

        switch ($rule['rule_type']) {

            case 'amount_threshold':
                $minimum = (float) ($config['min_amount'] ?? 0);

                if ($amount >= $minimum) {
                    $triggered = true;
                }
                break;

            case 'transaction_velocity':
                $maxTransactions = (int) ($config['max_transactions'] ?? 0);
                $windowMinutes = (int) ($config['window_minutes'] ?? 0);

                if ($maxTransactions > 0 && $windowMinutes > 0) {
                    $velocityStmt = $pdo->prepare("
                        SELECT COUNT(*)
                        FROM transactions
                        WHERE sender_account_id = ?
                        AND created_at >= DATE_SUB(NOW(), INTERVAL ? MINUTE)
                    ");

                    $velocityStmt->execute([
                        $senderAccountId,
                        $windowMinutes
                    ]);

                    $transactionCount = (int) $velocityStmt->fetchColumn();

                    if ($transactionCount >= $maxTransactions) {
                        $triggered = true;
                    }
                }
                break;

            case 'round_amount':
                $minimum = (float) ($config['min_amount'] ?? 0);
                $multiple = (float) ($config['multiple'] ?? 0);

                if (
                    $multiple > 0 &&
                    $amount >= $minimum &&
                    fmod($amount, $multiple) == 0.0
                ) {
                    $triggered = true;
                }
                break;
        }

        if ($triggered) {
            $score = (int) $rule['risk_score'];

            $totalRiskScore += $score;

            $triggeredRules[] = [
                'id' => (int) $rule['id'],
                'score' => $score,
                'name' => $rule['rule_name']
            ];
        }
    }

    // Keep the final score within 0–100.
    $totalRiskScore = min(100, $totalRiskScore);

    // Apply FraudShield demo decision thresholds.
    if ($totalRiskScore >= 80) {
        $decision = 'reject';
    } elseif ($totalRiskScore >= 60) {
        $decision = 'hold';
    } elseif ($totalRiskScore >= 30) {
        $decision = 'verify';
    } else {
        $decision = 'approve';
    }

    $explanation = empty($triggeredRules)
        ? 'No active fraud rules were triggered.'
        : 'Triggered rules: ' . implode(
            ', ',
            array_column($triggeredRules, 'name')
        );

    // Save assessment and triggered rules atomically.
    $pdo->beginTransaction();

    try {
        $stmt = $pdo->prepare("
            INSERT INTO risk_assessments
            (transaction_id, risk_score, decision, explanation)
            VALUES (?, ?, ?, ?)
        ");

        $stmt->execute([
            $transactionId,
            $totalRiskScore,
            $decision,
            $explanation
        ]);

        $assessmentId = (int) $pdo->lastInsertId();

        if (!empty($triggeredRules)) {
            $ruleStmt = $pdo->prepare("
                INSERT INTO risk_assessment_rules
                (risk_assessment_id, fraud_rule_id, score_contribution)
                VALUES (?, ?, ?)
            ");

            foreach ($triggeredRules as $triggeredRule) {
                $ruleStmt->execute([
                    $assessmentId,
                    $triggeredRule['id'],
                    $triggeredRule['score']
                ]);
            }
        }

        $pdo->commit();

    } catch (Throwable $e) {
        $pdo->rollBack();
        throw $e;
    }

    return [
        'transaction_id' => $transactionId,
        'risk_score' => $totalRiskScore,
        'decision' => $decision,
        'explanation' => $explanation,
        'triggered_rules' => $triggeredRules
    ];
}
