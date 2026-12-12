-- =========================================================
-- FRAUDSHIELD DATABASE
-- Version: 1.0
-- Database: fraudshield
-- Engine: InnoDB
-- Charset: utf8mb4
-- =========================================================

USE fraudshield;

SET NAMES utf8mb4;

-- 1. USERS
CREATE TABLE users (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    full_name VARCHAR(120) NOT NULL,
    email VARCHAR(150) NOT NULL UNIQUE,
    phone VARCHAR(20) UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role ENUM('customer', 'analyst', 'admin') NOT NULL DEFAULT 'customer',
    status ENUM('active', 'inactive', 'locked') NOT NULL DEFAULT 'active',
    email_verified_at DATETIME NULL,
    last_login_at DATETIME NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_users_role_status (role, status)
) ENGINE=InnoDB;

-- 2. CUSTOMERS
CREATE TABLE customers (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL UNIQUE,
    date_of_birth DATE NULL,
    address TEXT NULL,
    city VARCHAR(100) NULL,
    state VARCHAR(100) NULL,
    postal_code VARCHAR(15) NULL,
    occupation VARCHAR(100) NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_customers_user
        FOREIGN KEY (user_id) REFERENCES users(id)
        ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE=InnoDB;

-- 3. ACCOUNTS
CREATE TABLE accounts (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    customer_id BIGINT UNSIGNED NOT NULL,
    account_number VARCHAR(30) NOT NULL UNIQUE,
    account_type ENUM('savings', 'current') NOT NULL DEFAULT 'savings',
    balance DECIMAL(15,2) UNSIGNED NOT NULL DEFAULT 0.00,
    currency CHAR(3) NOT NULL DEFAULT 'INR',
    status ENUM('active', 'frozen', 'closed') NOT NULL DEFAULT 'active',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_accounts_customer
        FOREIGN KEY (customer_id) REFERENCES customers(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    INDEX idx_accounts_customer_status (customer_id, status)
) ENGINE=InnoDB;

-- 4. CARDS
CREATE TABLE cards (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    account_id BIGINT UNSIGNED NOT NULL,
    card_token VARCHAR(64) NOT NULL UNIQUE,
    card_last_four CHAR(4) NOT NULL,
    card_type ENUM('debit', 'credit') NOT NULL DEFAULT 'debit',
    expiry_month TINYINT UNSIGNED NOT NULL,
    expiry_year SMALLINT UNSIGNED NOT NULL,
    status ENUM('active', 'blocked', 'expired') NOT NULL DEFAULT 'active',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_cards_account
        FOREIGN KEY (account_id) REFERENCES accounts(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    INDEX idx_cards_account_status (account_id, status)
) ENGINE=InnoDB;

-- 5. BENEFICIARIES
CREATE TABLE beneficiaries (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    owner_account_id BIGINT UNSIGNED NOT NULL,
    beneficiary_account_id BIGINT UNSIGNED NULL,
    beneficiary_name VARCHAR(120) NOT NULL,
    beneficiary_account_number VARCHAR(30) NOT NULL,
    nickname VARCHAR(80) NULL,
    status ENUM('active', 'blocked') NOT NULL DEFAULT 'active',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_beneficiaries_owner
        FOREIGN KEY (owner_account_id) REFERENCES accounts(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT fk_beneficiaries_target
        FOREIGN KEY (beneficiary_account_id) REFERENCES accounts(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    INDEX idx_beneficiaries_owner (owner_account_id)
) ENGINE=InnoDB;

-- 6. SIMULATION RUNS
CREATE TABLE simulation_runs (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    started_by BIGINT UNSIGNED NOT NULL,
    scenario_name VARCHAR(100) NOT NULL,
    status ENUM('running', 'paused', 'completed', 'stopped', 'failed')
        NOT NULL DEFAULT 'running',
    transactions_target INT UNSIGNED NOT NULL DEFAULT 0,
    transactions_generated INT UNSIGNED NOT NULL DEFAULT 0,
    speed_per_minute INT UNSIGNED NOT NULL DEFAULT 10,
    started_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    ended_at DATETIME NULL,
    CONSTRAINT fk_simulation_user
        FOREIGN KEY (started_by) REFERENCES users(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    INDEX idx_simulation_status (status, started_at)
) ENGINE=InnoDB;

-- 7. TRANSACTIONS
CREATE TABLE transactions (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    transaction_reference VARCHAR(50) NOT NULL UNIQUE,
    idempotency_key VARCHAR(100) NOT NULL UNIQUE,
    sender_account_id BIGINT UNSIGNED NOT NULL,
    receiver_account_id BIGINT UNSIGNED NOT NULL,
    beneficiary_id BIGINT UNSIGNED NULL,
    initiated_by BIGINT UNSIGNED NOT NULL,
    simulation_run_id BIGINT UNSIGNED NULL,
    source ENUM('manual', 'simulator') NOT NULL DEFAULT 'manual',
    amount DECIMAL(15,2) UNSIGNED NOT NULL,
    currency CHAR(3) NOT NULL DEFAULT 'INR',
    description VARCHAR(255) NULL,
    status ENUM(
        'pending',
        'verification_required',
        'held',
        'approved',
        'processing',
        'completed',
        'rejected',
        'failed',
        'cancelled'
    ) NOT NULL DEFAULT 'pending',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    processed_at DATETIME NULL,
    CONSTRAINT fk_transactions_sender
        FOREIGN KEY (sender_account_id) REFERENCES accounts(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT fk_transactions_receiver
        FOREIGN KEY (receiver_account_id) REFERENCES accounts(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT fk_transactions_beneficiary
        FOREIGN KEY (beneficiary_id) REFERENCES beneficiaries(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT fk_transactions_user
        FOREIGN KEY (initiated_by) REFERENCES users(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT fk_transactions_simulation
        FOREIGN KEY (simulation_run_id) REFERENCES simulation_runs(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    INDEX idx_transactions_sender (sender_account_id, created_at),
    INDEX idx_transactions_receiver (receiver_account_id, created_at),
    INDEX idx_transactions_status (status, created_at),
    INDEX idx_transactions_amount (amount)
) ENGINE=InnoDB;

-- 8. LEDGER ENTRIES
CREATE TABLE ledger_entries (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    transaction_id BIGINT UNSIGNED NOT NULL,
    account_id BIGINT UNSIGNED NOT NULL,
    entry_type ENUM('debit', 'credit') NOT NULL,
    amount DECIMAL(15,2) UNSIGNED NOT NULL,
    balance_after DECIMAL(15,2) UNSIGNED NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_ledger_transaction
        FOREIGN KEY (transaction_id) REFERENCES transactions(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT fk_ledger_account
        FOREIGN KEY (account_id) REFERENCES accounts(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    INDEX idx_ledger_transaction (transaction_id),
    INDEX idx_ledger_account (account_id, created_at)
) ENGINE=InnoDB;

-- 9. FRAUD RULES
CREATE TABLE fraud_rules (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    rule_code VARCHAR(50) NOT NULL UNIQUE,
    rule_name VARCHAR(120) NOT NULL,
    description TEXT NULL,
    rule_type VARCHAR(60) NOT NULL,
    configuration JSON NULL,
    risk_score INT UNSIGNED NOT NULL DEFAULT 0,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_fraud_rules_active (is_active)
) ENGINE=InnoDB;

-- 10. RISK ASSESSMENTS
CREATE TABLE risk_assessments (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    transaction_id BIGINT UNSIGNED NOT NULL UNIQUE,
    risk_score DECIMAL(5,2) UNSIGNED NOT NULL DEFAULT 0.00,
    decision ENUM(
        'approve',
        'verify',
        'hold',
        'reject'
    ) NOT NULL,
    explanation TEXT NULL,
    assessed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_risk_transaction
        FOREIGN KEY (transaction_id) REFERENCES transactions(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    INDEX idx_risk_decision (decision, assessed_at)
) ENGINE=InnoDB;

-- 11. RISK ASSESSMENT RULES
CREATE TABLE risk_assessment_rules (
    risk_assessment_id BIGINT UNSIGNED NOT NULL,
    fraud_rule_id BIGINT UNSIGNED NOT NULL,
    score_contribution INT UNSIGNED NOT NULL DEFAULT 0,
    triggered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (risk_assessment_id, fraud_rule_id),
    CONSTRAINT fk_rar_assessment
        FOREIGN KEY (risk_assessment_id) REFERENCES risk_assessments(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT fk_rar_rule
        FOREIGN KEY (fraud_rule_id) REFERENCES fraud_rules(id)
        ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE=InnoDB;

-- 12. FRAUD ALERTS
CREATE TABLE fraud_alerts (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    transaction_id BIGINT UNSIGNED NOT NULL,
    risk_assessment_id BIGINT UNSIGNED NOT NULL,
    severity ENUM('low', 'medium', 'high', 'critical') NOT NULL,
    status ENUM('open', 'investigating', 'resolved', 'dismissed')
        NOT NULL DEFAULT 'open',
    alert_message TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_alert_transaction
        FOREIGN KEY (transaction_id) REFERENCES transactions(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT fk_alert_assessment
        FOREIGN KEY (risk_assessment_id) REFERENCES risk_assessments(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    INDEX idx_alert_status_severity (status, severity, created_at)
) ENGINE=InnoDB;

-- 13. INVESTIGATION CASES
CREATE TABLE investigation_cases (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    alert_id BIGINT UNSIGNED NOT NULL UNIQUE,
    assigned_to BIGINT UNSIGNED NULL,
    status ENUM('open', 'in_review', 'resolved', 'escalated')
        NOT NULL DEFAULT 'open',
    resolution ENUM(
        'confirmed_fraud',
        'false_positive',
        'legitimate',
        'inconclusive'
    ) NULL,
    resolution_notes TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    resolved_at DATETIME NULL,
    CONSTRAINT fk_cases_alert
        FOREIGN KEY (alert_id) REFERENCES fraud_alerts(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT fk_cases_analyst
        FOREIGN KEY (assigned_to) REFERENCES users(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    INDEX idx_cases_assigned_status (assigned_to, status)
) ENGINE=InnoDB;

-- 14. CASE NOTES
CREATE TABLE case_notes (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    case_id BIGINT UNSIGNED NOT NULL,
    author_id BIGINT UNSIGNED NOT NULL,
    note TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_notes_case
        FOREIGN KEY (case_id) REFERENCES investigation_cases(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT fk_notes_author
        FOREIGN KEY (author_id) REFERENCES users(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    INDEX idx_notes_case (case_id, created_at)
) ENGINE=InnoDB;

-- 15. TRANSACTION EVENTS
CREATE TABLE transaction_events (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    transaction_id BIGINT UNSIGNED NOT NULL,
    previous_status VARCHAR(40) NULL,
    new_status VARCHAR(40) NOT NULL,
    changed_by BIGINT UNSIGNED NULL,
    reason TEXT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_events_transaction
        FOREIGN KEY (transaction_id) REFERENCES transactions(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT fk_events_user
        FOREIGN KEY (changed_by) REFERENCES users(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    INDEX idx_events_transaction (transaction_id, created_at)
) ENGINE=InnoDB;

-- 16. NOTIFICATIONS
CREATE TABLE notifications (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL,
    title VARCHAR(150) NOT NULL,
    message TEXT NOT NULL,
    notification_type VARCHAR(50) NOT NULL DEFAULT 'general',
    is_read BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_notifications_user
        FOREIGN KEY (user_id) REFERENCES users(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    INDEX idx_notifications_user_read (user_id, is_read, created_at)
) ENGINE=InnoDB;

-- 17. AUDIT LOGS
CREATE TABLE audit_logs (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NULL,
    action VARCHAR(100) NOT NULL,
    entity_type VARCHAR(80) NULL,
    entity_id BIGINT UNSIGNED NULL,
    ip_address VARCHAR(45) NULL,
    details JSON NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_audit_user
        FOREIGN KEY (user_id) REFERENCES users(id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    INDEX idx_audit_user (user_id, created_at),
    INDEX idx_audit_entity (entity_type, entity_id, created_at)
) ENGINE=InnoDB;