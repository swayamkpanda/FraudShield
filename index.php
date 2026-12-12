
<?php
require_once __DIR__ . '/config/session.php';

// Prevent browser caching of the public homepage.
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('Expires: 0');
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>FraudShield | Banking Fraud Detection & Prevention</title>

    <meta name="description" content="FraudShield is a simulated real-time banking fraud detection and prevention platform.">

    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            min-height: 100vh;
            font-family: Arial, Helvetica, sans-serif;
            background: #080d19;
            color: #f4f7ff;
            overflow-x: hidden;
        }

        .glow {
            position: fixed;
            width: 500px;
            height: 500px;
            background: #087bff;
            filter: blur(180px);
            opacity: .15;
            top: -200px;
            left: 35%;
            pointer-events: none;
        }

        header {
            height: 85px;
            padding: 0 8%;
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid #202b40;
            position: relative;
            z-index: 2;
        }

        .brand {
            display: flex;
            align-items: center;
            gap: 12px;
            font-size: 23px;
            font-weight: 800;
            letter-spacing: 1px;
        }

        .brand-icon {
            width: 42px;
            height: 42px;
            display: grid;
            place-items: center;
            background: #102b4c;
            border: 1px solid #168cff;
            border-radius: 12px;
            color: #35a8ff;
            font-size: 25px;
        }

        .brand span {
            color: #35a8ff;
        }

        .header-label {
            color: #8d9bb3;
            font-size: 11px;
            letter-spacing: 1.5px;
        }

        main {
            max-width: 1150px;
            margin: auto;
            padding: 85px 25px 65px;
            text-align: center;
            position: relative;
            z-index: 1;
        }

        .eyebrow {
            display: inline-block;
            padding: 10px 17px;
            border: 1px solid #244a70;
            border-radius: 30px;
            color: #61b7ff;
            background: #10243a;
            font-size: 11px;
            letter-spacing: 1.5px;
            margin-bottom: 28px;
        }

        h1 {
            font-size: clamp(38px, 6vw, 68px);
            line-height: 1.12;
            font-weight: 800;
            letter-spacing: -2px;
        }

        h1 span {
            color: #38a9ff;
        }

        .description {
            color: #9baac2;
            max-width: 650px;
            margin: 22px auto 48px;
            line-height: 1.8;
            font-size: 16px;
        }

        .portal-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 25px;
            max-width: 850px;
            margin: auto;
            text-align: left;
        }

        .portal-card {
            padding: 32px;
            background: linear-gradient(145deg, #141e30, #0e1625);
            border: 1px solid #283951;
            border-radius: 18px;
            transition: .3s ease;
        }

        .portal-card:hover {
            transform: translateY(-7px);
            border-color: #269cff;
            box-shadow: 0 15px 45px #006eff18;
        }

        .portal-icon {
            width: 58px;
            height: 58px;
            display: grid;
            place-items: center;
            border-radius: 15px;
            background: #102f50;
            color: #43adff;
            font-size: 27px;
            margin-bottom: 23px;
        }

        .admin-card .portal-icon {
            background: #30271a;
            color: #ffc46b;
        }

        .portal-card h2 {
            font-size: 23px;
            margin-bottom: 12px;
        }

        .portal-card p {
            min-height: 65px;
            color: #96a5bc;
            font-size: 14px;
            line-height: 1.7;
            margin-bottom: 25px;
        }

        .portal-actions {
            display: flex;
            gap: 12px;
            flex-wrap: wrap;
        }

        .btn {
            display: inline-block;
            text-decoration: none;
            text-align: center;
            padding: 13px 19px;
            border-radius: 8px;
            font-size: 13px;
            font-weight: 700;
            transition: .2s;
        }

        .btn-primary {
            color: white;
            background: #168ee8;
        }

        .btn-primary:hover {
            background: #0877ca;
        }

        .btn-secondary {
            color: #d9e8f8;
            border: 1px solid #40516a;
        }

        .btn-secondary:hover {
            background: #202d41;
        }

        .admin-card .btn-primary {
            background: #bd8134;
        }

        .admin-card .btn-primary:hover {
            background: #a56b24;
        }

        .security-note {
            margin-top: 45px;
            color: #74849e;
            font-size: 12px;
            line-height: 1.7;
        }

        footer {
            text-align: center;
            padding: 25px;
            border-top: 1px solid #202b40;
            color: #718099;
            font-size: 12px;
            line-height: 1.8;
        }

        @media(max-width: 650px) {
            header {
                padding: 0 20px;
            }

            .header-label {
                display: none;
            }

            main {
                padding-top: 55px;
            }

            .portal-grid {
                grid-template-columns: 1fr;
            }

            .portal-card {
                padding: 25px;
            }
        }
    </style>
</head>

<body>

<div class="glow"></div>

<header>
    <div class="brand">
        <div class="brand-icon">⬡</div>
        FRAUD<span>SHIELD</span>
    </div>

    <div class="header-label">
        BANKING SECURITY SIMULATION SYSTEM
    </div>
</header>

<main>

    <div class="eyebrow">
        REAL-TIME FRAUD DETECTION & PREVENTION
    </div>

    <h1>
        Secure Transactions.<br>
        <span>Smarter Protection.</span>
    </h1>

    <p class="description">
        Welcome to FraudShield, a simulated banking fraud detection
        and prevention platform. Monitor transactions, detect suspicious
        activities and protect accounts through intelligent risk assessment.
    </p>

    <section class="portal-grid">

        <!-- CUSTOMER PORTAL -->
        <div class="portal-card">

            <div class="portal-icon">♙</div>

            <h2>Customer Portal</h2>

            <p>
                Access your banking dashboard, manage simulated transfers,
                monitor transaction history and stay informed about security alerts.
            </p>

            <div class="portal-actions">

                <a href="login.php" class="btn btn-primary">
                    Customer Login
                </a>

                <a href="register.php" class="btn btn-secondary">
                    Create Account
                </a>

            </div>
        </div>

        <!-- ADMIN PORTAL -->
        <div class="portal-card admin-card">

            <div class="portal-icon">⬡</div>

            <h2>Admin Portal</h2>

            <p>
                Manage customers, accounts, analysts, fraud detection rules,
                alerts, reports and system operations.
            </p>

            <div class="portal-actions">

                <a href="admin/login.php" class="btn btn-primary">
                    Administrator Login
                </a>

            </div>
        </div>

    </section>

    <p class="security-note">
        All transactions on this platform are simulated.<br>
        No real money or banking services are involved.
    </p>

</main>

<footer>
    © <?= date('Y') ?> FraudShield. All Rights Reserved.
    <br>
    Detect Early. Prevent Instantly. Protect Every Transaction.
</footer>

</body>
</html>
