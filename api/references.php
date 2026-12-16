<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/database.php';

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    sendJsonResponse([
        'success' => false,
        'error' => 'Method tidak diizinkan. Gunakan GET.',
    ], 405);
}

try {
    $pdo = getDbConnection();

    $refStmt = $pdo->query(
        "SELECT id, url, normalized_url, domain, source, status, created_at
         FROM phishing_references
         WHERE status = 'verified'
         ORDER BY id DESC"
    );

    $ruleStmt = $pdo->query(
        'SELECT rule_code, rule_name, description, score_weight, is_active
         FROM detection_rules
         ORDER BY id ASC'
    );

    sendJsonResponse([
        'success' => true,
        'database' => DB_NAME,
        'references' => $refStmt->fetchAll(),
        'rules' => $ruleStmt->fetchAll(),
    ]);
} catch (Throwable $e) {
    sendJsonResponse([
        'success' => false,
        'error' => 'Gagal membaca data referensi dan aturan dari database.',
        'details' => $e->getMessage(),
    ], 500);
}
