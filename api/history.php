<?php


declare(strict_types=1);

require_once __DIR__ . '/../config/database.php';

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    sendJsonResponse([
        'success' => false,
        'error' => 'Method tidak diizinkan. Gunakan GET.',
    ], 405);
}

$limit = isset($_GET['limit']) ? (int) $_GET['limit'] : 10;
$limit = max(1, min($limit, 50));

try {
    $pdo = getDbConnection();

    $totalScans = (int) $pdo->query('SELECT COUNT(*) FROM scan_history')->fetchColumn();

    $stmt = $pdo->prepare(
        'SELECT id, input_url, domain, score, category, response_time_ms, scanned_at
         FROM scan_history
         ORDER BY scanned_at DESC, id DESC
         LIMIT :limit'
    );
    $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
    $stmt->execute();

    sendJsonResponse([
        'success' => true,
        'databaseConnected' => true,
        'database' => DB_NAME,
        'totalScans' => $totalScans,
        'items' => $stmt->fetchAll(),
    ]);
} catch (Throwable $e) {
    sendJsonResponse([
        'success' => false,
        'databaseConnected' => false,
        'error' => 'Gagal mengambil riwayat dari database.',
        'details' => $e->getMessage(),
    ], 500);
}
