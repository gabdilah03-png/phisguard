<?php
/**
 * Konfigurasi koneksi database Supabase (PostgreSQL) untuk PhishGuard Agent.
 *
 * Nilai dibaca dari Environment Variables di Vercel
 * (Project > Settings > Environment Variables). Gunakan Transaction pooler.
 */

declare(strict_types=1);

define('DB_HOST', getenv('DB_HOST') ?: 'aws-1-ap-south-1.pooler.supabase.com');
define('DB_PORT', getenv('DB_PORT') ?: '6543');
define('DB_NAME', getenv('DB_NAME') ?: 'postgres');
define('DB_USER', getenv('DB_USER') ?: 'postgres.gbirzlblivfuwlpmnzlq');
define('DB_PASS', getenv('DB_PASS') ?: 'Phisguardkl6');
const DB_LABEL = 'Supabase';

/**
 * Mengembalikan instance PDO yang terhubung ke database Supabase.
 *
 * @throws PDOException jika koneksi ke PostgreSQL gagal.
 */
function getDbConnection(): PDO
{
    static $pdo = null;

    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $dsn = sprintf(
        'pgsql:host=%s;port=%s;dbname=%s;sslmode=require',
        DB_HOST,
        DB_PORT,
        DB_NAME
    );

    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => true,
    ]);

    return $pdo;
}

/**
 * Mengirim respons HTTP dalam format JSON dan menghentikan eksekusi skrip.
 *
 * @param array<string, mixed> $payload
 */
function sendJsonResponse(array $payload, int $statusCode = 200): void
{
    http_response_code($statusCode);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate');

    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}
