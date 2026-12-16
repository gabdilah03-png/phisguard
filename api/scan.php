<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/analyzer.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    sendJsonResponse([
        'success' => false,
        'error' => 'Method tidak diizinkan. Gunakan POST.',
    ], 405);
}

$startedAt = hrtime(true);

$rawBody = file_get_contents('php://input');
$payload = json_decode($rawBody ?: '', true);
$rawInput = '';

if (is_array($payload) && isset($payload['url'])) {
    $rawInput = (string) $payload['url'];
} elseif (isset($_POST['url'])) {
    $rawInput = (string) $_POST['url'];
}

$validation = validateUrlInput($rawInput);

if (!$validation['valid']) {
    $responseTimeMs = (hrtime(true) - $startedAt) / 1_000_000;

    sendJsonResponse([
        'success' => true,
        'valid' => false,
        'inputUrl' => trim($rawInput),
        'message' => $validation['message'],
        'responseTimeMs' => round($responseTimeMs, 2),
    ]);
}

$canonicalUrl = $validation['url'];
$normalizedUrl = normalizeUrlForComparison($canonicalUrl);
$analysis = analyzeUrlCharacteristics($canonicalUrl);

try {
    $pdo = getDbConnection();
    $evaluation = evaluateUrlRules($pdo, $canonicalUrl, $normalizedUrl, $analysis);
    $responseTimeMs = (hrtime(true) - $startedAt) / 1_000_000;

    $scanId = saveScanHistory(
        $pdo,
        $canonicalUrl,
        $normalizedUrl,
        $analysis,
        $evaluation,
        $responseTimeMs
    );

    sendJsonResponse([
        'success' => true,
        'valid' => true,
        'scanId' => $scanId,
        'savedToDatabase' => true,
        'url' => $canonicalUrl,
        'normalizedUrl' => $normalizedUrl,
        'analysis' => $analysis,
        'category' => $evaluation['category'],
        'score' => $evaluation['score'],
        'referenceStatus' => $evaluation['referenceStatus'],
        'reasons' => $evaluation['reasons'],
        'recommendation' => getRecommendationByCategory($evaluation['category']),
        'responseTimeMs' => round($responseTimeMs, 2),
    ]);
} catch (Throwable $e) {
    sendJsonResponse([
        'success' => false,
        'error' => 'Gagal terhubung ke database phishguard_db.',
        'details' => $e->getMessage(),
    ], 500);
}
