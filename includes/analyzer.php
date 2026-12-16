<?php
declare(strict_types=1);

const PHISHING_TEST_URLS = [
    'http://testsafebrowsing.appspot.com/s/phishing.html',
    'https://testsafebrowsing.appspot.com/s/phishing.html',
];

const MALWARE_TEST_URLS = [
    'http://testsafebrowsing.appspot.com/s/malware.html',
    'https://testsafebrowsing.appspot.com/s/malware.html',
];

/**
 * 
 *
 * @return array{valid: bool, url?: string, hostname?: string, message?: string}
 */
function validateUrlInput(string $input): array
{
    $url = trim($input);

    if ($url === '') {
        return [
            'valid' => false,
            'message' => 'Silakan masukkan alamat website terlebih dahulu.',
        ];
    }

    if (preg_match('/\s/', $url) === 1) {
        return [
            'valid' => false,
            'message' => 'Format URL tidak valid. Periksa kembali alamat website.',
        ];
    }

    if (!preg_match('/^https?:\/\//i', $url)) {
        $url = 'https://' . $url;
    }

    $parts = parse_url($url);
    if ($parts === false || empty($parts['scheme']) || empty($parts['host'])) {
        return [
            'valid' => false,
            'message' => 'Format URL tidak valid. Periksa kembali alamat website.',
        ];
    }

    $scheme = strtolower($parts['scheme']);
    if ($scheme !== 'http' && $scheme !== 'https') {
        return [
            'valid' => false,
            'message' => 'Protokol URL tidak diperbolehkan.',
        ];
    }

    $hostname = strtolower($parts['host']);
    if (!str_contains($hostname, '.') || str_starts_with($hostname, '.') || str_ends_with($hostname, '.')) {
        return [
            'valid' => false,
            'message' => 'Nama domain tidak valid.',
        ];
    }

    return [
        'valid' => true,
        'url' => rebuildCanonicalUrl($parts, $scheme, $hostname),
        'hostname' => $hostname,
    ];
}

/**
 * 
 *
 * @param array<string, mixed> $parts
 */
function rebuildCanonicalUrl(array $parts, string $scheme, string $hostname): string
{
    $userInfo = '';
    if (isset($parts['user'])) {
        $userInfo = $parts['user'];
        if (isset($parts['pass'])) {
            $userInfo .= ':' . $parts['pass'];
        }
        $userInfo .= '@';
    }

    $port = isset($parts['port']) ? ':' . (int) $parts['port'] : '';
    $path = $parts['path'] ?? '/';
    if ($path === '') {
        $path = '/';
    }
    $query = isset($parts['query']) && $parts['query'] !== '' ? '?' . $parts['query'] : '';
    $fragment = isset($parts['fragment']) && $parts['fragment'] !== '' ? '#' . $parts['fragment'] : '';

    return $scheme . '://' . $userInfo . $hostname . $port . $path . $query . $fragment;
}


function normalizeUrlForComparison(string $input): ?string
{
    $parts = parse_url($input);
    if ($parts === false || empty($parts['scheme']) || empty($parts['host'])) {
        return null;
    }

    $scheme = strtolower($parts['scheme']);
    if ($scheme !== 'http' && $scheme !== 'https') {
        return null;
    }

    $hostname = strtolower($parts['host']);
    $portPart = '';
    if (isset($parts['port'])) {
        $port = (int) $parts['port'];
        $isDefaultPort = ($scheme === 'http' && $port === 80) || ($scheme === 'https' && $port === 443);
        if (!$isDefaultPort) {
            $portPart = ':' . $port;
        }
    }

    $path = $parts['path'] ?? '/';
    $pathname = rtrim($path, '/');
    if ($pathname === '') {
        $pathname = '/';
    }

    $search = isset($parts['query']) && $parts['query'] !== '' ? '?' . $parts['query'] : '';

    return $hostname . $portPart . $pathname . $search;
}


function isIpv4Address(string $hostname): bool
{
    return filter_var($hostname, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
}

/**
 * 
 *
 * @return array<string, mixed>
 */
function analyzeUrlCharacteristics(string $url): array
{
    $parts = parse_url($url);
    $hostname = strtolower((string) ($parts['host'] ?? ''));
    $scheme = strtolower((string) ($parts['scheme'] ?? ''));

    $ipAddress = isIpv4Address($hostname);
    $containsAtSymbol = str_contains($url, '@');
    $longUrl = strlen($url) > 100;

    $subdomainCount = 0;
    if (!$ipAddress && $hostname !== '') {
        $domainParts = explode('.', $hostname);
        $subdomainCount = max(0, count($domainParts) - 2);
    }

    return [
        'hostname' => $hostname,
        'ipAddress' => $ipAddress,
        'containsAtSymbol' => $containsAtSymbol,
        'longURL' => $longUrl,
        'subdomainCount' => $subdomainCount,
        'unusualSubdomain' => $subdomainCount > 3,
        'usesHTTPS' => $scheme === 'https',
    ];
}

/**
 * 
 *
 * @return array<string, array{rule_code: string, rule_name: string, description: string, score_weight: int, is_active: int}>
 */
function loadDetectionRules(PDO $pdo): array
{
    $stmt = $pdo->query('SELECT rule_code, rule_name, description, score_weight, is_active FROM detection_rules');
    $rules = [];

    foreach ($stmt->fetchAll() as $row) {
        $rules[$row['rule_code']] = [
            'rule_code' => (string) $row['rule_code'],
            'rule_name' => (string) $row['rule_name'],
            'description' => (string) $row['description'],
            'score_weight' => (int) $row['score_weight'],
            'is_active' => (int) $row['is_active'],
        ];
    }

    return $rules;
}

/**
 * 
 *
 * @param string[] $list
 */
function matchesNormalizedUrlList(string $normalizedUrl, array $list): bool
{
    foreach ($list as $item) {
        if (normalizeUrlForComparison($item) === $normalizedUrl) {
            return true;
        }
    }

    return false;
}

/**
 * 
 *
 * @param array<string, mixed> $analysis
 * @return array{category: string, score: int, referenceStatus: string, reasons: string[]}
 */
function evaluateUrlRules(PDO $pdo, string $url, ?string $normalizedUrl, array $analysis): array
{
    if ($normalizedUrl !== null && matchesNormalizedUrlList($normalizedUrl, PHISHING_TEST_URLS)) {
        return [
            'category' => 'Terindikasi Phishing - URL Uji',
            'score' => 100,
            'referenceStatus' => 'URL uji Google Safe Browsing; bukan bukti bahwa seluruh website pada domain tersebut berbahaya.',
            'reasons' => [
                'URL cocok dengan alamat pengujian phishing Google Safe Browsing.',
                'Ini adalah alamat pengujian, bukan bukti bahwa seluruh website pada domain tersebut berbahaya.',
            ],
        ];
    }

    if ($normalizedUrl !== null && matchesNormalizedUrlList($normalizedUrl, MALWARE_TEST_URLS)) {
        return [
            'category' => 'Terindikasi Malware - URL Uji',
            'score' => 100,
            'referenceStatus' => 'URL uji malware Google Safe Browsing; bukan bukti bahwa seluruh website pada domain tersebut berbahaya.',
            'reasons' => [
                'URL cocok dengan alamat pengujian malware Google Safe Browsing.',
                'Ini adalah alamat pengujian, bukan bukti bahwa seluruh website pada domain tersebut berbahaya.',
            ],
        ];
    }

    $rules = loadDetectionRules($pdo);
    $isRuleActive = static function (string $code) use ($rules): bool {
        return !isset($rules[$code]) || $rules[$code]['is_active'] === 1;
    };
    $ruleWeight = static function (string $code, int $default) use ($rules): int {
        return isset($rules[$code]) ? $rules[$code]['score_weight'] : $default;
    };

    $verifiedCount = (int) $pdo->query("SELECT COUNT(*) FROM phishing_references WHERE status = 'verified'")->fetchColumn();

    if ($normalizedUrl !== null && $isRuleActive('R-05')) {
        $refStmt = $pdo->prepare(
            "SELECT id, source FROM phishing_references WHERE lower(normalized_url) = lower(:normalized_url) AND status = 'verified' LIMIT 1"
        );
        $refStmt->execute([':normalized_url' => $normalizedUrl]);
        $matchedRef = $refStmt->fetch();

        if ($matchedRef !== false) {
            return [
                'category' => 'Terindikasi Phishing',
                'score' => $ruleWeight('R-05', 100),
                'referenceStatus' => 'Cocok dengan referensi phishing aktual yang terverifikasi di database.',
                'reasons' => [
                    'R-05: URL cocok dengan daftar referensi phishing yang telah diverifikasi (sumber: ' . ($matchedRef['source'] ?? 'database') . ').',
                ],
            ];
        }
    }

    $score = 0;
    $reasons = [];

    if ($analysis['ipAddress'] && $isRuleActive('R-01')) {
        $score += $ruleWeight('R-01', 2);
        $reasons[] = 'R-01: Website menggunakan alamat IP langsung sebagai host.';
    }

    if ($analysis['containsAtSymbol'] && $isRuleActive('R-02')) {
        $score += $ruleWeight('R-02', 2);
        $reasons[] = 'R-02: URL mengandung informasi login atau simbol @ pada bagian alamat.';
    }

    if ($analysis['longURL'] && $isRuleActive('R-03-LEN')) {
        $score += $ruleWeight('R-03-LEN', 1);
        $reasons[] = 'R-03: Panjang URL lebih dari 100 karakter.';
    }

    if ($analysis['unusualSubdomain'] && $isRuleActive('R-03-SUB')) {
        $score += $ruleWeight('R-03-SUB', 1);
        $reasons[] = 'R-03: URL memiliki lebih dari 3 subdomain.';
    }

    if (!$analysis['usesHTTPS']) {
        if ($isRuleActive('R-06')) {
            $score += $ruleWeight('R-06', 1);
        }
        $reasons[] = 'R-06: URL menggunakan HTTP, bukan HTTPS. Ini hanya indikator tambahan.';
    } else {
        $reasons[] = 'R-06: URL menggunakan HTTPS. Namun, HTTPS tidak menjamin website tepercaya.';
    }

    $category = $score >= 3 ? 'Mencurigakan' : 'Tidak Ditemukan Indikasi Phishing';

    $referenceStatus = $verifiedCount === 0
        ? 'Daftar referensi terverifikasi di database masih kosong; kecocokan belum dapat dipastikan.'
        : 'Tidak cocok dengan daftar referensi phishing terverifikasi (' . $verifiedCount . ' URL terdaftar).';

    return [
        'category' => $category,
        'score' => $score,
        'referenceStatus' => $referenceStatus,
        'reasons' => $reasons,
    ];
}


function getRecommendationByCategory(string $category): string
{
    if (
        $category === 'Terindikasi Phishing' ||
        $category === 'Terindikasi Phishing - URL Uji' ||
        $category === 'Terindikasi Malware - URL Uji'
    ) {
        return 'Hindari membuka tautan dan jangan memasukkan kata sandi atau informasi pribadi. Verifikasi melalui kanal resmi.';
    }

    if ($category === 'Mencurigakan') {
        return 'Periksa kembali nama domain dan sumber tautan. Jangan memasukkan data pribadi sebelum memastikan keasliannya.';
    }

    return 'Tidak ditemukan indikasi berdasarkan aturan yang tersedia. Tetap periksa alamat domain dan pastikan sumber website tepercaya.';
}

/**
 * 
 *
 * @param array<string, mixed> $analysis
 * @param array<string, mixed> $evaluation
 */
function saveScanHistory(
    PDO $pdo,
    string $inputUrl,
    ?string $normalizedUrl,
    array $analysis,
    array $evaluation,
    float $responseTimeMs
): int {
    $stmt = $pdo->prepare(
        'INSERT INTO scan_history (
            input_url,
            normalized_url,
            domain,
            is_ip_address,
            contains_at_symbol,
            is_long_url,
            subdomain_count,
            unusual_subdomain,
            uses_https,
            score,
            category,
            reference_status,
            reasons,
            response_time_ms
        ) VALUES (
            :input_url,
            :normalized_url,
            :domain,
            :is_ip_address,
            :contains_at_symbol,
            :is_long_url,
            :subdomain_count,
            :unusual_subdomain,
            :uses_https,
            :score,
            :category,
            :reference_status,
            :reasons,
            :response_time_ms
        ) RETURNING id'
    );

    $stmt->execute([
        ':input_url' => $inputUrl,
        ':normalized_url' => $normalizedUrl !== null ? substr($normalizedUrl, 0, 500) : null,
        ':domain' => substr((string) $analysis['hostname'], 0, 255),
        ':is_ip_address' => $analysis['ipAddress'] ? 1 : 0,
        ':contains_at_symbol' => $analysis['containsAtSymbol'] ? 1 : 0,
        ':is_long_url' => $analysis['longURL'] ? 1 : 0,
        ':subdomain_count' => (int) $analysis['subdomainCount'],
        ':unusual_subdomain' => $analysis['unusualSubdomain'] ? 1 : 0,
        ':uses_https' => $analysis['usesHTTPS'] ? 1 : 0,
        ':score' => (int) $evaluation['score'],
        ':category' => (string) $evaluation['category'],
        ':reference_status' => (string) $evaluation['referenceStatus'],
        ':reasons' => json_encode($evaluation['reasons'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
        ':response_time_ms' => round($responseTimeMs, 2),
    ]);

    return (int) $stmt->fetchColumn();
}
