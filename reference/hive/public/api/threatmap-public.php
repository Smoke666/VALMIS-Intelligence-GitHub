<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('Access-Control-Allow-Origin: https://portal.example.invalid');

const VNI_CACHE =
    '/srv/valmis/runtime/threatmap/next/public.json';

const VNI_GATE =
    '/srv/valmis/runtime/threatmap/next/publish-country-aggregates';

function tm_error(int $status, string $message): void
{
    http_response_code($status);
    echo json_encode(['error' => $message]);
    exit;
}

function tm_timestamp($value): int
{
    if (!is_string($value) || strlen($value) > 64) {
        throw new RuntimeException('Invalid timestamp');
    }

    $timestamp = strtotime($value);

    if ($timestamp === false) {
        throw new RuntimeException('Invalid timestamp');
    }

    return $timestamp;
}

function tm_count($value): int
{
    if (!is_int($value) || $value < 0) {
        throw new RuntimeException('Invalid count');
    }

    return $value;
}

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

if (!in_array($method, ['GET', 'HEAD'], true)) {
    header('Allow: GET, HEAD');
    tm_error(405, 'Method not allowed');
}

$period = $_GET['period'] ?? '24h';

$windows = [
    '24h' => 86400,
    '7d' => 604800,
    '30d' => 2592000,
];

if (!is_string($period) || !isset($windows[$period])) {
    tm_error(400, 'Invalid period');
}

try {
    $gate = @file_get_contents(VNI_GATE);

    if ($gate === false ||
        trim($gate) !== 'vni-country-aggregates-v1') {
        throw new RuntimeException('Publication disabled');
    }

    $raw = @file_get_contents(
        VNI_CACHE,
        false,
        null,
        0,
        1048577
    );

    if ($raw === false ||
        strlen($raw) === 0 ||
        strlen($raw) > 1048576) {
        throw new RuntimeException('Invalid cache');
    }

    $snapshot = json_decode(
        $raw,
        true,
        64,
        JSON_THROW_ON_ERROR
    );

    if (($snapshot['source'] ?? '') !==
        'VALMIS Network Intelligence') {
        throw new RuntimeException('Unexpected source');
    }

    if (($snapshot['mode'] ?? '') !== 'preview' ||
        ($snapshot['publication_enabled'] ?? null) !== false) {
        throw new RuntimeException('Unexpected upstream mode');
    }

    $now = time();
    $generated = tm_timestamp($snapshot['generated_at'] ?? null);

    if ($generated > $now + 60 ||
        $now - $generated > 900) {
        throw new RuntimeException('Stale cache');
    }

    $data = $snapshot['periods'][$period] ?? null;

    if (!is_array($data) ||
        ($data['period'] ?? null) !== $period) {
        throw new RuntimeException('Missing period');
    }

    $start = tm_timestamp(
        $data['history_available_from'] ?? null
    );

    $last = tm_timestamp(
        $data['history_available_until'] ?? null
    );

    if ($start > $last ||
        $last > $now + 60 ||
        $now - $last > 1800) {
        throw new RuntimeException('Stale telemetry');
    }

    $accept = tm_count($data['totals']['accept'] ?? null);
    $drop = tm_count($data['totals']['drop'] ?? null);

    $rows = $data['countries'] ?? null;

    if (!is_array($rows) || count($rows) > 60) {
        throw new RuntimeException('Invalid countries');
    }

    $countries = [];
    $seen = [];
    $mappedAccept = 0;
    $mappedDrop = 0;

    foreach ($rows as $row) {
        $country = $row['country'] ?? '';

        if (!is_string($country) ||
            !preg_match('/^[A-Z]{2}$/D', $country) ||
            isset($seen[$country])) {
            throw new RuntimeException('Invalid country');
        }

        $seen[$country] = true;

        $a = tm_count($row['accept'] ?? null);
        $d = tm_count($row['drop'] ?? null);

        if ($a + $d < 20) {
            continue;
        }

        $lat = $row['lat'] ?? null;
        $lon = $row['lon'] ?? null;

        if (!is_numeric($lat) || !is_numeric($lon)) {
            continue;
        }

        $lat = (float) $lat;
        $lon = (float) $lon;

        if (!is_finite($lat) || !is_finite($lon) ||
            abs($lat) > 90 || abs($lon) > 180) {
            continue;
        }

        $mappedAccept += $a;
        $mappedDrop += $d;

        $countries[] = [
            'country' => $country,
            'lat' => $lat,
            'lon' => $lon,
            'accept' => $a,
            'drop' => $d,
        ];
    }

    if ($mappedAccept > $accept || $mappedDrop > $drop) {
        throw new RuntimeException('Inconsistent totals');
    }

    $partial =
        ($data['history_partial'] ?? true) !== false ||
        $start > $generated - $windows[$period];

    $response = [
        'source' => 'VALMIS Network Intelligence',
        'period' => $period,
        'updated_at' => gmdate('c', $generated),
        'scope' => 'Global-source inbound WAN events',
        'geography_complete' => false,
        'history_partial' => $partial,
        'history_available_from' => gmdate('c', $start),
        'history_available_until' => gmdate('c', $last),
        'totals' => [
            'accept' => $accept,
            'drop' => $drop,
        ],
        'countries' => $countries,
    ];

    http_response_code(200);

    if ($method !== 'HEAD') {
        echo json_encode(
            $response,
            JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR
        );
    }

} catch (Throwable $e) {
    tm_error(503, 'Threat map data temporarily unavailable');
}
