<?php
require_once __DIR__.'/../../app/bootstrap.php';
require_admin();

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, private');
header('X-Content-Type-Options: nosniff');
header('X-Robots-Tag: noindex, nofollow');
header('Referrer-Policy: no-referrer');

session_write_close();

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    http_response_code(405);
    exit;
}

function param(string $key, string $default = ''): string {
    $value = $_GET[$key] ?? $default;
    return is_string($value) ? trim($value) : $default;
}

function respond(array $data): void {
    echo json_encode(
        $data,
        JSON_UNESCAPED_UNICODE |
        JSON_INVALID_UTF8_SUBSTITUTE |
        JSON_THROW_ON_ERROR
    );
    exit;
}

$periods = [
    '1h' => 3600,
    '6h' => 21600,
    '24h' => 86400,
    '7d' => 604800,
    '30d' => 2592000
];

$period = param('period', '7d');
$seconds = $periods[$period] ?? 604800;
$now = time();
$since = $now - $seconds;

// VALMIS_SOC_INTERACTION
$start = param('start');
$end = param('end');

if ($start !== '' || $end !== '') {
    if (!ctype_digit($start) || !ctype_digit($end)
        || strlen($start) > 10 || strlen($end) > 10
        || (int)$start >= (int)$end
        || (int)$start < $now - 2592000
        || (int)$end > $now + 1) {
        http_response_code(400);
        respond(['error' => 'Intervalle invalide']);
    }

    $since = (int)$start;
    $now = (int)$end - 1;
    $seconds = $now - $since + 1;
}

$conditions = ['h.ts >= :since', 'h.ts <= :until'];
$params = [':since' => $since, ':until' => $now];

$ip = param('ip');

if ($ip !== '') {
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        http_response_code(400);
        respond(['error' => 'Adresse IP invalide']);
    }

    $conditions[] = 'h.ip = :ip';
    $params[':ip'] = inet_ntop(inet_pton($ip));
}

$country = strtoupper(param('country'));

if (preg_match('/^[A-Z]{2}$/D', $country)) {
    $conditions[] = 'g.country_code = :country';
    $params[':country'] = $country;
}

$asn = param('asn');

if (ctype_digit($asn) && strlen($asn) <= 10) {
    $conditions[] = 'g.asn = :asn';
    $params[':asn'] = (int)$asn;
}

$status = param('status');

if (preg_match('/^[1-5][0-9]{2}$/D', $status)) {
    $conditions[] = 'h.status = :status';
    $params[':status'] = (int)$status;
}

$method = strtoupper(param('method'));

if (preg_match('/^[A-Z]{1,20}$/D', $method)) {
    $conditions[] = 'h.method = :method';
    $params[':method'] = $method;
}

$version = param('version');

if ($version === '4') {
    $conditions[] = "instr(h.ip, ':') = 0";
} elseif ($version === '6') {
    $conditions[] = "instr(h.ip, ':') > 0";
}

$organization = substr(param('organization'), 0, 100);

if ($organization !== '') {
    $conditions[] = 'instr(lower(g.organization), lower(:org)) > 0';
    $params[':org'] = $organization;
}

$where = implode(' AND ', $conditions);

$root = '/srv/valmis/runtime/intelligence';

try {
    $db = new PDO(
        'sqlite:'.$root.'/state/intelligence.sqlite',
        null,
        null,
        [
            PDO::SQLITE_ATTR_OPEN_FLAGS => PDO::SQLITE_OPEN_READONLY,
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC
        ]
    );

    $db->exec('PRAGMA busy_timeout=2000');
    $db->exec('PRAGMA trusted_schema=OFF');

    $geo = $root.'/cache/geoip/geoip.sqlite';

    $db->exec('ATTACH DATABASE '.$db->quote($geo).' AS geo');
    $db->exec('PRAGMA query_only=ON');

    $from = "
        FROM http_events h
        LEFT JOIN geo.ip_geolocation g ON g.ip = h.ip
        LEFT JOIN http_inspection i ON i.event_id = h.id
        WHERE $where
    ";

    $query = function(string $sql) use ($db, $params): array {
        $stmt = $db->prepare($sql);
        foreach ($params as $key => $value) {
            $stmt->bindValue(
                $key,
                $value,
                is_int($value) ? PDO::PARAM_INT : PDO::PARAM_STR
            );
        }
        $stmt->execute();
        return $stmt->fetchAll();
    };

    $stats = $query("
        SELECT
            COUNT(*) AS requests,
            COUNT(DISTINCT h.ip) AS ips,
            COUNT(DISTINCT g.country_code)
                FILTER (WHERE g.country_code != '') AS countries,
            COUNT(DISTINCT g.asn) AS networks,
            COUNT(DISTINCT h.ip)
                FILTER (WHERE g.country_code != '') AS resolved,
            COALESCE(SUM(h.status=403),0) AS denied,
            COALESCE(SUM(h.status=404),0) AS missing,
            COALESCE(SUM(h.status=429),0) AS limited,
            COALESCE(SUM(h.category='login_post'),0) AS login
        $from
    ")[0];

    $clients = $query("
        SELECT h.ip,
            MAX(g.country_code) AS country_code,
            MAX(g.country_name) AS country_name,
            MAX(g.city) AS city,
            MAX(g.asn) AS asn,
            MAX(g.organization) AS organization,
            COUNT(*) AS requests,
            SUM(h.status=404) AS missing,
            SUM(h.status=403) AS denied,
            SUM(h.status=429) AS limited,
            SUM(h.category='login_post') AS login,
            MIN(h.ts) AS first_seen,
            MAX(h.ts) AS last_seen
        $from
        GROUP BY h.ip
        ORDER BY requests DESC
        LIMIT 200
    ");

    $countries = $query("
        SELECT g.country_code AS code,
            MAX(g.country_name) AS name,
            COUNT(*) AS requests,
            COUNT(DISTINCT h.ip) AS ips
        $from AND g.country_code != ''
        GROUP BY g.country_code
        ORDER BY requests DESC
        LIMIT 250
    ");

    $networks = $query("
        SELECT g.asn,
            MAX(g.organization) AS name,
            COUNT(*) AS requests,
            COUNT(DISTINCT h.ip) AS ips
        $from AND g.asn IS NOT NULL
        GROUP BY g.asn
        ORDER BY requests DESC
        LIMIT 500
    ");

    $points = $query("
        SELECT ROUND(g.latitude,1) AS lat,
            ROUND(g.longitude,1) AS lon,
            COUNT(*) AS requests,
            COUNT(DISTINCT h.ip) AS ips,
            SUM(h.status=403) AS denied,
            SUM(h.status=429) AS limited,
            MAX(g.country_name) AS country
        $from
        AND g.latitude BETWEEN -90 AND 90
        AND g.longitude BETWEEN -180 AND 180
        GROUP BY ROUND(g.latitude,1), ROUND(g.longitude,1)
        ORDER BY requests DESC
        LIMIT 5000
    ");

    $bucket = $seconds <= 3600 ? 60 :
        ($seconds <= 21600 ? 300 :
        ($seconds <= 86400 ? 900 : 3600));

    $timeline = $query("
        SELECT CAST(h.ts/$bucket AS INTEGER)*$bucket AS ts,
            COUNT(*) AS requests,
            SUM(h.status=403) AS denied,
            SUM(h.status=404) AS missing,
            SUM(h.status=429) AS limited
        $from
        GROUP BY CAST(h.ts/$bucket AS INTEGER)
        ORDER BY ts
    ");

    $eventFilter = param('event_filter', 'all');

    $eventCondition = [
        'all' => '',
        'success' => ' AND h.status BETWEEN 200 AND 399',
        'errors' => ' AND h.status >= 400',
        '403' => ' AND h.status = 403',
        '429' => ' AND h.status = 429'
    ][$eventFilter] ?? '';

    // VALMIS_SOC_INVESTIGATION_PANEL
    $events = $query("
        SELECT h.id,h.ts,h.ip,h.host,h.method,h.path,h.status,
            g.country_code,g.asn,
            CASE WHEN i.event_id IS NULL
                THEN 0 ELSE 1
            END AS inspection_available,
            i.path_preview,
            i.query_present,
            i.query_count,
            i.encoded_request,
            i.target_length,
            i.indicators,
            i.risk_score,
            i.redacted
        $from
        $eventCondition
        ORDER BY h.ts DESC,h.id DESC
        LIMIT 200
    ");

    $sources = $query("
        SELECT h.referer_domain AS domain,
            COUNT(*) AS requests
        $from
        AND h.referer_domain != ''
        AND h.category IN ('public','veille')
        AND h.status BETWEEN 200 AND 399
        GROUP BY h.referer_domain
        ORDER BY requests DESC
        LIMIT 30
    ");

    $codes = $query("
        SELECT h.status, COUNT(*) AS requests
        $from
        GROUP BY h.status
        ORDER BY requests DESC
    ");

    $updated = $db->query("
        SELECT value FROM metadata
        WHERE key='updated_at'
    ")->fetchColumn();

    $edition = $db->query("
        SELECT value FROM geo.metadata
        WHERE key='edition'
    ")->fetchColumn();

    respond([
        'stats' => $stats,
        'clients' => $clients,
        'countries' => $countries,
        'networks' => $networks,
        'points' => $points,
        'timeline' => $timeline,
        'events' => $events,
        'sources' => $sources,
        'codes' => $codes,
        'updated' => $updated,
        'edition' => $edition,
        'since' => $since,
        'until' => $now,
        'bucket' => $bucket
    ]);

} catch (Throwable $error) {
    error_log('Valmis Intelligence API: database failure');
    http_response_code(503);
    respond(['error' => 'Données SOC temporairement indisponibles']);
}
