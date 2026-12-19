<?php
declare(strict_types=1);
require __DIR__ . '/../../app/bootstrap.php';
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
if (!admin()) { http_response_code(401); echo json_encode(['error'=>'Non authentifié']); exit; }
if ($_SERVER['REQUEST_METHOD'] !== 'POST') { http_response_code(405); header('Allow: POST'); echo json_encode(['error'=>'Méthode interdite']); exit; }
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if ($origin !== '') {
    $expected = 'https://' . ($_SERVER['HTTP_HOST'] ?? 'portal.example.invalid');
    if (!hash_equals($expected, $origin)) { http_response_code(403); echo json_encode(['error'=>'Origine interdite']); exit; }
}
$token = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
if (!is_string($token) || !hash_equals(csrf(), $token)) { http_response_code(403); echo json_encode(['error'=>'CSRF invalide']); exit; }
$raw = file_get_contents('php://input', false, null, 0, 4097);
if ($raw === false || strlen($raw) > 4096) { http_response_code(413); echo json_encode(['error'=>'Requête trop grande']); exit; }
$req = json_decode($raw, true);
if (!is_array($req)) { http_response_code(400); echo json_encode(['error'=>'JSON invalide']); exit; }
$route = $req['route'] ?? '';
$routes = ['geoip'=>['POST','geoip'], 'history'=>['GET','history'], 'dns'=>['POST','dns'], 'rdap'=>['POST','rdap'], 'enrich'=>['POST','enrich'], 'asn-summary'=>['GET','asn-summary']];
if (!is_string($route) || !isset($routes[$route])) { http_response_code(404); echo json_encode(['error'=>'Route inconnue']); exit; }
$method = $routes[$route][0];
$url = 'http://192.0.2.90:8095/api/v1/' . $routes[$route][1];
if ($route === 'geoip') {
    $ip = $req['ip'] ?? null;
    if (!is_string($ip) || filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
        http_response_code(400); echo json_encode(['error'=>'Adresse IP publique valide requise']); exit;
    }
    $payload = json_encode(['ip'=>$ip]);
} elseif ($route === 'enrich') {
    $ip = $req['ip'] ?? null;
    if (!is_string($ip) || filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
        http_response_code(400); echo json_encode(['error'=>'Adresse IP publique valide requise']); exit;
    }
    $payload = json_encode(['ip'=>$ip]);
} elseif ($route === 'dns' || $route === 'rdap') {
    $target = $req['target'] ?? null;
    if (!is_string($target) || strlen($target) > 253 || strlen($target) < 3 || preg_match('/[\x00-\x20\x7f\/\\\?#@]/', $target)) {
        http_response_code(400); echo json_encode(['error'=>'Cible invalide']); exit;
    }
    $validIp = filter_var($target, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
    $validDomain = preg_match('/^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/D', $target) === 1;
    if (!$validIp && !$validDomain) { http_response_code(400); echo json_encode(['error'=>'Domaine ou IP publique requis']); exit; }
    $payload = json_encode(['target'=>$target]);
} else {
    $limit = $req['limit'] ?? 20;
    $max = $route === 'asn-summary' ? 100 : 50;
    if (!is_int($limit) || $limit < 1 || $limit > $max) { http_response_code(400); echo json_encode(['error'=>'Limite invalide']); exit; }
    $url .= '?limit=' . $limit;
}
$ch = curl_init($url);
$opts = [CURLOPT_RETURNTRANSFER=>true, CURLOPT_CONNECTTIMEOUT=>3, CURLOPT_TIMEOUT=>12, CURLOPT_FOLLOWLOCATION=>false,
    CURLOPT_HTTPHEADER=>['Accept: application/json', 'Content-Type: application/json'], CURLOPT_MAXREDIRS=>0];
if ($method === 'POST') { $opts[CURLOPT_POST] = true; $opts[CURLOPT_POSTFIELDS] = $payload; }
curl_setopt_array($ch, $opts);
$data = curl_exec($ch);
$status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
curl_close($ch);
if ($data === false || $status !== 200 || strlen($data) > 1048576) { http_response_code(502); echo json_encode(['error'=>'Service GeoDataTool indisponible']); exit; }
$decoded = json_decode($data, true);
if (json_last_error() !== JSON_ERROR_NONE) { http_response_code(502); echo json_encode(['error'=>'Réponse API invalide']); exit; }
echo json_encode($decoded, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
