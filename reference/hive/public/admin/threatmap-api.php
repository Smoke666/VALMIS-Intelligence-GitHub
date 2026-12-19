<?php
declare(strict_types=1);
require __DIR__ . '/../../app/bootstrap.php';
if (!admin()) { http_response_code(401); header('Content-Type: application/json'); echo json_encode(['error'=>'Unauthorized']); exit; }
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
$routes = ['health','summary','sources','ports'];
$route = (string)($_GET['route'] ?? '');
if (!in_array($route, $routes, true)) { http_response_code(404); echo '{"error":"Unknown route"}'; exit; }
$period = (string)($_GET['period'] ?? '24h');
$action = (string)($_GET['action'] ?? 'ALL');
if (!in_array($period,['24h','7d','30d','all'],true) || !in_array($action,['ALL','ACCEPT','DROP'],true)) { http_response_code(400); echo '{"error":"Invalid filters"}'; exit; }
$params = [];
if ($route !== 'health') { $params = ['period'=>$period,'action'=>$action]; }
if ($route === 'sources') {
  $limit = filter_var($_GET['limit'] ?? 500, FILTER_VALIDATE_INT);
  $minimum = filter_var($_GET['min_events'] ?? 1, FILTER_VALIDATE_INT);
  if ($limit === false || $limit < 1 || $limit > 1000 || $minimum === false || $minimum < 1 || $minimum > 1000000) { http_response_code(400); echo '{"error":"Invalid limits"}'; exit; }
  $params['limit'] = $limit; $params['min_events'] = $minimum;
}
$url = 'http://192.0.2.90:8096/api/' . $route . ($params ? '?' . http_build_query($params) : '');
$ch = curl_init($url);
curl_setopt_array($ch,[CURLOPT_RETURNTRANSFER=>true,CURLOPT_CONNECTTIMEOUT=>3,CURLOPT_TIMEOUT=>12,CURLOPT_FOLLOWLOCATION=>false,CURLOPT_HTTPHEADER=>['Accept: application/json']]);
$data = curl_exec($ch); $status = (int)curl_getinfo($ch,CURLINFO_RESPONSE_CODE);
if ($data === false || $status !== 200) { http_response_code(502); echo '{"error":"Upstream unavailable"}'; exit; }
$decoded = json_decode($data,true);
if (json_last_error() !== JSON_ERROR_NONE) { http_response_code(502); echo '{"error":"Invalid upstream response"}'; exit; }
echo json_encode($decoded,JSON_UNESCAPED_UNICODE|JSON_INVALID_UTF8_SUBSTITUTE);
