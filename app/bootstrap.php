<?php
function require_admin(): void {
    $expected = getenv('VALMIS_PASSWORD');
    $user = $_SERVER['PHP_AUTH_USER'] ?? '';
    $pass = $_SERVER['PHP_AUTH_PW'] ?? '';
    if (!$expected || strlen($expected) < 16) { http_response_code(503); exit('Configure VALMIS_PASSWORD (16+ characters).'); }
    if ($user !== 'admin' || !hash_equals($expected, $pass)) {
        header('WWW-Authenticate: Basic realm="VALMIS"'); http_response_code(401); exit('Authentication required');
    }
}
