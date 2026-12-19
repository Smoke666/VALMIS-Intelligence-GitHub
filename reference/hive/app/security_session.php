<?php
declare(strict_types=1);

/**
 * Security defaults shared by the portfolio, admin and cyberwatch pages.
 * Include before ANY session_start() and before HTML output.
 */

/** Shared HTTP hardening for PHP pages. Must run before output. */
if (!function_exists('valmis_security_headers')) {
    function valmis_security_headers(bool $public = false): void
    {
        if (headers_sent() || PHP_SAPI === 'cli') return;
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: SAMEORIGIN');
        header('Referrer-Policy: strict-origin-when-cross-origin');
        header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
        // Styles statiques externalises ; verifier les composants Leaflet dans le navigateur.
        // Do not add unsafe-inline to script-src.
        if ($public) {
            header("Content-Security-Policy: default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'self'; form-action 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self' data:; frame-src 'self'; upgrade-insecure-requests");
        } else {
            header("Content-Security-Policy: default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'self'; form-action 'self'; script-src 'self' https://unpkg.com; style-src 'self' https://unpkg.com; img-src 'self' data: https://tile.openstreetmap.org; connect-src 'self'; font-src 'self' data:; frame-src 'self'; upgrade-insecure-requests");
        }
    }
}

/** Redirect browser page requests before PHP starts a session or emits a cookie.
 * This is defense in depth: public port 80 must also redirect at nginx/router.
 */
if (!function_exists('valmis_require_https')) {
    function valmis_require_https(): void
    {
        if (headers_sent() || PHP_SAPI === 'cli') return;
        $host = strtolower((string)($_SERVER['HTTP_HOST'] ?? ''));
        if (!in_array($host, ['valmis.example','www.valmis.example','v2.valmis.example'], true)) return;
        $https = strtolower((string)($_SERVER['HTTPS'] ?? ''));
        if ($https === 'on' || $https === '1' || (int)($_SERVER['SERVER_PORT'] ?? 0) === 443) return;
        if (in_array(strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET')), ['GET','HEAD'], true)) {
            header('Location: https://' . $host . (string)($_SERVER['REQUEST_URI'] ?? '/'), true, 301);
        } else {
            http_response_code(403);
            header('Content-Type: text/plain; charset=UTF-8');
            echo 'HTTPS required';
        }
        exit;
    }
}

if (!function_exists('valmis_start_session')) {
    function valmis_start_session(): void
    {
        valmis_security_headers();
        valmis_require_https();
        // Runtime safeguards; PHP-FPM configuration remains the primary control.
        ini_set('display_errors', '0');
        ini_set('display_startup_errors', '0');
        ini_set('log_errors', '1');

        if (session_status() === PHP_SESSION_ACTIVE) {
            return;
        }

        ini_set('session.use_strict_mode', '1');
        ini_set('session.use_only_cookies', '1');
        ini_set('session.use_trans_sid', '0');

        // Production uses HTTPS. A Secure cookie is never sent over HTTP.
        session_set_cookie_params([
            'lifetime' => 0,
            'path' => '/',
            'secure' => true,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);

        session_start();
    }
}

function valmis_public_request(): void
{
    valmis_security_headers(true);
    valmis_require_https();
    ini_set('display_errors', '0');
    ini_set('display_startup_errors', '0');
    ini_set('log_errors', '1');
}
