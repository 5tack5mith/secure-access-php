<?php
declare(strict_types=1);

date_default_timezone_set('Asia/Kolkata');

if (!isset($GLOBALS['CFG'])) {
    $GLOBALS['CFG'] = require __DIR__ . '/../config.php';
}

function cfg(string $key)
{
    return $GLOBALS['CFG'][$key];
}

/** One PDO connection. Prepared statements everywhere => no SQL injection. */
function db(): PDO
{
    static $pdo = null;
    if ($pdo === null) {
        $pdo = new PDO(cfg('db_dsn'), cfg('db_user'), cfg('db_pass'), [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,
        ]);
    }
    return $pdo;
}

function now_str(int $offsetSeconds = 0): string
{
    return date('Y-m-d H:i:s', time() + $offsetSeconds);
}

/* ---------- output / request helpers ---------- */

function e(?string $s): string
{
    return htmlspecialchars((string)$s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function redirect(string $path): never
{
    header('Location: ' . $path);
    exit;
}

function post(string $key): string
{
    $v = $_POST[$key] ?? '';
    return is_string($v) ? $v : '';
}

function client_ip(): string
{
    return $_SERVER['REMOTE_ADDR'] ?? 'cli';
}

/* ---------- session, CSRF, flash ---------- */

function start_secure_session(): void
{
    session_name('IS_SESSID');
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'httponly' => true,                       // JS cannot read the cookie
        'samesite' => 'Strict',                   // not sent on cross-site requests
        'secure'   => !empty($_SERVER['HTTPS']),  // HTTPS only when available
    ]);
    session_start();

    $idle = cfg('idle_timeout_minutes') * 60;
    if (isset($_SESSION['last']) && time() - $_SESSION['last'] > $idle) {
        $_SESSION = [];
        session_regenerate_id(true);
        $_SESSION['flash'] = ['type' => 'warn', 'msg' => 'Session expired due to inactivity. Please log in again.'];
    }
    $_SESSION['last'] = time();
}

function send_security_headers(): void
{
    header('X-Frame-Options: DENY');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');   // keeps URLs out of Referer headers
    header("Content-Security-Policy: default-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'");
    header('Cache-Control: no-store');        // do not cache pages that may hold sensitive data
}

function csrf_token(): string
{
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf'];
}

function csrf_field(): string
{
    return '<input type="hidden" name="csrf" value="' . e(csrf_token()) . '">';
}

function csrf_check(): void
{
    $t = post('csrf');
    if ($t === '' || !hash_equals($_SESSION['csrf'] ?? '', $t)) {
        http_response_code(400);
        exit('Invalid request (CSRF check failed). Go back and reload the form.');
    }
}

function flash(string $type, string $msg): void
{
    $_SESSION['flash'] = ['type' => $type, 'msg' => $msg];
}

function pull_flash(): ?array
{
    $f = $_SESSION['flash'] ?? null;
    unset($_SESSION['flash']);
    return $f;
}

if (PHP_SAPI !== 'cli') {
    send_security_headers();
    start_secure_session();
}

require_once __DIR__ . '/validators.php';
require_once __DIR__ . '/crypto.php';
require_once __DIR__ . '/auth.php';
require_once __DIR__ . '/layout.php';
