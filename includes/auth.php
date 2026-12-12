<?php
declare(strict_types=1);

/* =====================================================================
 * Authentication (who are you?), authorization (what may you do?),
 * password lifecycle (expiry, history, reset) and Aadhaar storage.
 * ===================================================================== */

/* ---------- small helpers ---------- */

function hash_password(string $pw): string
{
    // password_hash() generates a random salt per password and stores it inside the returned string.
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    return password_hash($pw, $algo);
}

function audit(?int $userId, string $action, string $detail = ''): void
{
    $st = db()->prepare('INSERT INTO audit_log (user_id, action, detail, ip, created_at) VALUES (?, ?, ?, ?, ?)');
    $st->execute([$userId, $action, substr($detail, 0, 255), client_ip(), now_str()]);
}

function find_user_by_login(string $loginId): ?array
{
    $st = db()->prepare('SELECT * FROM users WHERE login_id = ? LIMIT 1');
    $st->execute([$loginId]);
    return $st->fetch() ?: null;
}

function find_user_by_id(int $id): ?array
{
    $st = db()->prepare('SELECT * FROM users WHERE id = ? LIMIT 1');
    $st->execute([$id]);
    return $st->fetch() ?: null;
}

function is_locked(array $user): bool
{
    return !empty($user['locked_until']) && strtotime((string)$user['locked_until']) > time();
}

function password_expired(array $user): bool
{
    $limit = strtotime((string)$user['password_changed_at']) + cfg('password_max_age_days') * 86400;
    return $limit < time();
}

function password_days_left(array $user): int
{
    $limit = strtotime((string)$user['password_changed_at']) + cfg('password_max_age_days') * 86400;
    return (int)max(0, ceil(($limit - time()) / 86400));
}

/* ---------- sign up ---------- */

function register_user(string $loginId, string $email, string $pw, string $confirm): array
{
    $email  = strtolower(trim($email));
    $errors = [];

    if (!valid_login_id($loginId)) {
        $errors[] = 'User ID must be 4-20 characters: letters, digits or underscore, starting with a letter.';
    }
    if (!valid_email($email)) {
        $errors[] = 'Enter a valid email address.';
    }
    if ($pw !== $confirm) {
        $errors[] = 'Passwords do not match.';
    }
    $errors = array_merge($errors, password_policy_errors($pw, $loginId, $email));
    if ($errors) {
        return ['ok' => false, 'errors' => $errors];
    }

    $st = db()->prepare('SELECT 1 FROM users WHERE login_id = ? OR email = ? LIMIT 1');
    $st->execute([$loginId, $email]);
    if ($st->fetch()) {
        return ['ok' => false, 'errors' => ['That User ID or email is already registered.']];
    }

    $hash = hash_password($pw);
    $now  = now_str();
    $pdo  = db();
    try {
        $pdo->beginTransaction();
        $pdo->prepare('INSERT INTO users (login_id, email, password_hash, role, password_changed_at, created_at)
                       VALUES (?, ?, ?, ?, ?, ?)')->execute([$loginId, $email, $hash, 'user', $now, $now]);
        $id = (int)$pdo->lastInsertId();
        $pdo->prepare('INSERT INTO password_history (user_id, password_hash, created_at) VALUES (?, ?, ?)')
            ->execute([$id, $hash, $now]);
        $pdo->commit();
    } catch (PDOException $ex) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        return ['ok' => false, 'errors' => ['That User ID or email is already registered.']];
    }
    audit($id, 'signup');
    return ['ok' => true, 'errors' => []];
}

/* ---------- login ---------- */

function dummy_hash(): string
{
    static $h = null;
    return $h ??= hash_password('dummy-password-for-timing');
}

/** The account stays locked until 23:59:59 on the day the last allowed attempt was used. */
function end_of_day_str(): string
{
    return date('Y-m-d') . ' 23:59:59';
}

/** Email the account owner about an unsuccessful attempt (local mode: written to storage/mail.log). */
function notify_failed_attempt(array $user, string $what, string $status): void
{
    $body = "There was an unsuccessful $what on your account '{$user['login_id']}'.\n"
          . 'Time: ' . now_str() . "\nIP address: " . client_ip() . "\n$status\n"
          . "If this was not you, change your password as soon as you can log in.\n";
    send_mail_local($user['email'], 'Unsuccessful login attempt on your account', $body);
}

/**
 * Counts one failed attempt. The Nth failure (config: max_failed_logins = 3) locks the
 * account until the end of the day. Every failure sends the owner an email.
 */
function register_failure(array $user, string $what = 'login attempt'): void
{
    $max = (int)cfg('max_failed_logins');
    $n   = (int)$user['failed_attempts'] + 1;
    if ($n >= $max) {
        $until = end_of_day_str();
        db()->prepare('UPDATE users SET failed_attempts = 0, locked_until = ? WHERE id = ?')->execute([$until, $user['id']]);
        audit((int)$user['id'], 'account_locked', "after $max failed attempts, until $until");
        notify_failed_attempt($user, $what, "Failed attempt $max of $max: your account is now LOCKED until $until.");
    } else {
        db()->prepare('UPDATE users SET failed_attempts = ? WHERE id = ?')->execute([$n, $user['id']]);
        notify_failed_attempt($user, $what, "Failed attempt $n of $max. After $max failed attempts the account is locked until the end of the day.");
    }
}

/**
 * status: ok | expired | invalid | locked.
 * The UI shows the SAME message for invalid and locked, so an attacker cannot tell
 * "no such user" from "wrong password" from "locked".
 */
function attempt_login(string $loginId, string $pw): array
{
    $user = find_user_by_login($loginId);

    if (!$user) {
        password_verify($pw, dummy_hash());     // spend the same time as a real check
        audit(null, 'login_failed', 'unknown id');
        return ['status' => 'invalid', 'user' => null];
    }
    if (is_locked($user)) {
        audit((int)$user['id'], 'login_blocked', 'account locked');
        notify_failed_attempt($user, 'login attempt', 'The attempt was blocked because the account is LOCKED until ' . $user['locked_until'] . '.');
        return ['status' => 'locked', 'user' => null];
    }
    if (!password_verify($pw, $user['password_hash'])) {
        register_failure($user);
        audit((int)$user['id'], 'login_failed', 'wrong password');
        return ['status' => 'invalid', 'user' => null];
    }

    // Correct password.
    $upd = [];
    $params = [];
    if (password_needs_rehash($user['password_hash'], defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT)) {
        $upd[] = 'password_hash = ?';
        $params[] = hash_password($pw);
    }
    $upd[] = 'failed_attempts = 0';
    $upd[] = 'locked_until = NULL';
    $params[] = $user['id'];
    db()->prepare('UPDATE users SET ' . implode(', ', $upd) . ' WHERE id = ?')->execute($params);

    if (password_expired($user)) {
        audit((int)$user['id'], 'login_password_expired');
        return ['status' => 'expired', 'user' => $user];
    }
    return ['status' => 'ok', 'user' => $user];
}

/* ---------- session / authorization ---------- */

function login_user(array $user): void
{
    session_regenerate_id(true);               // new session ID after login => no session fixation
    unset($_SESSION['pending_uid'], $_SESSION['csrf']);
    $_SESSION['uid'] = (int)$user['id'];
    audit((int)$user['id'], 'login_ok');
}

function logout_user(): void
{
    $uid = $_SESSION['uid'] ?? null;
    if ($uid) {
        audit((int)$uid, 'logout');
    }
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $p = session_get_cookie_params();
        setcookie(session_name(), '', time() - 3600, $p['path'], $p['domain'], (bool)$p['secure'], (bool)$p['httponly']);
    }
    session_destroy();
}

function current_user(): ?array
{
    if (empty($_SESSION['uid'])) {
        return null;
    }
    return find_user_by_id((int)$_SESSION['uid']);   // role is re-read from the DB on every request
}

/** Authentication gate: put at the top of every protected page. */
function require_login(bool $allowExpired = false): array
{
    $user = current_user();
    if (!$user) {
        flash('warn', 'Please log in first.');
        redirect('login.php');
    }
    if (!$allowExpired && password_expired($user)) {
        flash('warn', 'Your password has expired. Please set a new one.');
        redirect('change_password.php');
    }
    return $user;
}

/** Authorization gate: only users with the admin role may pass. */
function require_admin(): array
{
    $user = require_login();
    if ($user['role'] !== 'admin') {
        audit((int)$user['id'], 'forbidden', $_SERVER['REQUEST_URI'] ?? '');
        http_response_code(403);
        exit('403 Forbidden: administrators only.');
    }
    return $user;
}

/* ---------- changing a password (shared by change + reset) ---------- */

function set_new_password(array $user, string $new): array
{
    $errors = password_policy_errors($new, $user['login_id'], $user['email']);

    // Block reuse of the last N passwords (history includes the current one).
    $n  = max(1, (int)cfg('password_history'));
    $st = db()->prepare("SELECT password_hash FROM password_history WHERE user_id = ? ORDER BY id DESC LIMIT $n");
    $st->execute([$user['id']]);
    foreach ($st->fetchAll() as $row) {
        if (password_verify($new, $row['password_hash'])) {
            $errors[] = "You cannot reuse any of your last $n passwords.";
            break;
        }
    }
    if ($errors) {
        return $errors;
    }

    $hash = hash_password($new);
    $now  = now_str();
    db()->prepare('UPDATE users SET password_hash = ?, password_changed_at = ?, failed_attempts = 0, locked_until = NULL WHERE id = ?')
        ->execute([$hash, $now, $user['id']]);
    db()->prepare('INSERT INTO password_history (user_id, password_hash, created_at) VALUES (?, ?, ?)')
        ->execute([$user['id'], $hash, $now]);
    db()->prepare("DELETE FROM password_history WHERE user_id = ? AND id NOT IN
                   (SELECT id FROM (SELECT id FROM password_history WHERE user_id = ? ORDER BY id DESC LIMIT $n) t)")
        ->execute([$user['id'], $user['id']]);
    audit((int)$user['id'], 'password_changed');
    return [];
}

/** Voluntary / forced change: requires the current password. */
function change_password(array $user, string $current, string $new, string $confirm): array
{
    if (!password_verify($current, $user['password_hash'])) {
        register_failure($user, 'attempt to change the password (wrong current password)');
        audit((int)$user['id'], 'change_password_bad_current');
        return ['Current password is incorrect.'];
    }
    if ($new !== $confirm) {
        return ['New passwords do not match.'];
    }
    return set_new_password($user, $new);
}

/* ---------- forgot / reset password (6-digit code sent by email) ---------- */

function send_mail_local(string $to, string $subject, string $body): void
{
    // Local-dev "mail": append to a log file instead of sending real email.
    $file = $GLOBALS['CFG']['mail_log'] ?? (__DIR__ . '/../storage/mail.log');
    $text = '[' . now_str() . "] To: $to\nSubject: $subject\n$body\n" . str_repeat('-', 60) . "\n";
    @file_put_contents($file, $text, FILE_APPEND | LOCK_EX);
}

function find_user_by_identifier(string $identifier): ?array
{
    $identifier = trim($identifier);
    $st = db()->prepare('SELECT * FROM users WHERE login_id = ? OR email = ? LIMIT 1');
    $st->execute([$identifier, strtolower($identifier)]);
    return $st->fetch() ?: null;
}

/** Keyed hash (HMAC): a stolen database alone is not enough to brute-force the 1,000,000 possible codes. */
function reset_code_hash(string $code): string
{
    return hash_hmac('sha256', $code, enc_key());
}

/**
 * Creates a 6-digit reset code for the account (found by User ID or email) and "emails" it.
 * Returns the code when the account exists, otherwise null. The CALLER must show the same
 * message either way (see forgot.php) so IDs cannot be enumerated.
 */
function create_reset_request(string $identifier): ?string
{
    $user = find_user_by_identifier($identifier);
    if (!$user) {
        return null;
    }

    $code = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
    db()->prepare('DELETE FROM password_resets WHERE user_id = ?')->execute([$user['id']]);   // only the newest code works
    db()->prepare('INSERT INTO password_resets (user_id, code_hash, tries, expires_at, created_at) VALUES (?, ?, 0, ?, ?)')
        ->execute([$user['id'], reset_code_hash($code), now_str(cfg('reset_code_minutes') * 60), now_str()]);

    send_mail_local($user['email'], 'Your password reset code',
        "Your password reset code is: $code\n"
        . 'It is valid for ' . cfg('reset_code_minutes') . " minutes and can be used once.\n"
        . "If you did not ask for this, ignore this email.\n");
    audit((int)$user['id'], 'reset_requested');
    return $code;
}

/**
 * Checks the emailed code and, if correct, sets the new password.
 * Every code problem returns the SAME message (wrong, expired, unknown account, too many tries).
 */
function complete_reset(string $identifier, string $code, string $new, string $confirm): array
{
    $generic = ['The code is invalid or has expired. Please request a new one.'];
    $code    = trim($code);
    $user    = find_user_by_identifier($identifier);

    if (!$user || !preg_match('/^\d{6}$/', $code)) {
        reset_code_hash($code);                       // keep timing similar
        return $generic;
    }

    $st = db()->prepare('SELECT * FROM password_resets WHERE user_id = ?');
    $st->execute([$user['id']]);
    $row = $st->fetch();
    if (!$row) {
        return $generic;
    }
    if (strtotime((string)$row['expires_at']) < time() || (int)$row['tries'] >= (int)cfg('reset_code_max_tries')) {
        db()->prepare('DELETE FROM password_resets WHERE id = ?')->execute([$row['id']]);     // expired or guessed too often
        return $generic;
    }
    if (!hash_equals($row['code_hash'], reset_code_hash($code))) {
        db()->prepare('UPDATE password_resets SET tries = tries + 1 WHERE id = ?')->execute([$row['id']]);
        audit((int)$user['id'], 'reset_bad_code');
        return $generic;
    }

    // Code is correct. A typo in the new password does not burn the code.
    if ($new !== $confirm) {
        return ['Passwords do not match.'];
    }
    $errors = set_new_password($user, $new);
    if ($errors) {
        return $errors;
    }
    db()->prepare('DELETE FROM password_resets WHERE user_id = ?')->execute([$user['id']]);   // single use
    audit((int)$user['id'], 'password_reset_done');
    return [];
}

/* ---------- Aadhaar (encrypted at rest) ---------- */

function save_aadhaar(int $userId, string $raw): array
{
    $n   = normalize_aadhaar($raw);
    $err = aadhaar_error($n);
    if ($err !== null) {
        return [$err];
    }

    $idx = blind_index($n);
    $st  = db()->prepare('SELECT user_id FROM aadhaar_records WHERE aadhaar_index = ?');
    $st->execute([$idx]);
    $dup = $st->fetch();
    if ($dup && (int)$dup['user_id'] !== $userId) {
        return ['This Aadhaar number is already linked to another account.'];
    }

    $enc = encrypt_field($n, 'aadhaar:' . $userId);
    $st  = db()->prepare('SELECT id FROM aadhaar_records WHERE user_id = ?');
    $st->execute([$userId]);
    if ($st->fetch()) {
        db()->prepare('UPDATE aadhaar_records SET aadhaar_enc = ?, aadhaar_index = ?, last4 = ?, updated_at = ? WHERE user_id = ?')
            ->execute([$enc, $idx, substr($n, -4), now_str(), $userId]);
    } else {
        db()->prepare('INSERT INTO aadhaar_records (user_id, aadhaar_enc, aadhaar_index, last4, updated_at) VALUES (?, ?, ?, ?, ?)')
            ->execute([$userId, $enc, $idx, substr($n, -4), now_str()]);
    }
    audit($userId, 'aadhaar_saved');     // the number itself is never logged
    return [];
}

function aadhaar_last4(int $userId): ?string
{
    $st = db()->prepare('SELECT last4 FROM aadhaar_records WHERE user_id = ?');
    $st->execute([$userId]);
    $row = $st->fetch();
    return $row ? (string)$row['last4'] : null;
}

function reveal_aadhaar(int $userId): ?string
{
    $st = db()->prepare('SELECT aadhaar_enc FROM aadhaar_records WHERE user_id = ?');
    $st->execute([$userId]);
    $row = $st->fetch();
    if (!$row) {
        return null;
    }
    return decrypt_field($row['aadhaar_enc'], 'aadhaar:' . $userId);
}

function mask_aadhaar(string $last4): string
{
    return 'XXXX XXXX ' . $last4;
}

function format_aadhaar(string $n): string
{
    return trim(chunk_split($n, 4, ' '));
}
