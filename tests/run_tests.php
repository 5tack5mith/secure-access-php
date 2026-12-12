<?php
/*
 * Command-line self-test (no web server or MySQL needed; uses in-memory SQLite).
 * Run:  php tests/run_tests.php
 */
declare(strict_types=1);

$cfg = require is_file(__DIR__ . '/../config.php') ? __DIR__ . '/../config.php' : __DIR__ . '/../config.example.php';
$cfg['db_dsn']      = 'sqlite::memory:';
$cfg['db_user']     = null;
$cfg['db_pass']     = null;
$cfg['enc_key_b64'] = base64_encode(random_bytes(32));
$cfg['mail_log']    = sys_get_temp_dir() . '/is_test_mail.log';
@unlink($cfg['mail_log']);
$GLOBALS['CFG'] = $cfg;

require __DIR__ . '/../includes/bootstrap.php';

db()->exec('CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, login_id TEXT UNIQUE, email TEXT UNIQUE, password_hash TEXT,
  role TEXT DEFAULT "user", password_changed_at TEXT, failed_attempts INTEGER DEFAULT 0, locked_until TEXT NULL, created_at TEXT)');
db()->exec('CREATE TABLE password_history (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, password_hash TEXT, created_at TEXT)');
db()->exec('CREATE TABLE password_resets (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER UNIQUE, code_hash TEXT, tries INTEGER DEFAULT 0, expires_at TEXT, created_at TEXT)');
db()->exec('CREATE TABLE aadhaar_records (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER UNIQUE, aadhaar_enc TEXT, aadhaar_index TEXT UNIQUE, last4 TEXT, updated_at TEXT)');
db()->exec('CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NULL, action TEXT, detail TEXT, ip TEXT, created_at TEXT)');

$pass = 0;
$fail = 0;
function check(string $name, bool $cond): void
{
    global $pass, $fail;
    if ($cond) { $pass++; echo "  ok   $name\n"; } else { $fail++; echo "  FAIL $name\n"; }
}
function section(string $s): void { echo "\n== $s ==\n"; }
function mail_text(): string { return is_file($GLOBALS['CFG']['mail_log']) ? file_get_contents($GLOBALS['CFG']['mail_log']) : ''; }
function failure_mails(): int { return substr_count(mail_text(), 'Unsuccessful login attempt'); }

$GOOD = 'Tr1cky#Horse!42';

section('Password policy (regex)');
check('good password accepted', password_policy_errors($GOOD, 'samya', 'samya@x.com') === []);
check('combined regex accepts good', (bool)preg_match(PASSWORD_REGEX, $GOOD));
check('space rejected', password_policy_errors('Tr1cky# Horse!42', 'samya') !== []);
check('tab rejected', password_policy_errors("Tr1cky#\tHorse!42", 'samya') !== []);
check('too short rejected', password_policy_errors('Ab1!xy', 'samya') !== []);
check('11 characters rejected (minimum is 12)', password_policy_errors('Aa1!Bb2@Cc3', 'samya') !== []);
check('exactly 12 characters accepted', password_policy_errors('Aa1!Bb2@Cc3#', 'samya') === []);
check('combined regex: 11 rejected, 12 accepted', !preg_match(PASSWORD_REGEX, 'Aa1!Bb2@Cc3') && (bool)preg_match(PASSWORD_REGEX, 'Aa1!Bb2@Cc3#'));
check('no uppercase rejected', password_policy_errors('tr1cky#horse!42', 'samya') !== []);
check('no lowercase rejected', password_policy_errors('TR1CKY#HORSE!42', 'samya') !== []);
check('no digit rejected', password_policy_errors('Tricky#Horse!xx', 'samya') !== []);
check('no special rejected', password_policy_errors('Tr1ckyHorse42ab', 'samya') !== []);
check('underscore is not "special"', password_policy_errors('Tr1cky_Horse_42', 'samya') !== []);
check('contains user id rejected', password_policy_errors('Xx!Samya#2026', 'samya') !== []);
check('contains user id (upper case) rejected', password_policy_errors('Xx!SAMYA#2026', 'samya') !== []);
check('contains reversed user id rejected', password_policy_errors('Xx!aymas#2026', 'samya') !== []);
check('contains email name rejected', password_policy_errors('Xx!ravikumar#26', 'u123', 'ravikumar@x.com') !== []);
check('3 repeated chars rejected', password_policy_errors('Tr1cky#Hooorse!42', 'samya') !== []);
check('common word rejected', password_policy_errors('MyPassword#2026x', 'samya') !== []);
check('combined regex rejects space', !preg_match(PASSWORD_REGEX, 'Tr1cky# Horse!42'));

section('Aadhaar validation (Verhoeff)');
$payload = '23456789012';
$valid   = $payload . verhoeff_check_digit($payload);
check('generated number validates', aadhaar_error($valid) === null);
$bad = substr($valid, 0, 11) . (((int)$valid[11] + 1) % 10);
check('wrong check digit rejected', aadhaar_error($bad) !== null);
check('starts with 1 rejected', aadhaar_error('1' . substr($valid, 1)) !== null);
check('11 digits rejected', aadhaar_error(substr($valid, 0, 11)) !== null);
check('letters rejected', aadhaar_error('abcd5678901x') !== null);
check('spaces and hyphens normalised', normalize_aadhaar('2345 6789-0123') === '234567890123');

section('Encryption (AES-256-GCM)');
$ct = encrypt_field($valid, 'aadhaar:1');
check('round trip', decrypt_field($ct, 'aadhaar:1') === $valid);
check('ciphertext hides plaintext', strpos($ct, $valid) === false && strpos(base64_decode($ct), $valid) === false);
check('same input encrypts differently (random IV)', encrypt_field($valid, 'aadhaar:1') !== $ct);
check('wrong AAD (other user) fails', decrypt_field($ct, 'aadhaar:2') === null);
$raw = base64_decode($ct); $raw[20] = chr(ord($raw[20]) ^ 1);
check('tampering detected', decrypt_field(base64_encode($raw), 'aadhaar:1') === null);

section('Sign up and hashing');
$r = register_user('samya', 'Samya@Example.com', $GOOD, $GOOD);
check('signup ok', $r['ok'] === true);
$u = find_user_by_login('samya');
check('hash is not the password', $u['password_hash'] !== $GOOD && strpos($u['password_hash'], $GOOD) === false);
check('hash verifies', password_verify($GOOD, $u['password_hash']));
check('email stored lower-case', $u['email'] === 'samya@example.com');
check('duplicate user id rejected', register_user('samya', 'other@x.com', $GOOD, $GOOD)['ok'] === false);
check('duplicate email rejected', register_user('other1', 'samya@example.com', $GOOD, $GOOD)['ok'] === false);
check('mismatched confirm rejected', register_user('other2', 'o2@x.com', $GOOD, $GOOD . 'x')['ok'] === false);
check('weak password rejected at signup', register_user('other3', 'o3@x.com', 'password', 'password')['ok'] === false);
register_user('amit', 'amit@example.com', $GOOD, $GOOD);
$u2 = find_user_by_login('amit');
check('same password => different salted hashes', $u['password_hash'] !== $u2['password_hash']);
check('SQL injection string is just rejected as an ID', register_user("x' OR '1'='1", 'e@x.com', $GOOD, $GOOD)['ok'] === false);

section('Login, lockout, expiry');
check('correct login ok', attempt_login('samya', $GOOD)['status'] === 'ok');
check('wrong password invalid', attempt_login('samya', 'Wrong#Pass123')['status'] === 'invalid');
check('unknown user invalid', attempt_login('nobody', $GOOD)['status'] === 'invalid');
$m0 = failure_mails();
attempt_login('nobody', 'Wrong#Pass123');
check('unknown account: no email (no owner to email)', failure_mails() === $m0);
attempt_login('amit', 'Wrong#Pass123');
attempt_login('amit', 'Wrong#Pass123');
check('2 failures do not lock', !is_locked(find_user_by_login('amit')));
check('an email is generated for EVERY failed attempt', failure_mails() === $m0 + 2);
attempt_login('amit', 'Wrong#Pass123');
$am = find_user_by_login('amit');
check('3rd bad attempt locks account', is_locked($am));
check('lock lasts until the end of the day (23:59:59)', $am['locked_until'] === date('Y-m-d') . ' 23:59:59');
check('3rd failure also generates an email', failure_mails() === $m0 + 3);
check('lock email says LOCKED', strpos(mail_text(), 'now LOCKED until ' . date('Y-m-d') . ' 23:59:59') !== false);
check('locked account rejects correct password', attempt_login('amit', $GOOD)['status'] === 'locked');
check('attempt while locked also emails the owner', failure_mails() === $m0 + 4);
db()->exec("UPDATE users SET locked_until = '2000-01-01 00:00:00' WHERE login_id = 'amit'");
check('lock ends once the day is over', attempt_login('amit', $GOOD)['status'] === 'ok');
db()->exec("UPDATE users SET password_changed_at = '2020-01-01 00:00:00' WHERE login_id = 'samya'");
check('old password => expired', attempt_login('samya', $GOOD)['status'] === 'expired');

section('Change password and history');
$u = find_user_by_login('samya');
check('wrong current password refused', change_password($u, 'Nope#12345678', 'Br4nd#NewPass99', 'Br4nd#NewPass99') !== []);
check('reuse of current password refused', change_password(find_user_by_login('samya'), $GOOD, $GOOD, $GOOD) !== []);
check('change succeeds', change_password(find_user_by_login('samya'), $GOOD, 'Br4nd#NewPass99', 'Br4nd#NewPass99') === []);
check('expiry cleared after change', !password_expired(find_user_by_login('samya')));
check('old password no longer works', attempt_login('samya', $GOOD)['status'] === 'invalid');
check('new password works', attempt_login('samya', 'Br4nd#NewPass99')['status'] === 'ok');
check('old password blocked by history', change_password(find_user_by_login('samya'), 'Br4nd#NewPass99', $GOOD, $GOOD) !== []);

section('Forgot / reset (6-digit code by email)');
$GEN = ['The code is invalid or has expired. Please request a new one.'];
check('unknown account returns null (UI shows same message)', create_reset_request('ghost') === null);
$code  = create_reset_request('samya@example.com');
$wrong = $code === '000000' ? '111111' : '000000';
check('code is exactly 6 digits', is_string($code) && (bool)preg_match('/^\d{6}$/', $code));
$stored = db()->query('SELECT code_hash FROM password_resets')->fetchColumn();
check('only a keyed hash of the code is stored', $stored !== $code && $stored === reset_code_hash($code));
check('code was "emailed" (mail log)', strpos(mail_text(), "Your password reset code is: $code") !== false);
check('wrong code -> generic error', complete_reset('samya', $wrong, 'Fr3sh#ResetPw77', 'Fr3sh#ResetPw77') === $GEN);
check('unknown account -> SAME error (no enumeration)', complete_reset('ghost', $wrong, 'Fr3sh#ResetPw77', 'Fr3sh#ResetPw77') === $GEN);
check('non-numeric code -> same error', complete_reset('samya', 'abcdef', 'Fr3sh#ResetPw77', 'Fr3sh#ResetPw77') === $GEN);
check('weak new password rejected', complete_reset('samya', $code, 'weakpass', 'weakpass') !== []);
check('...and the correct code survives a typo', (int)db()->query('SELECT COUNT(*) FROM password_resets')->fetchColumn() === 1);
check('mismatched confirmation rejected', complete_reset('samya', $code, 'Fr3sh#ResetPw77', 'Fr3sh#ResetPw78') === ['Passwords do not match.']);
check('reset succeeds with correct code', complete_reset('samya', $code, 'Fr3sh#ResetPw77', 'Fr3sh#ResetPw77') === []);
check('code is single use', complete_reset('samya', $code, 'Another#Pass456', 'Another#Pass456') === $GEN);
check('login with reset password', attempt_login('samya', 'Fr3sh#ResetPw77')['status'] === 'ok');

$code = create_reset_request('samya');
$wrong = $code === '000000' ? '111111' : '000000';
for ($i = 0; $i < (int)cfg('reset_code_max_tries'); $i++) complete_reset('samya', $wrong, 'Another#Pass456', 'Another#Pass456');
check('too many wrong guesses destroys the code', complete_reset('samya', $code, 'Another#Pass456', 'Another#Pass456') === $GEN);

$code = create_reset_request('samya');
db()->exec("UPDATE password_resets SET expires_at = '2000-01-01 00:00:00'");
check('expired code rejected', complete_reset('samya', $code, 'Another#Pass456', 'Another#Pass456') === $GEN);

$c1 = create_reset_request('samya'); $c2 = create_reset_request('samya');
check('newer code replaces the older one', $c1 === $c2 || complete_reset('samya', $c1, 'Another#Pass456', 'Another#Pass456') === $GEN);

$code = create_reset_request('amit');
check('reset also works with the email address as identifier', complete_reset('amit@example.com', $code, 'Zz9#QuietRiver88', 'Zz9#QuietRiver88') === []);
check('reset clears a lock', !is_locked(find_user_by_login('amit')));

section('Password history (last 5 cannot be reused)');
$P = ['Kx4#OrbitMango11', 'Kx4#OrbitMango22', 'Kx4#OrbitMango33', 'Kx4#OrbitMango44', 'Kx4#OrbitMango55', 'Kx4#OrbitMango66'];
register_user('hist_user', 'hist@example.com', $P[0], $P[0]);
$chg = fn(string $cur, string $new) => change_password(find_user_by_login('hist_user'), $cur, $new, $new);
for ($i = 1; $i <= 4; $i++) $chg($P[$i - 1], $P[$i]);        // P0 -> P1 -> P2 -> P3 -> P4
$hid = (int)find_user_by_login('hist_user')['id'];
check('exactly 5 passwords kept in history', (int)db()->query("SELECT COUNT(*) FROM password_history WHERE user_id = $hid")->fetchColumn() === 5);
foreach ([0, 1, 2, 3, 4] as $i) {
    check("password #$i of the last five is refused", $chg($P[4], $P[$i]) !== []);
}
check('a brand-new password is accepted', $chg($P[4], $P[5]) === []);
check('now the oldest (#0) is allowed again', $chg($P[5], $P[0]) === []);
check('but #2 (still within the last five) is refused', $chg($P[0], $P[2]) !== []);

section('Aadhaar storage');
$sid = (int)find_user_by_login('samya')['id'];
$aid = (int)find_user_by_login('amit')['id'];
check('invalid Aadhaar not saved', save_aadhaar($sid, '123456789012') !== []);
check('save ok (with spaces)', save_aadhaar($sid, substr($valid, 0, 4) . ' ' . substr($valid, 4, 4) . ' ' . substr($valid, 8)) === []);
$row = db()->query('SELECT * FROM aadhaar_records WHERE user_id = ' . $sid)->fetch();
check('database holds no plaintext', strpos(json_encode($row), $valid) === false);
check('last4 stored', aadhaar_last4($sid) === substr($valid, -4));
check('masked display', mask_aadhaar(aadhaar_last4($sid)) === 'XXXX XXXX ' . substr($valid, -4));
check('reveal returns original', reveal_aadhaar($sid) === $valid);
check('same number on another account refused', save_aadhaar($aid, $valid) !== []);
$payload2 = '34567890123';
$valid2 = $payload2 . verhoeff_check_digit($payload2);
check('update replaces number', save_aadhaar($sid, $valid2) === [] && reveal_aadhaar($sid) === $valid2);
check('audit log never contains Aadhaar', strpos(json_encode(db()->query('SELECT * FROM audit_log')->fetchAll()), $valid2) === false);

echo "\nPassed: $pass   Failed: $fail\n";
exit($fail ? 1 : 0);
