<?php
declare(strict_types=1);

/* ---------- login ID / email ---------- */

function valid_login_id(string $id): bool
{
    // 4-20 chars, starts with a letter, then letters/digits/underscore.
    return (bool)preg_match('/^[A-Za-z][A-Za-z0-9_]{3,19}$/', $id);
}

function valid_email(string $email): bool
{
    return strlen($email) <= 190 && filter_var($email, FILTER_VALIDATE_EMAIL) !== false;
}

/* ---------- password strength (regex based) ---------- */

/**
 * The same rules as one regex (for reference / viva): 12-64 chars, no whitespace anywhere,
 * at least one lowercase, uppercase, digit and special (non-word) character.
 * "No user ID inside the password" depends on who is signing up, so it is checked
 * separately below (a fixed regex cannot know the user ID).
 */
const PASSWORD_REGEX = '/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^\w\s])\S{12,64}$/';

/**
 * Returns a list of human-readable problems. Empty list = password accepted.
 */
function password_policy_errors(string $pw, string $loginId, string $email = ''): array
{
    $err = [];

    if (preg_match('/\s/u', $pw))              $err[] = 'Password must not contain spaces or other whitespace.';
    if (!preg_match('/^.{12,64}$/su', $pw))    $err[] = 'Password must be 12 to 64 characters long.';
    if (!preg_match('/[a-z]/', $pw))           $err[] = 'Add at least one lowercase letter.';
    if (!preg_match('/[A-Z]/', $pw))           $err[] = 'Add at least one uppercase letter.';
    if (!preg_match('/\d/', $pw))              $err[] = 'Add at least one digit.';
    if (!preg_match('/[^\w\s]/', $pw))         $err[] = 'Add at least one special character (e.g. ! @ # $ % ^ & *).';
    if (preg_match('/(.)\1{2,}/su', $pw))      $err[] = 'Do not repeat the same character 3 or more times in a row (e.g. "aaa").';

    // The password must not contain the user ID (any case), in either direction.
    if ($loginId !== '') {
        if (stripos($pw, $loginId) !== false || stripos($pw, strrev($loginId)) !== false) {
            $err[] = 'Password must not contain your User ID.';
        }
    }
    // ...nor the part of the email before the @.
    $local = strtolower(explode('@', $email)[0] ?? '');
    if (strlen($local) >= 3 && stripos($pw, $local) !== false) {
        $err[] = 'Password must not contain your email name.';
    }

    foreach (['password', 'passw0rd', 'qwerty', 'letmein', 'welcome', 'iloveyou', 'admin', '123456', 'abcdef'] as $bad) {
        if (stripos($pw, $bad) !== false) {
            $err[] = 'Password contains a very common word or sequence.';
            break;
        }
    }
    return $err;
}

/* ---------- Aadhaar ---------- */

function normalize_aadhaar(string $raw): string
{
    return preg_replace('/[\s-]+/', '', $raw) ?? '';
}

const VERHOEFF_D = [
    [0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],
    [5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0],
];
const VERHOEFF_P = [
    [0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],
    [9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8],
];
const VERHOEFF_INV = [0,4,3,2,1,5,6,7,8,9];

/** Verhoeff checksum: the last digit of a real Aadhaar number is a check digit. */
function verhoeff_valid(string $digits): bool
{
    $c = 0;
    $rev = strrev($digits);
    for ($i = 0, $n = strlen($rev); $i < $n; $i++) {
        $c = VERHOEFF_D[$c][VERHOEFF_P[$i % 8][(int)$rev[$i]]];
    }
    return $c === 0;
}

/** Builds the check digit for a payload (used to make fake test numbers). */
function verhoeff_check_digit(string $payload): string
{
    $c = 0;
    $rev = strrev($payload);
    for ($i = 0, $n = strlen($rev); $i < $n; $i++) {
        $c = VERHOEFF_D[$c][VERHOEFF_P[($i + 1) % 8][(int)$rev[$i]]];
    }
    return (string)VERHOEFF_INV[$c];
}

/** Returns an error string, or null when the (normalised) number is acceptable. */
function aadhaar_error(string $normalized): ?string
{
    if (!preg_match('/^[2-9]\d{11}$/', $normalized)) {
        return 'Aadhaar must be 12 digits and cannot start with 0 or 1.';
    }
    if (!verhoeff_valid($normalized)) {
        return 'This Aadhaar number fails the checksum test. Please re-check it.';
    }
    return null;
}
