<?php
declare(strict_types=1);

/*
 * Encryption for the Aadhaar number.
 * AES-256-GCM = encrypts AND detects tampering. A fresh random IV is used for every value.
 * The "AAD" (additional authenticated data) binds the ciphertext to one user, so a row copied
 * to another user's record will fail to decrypt.
 */

function enc_key(): string
{
    $k = base64_decode((string)cfg('enc_key_b64'), true);
    if ($k === false || strlen($k) !== 32) {
        throw new RuntimeException('enc_key_b64 in config.php must be 32 random bytes, base64 encoded.');
    }
    return $k;
}

function encrypt_field(string $plain, string $aad): string
{
    $iv  = random_bytes(12);
    $tag = '';
    $ct  = openssl_encrypt($plain, 'aes-256-gcm', enc_key(), OPENSSL_RAW_DATA, $iv, $tag, $aad, 16);
    if ($ct === false) {
        throw new RuntimeException('Encryption failed.');
    }
    return base64_encode($iv . $tag . $ct);
}

function decrypt_field(string $b64, string $aad): ?string
{
    $raw = base64_decode($b64, true);
    if ($raw === false || strlen($raw) < 28) {
        return null;
    }
    $iv  = substr($raw, 0, 12);
    $tag = substr($raw, 12, 16);
    $ct  = substr($raw, 28);
    $pt  = openssl_decrypt($ct, 'aes-256-gcm', enc_key(), OPENSSL_RAW_DATA, $iv, $tag, $aad);
    return $pt === false ? null : $pt;
}

/** Keyed hash for duplicate detection ("blind index"): same input => same output, but not reversible. */
function blind_index(string $value): string
{
    return hash_hmac('sha256', $value, enc_key());
}
