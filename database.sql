-- Run this in phpMyAdmin (Import tab) or: mysql -u root < database.sql
CREATE DATABASE IF NOT EXISTS auth_app CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE auth_app;

-- Users: only the salted hash of the password is stored (never the password).
CREATE TABLE IF NOT EXISTS users (
    id                  INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    login_id            VARCHAR(20)  NOT NULL UNIQUE,
    email               VARCHAR(190) NOT NULL UNIQUE,
    password_hash       VARCHAR(255) NOT NULL,          -- Argon2id/bcrypt string, salt is embedded
    role                ENUM('user','admin') NOT NULL DEFAULT 'user',
    password_changed_at DATETIME     NOT NULL,          -- used for password expiry
    failed_attempts     TINYINT UNSIGNED NOT NULL DEFAULT 0,
    locked_until        DATETIME     NULL,
    created_at          DATETIME     NOT NULL
) ENGINE=InnoDB;

-- Last few hashes, so users cannot reuse recent passwords.
CREATE TABLE IF NOT EXISTS password_history (
    id            INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id       INT UNSIGNED NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    created_at    DATETIME     NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- Reset codes: the 6-digit code emailed to the user. Only a keyed hash (HMAC) is stored.
-- One active code per user. (DROP is safe: it only removes pending reset codes, not users.)
DROP TABLE IF EXISTS password_resets;
CREATE TABLE password_resets (
    id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id    INT UNSIGNED NOT NULL UNIQUE,
    code_hash  CHAR(64)     NOT NULL,
    tries      TINYINT UNSIGNED NOT NULL DEFAULT 0,     -- wrong guesses so far
    expires_at DATETIME     NOT NULL,
    created_at DATETIME     NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- Aadhaar: ENCRYPTED (AES-256-GCM), not hashed, because we must be able to show it again.
-- aadhaar_index is an HMAC "blind index" used only to stop duplicates without decrypting.
CREATE TABLE IF NOT EXISTS aadhaar_records (
    id            INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id       INT UNSIGNED NOT NULL UNIQUE,
    aadhaar_enc   VARCHAR(255) NOT NULL,                -- base64(iv | tag | ciphertext)
    aadhaar_index CHAR(64)     NOT NULL UNIQUE,
    last4         CHAR(4)      NOT NULL,                -- for masked display (XXXX XXXX 1234)
    updated_at    DATETIME     NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS audit_log (
    id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id    INT UNSIGNED NULL,
    action     VARCHAR(60)  NOT NULL,
    detail     VARCHAR(255) NOT NULL DEFAULT '',
    ip         VARCHAR(45)  NOT NULL,
    created_at DATETIME     NOT NULL
) ENGINE=InnoDB;
