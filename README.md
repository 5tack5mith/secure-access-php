# Secure Access

A PHP and MySQL web application that shows how to build user authentication and authorization properly: salted password hashing, strong-password rules, brute-force protection, emailed reset codes, password expiry, role-based access, and **encrypted storage of sensitive personal data** (Aadhaar numbers).

Built as a college project on information security. It uses no framework, so every security mechanism is visible in the code.

## Features

**Accounts and authentication**
- Sign-up and login with server-side validation
- Passwords stored only as salted **Argon2id** hashes (bcrypt fallback)
- Password policy enforced with regular expressions and code checks:
  - 12 to 64 characters, no whitespace
  - at least one uppercase letter, lowercase letter, digit and special character
  - must not contain the user ID or the email name, in any case, forwards or reversed
  - no 3 identical characters in a row, and no common words
- **Account lockout:** the 3rd wrong password locks the account until the end of the day
- **Email alert on every unsuccessful login attempt**, including attempts made while locked

**Password lifecycle**
- **Forgot password:** a 6-digit code is emailed to the user, who enters it with a new password. The code expires in 15 minutes, works once, and is destroyed after 5 wrong guesses.
- **Password expiry:** passwords expire every 90 days and the user is forced to choose a new one
- **Password history:** a new password cannot match any of the last 5 passwords

**Authorization**
- Every protected page requires a valid session
- Role-based access (`user` and `admin`). The admin page returns `403 Forbidden` to everyone else, and roles are re-read from the database on every request.

**Confidential data**
- Aadhaar numbers are validated (12 digits plus the **Verhoeff checksum**) and stored with **AES-256-GCM** encryption
- Shown masked (`XXXX XXXX 1234`). The full number is revealed only after re-entering the password.
- Duplicate detection through a keyed HMAC "blind index", so no decryption is needed
- Audit log of logins, failures, resets and reveals. It never contains passwords or Aadhaar numbers.

## Security design

| Concern | Approach |
|---|---|
| Password storage | One-way, salted, slow hash (`password_hash`, Argon2id). The random salt is stored inside the hash string. |
| Aadhaar storage | Two-way **encryption**, because the value must be displayed again. A fresh random IV per value, and each ciphertext is bound to its owner through GCM authenticated data. |
| Reset codes | Stored as an HMAC under a server key, single use, short lifetime, limited tries |
| Account enumeration | Login and forgot-password show the same message whether or not the account exists, and a dummy hash check evens out timing |
| SQL injection | PDO prepared statements everywhere |
| XSS | All output escaped, strict `Content-Security-Policy`, no inline scripts |
| CSRF | Per-session token on every form, including logout |
| Sessions | `HttpOnly` and `SameSite=Strict` cookies, ID regenerated at login, 15-minute idle timeout |
| Brute force | 3-attempt lockout with owner notification |

## Tech stack

PHP 8.1+ (PDO, OpenSSL), MySQL or MariaDB, Apache (developed with XAMPP). No external PHP libraries.

## Project structure

```
.
├── index.php, signup.php, login.php, logout.php
├── forgot.php, reset.php, change_password.php
├── dashboard.php          # protected page: Aadhaar entry, masked display, reveal
├── admin.php              # admin only: user list and audit log
├── config.example.php     # copy to config.php
├── database.sql           # schema
├── includes/
│   ├── bootstrap.php      # database, sessions, CSRF, security headers
│   ├── auth.php           # login, lockout, expiry, history, reset codes, Aadhaar storage
│   ├── validators.php     # password regex and rules, Verhoeff checksum
│   ├── crypto.php         # AES-256-GCM helpers and HMAC blind index
│   └── layout.php         # shared page layout
├── assets/style.css
├── storage/               # local "outbox" for emails (git-ignored logs)
└── tests/run_tests.php    # command-line test suite
```

## Getting started

**Requirements:** PHP 8.1 or newer with `pdo_mysql` and `openssl`, MySQL or MariaDB, and Apache. [XAMPP](https://www.apachefriends.org/) provides all of these.

1. Place the project in your web root, for example `C:\xampp\htdocs\IS`.
2. Import `database.sql` (phpMyAdmin: Import tab, or `mysql -u root < database.sql`). It creates the `auth_app` database.
3. Create your configuration:
   ```
   cp config.example.php config.php
   ```
   Edit the database credentials and `base_url`, then generate an encryption key and paste it into `enc_key_b64`:
   ```
   php -r "echo base64_encode(random_bytes(32));"
   ```
4. Open `http://localhost/IS/` and sign up.

**Making an administrator:**
```sql
UPDATE users SET role = 'admin' WHERE login_id = 'your_user_id';
```

### Email in development

Outgoing email is not sent over SMTP. Failed-login alerts and reset codes are appended to `storage/mail.log`. With `dev_show_reset_code` enabled in `config.php`, the reset code is also shown on screen. Turn that option off for any real deployment, because it reveals whether an account exists.

### Test data

Use fake Aadhaar numbers that satisfy the checksum, for example `2345 6789 0124` or `3456 7890 1238`.

## Configuration

| Setting (`config.php`) | Default | Meaning |
|---|---|---|
| `max_failed_logins` | 3 | Wrong attempts before the account is locked until the end of the day |
| `password_max_age_days` | 90 | Password lifetime |
| `password_history` | 5 | Number of recent passwords that cannot be reused |
| `reset_code_minutes` | 15 | Reset code lifetime |
| `reset_code_max_tries` | 5 | Wrong code guesses before the code is destroyed |
| `idle_timeout_minutes` | 15 | Session inactivity timeout |
| `enc_key_b64` | none | 32-byte base64 key for Aadhaar encryption. Keep it secret and back it up: without it, stored data cannot be decrypted. |

## Tests

```
php tests/run_tests.php
```

The suite needs no web server or MySQL (it uses an in-memory SQLite database). It checks the password rules, Verhoeff validation, encryption and tamper detection, hashing and salting, lockout and notification emails, expiry, password history, the reset-code flow, and Aadhaar storage.

## Limitations and production notes

- Email is a local stub. Use an SMTP library such as PHPMailer for real delivery.
- Serve the app over **HTTPS** and keep the encryption key and database password in environment variables or a secrets manager, not in a file.
- Add per-IP rate limiting or a CAPTCHA to the forgot-password and login forms. Because failed attempts email the owner and locks last until midnight, an attacker could flood an inbox or deliberately lock a victim out. These are consequences of the lockout policy, not bugs.
- There is no key rotation for stored Aadhaar data.

## Disclaimer

This is an educational project. In India, collecting and storing real Aadhaar numbers is restricted by the Aadhaar Act and UIDAI regulations. Use test data only, and do not enter real Aadhaar numbers.
