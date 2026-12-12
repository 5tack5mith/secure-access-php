<?php
// Copy this file to config.php and edit the values. config.php is git-ignored so secrets never reach GitHub.
// Generate the encryption key with:  php -r "echo base64_encode(random_bytes(32));"
// In a real deployment the key and DB password come from environment variables, not this file.
return [
    'db_dsn'  => 'mysql:host=127.0.0.1;dbname=auth_app;charset=utf8mb4',
    'db_user' => 'root',      // XAMPP default
    'db_pass' => '',          // XAMPP default

    // URL where the app is served (used in reset links). Must match where you put the folder in htdocs.
    'base_url' => 'http://localhost/IS',

    // 32 random bytes, base64. Encrypts Aadhaar numbers. If you change/lose it, old data is unreadable.
    'enc_key_b64' => 'PASTE_A_32_BYTE_BASE64_KEY_HERE',

    'password_max_age_days' => 90,   // password expires after this
    'reset_code_minutes'    => 15,   // emailed reset code is valid this long
    'reset_code_max_tries'  => 5,    // wrong code guesses allowed before the code is destroyed
    'max_failed_logins'     => 3,    // 3rd wrong attempt locks the account until the END OF THAT DAY (23:59:59)
    'idle_timeout_minutes'  => 15,
    'password_history'      => 5,    // cannot reuse any of the last 5 passwords (the current one counts as one)

    // Local-dev only: also show the reset code on screen (it is always written to storage/mail.log).
    // Set to false for anything real, otherwise the page reveals whether an account exists.
    'dev_show_reset_code' => true,
];
