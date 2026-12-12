<?php
declare(strict_types=1);

function page_header(string $title, ?array $user = null): void
{
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8">';
    echo '<meta name="viewport" content="width=device-width, initial-scale=1">';
    echo '<title>' . e($title) . ' - Secure Access</title>';
    echo '<link rel="stylesheet" href="assets/style.css"></head><body>';
    echo '<header class="top"><a class="brand" href="index.php">Secure Access</a><nav>';
    if ($user) {
        echo '<span class="who">' . e($user['login_id']) . '</span>';
        echo '<a href="dashboard.php">Dashboard</a>';
        echo '<a href="change_password.php">Change password</a>';
        if ($user['role'] === 'admin') {
            echo '<a href="admin.php">Admin</a>';
        }
        echo '<form method="post" action="logout.php" class="inline">' . csrf_field() . '<button class="link" type="submit">Log out</button></form>';
    } else {
        echo '<a href="login.php">Log in</a><a href="signup.php">Sign up</a>';
    }
    echo '</nav></header><main class="card">';
    echo '<h1>' . e($title) . '</h1>';
    if ($f = pull_flash()) {
        echo '<div class="msg ' . e($f['type']) . '">' . e($f['msg']) . '</div>';
    }
}

function page_footer(): void
{
    echo '</main><p class="foot">College project: authentication, authorization and encrypted storage in PHP.</p></body></html>';
}

function show_errors(array $errors): void
{
    if (!$errors) {
        return;
    }
    echo '<div class="msg error"><ul>';
    foreach ($errors as $er) {
        echo '<li>' . e($er) . '</li>';
    }
    echo '</ul></div>';
}

function password_rules_hint(): void
{
    echo '<ul class="hint"><li>12-64 characters, no spaces</li><li>Upper and lower case letters, a digit and a special character</li>'
       . '<li>Must not contain your User ID or email name</li><li>No 3 identical characters in a row</li></ul>';
}
