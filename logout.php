<?php
require __DIR__ . '/includes/bootstrap.php';

// Logout is POST + CSRF protected so another site cannot log you out with an <img> tag.
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    redirect('index.php');
}
csrf_check();
logout_user();
session_start();
flash('ok', 'You have been logged out.');
redirect('login.php');
