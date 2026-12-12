<?php
require __DIR__ . '/includes/bootstrap.php';

// Two ways in: a logged-in user, or a user whose password just expired (pending_uid).
$user    = current_user();
$pending = false;
if (!$user && !empty($_SESSION['pending_uid'])) {
    $user    = find_user_by_id((int)$_SESSION['pending_uid']);
    $pending = $user !== null;
}
if (!$user) {
    flash('warn', 'Please log in first.');
    redirect('login.php');
}

$errors = [];
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    $errors = change_password($user, post('current'), post('password'), post('confirm'));
    if (!$errors) {
        if ($pending) {
            login_user(find_user_by_id((int)$user['id']));
        } else {
            session_regenerate_id(true);
        }
        flash('ok', 'Password changed successfully.');
        redirect('dashboard.php');
    }
}

page_header('Change password', $pending ? null : $user);
if (password_expired($user)) {
    echo '<div class="msg warn">Your password is older than ' . (int)cfg('password_max_age_days') . ' days and must be changed.</div>';
}
show_errors($errors);
?>
<form method="post" autocomplete="off">
  <?= csrf_field() ?>
  <label for="current">Current password</label>
  <input type="password" id="current" name="current" autocomplete="current-password" maxlength="64" required>

  <label for="password">New password</label>
  <input type="password" id="password" name="password" autocomplete="new-password" maxlength="64" required>
  <?php password_rules_hint(); ?>

  <label for="confirm">Confirm new password</label>
  <input type="password" id="confirm" name="confirm" autocomplete="new-password" maxlength="64" required>

  <button type="submit">Change password</button>
</form>
<?php page_footer();
