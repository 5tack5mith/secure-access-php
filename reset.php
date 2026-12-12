<?php
require __DIR__ . '/includes/bootstrap.php';

$errors     = [];
$identifier = (string)($_SESSION['reset_identifier'] ?? '');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    $identifier = trim(post('identifier'));
    $errors = complete_reset($identifier, post('code'), post('password'), post('confirm'));
    if (!$errors) {
        unset($_SESSION['reset_identifier']);
        flash('ok', 'Password updated. Please log in with your new password.');
        redirect('login.php');
    }
}

page_header('Reset password');
show_errors($errors);
?>
<form method="post" autocomplete="off">
  <?= csrf_field() ?>
  <label for="identifier">User ID or email</label>
  <input type="text" id="identifier" name="identifier" value="<?= e($identifier) ?>" maxlength="190" required>

  <label for="code">6-digit code from your email</label>
  <input type="text" id="code" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required>

  <label for="password">New password</label>
  <input type="password" id="password" name="password" autocomplete="new-password" maxlength="64" required>
  <?php password_rules_hint(); ?>

  <label for="confirm">Confirm new password</label>
  <input type="password" id="confirm" name="confirm" autocomplete="new-password" maxlength="64" required>

  <button type="submit">Reset password</button>
</form>
<p class="small"><a href="forgot.php">Send me a new code</a> &middot; <a href="login.php">Back to log in</a></p>
<?php page_footer();
