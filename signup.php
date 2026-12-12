<?php
require __DIR__ . '/includes/bootstrap.php';

if (current_user()) {
    redirect('dashboard.php');
}

$errors = [];
$loginId = '';
$email = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    $loginId = trim(post('login_id'));
    $email   = trim(post('email'));
    $result  = register_user($loginId, $email, post('password'), post('confirm'));
    if ($result['ok']) {
        flash('ok', 'Account created. You can log in now.');
        redirect('login.php');
    }
    $errors = $result['errors'];
}

page_header('Sign up');
show_errors($errors);
?>
<form method="post" autocomplete="off">
  <?= csrf_field() ?>
  <label for="login_id">User ID</label>
  <input type="text" id="login_id" name="login_id" value="<?= e($loginId) ?>" maxlength="20" required>
  <div class="small">4-20 characters: letters, digits, underscore. Starts with a letter.</div>

  <label for="email">Email</label>
  <input type="email" id="email" name="email" value="<?= e($email) ?>" maxlength="190" required>

  <label for="password">Password</label>
  <input type="password" id="password" name="password" autocomplete="new-password" maxlength="64" required>
  <?php password_rules_hint(); ?>

  <label for="confirm">Confirm password</label>
  <input type="password" id="confirm" name="confirm" autocomplete="new-password" maxlength="64" required>

  <button type="submit">Create account</button>
</form>
<p class="small">Already registered? <a href="login.php">Log in</a></p>
<?php page_footer();
