<?php
require __DIR__ . '/includes/bootstrap.php';

if (current_user()) {
    redirect('dashboard.php');
}

$errors = [];
$loginId = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    $loginId = trim(post('login_id'));
    $result  = attempt_login($loginId, post('password'));

    if ($result['status'] === 'ok') {
        login_user($result['user']);
        redirect('dashboard.php');
    }
    if ($result['status'] === 'expired') {
        // Password was right but is older than the allowed age: allow ONLY the change-password page.
        session_regenerate_id(true);
        $_SESSION['pending_uid'] = (int)$result['user']['id'];
        flash('warn', 'Your password has expired. Please choose a new one to continue.');
        redirect('change_password.php');
    }
    // invalid AND locked get the same message on purpose (no user enumeration).
    $errors[] = 'Invalid User ID or password, or the account is locked (a lock lasts until the end of the day).';
}

page_header('Log in');
show_errors($errors);
?>
<form method="post" autocomplete="off">
  <?= csrf_field() ?>
  <label for="login_id">User ID</label>
  <input type="text" id="login_id" name="login_id" value="<?= e($loginId) ?>" maxlength="20" required>

  <label for="password">Password</label>
  <input type="password" id="password" name="password" autocomplete="current-password" maxlength="64" required>

  <button type="submit">Log in</button>
</form>
<p class="small"><a href="forgot.php">Forgot password?</a> &middot; <a href="signup.php">Create an account</a></p>
<?php page_footer();
