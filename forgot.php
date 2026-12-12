<?php
require __DIR__ . '/includes/bootstrap.php';

if (current_user()) {
    redirect('dashboard.php');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    $identifier = trim(post('identifier'));
    $code = create_reset_request($identifier);
    $_SESSION['reset_identifier'] = $identifier;   // pre-fills the next page

    // IDENTICAL message whether or not the account exists => attackers cannot enumerate users.
    $msg = 'If that account exists, a 6-digit reset code has been sent to its email address. '
         . 'It is valid for ' . (int)cfg('reset_code_minutes') . ' minutes and works once. Enter it below.';
    // Local development convenience only (see config.php). Turn it off for real use.
    if ($code !== null && cfg('dev_show_reset_code')) {
        $msg .= " [Dev mode: your code is $code. It is also in storage/mail.log]";
    }
    flash('info', $msg);
    redirect('reset.php');
}

page_header('Forgot password');
?>
<p class="small">Enter your User ID or email. We will send a 6-digit code to your email address.</p>
<form method="post" autocomplete="off">
  <?= csrf_field() ?>
  <label for="identifier">User ID or email</label>
  <input type="text" id="identifier" name="identifier" maxlength="190" required>
  <button type="submit">Send reset code</button>
</form>
<p class="small"><a href="reset.php">I already have a code</a> &middot; <a href="login.php">Back to log in</a></p>
<?php page_footer();
