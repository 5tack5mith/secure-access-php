<?php
require __DIR__ . '/includes/bootstrap.php';

$user   = require_login();          // authentication gate
$uid    = (int)$user['id'];
$errors = [];
$revealed = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    $action = post('action');

    if ($action === 'save') {
        $errors = save_aadhaar($uid, post('aadhaar'));
        if (!$errors) {
            flash('ok', 'Aadhaar number saved. It is stored encrypted.');
            redirect('dashboard.php');
        }
    } elseif ($action === 'reveal') {
        // Showing the full number needs the password again (re-authentication).
        if (is_locked($user)) {
            $errors[] = 'Account temporarily locked. Try again later.';
        } elseif (password_verify(post('password'), $user['password_hash'])) {
            $revealed = reveal_aadhaar($uid);
            audit($uid, 'aadhaar_revealed');
            if ($revealed === null) {
                $errors[] = 'Could not decrypt the stored value.';
            }
        } else {
            register_failure($user, 'attempt to reveal the Aadhaar number (wrong password)');
            audit($uid, 'reveal_bad_password');
            $errors[] = 'Wrong password.';
        }
    }
}

$last4 = aadhaar_last4($uid);

page_header('Dashboard', $user);
show_errors($errors);
?>
<p>Welcome, <strong><?= e($user['login_id']) ?></strong>. You are logged in as <em><?= e($user['role']) ?></em>.</p>
<p class="small">Your password expires in <?= password_days_left($user) ?> day(s).</p>

<h2>Aadhaar number</h2>
<?php if ($revealed !== null): ?>
  <p><span class="aadhaar"><?= e(format_aadhaar($revealed)) ?></span></p>
  <p class="small">Shown for this request only. Reloading the page hides it again.</p>
<?php elseif ($last4 !== null): ?>
  <p><span class="aadhaar"><?= e(mask_aadhaar($last4)) ?></span></p>
  <form method="post" autocomplete="off">
    <?= csrf_field() ?>
    <input type="hidden" name="action" value="reveal">
    <label for="rp">Enter your password to view the full number</label>
    <div class="row">
      <div><input type="password" id="rp" name="password" autocomplete="current-password" maxlength="64" required></div>
      <div><button type="submit">Reveal</button></div>
    </div>
  </form>
<?php else: ?>
  <p class="small">No Aadhaar number stored yet.</p>
<?php endif; ?>

<form method="post" autocomplete="off">
  <?= csrf_field() ?>
  <input type="hidden" name="action" value="save">
  <label for="aadhaar"><?= $last4 !== null ? 'Update Aadhaar number' : 'Enter Aadhaar number' ?></label>
  <input type="text" id="aadhaar" name="aadhaar" inputmode="numeric" maxlength="14" placeholder="XXXX XXXX XXXX" autocomplete="off" required>
  <div class="small">Use a dummy test number for this assignment (see README). It is encrypted with AES-256-GCM before it reaches the database.</div>
  <button type="submit"><?= $last4 !== null ? 'Update' : 'Save' ?></button>
</form>
<?php page_footer();
