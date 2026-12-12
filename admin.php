<?php
require __DIR__ . '/includes/bootstrap.php';

$user = require_admin();   // authorization gate: role must be "admin"

$users = db()->query(
    'SELECT u.login_id, u.email, u.role, u.locked_until, u.created_at,
            (SELECT COUNT(*) FROM aadhaar_records a WHERE a.user_id = u.id) AS has_aadhaar
     FROM users u ORDER BY u.id'
)->fetchAll();

$log = db()->query(
    'SELECT l.created_at, l.action, l.detail, l.ip, u.login_id
     FROM audit_log l LEFT JOIN users u ON u.id = l.user_id
     ORDER BY l.id DESC LIMIT 25'
)->fetchAll();

page_header('Admin', $user);
?>
<p class="small">Admins can see who is registered and the audit trail, but never passwords or Aadhaar numbers.</p>

<h2>Users</h2>
<table>
  <tr><th>User ID</th><th>Email</th><th>Role</th><th>Aadhaar stored</th><th>Locked until</th></tr>
  <?php foreach ($users as $u): ?>
    <tr>
      <td><?= e($u['login_id']) ?></td><td><?= e($u['email']) ?></td><td><?= e($u['role']) ?></td>
      <td><?= (int)$u['has_aadhaar'] ? 'yes' : 'no' ?></td><td><?= e($u['locked_until'] ?? '-') ?></td>
    </tr>
  <?php endforeach; ?>
</table>

<h2>Recent activity</h2>
<table>
  <tr><th>Time</th><th>User</th><th>Action</th><th>Detail</th><th>IP</th></tr>
  <?php foreach ($log as $l): ?>
    <tr>
      <td><?= e($l['created_at']) ?></td><td><?= e($l['login_id'] ?? '-') ?></td><td><?= e($l['action']) ?></td>
      <td><?= e($l['detail']) ?></td><td><?= e($l['ip']) ?></td>
    </tr>
  <?php endforeach; ?>
</table>
<?php page_footer();
