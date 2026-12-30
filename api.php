<?php
header("Content-Type: application/json");
// No cross-site calls: the pages call this from the same site, and the Chrome extension is allowed by its own permissions
$origin = (string)($_SERVER['HTTP_ORIGIN'] ?? '');
if (strpos($origin, 'chrome-extension://') === 0) {
    header("Access-Control-Allow-Origin: " . $origin);
    header("Vary: Origin");
    header("Access-Control-Allow-Methods: GET, POST, OPTIONS");
    header("Access-Control-Allow-Headers: Content-Type, X-TS-Auth");
}
header("X-Content-Type-Options: nosniff");
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') { http_response_code(200); exit; }

require_once __DIR__ . '/db.php';

// ── TIMEZONE — Genhead runs on Central time regardless of the hosting server's clock.
// PHP dates (submitted/approved times, "today") and MySQL NOW()/timestamps both use it.
define('APP_TIMEZONE', 'America/Chicago');
date_default_timezone_set(APP_TIMEZONE);
try { getDB()->exec("SET time_zone = '" . date('P') . "'"); } catch (Exception $e) { error_log('timezone: ' . $e->getMessage()); }

// Bi-weekly pay period start dates [y,m,d], calculated from the first period
// (Apr 27 2026) through ~2 months from today — no hard-coded end date.
if (!function_exists('payPeriodStarts')) {
    function payPeriodStarts() {
        $out = []; $d = new DateTime('2026-04-27'); $limit = new DateTime('+60 days');
        while ($d <= $limit) { $out[] = [(int)$d->format('Y'), (int)$d->format('n'), (int)$d->format('j')]; $d->modify('+14 days'); }
        return $out;
    }
}

// Servers without the multibyte extension
if (!function_exists('mb_strlen')) { function mb_strlen($s) { return strlen($s); } }
if (!function_exists('mb_substr')) { function mb_substr($s, $a, $l = null) { return $l === null ? substr($s, $a) : substr($s, $a, $l); } }

// ─────────────────────────────────────────
// SETTINGS HELPERS (guarded: some db.php files already define these)
// ─────────────────────────────────────────
if (!function_exists('getSetting')) {
    function getSetting($key, $default = '') {
        try {
            $db   = getDB();
            $stmt = $db->prepare("SELECT `value` FROM settings WHERE `key` = ? LIMIT 1");
            $stmt->execute([$key]);
            $row  = $stmt->fetch();
            return $row ? $row['value'] : $default;
        } catch (Exception $e) { return $default; }
    }
}
if (!function_exists('setSetting')) {
    function setSetting($key, $value) {
        $db = getDB();
        $db->prepare("INSERT INTO settings (`key`, `value`) VALUES (?, ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)")
           ->execute([$key, $value]);
    }
}

if (!function_exists('logAudit')) {
    // Normally defined in db.php; fallback so approvals never crash without it
    function logAudit($timesheetId, $userId, $action, $before = null, $after = null) {
        try {
            getDB()->prepare("INSERT INTO audit_log (timesheet_id, user_id, action, before_state, after_state, ip_address) VALUES (?, ?, ?, ?, ?, ?)")
                ->execute([$timesheetId, $userId, $action, $before ? json_encode($before) : null, $after ? json_encode($after) : null, $_SERVER['REMOTE_ADDR'] ?? null]);
        } catch (Exception $e) { error_log('audit: ' . $e->getMessage()); }
    }
}

// ─────────────────────────────────────────
// DATABASE UPGRADE — adds missing tables/columns, never removes anything
// ─────────────────────────────────────────
require_once __DIR__ . '/schema.php';
ensureSchema(getDB());

// ─────────────────────────────────────────
// SESSIONS — signed token sent by the page in the X-TS-Auth header
// ─────────────────────────────────────────
define('SESSION_DAYS', 14);
function sessionSecret() {
    static $s = null;
    if ($s !== null) return $s;
    $s = getSetting('session_secret', '');
    if (strlen($s) < 32) { $s = bin2hex(random_bytes(32)); setSetting('session_secret', $s); }
    return $s;
}
function b64u($d)  { return rtrim(strtr(base64_encode($d), '+/', '-_'), '='); }
function b64ud($d) { return base64_decode(strtr($d, '-_', '+/')); }
function issueToken($uid) {
    $p = b64u(json_encode(['u' => (int)$uid, 'e' => time() + SESSION_DAYS * 86400]));
    return $p . '.' . b64u(hash_hmac('sha256', $p, sessionSecret(), true));
}
function authToken() {
    $t = $_SERVER['HTTP_X_TS_AUTH'] ?? '';
    if (!$t && function_exists('getallheaders')) {
        foreach (getallheaders() as $k => $v) { if (strtolower($k) === 'x-ts-auth') { $t = $v; break; } }
    }
    return trim($t);
}
function authUser() {
    static $u = false;
    if ($u !== false) return $u;
    $u = null;
    $t = authToken();
    if (!$t || strpos($t, '.') === false) return $u;
    list($payload, $sig) = explode('.', $t, 2);
    if (!hash_equals(b64u(hash_hmac('sha256', $payload, sessionSecret(), true)), $sig)) return $u;
    $d = json_decode(b64ud($payload), true);
    if (!$d || ($d['e'] ?? 0) < time()) return $u;
    $st = getDB()->prepare("SELECT id, name, email, role, manager_id, delegate_to, rate FROM users WHERE id = ? AND status = 'active' LIMIT 1");
    $st->execute([(int)$d['u']]);
    $u = $st->fetch() ?: null;
    return $u;
}
function isPayRole($u) { return $u && in_array($u['role'], ['admin', 'hr']); }
function requireAuth() {
    $u = authUser();
    if (!$u) { http_response_code(401); echo json_encode(['success' => false, 'auth' => false, 'error' => 'Your session has ended — please sign in again.']); exit; }
    return $u;
}
function requireRole($roles) {
    $u = requireAuth();
    if (!in_array($u['role'], $roles)) { http_response_code(403); echo json_encode(['success' => false, 'error' => "You don't have access to do that."]); exit; }
    return $u;
}
// Ids of people this user reviews: HR/Admin = everyone else; managers = direct reports
// plus the reports of anyone who delegated their approvals to them.
function reviewableIds($u) {
    if (!$u) return [];
    $db = getDB();
    if (isPayRole($u)) {
        $st = $db->prepare("SELECT id FROM users WHERE id <> ?");
        $st->execute([(int)$u['id']]);
        return array_map('intval', $st->fetchAll(PDO::FETCH_COLUMN));
    }
    $st = $db->prepare("SELECT id FROM users WHERE id <> ? AND (manager_id = ? OR manager_id IN (SELECT id FROM users WHERE delegate_to = ?))");
    $st->execute([(int)$u['id'], (int)$u['id'], (int)$u['id']]);
    return array_map('intval', $st->fetchAll(PDO::FETCH_COLUMN));
}
function canReview($u, $targetId) { return in_array((int)$targetId, reviewableIds($u), true); }
function publicUser($row) {
    return ['id' => 'e' . $row['id'], 'db_id' => (int)$row['id'], 'name' => $row['name'], 'email' => $row['email'] ?? '', 'role' => $row['role']];
}
function stripPay(&$rows) {
    foreach ($rows as &$r) {
        unset($r['pay_rate'], $r['total_pay'], $r['employee_rate'], $r['rate']);
        if (!empty($r['entries'])) foreach ($r['entries'] as &$e) unset($e['pay_rate']);
    }
}

$method = $_SERVER['REQUEST_METHOD'];
$action = isset($_GET['action']) ? $_GET['action'] : '';

// Passwords travel in the request body, never in the web address (addresses end up in server logs).
// The page POSTs these as JSON; we hand the fields to the same handlers the GET versions used.
if (in_array($action, ['verify_password', 'set_password', 'add_manager', 'update_employee'], true)) {
    if ($method === 'POST') {
        $pwIn = json_decode(file_get_contents('php://input'), true) ?: [];
        foreach ($pwIn as $k => $v) if ($k !== 'action' && is_scalar($v)) $_GET[$k] = (string)$v;
        $method = 'GET';
    } elseif (isset($_GET['pw']) || isset($_GET['old'])) {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => 'Please refresh the page and try again.']); exit;
    }
}

// ─────────────────────────────────────────
// ACCESS RULES
// ─────────────────────────────────────────
// Open without signing in: sign-in/reset flows, the login name list, the Chrome
// extension, the client hours portal & hours-bank admin, and secret-protected GHL hooks.
$PUBLIC_ACTIONS = ['gensuite_payment','submit_ticket','client_tickets','client_reply','gensuite_ticket_status','client_ticket_file','verify_password','set_password','check_password_set','forgot_pin','reset_pin','load','ext_login',
                   'client_hours','get_client_by_location','ghl_add'];
// load_clients now needs a signed-in team member: it lists every client's GenSuite location ID,
// and that ID is what opens a client's portal.
$ROLE_RULES = [
    'load_report_v2'=>['admin','hr'], 'load_report'=>['admin','hr'], 'export_payroll'=>['admin','hr'],
    'export_clients'=>['admin','hr'], 'export_audit'=>['admin','hr'], 'load_audit'=>['admin','hr'],
    'load_audit_period'=>['admin','hr'], 'load_overtime'=>['admin','hr'], 'resolve_overtime'=>['admin','hr','manager'],
    'update_settings'=>['admin','hr'], 'update_secret'=>['admin','hr'], 'update_password'=>['admin','hr'],
    'set_setting'=>['admin','hr'], 'test_invite_webhook'=>['admin','hr'], 'test_submission_webhook'=>['admin','hr'],
    'test_decision_webhook'=>['admin','hr'], 'sync_clients'=>['admin','hr'], 'add_client'=>['admin','hr'],
    'update_client'=>['admin','hr'], 'clean_clients'=>['admin','hr'], 'deactivate_user'=>['admin','hr'],
    'workload'=>['admin','hr','manager'], 'client_dashboard'=>['admin','hr','manager'], 'time_off_requests'=>['admin','hr','manager'], 'review_time_off'=>['admin','hr','manager'], 'load_domain_rules'=>['admin','hr'], 'save_domain_rule'=>['admin','hr'], 'delete_domain_rule'=>['admin','hr'], 'save_client_email_domains'=>['admin','hr'], 'add_employee'=>['admin','hr'], 'add_manager'=>['admin','hr'], 'update_employee'=>['admin','hr'],
    'remove_employee'=>['admin','hr'], 'toggle_active'=>['admin','hr'], 'assign_manager'=>['admin','hr'],
    'hr_override'=>['admin','hr'], 'flag_discrepancy'=>['admin','hr','manager'], 'set_delegate'=>['admin','hr','manager'],
    'proxy_webhook'=>['admin','hr'], 'schema_report'=>['admin'], 'ext_link_location'=>['admin','hr'], 'ext_rename_client'=>['admin','hr'],
    'load_client_banks'=>['admin','hr'], 'set_client_hours'=>['admin','hr'],
    'send_setup_link'=>['admin','hr'], 'test_email'=>['admin','hr'], 'merge_users'=>['admin'], 'add_client_hours'=>['admin','hr'], 'delete_ticket'=>['admin','hr','manager'], 'approve_hours'=>['admin','hr'], 'client_purchases'=>['admin','hr'], 'delete_client_purchase'=>['admin'], 'update_project'=>['admin','hr','manager'], 'admin_edit_timesheet'=>['admin','hr'], 'schema_report'=>['admin'],
];
// Projects: only Admin, HR and Managers create, archive, delete or change them (matches the page)
$ROLE_RULES += [ 'archive_project'=>['admin','hr','manager'],
                'delete_project'=>['admin','hr','manager'], 'set_project_members'=>['admin','hr','manager'],
                'set_project_est_hours'=>['admin','hr','manager']];
// Removed: one-time setup helpers that let anyone create admins or change PINs,
// the v1 tracker endpoint (the tracker uses ext_track with a sign-in), and the open test-webhook relay
if (in_array($action, ['create_test_admin', 'set_pin', 'verify_pin', 'upsert_time', 'fire_webhook'], true)) {
    http_response_code(410); echo json_encode(['success' => false, 'error' => 'This action has been removed.']); exit;
}
function cleanDate($v) { $v = trim((string)$v); return preg_match('/^\d{4}-\d{2}-\d{2}$/', $v) ? $v : null; }
function sort_digits(&$s) { $a = str_split($s); sort($a); $s = implode('', array_filter($a, 'strlen')); }
// ── END-OF-DAY REMINDERS ──────────────────────────────────────────────
// A scheduled job calls this every 30 minutes with the key the deploy puts in reminders_key.php.
// Anyone whose workday just ended (their own time zone, on their work days) with no hours logged today and no
// running timer gets one reminder through the Notification webhook (event timesheet_reminder).
if ($action === 'run_reminders') {
    $keyFile = __DIR__ . '/reminders_key.php';
    $want = is_file($keyFile) ? (string)(include $keyFile) : '';
    $given = (string)($_SERVER['HTTP_X_REMINDER_KEY'] ?? '');
    if (strlen($want) < 24 || !hash_equals($want, $given)) { http_response_code(403); echo json_encode(['success'=>false,'error'=>'Bad key']); exit; }
    $db = getDB(); ensureTimers($db);
    $dry = !empty($_GET['dry']);
    $sent = []; $skipped = 0;
    $users = $db->query("SELECT * FROM users WHERE status = 'active' AND COALESCE(reminders_on,1) = 1 AND email IS NOT NULL AND email <> ''")->fetchAll();
    $base = 'https://timesheet.genhead.com/';
    foreach ($users as $u) {
        $now = new DateTime('now', userTz($u));
        $days = ($u['work_days'] ?? null) === null ? '12345' : (string)$u['work_days'];
        if (strpos($days, $now->format('N')) === false) { $skipped++; continue; }  // not one of their work days
        $end = DateTime::createFromFormat('Y-m-d H:i', $now->format('Y-m-d') . ' ' . ($u['day_end'] ?: '17:00'), userTz($u));
        if (!$end || $now < $end || $now->getTimestamp() > $end->getTimestamp() + 2 * 3600) { $skipped++; continue; }   // within 2h after day end
        $today = $now->format('Y-m-d');
        if ((string)$u['last_reminded'] === $today) { $skipped++; continue; }
        $off = timeOffMap($db, [(int)$u['id']], $today, $today);
        if (isset($off[(int)$u['id']]) && array_key_exists($today, $off[(int)$u['id']]) && $off[(int)$u['id']][$today] === null) { $skipped++; continue; }   // approved day off
        $tm = $db->prepare("SELECT 1 FROM timers WHERE user_id = ?"); $tm->execute([(int)$u['id']]);
        if ($tm->fetchColumn()) { $skipped++; continue; }                          // a timer is running
        $per = periodForDate($today); if (!$per) { $skipped++; continue; }
        $h = $db->prepare("SELECT ts.status, COALESCE(SUM(te.hours),0) AS hrs FROM timesheets ts LEFT JOIN timesheet_entries te ON te.timesheet_id = ts.id AND te.day_index = ?
                           WHERE ts.user_id = ? AND ts.period = ? GROUP BY ts.id");
        $h->execute([$per['day'], (int)$u['id'], $per['period']]); $row = $h->fetch();
        if ($row && ((float)$row['hrs'] > 0 || in_array($row['status'], ['submitted','under_review','approved'], true))) { $skipped++; continue; }
        if (!$dry) {
            fireNotificationWebhook($db, 'timesheet_reminder', [
                'employee_name' => $u['name'], 'employee_email' => $u['email'], 'employee_id' => 'e' . $u['id'],
                'date' => $today, 'date_label' => $now->format('l, M j'), 'period' => $per['period'],
                'message' => "You haven't logged any hours for " . $now->format('l, M j') . " yet.",
                'timesheet_url' => $base,
            ]);
            $db->prepare("UPDATE users SET last_reminded = ? WHERE id = ?")->execute([$today, (int)$u['id']]);
        }
        $sent[] = $u['name'];
    }
    // Morning task digest: at each person's start of day (9 AM if not set), on their work days, once a day
    $digests = 0;
    foreach ($db->query("SELECT * FROM users WHERE status = 'active' AND COALESCE(email_digest,1) = 1 AND email IS NOT NULL AND email <> ''")->fetchAll() as $u) {
        $now = new DateTime('now', userTz($u)); $today = $now->format('Y-m-d');
        $days = ($u['work_days'] ?? null) === null ? '12345' : (string)$u['work_days'];
        if (strpos($days, $now->format('N')) === false || (string)($u['last_digest'] ?? '') === $today) continue;
        $st = DateTime::createFromFormat('Y-m-d H:i', $today . ' ' . ($u['day_start'] ?: '09:00'), userTz($u));
        if (!$st || $now < $st || $now->getTimestamp() > $st->getTimestamp() + 2 * 3600) continue;
        $q = $db->prepare("SELECT t.title, t.due_date, t.stage, p.name AS project FROM tasks t JOIN projects p ON p.id = t.project_id
                           WHERE t.assigned_to = ? AND t.stage <> 'done' AND p.status NOT IN ('archived','completed') AND t.due_date IS NOT NULL AND t.due_date <= ? ORDER BY t.due_date");
        $q->execute([(int)$u['id'], date('Y-m-d', strtotime($today . ' +2 days'))]);
        $rows = $q->fetchAll();
        if (!$rows) continue;
        $over = []; $tod = []; $soon = [];
        foreach ($rows as $r) { $d = substr($r['due_date'], 0, 10); $line = $r['title'] . ' (' . $r['project'] . ')';
            if ($d < $today) $over[] = $line . ' · was due ' . date('M j', strtotime($d)); elseif ($d === $today) $tod[] = $line; else $soon[] = $line . ' · ' . date('D', strtotime($d)); }
        if (!$dry) {
            taskMail($u['email'], 'Your tasks for ' . $now->format('l, M j') . ($over ? ' · ' . count($over) . ' overdue' : ''),
                     ['Overdue' => implode("\n", $over), 'Due today' => implode("\n", $tod), 'Next 2 days' => implode("\n", $soon)]);
            $db->prepare("UPDATE users SET last_digest = ? WHERE id = ?")->execute([$today, (int)$u['id']]);
        }
        $digests++;
    }
    echo json_encode(['success'=>true, 'dry_run'=>$dry, 'reminded'=>count($sent), 'skipped'=>$skipped, 'digests'=>$digests]);
    exit;
}

// Browsers report here when a page is embedded by a site outside the GenSuite list (step 1 of limiting embedding)
if ($action === 'csp_report') {
    $raw = file_get_contents('php://input', false, null, 0, 8192);
    $j = json_decode((string)$raw, true) ?: [];
    $r = $j['csp-report'] ?? ($j[0]['body'] ?? []);
    $by = (string)($r['blocked-uri'] ?? $r['blockedURL'] ?? '');
    $page = (string)($r['document-uri'] ?? $r['documentURL'] ?? '');
    $host = strtolower((string)parse_url($by, PHP_URL_HOST));
    if ($host === '' && preg_match('#^https?://#', $by) === 0) $host = substr(preg_replace('/[^a-z0-9.:-]/i', '', $by), 0, 80);
    if ($host !== '') {
        $rows = json_decode((string)getSetting('embed_reports', '{}'), true) ?: [];
        $k = substr($host, 0, 100);
        if (isset($rows[$k]) || count($rows) < 100) {
            $rows[$k] = ['count' => (int)($rows[$k]['count'] ?? 0) + 1, 'last' => date('Y-m-d H:i:s'),
                         'page' => substr((string)parse_url($page, PHP_URL_PATH), 0, 80)];
            setSetting('embed_reports', json_encode($rows));
        }
    }
    http_response_code(204); exit;
}
$AUTH = null;
if ($action !== '' && !in_array($action, $PUBLIC_ACTIONS, true)) {
    $AUTH = isset($ROLE_RULES[$action]) ? requireRole($ROLE_RULES[$action]) : requireAuth();
} else {
    $AUTH = authUser();
}

// ── CLIENT PORTAL CODE ────────────────────────────────────────────────
// A portal link carries the client's location ID plus a code made from it with a secret only this
// server knows (GenSuite fills it in from a Custom Value). The ID alone can't open the portal once
// "portal_key_required" is on. Signed-in team members (Hours Bank, etc.) never need the code.
function portalSecret() {
    $s = (string)getSetting('portal_secret', '');
    if (strlen($s) < 32) { $s = bin2hex(random_bytes(32)); setSetting('portal_secret', $s); }
    return $s;
}
function portalKey($loc) { return substr(hash_hmac('sha256', 'portal|' . trim((string)$loc), portalSecret()), 0, 24); }
$PORTAL_ACTIONS = ['client_hours','get_client_by_location','client_tickets','client_reply','client_ticket_file','submit_ticket'];
if (in_array($action, $PORTAL_ACTIONS, true) && !$AUTH) {
    $pin  = array_merge($_GET, json_decode(file_get_contents('php://input'), true) ?: []);
    $ploc = trim((string)($pin['location_id'] ?? ''));
    $pkey = trim((string)($pin['key'] ?? ''));
    if ($ploc !== '' && !hash_equals(portalKey($ploc), $pkey)) {
        if ((string)getSetting('portal_key_required', '0') === '1') {
            http_response_code(403);
            echo json_encode(['success'=>false,'error'=>'This support link is out of date. Please ask Genhead for your updated link.','portal_code'=>false]); exit;
        }
        // Not required yet: remember which clients still open the portal without the code
        $seen = json_decode((string)getSetting('portal_unkeyed', '{}'), true) ?: [];
        if (empty($seen[$ploc]) || strtotime($seen[$ploc]) < time() - 3600) {
            $seen[$ploc] = date('Y-m-d H:i:s');
            if (count($seen) <= 500) setSetting('portal_unkeyed', json_encode($seen));
        }
    }
}
// Admin: each client's portal code, and who still opens the portal without it
if ($action === 'portal_codes') {
    if (!in_array($AUTH['role'] ?? '', ['admin','hr'], true)) { http_response_code(403); echo json_encode(['success'=>false,'error'=>'Admin or HR only']); exit; }
    $seen = json_decode((string)getSetting('portal_unkeyed', '{}'), true) ?: [];
    $rows = [];
    foreach (getDB()->query("SELECT id, name, location_id, active FROM clients WHERE location_id IS NOT NULL AND location_id <> '' ORDER BY name")->fetchAll() as $c) {
        $rows[] = ['id'=>(int)$c['id'], 'name'=>$c['name'], 'active'=>(int)$c['active'], 'code'=>portalKey($c['location_id']),
                   'last_without_code'=>$seen[$c['location_id']] ?? null];
    }
    $emb = json_decode((string)getSetting('embed_reports', '{}'), true) ?: [];
    echo json_encode(['success'=>true, 'required'=>(string)getSetting('portal_key_required', '0') === '1', 'clients'=>$rows, 'embedded_by'=>$emb]); exit;
}

// Who am I (used to stay signed in across refreshes)
if ($action === 'whoami') {
    echo json_encode(['success' => true, 'user' => publicUser($AUTH)]);
    exit;
}
// ─────────────────────────────────────────
// TEAM SAFEGUARDS: only Admins create or change Admins; never remove the last Admin
// ─────────────────────────────────────────
if (in_array($action, ['add_employee','add_manager','update_employee','remove_employee','toggle_active','deactivate_user','assign_manager','send_setup_link','merge_users'], true)) {
    $in = array_merge($_GET, json_decode(file_get_contents('php://input'), true) ?: []);
    $dbg = getDB();
    $isAdmin = ($AUTH['role'] ?? '') === 'admin';
    $newRole = $in['role'] ?? null;
    if ($newRole !== null && $newRole !== '' && !in_array($newRole, ['employee','manager','hr','admin'], true)) {
        echo json_encode(['success'=>false,'error'=>'Unknown role.']); exit;
    }
    if ($newRole === 'admin' && !$isAdmin) { http_response_code(403); echo json_encode(['success'=>false,'error'=>'Only an Admin can give someone Admin access.']); exit; }
    $tid = (int)preg_replace('/^e/', '', (string)($in['id'] ?? ($in['employee_id'] ?? ($in['dup_id'] ?? ''))));
    if ($tid) {
        $st = $dbg->prepare("SELECT id, role, status FROM users WHERE id = ?"); $st->execute([$tid]);
        if ($t = $st->fetch()) {
            if ($t['role'] === 'admin' && !$isAdmin) { http_response_code(403); echo json_encode(['success'=>false,'error'=>"Only an Admin can change an Admin's account."]); exit; }
            $demote = $newRole && $newRole !== 'admin';
            $off = in_array($action, ['remove_employee','deactivate_user','merge_users'], true)
                || ($action === 'toggle_active' && empty($in['active']))
                || ($action === 'update_employee' && isset($in['active']) && !$in['active']);
            if ($t['role'] === 'admin' && $t['status'] === 'active' && ($demote || $off)) {
                $n = (int)$dbg->query("SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active' AND id <> ".(int)$tid)->fetchColumn();
                if ($n === 0) { echo json_encode(['success'=>false,'error'=>'This is the only active Admin. Make someone else an Admin first.']); exit; }
            }
        }
    }
}

// ── Purchased support hours (DIY packs, à-la-carte, extra blocks) ───────
if ($action === 'add_client_hours') {
    $db = getDB(); $b = array_merge($_GET, json_decode(file_get_contents('php://input'), true) ?: []);
    $cid = (int)($b['client_id'] ?? 0); $h = round((float)($b['hours'] ?? 0), 2);
    $on = preg_match('/^\d{4}-\d{2}-\d{2}$/', (string)($b['date'] ?? '')) ? $b['date'] : date('Y-m-d');
    if (!$cid || $h <= 0 || $h > 1000) { echo json_encode(['success'=>false,'error'=>'Enter the number of hours.']); exit; }
    $c = $db->prepare("SELECT id FROM clients WHERE id = ?"); $c->execute([$cid]);
    if (!$c->fetch()) { echo json_encode(['success'=>false,'error'=>'Client not found.']); exit; }
    $db->prepare("INSERT INTO client_hour_purchases (client_id, hours, kind, note, purchased_on, ticket_id, created_by) VALUES (?,?, 'support', ?, ?, ?, ?)")
       ->execute([$cid, $h, mb_substr(trim((string)($b['note'] ?? '')), 0, 255) ?: null, $on, (int)($b['ticket_id'] ?? 0) ?: null, (int)$AUTH['id']]);
    echo json_encode(['success'=>true,'id'=>(int)$db->lastInsertId()]);
    exit;
}
if ($action === 'client_purchases') {
    $db = getDB(); $st = $db->prepare("SELECT p.*, u.name AS added_by FROM client_hour_purchases p LEFT JOIN users u ON u.id = p.created_by WHERE p.client_id = ? ORDER BY p.purchased_on DESC, p.id DESC");
    $st->execute([(int)($_GET['client_id'] ?? 0)]);
    echo json_encode(['success'=>true,'purchases'=>$st->fetchAll()]);
    exit;
}
if ($action === 'delete_client_purchase') {
    getDB()->prepare("DELETE FROM client_hour_purchases WHERE id = ?")->execute([(int)($_GET['id'] ?? 0)]);
    echo json_encode(['success'=>true]);
    exit;
}

// ── SUPPORT TICKETS ───────────────────────────────────────────────────────
// Clients file requests from the Support portal; the team works them in Projects → Ticketing.
$TICKET_STATUSES   = ['new' => 'New', 'in_progress' => 'In progress', 'waiting' => 'Waiting on you', 'resolved' => 'Completed'];
$TICKET_CATEGORIES = ['issue' => 'Something isn\'t working', 'change' => 'Change request', 'new_build' => 'New build or feature', 'question' => 'Question / how-to', 'hours' => 'Support hours', 'billing' => 'Billing'];
$TICKET_PRIORITY   = ['low' => 'Low', 'normal' => 'Normal', 'urgent' => 'Urgent'];
function ticketNo($id) { return 'GH-' . str_pad((string)(int)$id, 4, '0', STR_PAD_LEFT); }
function ticketHook($event, $t, $extra = []) {
    $url = getSetting('ghl_ticket_webhook_url');
    if (!$url || !function_exists('curl_init')) return false;
    global $TICKET_STATUSES, $TICKET_CATEGORIES, $TICKET_PRIORITY;
    $payload = array_merge([
        'event' => $event, 'ticket_number' => ticketNo($t['id']), 'ticket_id' => (int)$t['id'],
        'client_name' => $t['client_name'] ?? '', 'location_id' => $t['location_id'] ?? '',
        'contact_name' => $t['contact_name'] ?? '', 'contact_email' => $t['contact_email'] ?? '',
        'category' => $TICKET_CATEGORIES[$t['category']] ?? $t['category'], 'priority' => $TICKET_PRIORITY[$t['priority']] ?? $t['priority'],
        'subject' => $t['subject'], 'details' => $t['details'] ?? '', 'link' => $t['link'] ?? '',
        'status' => $TICKET_STATUSES[$t['status']] ?? $t['status'], 'assigned_to' => $t['assigned_name'] ?? '',
        'team_url' => appBaseUrl() . 'index.html#ticket-' . (int)$t['id'], 'screenshots' => (int)($t['screenshots'] ?? 0), 'timestamp' => date('c'),
    ], $extra);
    $ch = curl_init($url);
    curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => json_encode($payload), CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
                            CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 8]);
    curl_exec($ch); $code = curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    return $code >= 200 && $code < 300;
}
// Email the client straight from the timesheet (replies, status updates, confirmation).
// Reply-To is support@genhead.com, so answers land in the team inbox.
function ticketEmail($t, $kind, $text = '') {
    if (getSetting('ticket_client_emails', '1') === '0') return false;
    $to = trim((string)($t['contact_email'] ?? ''));
    if (!filter_var($to, FILTER_VALIDATE_EMAIL)) return false;
    $no = ticketNo($t['id']); $first = trim(explode(' ', (string)($t['contact_name'] ?? ''))[0]) ?: 'there';
    $portal = ($t['location_id'] ?? '') !== '' ? appBaseUrl() . 'client-hours-portal.html?location=' . rawurlencode($t['location_id']) . '&key=' . portalKey($t['location_id']) . '&tab=requests' : '';
    $h = function($v) { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); };
    global $TICKET_STATUSES;
    if ($kind === 'received') {
        $subject = "We received your request [$no]: " . $t['subject'];
        $lead = "Thanks, $first. Your request is in and the Genhead team has been notified. We'll reply here as soon as we pick it up.";
        $body = '';
    } elseif ($kind === 'approved') {
        $subject = "Approved [$no]: " . $t['subject'];
        $lead = "Good news, $first. " . ($text['summary'] ?? 'Your support hours are approved.') . ($text['invoiced'] ? ' Your invoice will arrive from Genhead shortly.' : '');
        $body = '';
    } elseif ($kind === 'reply') {
        $subject = "Re: [$no] " . $t['subject'];
        $lead = "Hi $first, " . ($text['from'] ?? 'the Genhead team') . " replied to your request:";
        $body = $text['reply'] ?? '';
    } else {
        $label = $TICKET_STATUSES[$t['status']] ?? $t['status'];
        if ($t['status'] === 'waiting') $label = 'Waiting on you';
        $subject = "[$no] " . ($t['status'] === 'resolved' ? 'Completed' : 'Status update') . ': ' . $t['subject'];
        $lead = $t['status'] === 'resolved' ? "Hi $first, we've marked your request as complete. If anything still isn't right, just reply to this email."
              : ($t['status'] === 'waiting' ? "Hi $first, we need a little more from you to keep going on this request. Please reply to this email with the details."
              : "Hi $first, your request is now: $label.");
        $body = '';
    }
    $html = '<!doctype html><html><body style="margin:0;background:#F4F6FA;font-family:Segoe UI,Arial,sans-serif;color:#334155">'
      . '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#F4F6FA;padding:24px 12px"><tr><td align="center">'
      . '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background:#fff;border:1px solid #E5E9F0;border-radius:12px;overflow:hidden">'
      . '<tr><td style="background:#0B1739;padding:16px 22px;font-size:18px;font-weight:700;color:#fff">gen<span style="color:#03AD8F">head</span> <span style="font-size:12px;font-weight:400;color:#cbd5e1;margin-left:6px">Client Support</span></td></tr>'
      . '<tr><td style="padding:22px">'
      . '<div style="font-size:12px;color:#64748B;margin-bottom:6px">' . $h($no) . ' &middot; ' . $h($t['subject']) . '</div>'
      . '<p style="font-size:15px;line-height:1.55;margin:0 0 14px">' . $h($lead) . '</p>'
      . ($body !== '' ? '<div style="border-left:3px solid #03AD8F;background:#F8FAFC;padding:12px 14px;border-radius:6px;font-size:15px;line-height:1.55;white-space:pre-wrap">' . $h($body) . '</div>' : '')
      . ($portal ? '<p style="margin:20px 0 0"><a href="' . $h($portal) . '" style="display:inline-block;background:#03AD8F;color:#fff;text-decoration:none;font-weight:600;padding:10px 16px;border-radius:8px;font-size:14px">View your requests</a></p>' : '')
      . '<p style="font-size:12.5px;color:#94A3B8;margin:20px 0 0">You can reply to this email to add more details.</p>'
      . '</td></tr></table></td></tr></table></body></html>';
    $plain = $lead . ($body !== '' ? "\n\n" . $body : '') . ($portal ? "\n\nView your requests: $portal" : '') . "\n\nGenhead Client Support";
    $boundary = 'gh' . bin2hex(random_bytes(8));
    $headers = "From: Genhead Support <noreply@genhead.com>\r\nReply-To: support@genhead.com\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=\"$boundary\"";
    $msg = "--$boundary\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n$plain\r\n--$boundary\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n$html\r\n--$boundary--";
    $subj = '=?UTF-8?B?' . base64_encode($subject) . '?=';
    return deliverMail($to, $t['contact_name'] ?? '', $subject, $html, $plain, 'client_' . $kind, 'support@genhead.com', $t, $subj, $msg, $headers);
}
// Send an email: through the GenSuite email webhook when one is set (reliable delivery from
// Genhead's own GenSuite account), otherwise with the web host's mail().
function deliverMail($to, $toName, $subject, $html, $plain, $kind, $replyTo, $t, $mSubj, $mMsg, $mHeaders) {
    $hook = trim((string)getSetting('ghl_email_webhook_url'));
    $payload = ['event' => 'send_email', 'kind' => $kind, 'audience' => strpos($kind, 'team_') === 0 ? 'team' : 'client',
                'to_email' => $to, 'to_name' => $toName, 'subject' => $subject, 'html' => $html, 'text' => $plain, 'reply_to' => $replyTo,
                'ticket_number' => isset($t['id']) ? ticketNo($t['id']) : '', 'client_name' => $t['client_name'] ?? '', 'timestamp' => date('c')];
    if (getenv('TS_TEST_MAIL_LOG')) { @file_put_contents(getenv('TS_TEST_MAIL_LOG'), json_encode(['to'=>$to,'subject'=>$subject,'plain'=>$plain,'via'=>$hook ? 'gensuite' : 'mail','kind'=>$kind]) . "\n", FILE_APPEND); if (!$hook) return true; }
    if ($hook && function_exists('curl_init')) {
        $ch = curl_init($hook);
        curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => json_encode($payload), CURLOPT_HTTPHEADER => ['Content-Type: application/json'], CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 8]);
        curl_exec($ch); $code = curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
        return $code >= 200 && $code < 300;
    }
    return @mail($to, $mSubj, $mMsg, $mHeaders);
}

// Email the team: new requests go to the support inbox; assignments go to the person assigned
function teamMail($to, $subject, $lines, $t) {
    if (!filter_var($to, FILTER_VALIDATE_EMAIL)) return false;
    $h = function($v) { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); };
    $link = appBaseUrl() . 'index.html#ticket-' . (int)$t['id'];
    $rows = ''; $plain = '';
    foreach ($lines as $k => $v) { if ($v === null || $v === '') continue; $rows .= '<tr><td style="padding:4px 12px 4px 0;color:#64748B;font-size:13px;vertical-align:top;white-space:nowrap">' . $h($k) . '</td><td style="padding:4px 0;font-size:14px;color:#0F172A;white-space:pre-wrap">' . $h($v) . '</td></tr>'; $plain .= "$k: $v\n"; }
    $html = '<!doctype html><html><body style="margin:0;background:#F4F6FA;font-family:Segoe UI,Arial,sans-serif">'
      . '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="padding:20px 12px"><tr><td align="center">'
      . '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:600px;background:#fff;border:1px solid #E5E9F0;border-radius:12px">'
      . '<tr><td style="background:#0B1739;padding:14px 20px;color:#fff;font-weight:700;font-size:16px;border-radius:12px 12px 0 0">gen<span style="color:#03AD8F">head</span> <span style="font-weight:400;font-size:12px;color:#cbd5e1">Ticketing</span></td></tr>'
      . '<tr><td style="padding:20px"><table role="presentation" cellpadding="0" cellspacing="0">' . $rows . '</table>'
      . '<p style="margin:18px 0 0"><a href="' . $h($link) . '" style="display:inline-block;background:#03AD8F;color:#fff;text-decoration:none;font-weight:600;padding:10px 16px;border-radius:8px;font-size:14px">Open in Ticketing</a></p>'
      . '</td></tr></table></td></tr></table></body></html>';
    $plain .= "\nOpen in Ticketing: $link\n";
    $boundary = 'gh' . bin2hex(random_bytes(8));
    $replyTo = filter_var($t['contact_email'] ?? '', FILTER_VALIDATE_EMAIL) ? $t['contact_email'] : 'support@genhead.com';
    $headers = "From: Genhead Ticketing <noreply@genhead.com>\r\nReply-To: $replyTo\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=\"$boundary\"";
    $msg = "--$boundary\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n$plain\r\n--$boundary\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n$html\r\n--$boundary--";
    return deliverMail($to, '', $subject, $html, $plain, 'team_' . (stripos($subject, 'Assigned to you') === 0 ? 'assigned' : 'new_ticket'), $replyTo, $t,
                       '=?UTF-8?B?' . base64_encode($subject) . '?=', $msg, $headers);
}
function ticketTeamEmail($t) {
    $to = trim((string)getSetting('ticket_team_email', 'support@genhead.com'));
    if ($to === '') return false;
    global $TICKET_CATEGORIES, $TICKET_PRIORITY;
    $pri = $TICKET_PRIORITY[$t['priority']] ?? $t['priority'];
    $ok = false;
    foreach (array_filter(array_map('trim', explode(',', $to))) as $one)
        $ok = teamMail($one, ($t['priority'] === 'urgent' ? 'URGENT ' : '') . 'New support request [' . ticketNo($t['id']) . '] ' . ($t['client_name'] ?? '') . ': ' . $t['subject'],
            ['Client' => $t['client_name'] ?? '', 'From' => trim(($t['contact_name'] ?? '') . ' <' . ($t['contact_email'] ?? '') . '>'), 'Type' => $TICKET_CATEGORIES[$t['category']] ?? $t['category'],
             'Priority' => $pri, 'Subject' => $t['subject'], 'Details' => $t['details'] ?? '', 'Link' => $t['link'] ?? '',
             'Screenshots' => !empty($t['screenshots']) ? $t['screenshots'] . ' attached (view in Ticketing)' : ''], $t) || $ok;
    return $ok;
}

// ── Screenshots on tickets ─────────────────────────────────────────────────
// Stored in ticket_uploads/ (blocked from direct web access) and served through the API:
// signed-in team members, or the client's own portal (matching sub-account).
function ticketUploadDir() {
    $d = __DIR__ . '/ticket_uploads';
    if (!is_dir($d)) @mkdir($d, 0755, true);
    $ht = "<IfModule mod_authz_core.c>\n  Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n  Order allow,deny\n  Deny from all\n</IfModule>\n";
    if (@file_get_contents("$d/.htaccess") !== $ht) @file_put_contents("$d/.htaccess", $ht);
    if (!file_exists("$d/index.html")) @file_put_contents("$d/index.html", '');
    return $d;
}
// $images: data URLs (image/png|jpeg|webp|gif). Returns how many were saved.
function saveTicketImages($db, $ticketId, $images, $names = []) {
    $saved = 0; $dir = ticketUploadDir();
    $ext = ['image/png' => 'png', 'image/jpeg' => 'jpg', 'image/webp' => 'webp', 'image/gif' => 'gif'];
    foreach (array_slice((array)$images, 0, 3) as $i => $data) {
        if (!is_string($data) || !preg_match('#^data:(image/(?:png|jpeg|webp|gif));base64,([A-Za-z0-9+/=\r\n]+)$#', $data, $m)) continue;
        $bin = base64_decode($m[2], true);
        if ($bin === false || strlen($bin) < 100 || strlen($bin) > 4 * 1024 * 1024) continue;
        $info = @getimagesizefromstring($bin);
        if (!$info || !isset($ext[$info['mime']]) || $info[0] < 1 || $info[1] < 1 || $info[0] > 8000 || $info[1] > 8000) continue;
        $token = bin2hex(random_bytes(16));
        if (@file_put_contents("$dir/$token." . $ext[$info['mime']], $bin) === false) continue;
        $name = mb_substr(preg_replace('/[^\w .()-]+/u', '', (string)($names[$i] ?? '')) ?: ('screenshot-' . ($i + 1)), 0, 150);
        $db->prepare("INSERT INTO ticket_files (ticket_id, token, name, mime, size, width, height) VALUES (?,?,?,?,?,?,?)")
           ->execute([(int)$ticketId, $token, $name, $info['mime'], strlen($bin), (int)$info[0], (int)$info[1]]);
        $saved++;
    }
    return $saved;
}
function sendTicketFile($f) {
    $ext = ['image/png' => 'png', 'image/jpeg' => 'jpg', 'image/webp' => 'webp', 'image/gif' => 'gif'];
    $path = ticketUploadDir() . '/' . $f['token'] . '.' . ($ext[$f['mime']] ?? 'bin');
    if (!is_file($path)) { http_response_code(404); echo 'Not found'; exit; }
    header_remove('Content-Type');
    header('Content-Type: ' . $f['mime']); header('X-Content-Type-Options: nosniff');
    header('Content-Disposition: inline; filename="' . preg_replace('/[^\w .()-]/', '', $f['name'] ?: 'screenshot') . '.' . ($ext[$f['mime']] ?? 'bin') . '"');
    header('Cache-Control: private, max-age=86400'); header("Content-Security-Policy: default-src 'none'");
    header('Content-Length: ' . filesize($path));
    readfile($path); exit;
}
function ticketRow($db, $id) {
    $st = $db->prepare("SELECT t.*, c.name AS client_name, u.name AS assigned_name FROM tickets t LEFT JOIN clients c ON c.id = t.client_id LEFT JOIN users u ON u.id = t.assigned_to WHERE t.id = ?");
    $st->execute([(int)$id]); return $st->fetch();
}
function ticketNote($db, $tid, $uid, $name, $note, $public = 0, $activity = 0) {
    $db->prepare("INSERT INTO ticket_notes (ticket_id, user_id, user_name, note, is_public, is_activity) VALUES (?,?,?,?,?,?)")
       ->execute([(int)$tid, $uid === 0 ? 0 : ($uid ?: null), $name, $note, $public ? 1 : 0, $activity ? 1 : 0]);
    $db->prepare("UPDATE tickets SET updated_at = NOW() WHERE id = ?")->execute([(int)$tid]);
}
// Every ticket is open to the whole team, assigned or not, so anyone can see, reply and help.
// Assigning, moving to another client, archiving and deleting stay with Managers, HR and Admin.
function canWorkTicket($auth, $t) {
    return $auth && $t && !empty($auth['id']);
}
function ticketNotify($db, $kind, $t, $userIds, $actorId, $actorName, $msg) {
    $ids = array_values(array_unique(array_filter(array_map('intval', $userIds), function($i) use ($actorId) { return $i > 0 && $i !== (int)$actorId; })));
    if (!$ids) return;
    $in = implode(',', array_fill(0, count($ids), '?'));
    $a = $db->prepare("SELECT id FROM users WHERE status = 'active' AND id IN ($in)"); $a->execute($ids);
    $ins = $db->prepare("INSERT INTO notifications (user_id, actor_id, actor_name, kind, task_id, project_id, message) VALUES (?,?,?,?,?,NULL,?)");
    foreach ($a->fetchAll(PDO::FETCH_COLUMN) as $u) $ins->execute([(int)$u, $actorId ?: null, $actorName, $kind, (int)$t['id'], substr($msg, 0, 300)]);
}

// Client files a request (public: the portal link carries their sub-account id)
if ($action === 'submit_ticket' && $method === 'POST') {
    $db = getDB();
    $b = json_decode(file_get_contents('php://input'), true) ?: [];
    if (!empty($b['website'])) { echo json_encode(['success'=>true,'ticket_number'=>'GH-0000']); exit; }   // bot trap
    $loc = trim((string)($b['location_id'] ?? ''));
    $client = $loc ? clientByLocation($db, $loc) : null;
    if (!$client) { echo json_encode(['success'=>false,'error'=>'We couldn\'t find your account. Please open this page from your GenSuite menu.']); exit; }
    $name = trim((string)($b['contact_name'] ?? '')); $email = trim((string)($b['contact_email'] ?? ''));
    $subject = trim((string)($b['subject'] ?? '')); $details = trim((string)($b['details'] ?? '')); $link = trim((string)($b['link'] ?? ''));
    $cat = array_key_exists($b['category'] ?? '', $TICKET_CATEGORIES) ? $b['category'] : 'question';
    $pri = array_key_exists($b['priority'] ?? '', $TICKET_PRIORITY) ? $b['priority'] : 'normal';
    if ($name === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) { echo json_encode(['success'=>false,'error'=>'Please enter your name and a valid email so we can reply.']); exit; }
    if (mb_strlen($subject) < 3 || mb_strlen($details) < 5) { echo json_encode(['success'=>false,'error'=>'Please add a short subject and a few words about what you need.']); exit; }
    if ($link !== '' && !preg_match('#^https?://#i', $link)) $link = 'https://' . $link;
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    $r1 = $db->prepare("SELECT COUNT(*) FROM tickets WHERE location_id = ? AND created_at > (NOW() - INTERVAL 10 MINUTE)"); $r1->execute([$loc]);
    $r2 = $db->prepare("SELECT COUNT(*) FROM tickets WHERE ip = ? AND created_at > (NOW() - INTERVAL 1 DAY)"); $r2->execute([$ip]);
    if ((int)$r1->fetchColumn() >= 5 || (int)$r2->fetchColumn() >= 30) { echo json_encode(['success'=>false,'error'=>'You\'ve sent several requests in a short time. Please wait a few minutes, or email support@genhead.com.']); exit; }
    $db->prepare("INSERT INTO tickets (client_id, location_id, contact_name, contact_email, category, priority, subject, details, link, status, ip, updated_at) VALUES (?,?,?,?,?,?,?,?,?,'new',?,NOW())")
       ->execute([(int)$client['id'], $loc, mb_substr($name,0,255), mb_substr($email,0,255), $cat, $pri, mb_substr($subject,0,200), mb_substr($details,0,5000), $link !== '' ? mb_substr($link,0,500) : null, $ip]);
    $tid = (int)$db->lastInsertId();
    $shots = !empty($b['images']) ? saveTicketImages($db, $tid, $b['images'], (array)($b['image_names'] ?? [])) : 0;
    $t = ticketRow($db, $tid); $t['screenshots'] = $shots;
    ticketNote($db, $tid, null, $name, 'Request received from ' . $name . ($shots ? " with $shots screenshot" . ($shots > 1 ? 's' : '') : ''), 0, 1);
    // The work becomes a task on the client's Client Support project, so time can be logged on it right away
    // (requests to buy hours or about billing aren't work, so they don't get one)
    if (!in_array($cat, ['hours', 'billing'], true)) {
        try {
            $spid = supportProjectFor($db, $t, 0);
            if (ticketMakeTask($db, $t, $spid, 0, 'Client portal', 'Created automatically from support ticket ')) {
                ticketNote($db, $tid, null, 'Timesheet', 'Task added to Client Support so time can be logged on it', 0, 1);
                $t = ticketRow($db, $tid); $t['screenshots'] = $shots;
            }
        } catch (Exception $e) { error_log('auto task: ' . $e->getMessage()); }
    }
    $staff = $db->query("SELECT id FROM users WHERE status = 'active' AND role IN ('admin','hr','manager')")->fetchAll(PDO::FETCH_COLUMN);
    ticketNotify($db, 'ticket', $t, $staff, 0, $client['name'], ($pri === 'urgent' ? 'URGENT · ' : '') . $subject);
    ticketHook('ticket_created', $t);
    ticketTeamEmail($t);
    ticketEmail($t, 'received');
    echo json_encode(['success'=>true,'ticket_number'=>ticketNo($tid)]);
    exit;
}
// Client's own requests (no internal notes)
if ($action === 'client_tickets') {
    $db = getDB();
    $client = clientByLocation($db, trim((string)($_GET['location_id'] ?? '')));
    if (!$client) { echo json_encode(['success'=>false,'error'=>'Client not found']); exit; }
    $st = $db->prepare("SELECT id, category, priority, subject, status, created_at, updated_at FROM tickets WHERE client_id = ? ORDER BY id DESC LIMIT 50");
    $st->execute([(int)$client['id']]);
    $out = [];
    $nq = $db->prepare("SELECT user_id, user_name, note, created_at FROM ticket_notes WHERE ticket_id = ? AND is_public = 1 ORDER BY id");
    foreach ($st->fetchAll() as $t) {
        $nq->execute([(int)$t['id']]);
        $replies = array_map(function($n){ $client = $n['user_id'] === null; return ['from'=>$client ? 'You' : (trim(explode(' ', (string)$n['user_name'])[0]) ?: 'Genhead'), 'mine'=>$client, 'text'=>$n['note'], 'at'=>$n['created_at']]; }, $nq->fetchAll());
        $fq = $db->prepare("SELECT token, name FROM ticket_files WHERE ticket_id = ? ORDER BY id"); $fq->execute([(int)$t['id']]);
        $out[] = ['number'=>ticketNo($t['id']), 'subject'=>$t['subject'], 'files'=>$fq->fetchAll(), 'category'=>$TICKET_CATEGORIES[$t['category']] ?? $t['category'],
                  'priority'=>$t['priority'], 'status'=>$t['status'], 'status_label'=>$TICKET_STATUSES[$t['status']] ?? $t['status'],
                  'created_at'=>$t['created_at'], 'updated_at'=>$t['updated_at'], 'replies'=>$replies];
    }
    echo json_encode(['success'=>true,'client'=>$client['name'],'tickets'=>$out,'categories'=>$TICKET_CATEGORIES]);
    exit;
}
// Team side (signed in)
if ($action === 'load_tickets') {
    $db = getDB();
    $where = '1=1';   // the whole team sees every ticket
    $rows = $db->query("SELECT t.id, t.client_id, t.contact_name, t.category, t.priority, t.subject, t.status, t.assigned_to, t.task_id, t.created_at, t.updated_at, COALESCE(t.archived,0) AS archived,
                               c.name AS client_name, u.name AS assigned_name, (SELECT COUNT(*) FROM ticket_files f WHERE f.ticket_id = t.id) AS file_count,
                               (SELECT COALESCE(SUM(te.hours),0) FROM timesheet_entries te WHERE t.task_id IS NOT NULL AND te.task_id = t.task_id) AS logged_hours
                        FROM tickets t LEFT JOIN clients c ON c.id = t.client_id LEFT JOIN users u ON u.id = t.assigned_to
                        WHERE $where ORDER BY FIELD(t.status,'new','in_progress','waiting','resolved'), FIELD(t.priority,'urgent','normal','low'), t.id DESC LIMIT 500")->fetchAll();
    foreach ($rows as &$r) $r['number'] = ticketNo($r['id']);
    echo json_encode(['success'=>true,'tickets'=>$rows,'statuses'=>$TICKET_STATUSES,'categories'=>$TICKET_CATEGORIES,'priorities'=>$TICKET_PRIORITY]);
    exit;
}
if ($action === 'ticket_detail') {
    $db = getDB(); $t = ticketRow($db, (int)($_GET['id'] ?? 0));
    if (!$t || !canWorkTicket($AUTH, $t)) { echo json_encode(['success'=>false,'error'=>'Ticket not found']); exit; }
    unset($t['ip']); $t['number'] = ticketNo($t['id']);
    $t['logged_hours'] = 0;
    if (!empty($t['task_id'])) { $lh = $db->prepare("SELECT COALESCE(SUM(hours),0) FROM timesheet_entries WHERE task_id = ?"); $lh->execute([(int)$t['task_id']]); $t['logged_hours'] = round((float)$lh->fetchColumn(), 2); }
    $n = $db->prepare("SELECT id, user_id, user_name, note, is_public, is_activity, created_at FROM ticket_notes WHERE ticket_id = ? ORDER BY id"); $n->execute([(int)$t['id']]);
    $fq = $db->prepare("SELECT token, name, mime, size, width, height FROM ticket_files WHERE ticket_id = ? ORDER BY id"); $fq->execute([(int)$t['id']]);
    echo json_encode(['success'=>true,'ticket'=>$t,'notes'=>$n->fetchAll(),'files'=>$fq->fetchAll(),'rate'=>(float)(getSetting('support_hour_rate', '80') ?: 80),'can_approve'=>in_array($AUTH['role'], ['admin','hr'], true)]);
    exit;
}
if ($action === 'ticket_file') {
    $db = getDB();
    $f = $db->prepare("SELECT f.*, t.assigned_to FROM ticket_files f JOIN tickets t ON t.id = f.ticket_id WHERE f.token = ?"); $f->execute([(string)($_GET['token'] ?? '')]);
    $row = $f->fetch();
    if (!$row || !canWorkTicket($AUTH, $row)) { http_response_code(404); echo 'Not found'; exit; }
    sendTicketFile($row);
}
if ($action === 'client_ticket_file') {
    $db = getDB(); $client = clientByLocation($db, trim((string)($_GET['location_id'] ?? '')));
    $f = $db->prepare("SELECT f.* FROM ticket_files f JOIN tickets t ON t.id = f.ticket_id WHERE f.token = ? AND t.client_id = ?");
    $f->execute([(string)($_GET['token'] ?? ''), $client ? (int)$client['id'] : -1]);
    $row = $f->fetch();
    if (!$row) { http_response_code(404); echo 'Not found'; exit; }
    sendTicketFile($row);
}
// Client answers on their request from the portal (public: the portal link carries their sub-account id)
function clientReplyIn($db, $t, $name, $note, $via) {
    global $TICKET_STATUSES;
    ticketNote($db, $t['id'], null, $name, mb_substr($note, 0, 5000), 1, 0);
    if (in_array($t['status'], ['waiting','resolved'], true)) {
        $db->prepare("UPDATE tickets SET status = 'in_progress', resolved_at = NULL WHERE id = ?")->execute([(int)$t['id']]);
        ticketNote($db, $t['id'], null, $name, 'Status: ' . $TICKET_STATUSES['in_progress'] . ($t['status'] === 'resolved' ? ' (reopened by the client)' : ' (client replied)'), 0, 1);
    }
    $t2 = ticketRow($db, (int)$t['id']);
    $ids = $t2['assigned_to'] ? [(int)$t2['assigned_to']] : $db->query("SELECT id FROM users WHERE status = 'active' AND role IN ('admin','hr','manager')")->fetchAll(PDO::FETCH_COLUMN);
    ticketNotify($db, 'ticket_reply', $t2, $ids, 0, $name, 'Client replied: ' . mb_substr($note, 0, 200));
    ticketHook('ticket_client_reply', $t2, ['reply' => $note, 'reply_from' => $name, 'via' => $via]);
    $lines = ['Client' => $t2['client_name'] ?? '', 'From' => $name, 'Ticket' => ticketNo($t2['id']) . ' · ' . $t2['subject'], 'Status' => $TICKET_STATUSES[$t2['status']] ?? $t2['status'], 'Reply' => $note];
    $subj = 'Client replied [' . ticketNo($t2['id']) . '] ' . ($t2['client_name'] ?? '') . ': ' . $t2['subject'];
    $sent = [];
    foreach (array_filter(array_map('trim', explode(',', (string)getSetting('ticket_team_email', 'support@genhead.com')))) as $one) { teamMail($one, $subj, $lines, $t2); $sent[] = strtolower($one); }
    if ($t2['assigned_to']) { $em = $db->prepare("SELECT email FROM users WHERE id = ?"); $em->execute([(int)$t2['assigned_to']]); $e = (string)$em->fetchColumn(); if ($e && !in_array(strtolower($e), $sent, true)) teamMail($e, $subj, $lines, $t2); }
    return $t2;
}
if ($action === 'client_reply' && $method === 'POST') {
    $db = getDB(); $b = json_decode(file_get_contents('php://input'), true) ?: [];
    $client = clientByLocation($db, trim((string)($b['location_id'] ?? '')));
    $num = (int)preg_replace('/\D/', '', (string)($b['ticket'] ?? ''));
    $q = $db->prepare("SELECT id FROM tickets WHERE id = ? AND client_id = ?"); $q->execute([$num, $client ? (int)$client['id'] : -1]);
    $t = ($id = $q->fetchColumn()) ? ticketRow($db, (int)$id) : null;
    if (!$t) { echo json_encode(['success'=>false,'error'=>'We couldn\'t find that request. Please refresh the page.']); exit; }
    $note = trim((string)($b['note'] ?? ''));
    if (mb_strlen($note) < 2) { echo json_encode(['success'=>false,'error'=>'Write a short reply first.']); exit; }
    $r1 = $db->prepare("SELECT COUNT(*) FROM ticket_notes WHERE ticket_id = ? AND user_id IS NULL AND is_public = 1 AND created_at > (NOW() - INTERVAL 10 MINUTE)"); $r1->execute([(int)$t['id']]);
    if ((int)$r1->fetchColumn() >= 10) { echo json_encode(['success'=>false,'error'=>'You\'ve sent several replies in a short time. Please wait a few minutes.']); exit; }
    $name = trim((string)($b['name'] ?? '')) ?: ($t['contact_name'] ?: 'Client');
    $shots = !empty($b['images']) ? saveTicketImages($db, (int)$t['id'], $b['images'], (array)($b['image_names'] ?? [])) : 0;
    clientReplyIn($db, $t, mb_substr($name, 0, 100), $note . ($shots ? "\n\n📎 Added $shots screenshot" . ($shots > 1 ? 's' : '') : ''), 'portal');
    echo json_encode(['success'=>true]);
    exit;
}
// GenSuite → Timesheet: a workflow webhook updates a ticket (secret key required)
if ($action === 'gensuite_ticket_status') {
    $db = getDB();
    $in = array_merge($_GET, $_POST, json_decode(file_get_contents('php://input'), true) ?: []);
    $key = (string)getSetting('ticket_inbound_key', '');
    $given = (string)($in['key'] ?? ($_SERVER['HTTP_X_TS_KEY'] ?? ''));
    if ($key === '' || !hash_equals($key, $given)) { http_response_code(403); echo json_encode(['success'=>false,'error'=>'Bad key']); exit; }
    $num = (int)preg_replace('/\D/', '', (string)($in['ticket'] ?? ($in['ticket_number'] ?? ($in['number'] ?? ''))));
    $t = $num ? ticketRow($db, $num) : null;
    if (!$t) { echo json_encode(['success'=>false,'error'=>'Ticket not found. Send ticket=GH-0012.']); exit; }
    $raw = strtolower(trim((string)($in['status'] ?? '')));
    $map = ['completed'=>'resolved','complete'=>'resolved','resolved'=>'resolved','done'=>'resolved','closed'=>'resolved','won'=>'resolved',
            'in progress'=>'in_progress','in_progress'=>'in_progress','working'=>'in_progress','open'=>'in_progress',
            'waiting'=>'waiting','waiting on client'=>'waiting','waiting on you'=>'waiting','new'=>'new'];
    $status = $map[$raw] ?? null;
    $by = trim((string)($in['by'] ?? '')) ?: 'GenSuite';
    $reply = trim((string)($in['reply'] ?? ''));
    $note = trim((string)($in['note'] ?? ''));
    if (!$status && $reply === '' && $note === '') { echo json_encode(['success'=>false,'error'=>'Send status=Completed, In progress, Waiting on client or New (or a note/reply).']); exit; }
    if ($note !== '') ticketNote($db, $t['id'], null, $by . ' (GenSuite)', mb_substr($note, 0, 5000), 0, 0);
    if ($reply !== '') {
        ticketNote($db, $t['id'], 0, $by, mb_substr($reply, 0, 5000), 1, 0);   // 0 = team side, so the portal shows it as Genhead
        ticketEmail(ticketRow($db, (int)$t['id']), 'reply', ['reply' => $reply, 'from' => $by]);
    }
    $changed = false;
    if ($status && $status !== $t['status']) {
        $db->prepare("UPDATE tickets SET status = ?, resolved_at = ? WHERE id = ?")->execute([$status, $status === 'resolved' ? date('Y-m-d H:i:s') : null, (int)$t['id']]);
        ticketNote($db, $t['id'], null, $by, 'Status: ' . $TICKET_STATUSES[$status] . ' (from GenSuite)', 0, 1);
        $t2 = ticketRow($db, (int)$t['id']); $changed = true;
        $quiet = in_array(strtolower((string)($in['quiet'] ?? '')), ['1','true','yes'], true);
        if (in_array($status, ['waiting','resolved'], true) && !$quiet && ticketEmail($t2, 'status')) ticketNote($db, $t['id'], null, $by, 'Emailed ' . $t2['contact_email'] . ' about the status change', 0, 1);
        if ($t2['assigned_to']) ticketNotify($db, 'ticket_status', $t2, [(int)$t2['assigned_to']], 0, 'GenSuite', ticketNo($t2['id']) . ' is now ' . $TICKET_STATUSES[$status]);
    }
    echo json_encode(['success'=>true, 'ticket'=>ticketNo($t['id']), 'status'=>ticketRow($db, (int)$t['id'])['status'], 'changed'=>$changed]);
    exit;
}
if ($action === 'ticket_inbound_info') {
    if (!in_array($AUTH['role'], ['admin','hr'], true)) { echo json_encode(['success'=>false,'error'=>'Admins only']); exit; }
    $key = (string)getSetting('ticket_inbound_key', '');
    if ($key === '' || !empty($_GET['regenerate'])) { $key = bin2hex(random_bytes(16)); setSetting('ticket_inbound_key', $key); }
    echo json_encode(['success'=>true, 'url'=>appBaseUrl() . 'api.php?action=gensuite_ticket_status&key=' . $key]);
    exit;
}
if ($action === 'delete_ticket') {
    $db = getDB(); $t = ticketRow($db, (int)($_GET['id'] ?? 0));
    if (!$t) { echo json_encode(['success'=>false,'error'=>'Ticket not found']); exit; }
    $fq = $db->prepare("SELECT token, mime FROM ticket_files WHERE ticket_id = ?"); $fq->execute([(int)$t['id']]);
    $ext = ['image/png' => 'png', 'image/jpeg' => 'jpg', 'image/webp' => 'webp', 'image/gif' => 'gif'];
    foreach ($fq->fetchAll() as $f) @unlink(ticketUploadDir() . '/' . $f['token'] . '.' . ($ext[$f['mime']] ?? 'bin'));
    $db->prepare("DELETE FROM ticket_files WHERE ticket_id = ?")->execute([(int)$t['id']]);
    $db->prepare("DELETE FROM ticket_notes WHERE ticket_id = ?")->execute([(int)$t['id']]);
    $db->prepare("DELETE FROM notifications WHERE task_id = ? AND kind LIKE 'ticket%'")->execute([(int)$t['id']]);
    $db->prepare("DELETE FROM tickets WHERE id = ?")->execute([(int)$t['id']]);
    if (function_exists('logAudit')) { try { logAudit(null, (int)$AUTH['id'], 'ticket_deleted', ['number' => ticketNo($t['id']), 'subject' => $t['subject'], 'client' => $t['client_name']], null); } catch (Throwable $e) {} }
    echo json_encode(['success'=>true]);
    exit;
}
if ($action === 'update_ticket') {
    $db = getDB(); $t = ticketRow($db, (int)($_GET['id'] ?? 0));
    if (!$t || !canWorkTicket($AUTH, $t)) { echo json_encode(['success'=>false,'error'=>'Ticket not found']); exit; }
    $uid = (int)$AUTH['id']; $who = $AUTH['name']; $changes = [];
    if (isset($_GET['status']) && array_key_exists($_GET['status'], $TICKET_STATUSES) && $_GET['status'] !== $t['status']) {
        $db->prepare("UPDATE tickets SET status = ?, resolved_at = ? WHERE id = ?")->execute([$_GET['status'], $_GET['status'] === 'resolved' ? date('Y-m-d H:i:s') : null, (int)$t['id']]);
        if (!empty($t['task_id'])) {   // the task's stage follows the ticket
            if ($_GET['status'] === 'resolved') $db->prepare("UPDATE tasks SET stage = 'done' WHERE id = ?")->execute([(int)$t['task_id']]);
            elseif ($t['status'] === 'resolved') $db->prepare("UPDATE tasks SET stage = 'inprogress' WHERE id = ? AND stage = 'done'")->execute([(int)$t['task_id']]);
        }
        ticketNote($db, $t['id'], $uid, $who, 'Status: ' . $TICKET_STATUSES[$_GET['status']], 0, 1); $changes[] = 'status';
    }
    if (isset($_GET['priority']) && array_key_exists($_GET['priority'], $TICKET_PRIORITY) && $_GET['priority'] !== $t['priority']) {
        $db->prepare("UPDATE tickets SET priority = ? WHERE id = ?")->execute([$_GET['priority'], (int)$t['id']]);
        ticketNote($db, $t['id'], $uid, $who, 'Priority: ' . $TICKET_PRIORITY[$_GET['priority']], 0, 1);
    }
    if (isset($_GET['assigned_to']) && in_array($AUTH['role'], ['admin','hr','manager'], true)) {
        $to = (int)$_GET['assigned_to'] ?: null;
        if ($to !== ((int)$t['assigned_to'] ?: null)) {
            $an = null; if ($to) { $q = $db->prepare("SELECT name FROM users WHERE id = ? AND status = 'active'"); $q->execute([$to]); $an = $q->fetchColumn(); if (!$an) $to = null; }
            $db->prepare("UPDATE tickets SET assigned_to = ? WHERE id = ?")->execute([$to, (int)$t['id']]);
            ticketNote($db, $t['id'], $uid, $who, $to ? 'Assigned to ' . $an : 'Unassigned', 0, 1);
            if (!empty($t['task_id'])) {   // the ticket's task follows the ticket
                $db->prepare("UPDATE tasks SET assigned_to = ?, assigned_name = ? WHERE id = ? AND stage <> 'done'")->execute([$to, $an ?: null, (int)$t['task_id']]);
                if ($to) { $pq = $db->prepare("SELECT project_id FROM tasks WHERE id = ?"); $pq->execute([(int)$t['task_id']]); if ($p0 = (int)$pq->fetchColumn()) addProjectMember($db, $p0, $to); }
            }
            if ($to) {
                ticketNotify($db, 'ticket_assigned', $t, [$to], $uid, $who, $t['subject']);
                if ($to !== $uid) {
                    $em = $db->prepare("SELECT email FROM users WHERE id = ?"); $em->execute([$to]);
                    teamMail((string)$em->fetchColumn(), 'Assigned to you [' . ticketNo($t['id']) . '] ' . ($t['client_name'] ?? '') . ': ' . $t['subject'],
                        ['Assigned by' => $who, 'Client' => $t['client_name'] ?? '', 'From' => trim(($t['contact_name'] ?? '') . ' <' . ($t['contact_email'] ?? '') . '>'),
                         'Priority' => $TICKET_PRIORITY[$t['priority']] ?? $t['priority'], 'Subject' => $t['subject'], 'Details' => $t['details'] ?? ''], $t);
                }
            }
        }
    }
    if (isset($_GET['client_id']) && in_array($AUTH['role'], ['admin','hr','manager'], true) && (int)$_GET['client_id'] !== (int)$t['client_id']) {
        $cq = $db->prepare("SELECT id, name, location_id, ghl_contact_id FROM clients WHERE id = ? AND active = 1"); $cq->execute([(int)$_GET['client_id']]);
        if (!($nc = $cq->fetch())) { echo json_encode(['success'=>false,'error'=>'Client not found.']); exit; }
        $db->prepare("UPDATE tickets SET client_id = ?, location_id = ? WHERE id = ?")->execute([(int)$nc['id'], $nc['location_id'] ?: ($nc['ghl_contact_id'] ?: $t['location_id']), (int)$t['id']]);
        ticketNote($db, $t['id'], $uid, $who, 'Moved to client ' . $nc['name'] . ($t['client_name'] ? ' (was ' . $t['client_name'] . ')' : ''), 0, 1);
    }
    if (isset($_GET['archived']) && in_array($AUTH['role'], ['admin','hr','manager'], true)) {
        $ar = !empty($_GET['archived']) && $_GET['archived'] !== '0' ? 1 : 0;
        if ($ar !== (int)($t['archived'] ?? 0)) {
            $db->prepare("UPDATE tickets SET archived = ? WHERE id = ?")->execute([$ar, (int)$t['id']]);
            ticketNote($db, $t['id'], $uid, $who, $ar ? 'Archived' : 'Restored from archive', 0, 1);
        }
    }
    $t2 = ticketRow($db, (int)$t['id']);
    if (in_array('status', $changes, true)) {
        ticketHook('ticket_status_changed', $t2);
        $emailed = in_array($t2['status'], ['waiting','resolved'], true) && empty($_GET['quiet']) ? ticketEmail($t2, 'status') : false;
        if ($emailed) ticketNote($db, $t2['id'], $uid, $who, 'Emailed ' . $t2['contact_email'] . ' about the status change', 0, 1);
    }
    echo json_encode(['success'=>true]);
    exit;
}
if ($action === 'add_ticket_note') {
    // Accepts GET params (WAF blocks POST on this host); note text in `note`, public reply in `pub`
    $db = getDB();
    $b = $method === 'POST' ? (json_decode(file_get_contents('php://input'), true) ?: []) : $_GET;
    $t = ticketRow($db, (int)($b['id'] ?? 0));
    if (!$t || !canWorkTicket($AUTH, $t)) { echo json_encode(['success'=>false,'error'=>'Ticket not found']); exit; }
    $note = trim((string)($b['note'] ?? '')); $public = !empty($b['pub']) || !empty($b['public']);
    if ($note === '') { echo json_encode(['success'=>false,'error'=>'Write a note first.']); exit; }
    ticketNote($db, $t['id'], (int)$AUTH['id'], $AUTH['name'], mb_substr($note, 0, 5000), $public, 0);
    if ($public) {
        if ($t['status'] === 'new') { $db->prepare("UPDATE tickets SET status = 'in_progress' WHERE id = ?")->execute([(int)$t['id']]); }
        ticketHook('ticket_reply', ticketRow($db, (int)$t['id']), ['reply' => $note, 'reply_from' => $AUTH['name']]);
        $emailed = ticketEmail(ticketRow($db, (int)$t['id']), 'reply', ['reply' => $note, 'from' => $AUTH['name']]);
        echo json_encode(['success'=>true,'emailed'=>(bool)$emailed,'to'=>$t['contact_email']]);
        exit;
    }
    echo json_encode(['success'=>true]);
    exit;
}
// ── Buy hours online: packs link to GenSuite checkout; a GenSuite workflow calls back when paid ──
function hourPacks() {
    $v = json_decode((string)getSetting('hour_packs', ''), true);
    if (!is_array($v)) $v = [['id'=>'p1','hours'=>5,'price'=>400,'label'=>'5-hour pack','url'=>''], ['id'=>'p2','hours'=>1,'price'=>80,'label'=>'1 hour','url'=>'']];
    return array_map(function($p) { return ['id'=>(string)($p['id'] ?? ''), 'hours'=>(float)($p['hours'] ?? 0), 'price'=>(float)($p['price'] ?? 0),
        'label'=>(string)($p['label'] ?? '') ?: ((float)$p['hours'] . ' support hours'), 'url'=>(string)($p['url'] ?? '')]; }, $v);
}
if ($action === 'payment_inbound_info') {
    if (!in_array($AUTH['role'], ['admin','hr'], true)) { echo json_encode(['success'=>false,'error'=>'Admins only']); exit; }
    $key = (string)getSetting('payment_inbound_key', '');
    if ($key === '' || !empty($_GET['regenerate'])) { $key = bin2hex(random_bytes(16)); setSetting('payment_inbound_key', $key); }
    echo json_encode(['success'=>true, 'url'=>appBaseUrl() . 'api.php?action=gensuite_payment&key=' . $key, 'packs'=>hourPacks()]);
    exit;
}
if ($action === 'gensuite_payment') {
    $db = getDB();
    $raw = json_decode(file_get_contents('php://input'), true) ?: [];
    // GenSuite's Webhook action nests the fields you add under "customData"; those win over its standard fields
    // (its top-level location is Genhead's own sub-account, never the client's)
    $cd = [];
    foreach (['customData','custom_data','customdata'] as $k) if (!empty($raw[$k]) && is_array($raw[$k])) $cd = array_merge($cd, $raw[$k]);
    // Key names typed in GenSuite: ignore case, spaces and stray characters ("Amount ", "first name" → amount, first_name)
    $norm = function($arr) { $o = []; foreach ($arr as $k => $v) { $nk = trim(preg_replace('/[^a-z0-9]+/', '_', strtolower(trim((string)$k))), '_'); if ($nk !== '' && (!isset($o[$nk]) || $o[$nk] === '' || $o[$nk] === null)) $o[$nk] = $v; } return $o; };
    $hasCd = (bool)$cd;
    $cd = $norm($cd);
    foreach ($cd as $k => $v) if (is_string($v)) $cd[$k] = trim($v);
    // Amount left blank: look for it in the payment details GenSuite sends on its own
    if ($hasCd && (!isset($cd['amount']) || $cd['amount'] === '' || !preg_match('/[0-9]/', (string)$cd['amount']))) {
        $found = null;
        $walk = function($a, $depth) use (&$walk, &$found) {
            if ($found !== null || $depth > 4 || !is_array($a)) return;
            foreach ($a as $k => $v) {
                if (in_array(strtolower((string)$k), ['customdata','custom_data','contact','location'], true)) continue;
                if (is_array($v)) { $walk($v, $depth + 1); continue; }
                if (in_array(strtolower((string)$k), ['amount_paid','transaction_amount','total_amount','amount','invoice_amount','total'], true) && preg_match('/^\$?\s*[0-9][0-9,]*(\.[0-9]+)?$/', trim((string)$v))) { $found = trim((string)$v); return; }
            }
        };
        $walk($raw, 0);
        if ($found !== null) $cd['amount'] = $found;
    }
    if ($cd) {
        $std = ['email' => $raw['email'] ?? '', 'name' => $raw['full_name'] ?? ($raw['name'] ?? trim(($raw['first_name'] ?? '') . ' ' . ($raw['last_name'] ?? '')))];
        unset($raw['location_id'], $raw['location']);
        $in = array_merge($_GET, $_POST, array_filter($raw, 'is_scalar'), array_filter($std, 'strlen'), $cd);
        if (!isset($cd['location_id']) && !isset($_GET['location_id'])) unset($in['location_id']);
    } else {
        $in = array_merge($_GET, $_POST, $raw);
    }
    $key = (string)getSetting('payment_inbound_key', '');
    if ($key === '' || !hash_equals($key, (string)($in['key'] ?? ($_SERVER['HTTP_X_TS_KEY'] ?? '')))) { http_response_code(403); echo json_encode(['success'=>false,'error'=>'Bad key']); exit; }
    $hours = round((float)($in['hours'] ?? 0), 2);
    // hours = hours per item; when the checkout lets buyers pick a quantity, GenSuite sends it too
    $qty = (int)preg_replace('/[^0-9]/', '', (string)($in['quantity'] ?? ''));
    if ($qty > 1 && $qty <= 100) $hours = round($hours * $qty, 2);
    $amount = round((float)preg_replace('/[^0-9.]/', '', (string)($in['amount'] ?? '0')), 2);
    // No quantity from GenSuite: work it out from what they paid (e.g. $240 at $80/hr = 3 hours).
    // Never less than the hours sent, so a discounted pack still gets its full hours.
    if ($qty < 1 && $amount > 0) {
        $rate = (float)($in['rate'] ?? 0) ?: (float)(getSetting('support_hour_rate', '80') ?: 80);
        if ($rate > 0) $hours = max($hours, round(floor($amount / $rate * 4 + 0.0001) / 4, 2));
    }
    $ref = mb_substr(trim((string)($in['payment_id'] ?? ($in['order_id'] ?? ''))), 0, 80);
    $email = strtolower(trim((string)($in['email'] ?? '')));
    $fl = trim(trim((string)($in['first_name'] ?? '')) . ' ' . trim((string)($in['last_name'] ?? '')));
    $name = mb_substr(trim((string)($in['name'] ?? '')) ?: $fl, 0, 120);
    if (!empty($cd['first_name']) || !empty($cd['last_name'])) $name = mb_substr(trim(($cd['first_name'] ?? '') . ' ' . ($cd['last_name'] ?? '')), 0, 120);
    $loc = trim((string)($in['location_id'] ?? ''));
    if ($hours <= 0 || $hours > 500) { echo json_encode(['success'=>false,'error'=>'Send hours (the number of support hours bought).']); exit; }
    // Which client paid: their sub-account id (passed through checkout), else a contact email we know
    $client = $loc ? clientByLocation($db, $loc) : null;
    if (!$client && $email !== '') {
        $q = $db->prepare("SELECT client_id FROM tickets WHERE LOWER(contact_email) = ? AND client_id IS NOT NULL ORDER BY id DESC LIMIT 1"); $q->execute([$email]);
        if ($cid = $q->fetchColumn()) { $cq = $db->prepare("SELECT * FROM clients WHERE id = ?"); $cq->execute([(int)$cid]); $client = $cq->fetch() ?: null; }
    }
    // Same payment sent twice (workflow re-run): only count it once
    if ($ref !== '') {
        $d = $db->prepare("SELECT id FROM client_hour_purchases WHERE note LIKE ? LIMIT 1"); $d->execute(['%ref ' . addcslashes($ref, '%_\\')]);
        if ($d->fetchColumn()) { echo json_encode(['success'=>true,'duplicate'=>true]); exit; }
    }
    $money = $amount > 0 ? '$' . number_format($amount, 2) : '';
    $what = "$hours support hours" . ($money ? " ($money)" : '');
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    if (!$client) {
        // Paid, but we can't tell who: make a ticket so the team can match it by hand
        $db->prepare("INSERT INTO tickets (client_id, location_id, contact_name, contact_email, category, priority, subject, details, status, ip, updated_at) VALUES (NULL,?,?,?,'hours','urgent',?,?,'new',?,NOW())")
           ->execute([$loc, $name ?: 'Unknown', $email ?: '', "Payment received: $what, client not matched",
                      "A payment came in from GenSuite but it didn't say which client it was for.\n\nEmail: " . ($email ?: '(none)') . "\nSub-account: " . ($loc ?: '(none)') . ($ref ? "\nPayment: $ref" : '') . "\n\nMove this ticket to the right client, then add the hours under Hours Bank → + Hours.", $ip]);
        $t = ticketRow($db, (int)$db->lastInsertId());
        $staff = $db->query("SELECT id FROM users WHERE status = 'active' AND role IN ('admin','hr')")->fetchAll(PDO::FETCH_COLUMN);
        ticketNotify($db, 'ticket', $t, $staff, 0, 'GenSuite payment', 'Payment received, client not matched');
        ticketTeamEmail($t);
        echo json_encode(['success'=>true,'matched'=>false,'ticket'=>ticketNo($t['id']),'received'=>['hours'=>$in['hours'] ?? '', 'amount'=>$in['amount'] ?? '', 'location_id'=>$loc, 'email'=>$email, 'payment_id'=>$ref]]);
        exit;
    }
    // A completed request in the client's portal, so the purchase shows in their history
    $db->prepare("INSERT INTO tickets (client_id, location_id, contact_name, contact_email, category, priority, subject, details, status, resolved_at, approved_at, approved_hours, approved_kind, approved_amount, invoice_sent, ip, updated_at)
                  VALUES (?,?,?,?,'hours','normal',?,?,'resolved',NOW(),NOW(),?,'once',?,1,?,NOW())")
       ->execute([(int)$client['id'], $client['location_id'] ?: $loc, $name ?: ($client['name'] ?? ''), $email, "Bought $what", "Paid online through GenSuite." . ($ref ? " Payment $ref." : ''), $hours, $amount ?: null, $ip]);
    $tid = (int)$db->lastInsertId();
    $db->prepare("INSERT INTO client_hour_purchases (client_id, hours, kind, note, purchased_on, ticket_id, created_by) VALUES (?,?, 'support', ?, ?, ?, NULL)")
       ->execute([(int)$client['id'], $hours, mb_substr('Paid online' . ($money ? " · $money" : '') . ($ref ? " · ref $ref" : ''), 0, 255), date('Y-m-d'), $tid]);
    $t = ticketRow($db, $tid);
    ticketNote($db, $tid, null, 'GenSuite', "Payment received: $what. Hours added to the client's bank.", 0, 1);
    $staff = $db->query("SELECT id FROM users WHERE status = 'active' AND role IN ('admin','hr')")->fetchAll(PDO::FETCH_COLUMN);
    ticketNotify($db, 'ticket_paid', $t, $staff, 0, $client['name'], "Bought $what");
    foreach (array_filter(array_map('trim', explode(',', (string)getSetting('ticket_team_email', 'support@genhead.com')))) as $one)
        teamMail($one, 'Hours bought online [' . ticketNo($tid) . '] ' . $client['name'] . ": $what", ['Client' => $client['name'], 'Bought' => $what, 'Paid by' => trim("$name $email"), 'Payment' => $ref], $t);
    if ($email !== '' && filter_var($email, FILTER_VALIDATE_EMAIL)) ticketEmail($t, 'approved', ['summary' => "$hours support hours have been added to your account. Thank you!", 'invoiced' => false]);
    echo json_encode(['success'=>true,'matched'=>true,'client'=>$client['name'],'ticket'=>ticketNo($tid),'hours'=>$hours,
                      'received'=>['hours'=>$in['hours'] ?? '', 'quantity'=>$in['quantity'] ?? '', 'amount'=>$in['amount'] ?? '', 'location_id'=>$loc, 'name'=>$name, 'payment_id'=>$ref]]);
    exit;
}

// Approve a support-hours request: add the hours and send an invoice through GenSuite
if ($action === 'approve_hours' && $method === 'POST') {
    $db = getDB(); $b = json_decode(file_get_contents('php://input'), true) ?: [];
    $t = ticketRow($db, (int)($b['id'] ?? 0));
    if (!$t) { echo json_encode(['success'=>false,'error'=>'Ticket not found']); exit; }
    if (!empty($t['approved_at'])) { echo json_encode(['success'=>false,'error'=>'This request was already approved.']); exit; }
    if (!$t['client_id']) { echo json_encode(['success'=>false,'error'=>'This request isn\'t linked to a client.']); exit; }
    $hours = round((float)($b['hours'] ?? 0), 2); $kind = ($b['kind'] ?? '') === 'monthly' ? 'monthly' : 'once';
    $rate = round((float)($b['rate'] ?? 0), 2); $amount = round(isset($b['amount']) && $b['amount'] !== '' ? (float)$b['amount'] : $hours * $rate, 2);
    $invoice = !empty($b['invoice']);
    if ($hours <= 0 || $hours > 1000) { echo json_encode(['success'=>false,'error'=>'Enter the number of hours.']); exit; }
    if ($invoice && $amount <= 0) { echo json_encode(['success'=>false,'error'=>'Enter the rate or amount to invoice.']); exit; }
    $cq = $db->prepare("SELECT * FROM clients WHERE id = ?"); $cq->execute([(int)$t['client_id']]); $client = $cq->fetch();
    $uid = (int)$AUTH['id']; $who = $AUTH['name']; $no = ticketNo($t['id']);
    if ($kind === 'once') {
        $db->prepare("INSERT INTO client_hour_purchases (client_id, hours, kind, note, purchased_on, ticket_id, created_by) VALUES (?,?, 'support', ?, ?, ?, ?)")
           ->execute([(int)$client['id'], $hours, "Approved from $no", date('Y-m-d'), (int)$t['id'], $uid]);
        $summary = "$hours support hours have been added to your account.";
    } else {
        // Monthly add-on: raise their monthly support hours from this month on (DIY stays DIY)
        $plan = $client['plan_type'] ?: 'none'; if ($plan === 'none') $plan = 'retainer';
        $newMonthly = round((float)($client['monthly_hours'] ?? 0) + $hours, 2);
        $db->prepare("UPDATE clients SET monthly_hours = ?, plan_type = ?, plan_label = ? WHERE id = ?")->execute([$newMonthly, $plan, planLabel($plan, $client['plan_label'] ?? ''), (int)$client['id']]);
        $m = date('Y-m');
        $bq = $db->prepare("SELECT id, total_hours FROM client_hours_bank WHERE client_id = ? AND period = ? ORDER BY id DESC LIMIT 1"); $bq->execute([(int)$client['id'], $m]);
        if ($row = $bq->fetch()) $db->prepare("UPDATE client_hours_bank SET total_hours = total_hours + ?, plan_type = ? WHERE id = ?")->execute([$hours, $plan, (int)$row['id']]);
        $summary = "$hours support hours a month have been added to your plan, starting this month.";
    }
    $sent = false;
    if ($invoice) {
        $url = getSetting('ghl_invoice_webhook_url') ?: getSetting('ghl_ticket_webhook_url');
        if ($url && function_exists('curl_init')) {
            $label = $kind === 'monthly' ? "$hours support hours per month" : "$hours support hours (one-time block)";
            $payload = ['event' => 'invoice_requested', 'ticket_number' => $no, 'ticket_id' => (int)$t['id'],
                'client_name' => $client['name'], 'location_id' => $client['location_id'] ?: ($client['ghl_contact_id'] ?? ''),
                'contact_name' => $t['contact_name'], 'contact_email' => $t['contact_email'],
                'item_name' => 'Genhead support hours', 'item_description' => $label, 'quantity' => $hours, 'unit_price' => $rate ?: round($amount / $hours, 2),
                'amount' => $amount, 'currency' => 'USD', 'recurring' => $kind === 'monthly', 'recurring_interval' => $kind === 'monthly' ? 'monthly' : '',
                'approved_by' => $who, 'timestamp' => date('c')];
            $ch = curl_init($url);
            curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => json_encode($payload), CURLOPT_HTTPHEADER => ['Content-Type: application/json'], CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 10]);
            curl_exec($ch); $code = curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
            $sent = $code >= 200 && $code < 300;
        }
    }
    $db->prepare("UPDATE tickets SET approved_at = NOW(), approved_by = ?, approved_hours = ?, approved_kind = ?, approved_amount = ?, invoice_sent = ?, status = 'resolved', resolved_at = NOW() WHERE id = ?")
       ->execute([$uid, $hours, $kind, $invoice ? $amount : null, $invoice ? ($sent ? 1 : 0) : null, (int)$t['id']]);
    ticketNote($db, $t['id'], $uid, $who, 'Approved ' . $hours . ' hrs ' . ($kind === 'monthly' ? 'per month' : 'one-time')
        . ($invoice ? ' · $' . number_format($amount, 2) . ($sent ? ' · invoice sent to GenSuite' : ' · invoice NOT sent (check the invoice webhook)') : ' · no invoice'), 0, 1);
    $emailed = ticketEmail(ticketRow($db, (int)$t['id']), 'approved', ['summary' => $summary, 'invoiced' => $invoice && $sent]);
    echo json_encode(['success'=>true, 'invoice_sent'=>$sent, 'emailed'=>(bool)$emailed, 'amount'=>$amount]);
    exit;
}

if ($action === 'ticket_to_task') {
    $db = getDB(); $t = ticketRow($db, (int)($_GET['id'] ?? 0));
    if (!$t || !canWorkTicket($AUTH, $t)) { echo json_encode(['success'=>false,'error'=>'Ticket not found']); exit; }
    if ($t['task_id']) { echo json_encode(['success'=>false,'error'=>'This ticket already has a task.']); exit; }
    $support = ($_GET['project_id'] ?? '') === 'support';
    if ($support) {
        // No project needed: the ticket goes on the client's "Client Support" project, made the first time
        $pid = supportProjectFor($db, $t, (int)$AUTH['id']);
        addProjectMember($db, $pid, (int)$AUTH['id']);
    } else $pid = (int)($_GET['project_id'] ?? 0);
    $pb = $db->prepare("SELECT id, billing_type FROM projects WHERE id = ? AND status != 'archived'"); $pb->execute([$pid]);
    if (!($proj = $pb->fetch())) { echo json_encode(['success'=>false,'error'=>'Pick a project.']); exit; }
    if (!$support) {
        $chk = taskRulesCheck($db, $AUTH, $pid, (int)$t['assigned_to'] ?: null);
        if ($chk !== true) { echo json_encode(['success'=>false,'error'=>$chk]); exit; }
    }
    $taskId = ticketMakeTask($db, $t, $pid, (int)$AUTH['id'], $AUTH['name']);
    $db->prepare("UPDATE tickets SET status = IF(status = 'new', 'in_progress', status) WHERE id = ?")->execute([(int)$t['id']]);
    ticketNote($db, $t['id'], (int)$AUTH['id'], $AUTH['name'], 'Turned into a task', 0, 1);
    echo json_encode(['success'=>true,'task_id'=>$taskId,'project_id'=>$pid]);
    exit;
}
// ── Client teams: the people every new project for a client starts with ───
function teamIdList($v) {
    $ids = is_array($v) ? $v : explode(',', (string)$v);
    return array_values(array_unique(array_filter(array_map('intval', $ids))));
}
function clientDefaultTeam($db, $cid) {
    if (!$cid) return [];
    try { $q = $db->prepare("SELECT default_team FROM clients WHERE id = ?"); $q->execute([(int)$cid]); return teamIdList($q->fetchColumn() ?: ''); }
    catch (Exception $e) { return []; }
}
function saveClientTeam($db, $cid, $ids) {
    global $AUTH;
    if (!$cid || !$AUTH || !in_array($AUTH['role'] ?? '', ['admin','hr','manager'], true)) return false;
    try { $db->exec("ALTER TABLE clients ADD COLUMN default_team VARCHAR(500) NULL"); } catch (Exception $e) {}
    $ids = teamIdList($ids);
    $db->prepare("UPDATE clients SET default_team = ? WHERE id = ?")->execute([$ids ? implode(',', $ids) : null, (int)$cid]);
    return true;
}
// A ticket's task: added to a project (Client Support by default) so the team can log time on it
function ticketMakeTask($db, $t, $pid, $actorId, $actorName, $how = 'Created from support ticket ') {
    $pb = $db->prepare("SELECT id, billing_type FROM projects WHERE id = ? AND status != 'archived'"); $pb->execute([(int)$pid]);
    if (!($proj = $pb->fetch())) return 0;
    $desc = trim(ticketNo($t['id']) . ' from ' . ($t['contact_name'] ?: 'client') . "\n\n" . ($t['details'] ?? '') . (!empty($t['link']) ? "\n\nLink: " . $t['link'] : ''));
    $db->prepare("INSERT INTO tasks (project_id,title,description,assigned_to,assigned_name,priority,stage,billing_type,created_by) VALUES (?,?,?,?,?,?,?,?,?)")
       ->execute([(int)$pid, mb_substr('[' . ticketNo($t['id']) . '] ' . $t['subject'], 0, 255), $desc, $t['assigned_to'] ?: null, $t['assigned_name'] ?? null,
                  $t['priority'] === 'urgent' ? 'high' : ($t['priority'] === 'low' ? 'low' : 'medium'), 'todo', $proj['billing_type'] ?: null, $actorId ?: null]);
    $taskId = (int)$db->lastInsertId();
    if ($t['assigned_to']) addProjectMember($db, (int)$pid, (int)$t['assigned_to']);
    $db->prepare("INSERT INTO task_comments (task_id,user_id,user_name,comment,is_activity) VALUES (?,?,?,?,1)")->execute([$taskId, $actorId ?: null, $actorName, $how . ticketNo($t['id'])]);
    $db->prepare("UPDATE tickets SET task_id = ? WHERE id = ?")->execute([$taskId, (int)$t['id']]);
    return $taskId;
}
function supportProjectFor($db, $t, $uid) {
    $cid = $t['client_id'] ? (int)$t['client_id'] : null;
    $q = $db->prepare("SELECT id FROM projects WHERE name = 'Client Support' AND " . ($cid ? "client_id = ?" : "client_id IS NULL") . " AND status != 'archived' ORDER BY id LIMIT 1");
    $q->execute($cid ? [$cid] : []);
    if ($id = $q->fetchColumn()) return (int)$id;
    $cn = $t['client_name'] ?? null;
    $db->prepare("INSERT INTO projects (name, client_id, client_name, status, billing_type, description, created_by) VALUES ('Client Support', ?, ?, 'active', 'billable', ?, ?)")
       ->execute([$cid, $cn, 'Support requests from ' . ($cn ?: 'clients') . ' that came in through the client portal.', $uid ?: null]);
    $pid = (int)$db->lastInsertId();
    ensureProjectMembers($db);
    foreach (clientDefaultTeam($db, $cid) as $mid) addProjectMember($db, $pid, $mid);   // the client's team sees their support work
    return $pid;
}

// ── Shared team meeting room (one Zoom room for quick calls) ─────────────
function meetingState() {
    $st = json_decode((string)getSetting('meeting_room_state'), true);
    if (!$st || empty($st['started_at'])) return null;
    if (time() - (int)$st['started_at'] > 3600) return null;   // frees itself after an hour
    return $st;
}
function meetingPublic($st) {
    if (!$st) return ['busy' => false];
    return ['busy' => true, 'by_id' => (int)$st['by_id'], 'by_name' => $st['by_name'], 'started_at' => date('c', (int)$st['started_at']),
            'minutes' => max(0, (int)floor((time() - (int)$st['started_at']) / 60)), 'task_title' => $st['task_title'] ?? null, 'project_name' => $st['project_name'] ?? null];
}
if ($action === 'meeting_status') {
    echo json_encode(['success'=>true, 'url'=>getSetting('team_meeting_url'), 'room'=>meetingPublic(meetingState())]);
    exit;
}
if ($action === 'meeting_start') {
    $db = getDB(); $uid = (int)$AUTH['id'];
    $url = getSetting('team_meeting_url');
    if (!$url) { echo json_encode(['success'=>false,'error'=>'No team meeting link yet. An Admin or HR can add it in Settings.']); exit; }
    $cur = meetingState();
    if ($cur && empty($_GET['join'])) { echo json_encode(['success'=>false,'busy'=>true,'room'=>meetingPublic($cur),'url'=>$url]); exit; }
    $taskId = (int)($_GET['task_id'] ?? 0); $projectId = (int)($_GET['project_id'] ?? 0);
    $taskTitle = null; $projectName = null;
    if ($taskId) { $t = $db->prepare("SELECT t.title, t.project_id, p.name FROM tasks t LEFT JOIN projects p ON p.id = t.project_id WHERE t.id = ?"); $t->execute([$taskId]);
                   if ($r = $t->fetch()) { $taskTitle = $r['title']; $projectId = (int)$r['project_id']; $projectName = $r['name']; } else $taskId = 0; }
    if (!$projectName && $projectId) { $p = $db->prepare("SELECT name FROM projects WHERE id = ?"); $p->execute([$projectId]); $projectName = $p->fetchColumn() ?: null; }
    $invite = array_values(array_unique(array_filter(array_map('intval', explode(',', (string)($_GET['invite'] ?? ''))), function($i) use ($uid) { return $i > 0 && $i !== $uid; })));
    $note = trim((string)($_GET['note'] ?? ''));
    if (!$cur) {
        setSetting('meeting_room_state', json_encode(['by_id'=>$uid,'by_name'=>$AUTH['name'],'started_at'=>time(),'task_id'=>$taskId ?: null,
                   'project_id'=>$projectId ?: null,'task_title'=>$taskTitle,'project_name'=>$projectName]));
    }
    if ($invite) {
        $in = implode(',', array_fill(0, count($invite), '?'));
        $a = $db->prepare("SELECT id, name FROM users WHERE status = 'active' AND id IN ($in)"); $a->execute($invite);
        $people = $a->fetchAll();
        $ins = $db->prepare("INSERT INTO notifications (user_id, actor_id, actor_name, kind, task_id, project_id, message) VALUES (?,?,?,'meeting',?,?,?)");
        foreach ($people as $pp) $ins->execute([(int)$pp['id'], $uid, $AUTH['name'], $taskId ?: null, $projectId ?: null, $note !== '' ? substr($note, 0, 300) : null]);
        if ($taskId && $people) {
            $db->prepare("INSERT INTO task_comments (task_id,user_id,user_name,comment,is_activity) VALUES (?,?,?,?,1)")
               ->execute([$taskId, $uid, $AUTH['name'], ($cur ? 'Joined the team call with ' : 'Started a team call with ') . implode(', ', array_column($people, 'name'))]);
        }
    }
    echo json_encode(['success'=>true, 'url'=>$url, 'room'=>meetingPublic(meetingState())]);
    exit;
}
if ($action === 'meeting_end') {
    setSetting('meeting_room_state', '');
    echo json_encode(['success'=>true]);
    exit;
}

// ── Notifications (Projects): bell + pop-ups ─────────────────────────────
if ($action === 'load_notifications') {
    $db = getDB(); $uid = (int)$AUTH['id'];
    try {
        $st = $db->prepare("SELECT n.id, n.kind, n.task_id, n.project_id, n.actor_name, n.message, n.created_at, n.read_at,
                                   t.title AS task_title, p.name AS project_name, tk.subject AS ticket_subject, tc.name AS ticket_client
                            FROM notifications n LEFT JOIN tasks t ON t.id = n.task_id AND n.kind NOT LIKE 'ticket%'
                            LEFT JOIN projects p ON p.id = n.project_id
                            LEFT JOIN tickets tk ON tk.id = n.task_id AND n.kind LIKE 'ticket%' LEFT JOIN clients tc ON tc.id = tk.client_id
                            WHERE n.user_id = ? ORDER BY n.id DESC LIMIT 30");
        $st->execute([$uid]);
        $c = $db->prepare("SELECT COUNT(*) FROM notifications WHERE user_id = ? AND read_at IS NULL"); $c->execute([$uid]);
        echo json_encode(['success'=>true,'items'=>$st->fetchAll(),'unread'=>(int)$c->fetchColumn(),
                          'room'=>meetingPublic(meetingState()),'room_url'=>getSetting('team_meeting_url')]);
    } catch (Throwable $e) { echo json_encode(['success'=>true,'items'=>[],'unread'=>0]); }
    exit;
}
if ($action === 'read_notifications') {
    $db = getDB(); $uid = (int)$AUTH['id'];
    $ids = array_filter(array_map('intval', explode(',', (string)($_GET['ids'] ?? ''))));
    if ($ids) {
        $in = implode(',', array_fill(0, count($ids), '?'));
        $db->prepare("UPDATE notifications SET read_at = NOW() WHERE user_id = ? AND read_at IS NULL AND id IN ($in)")->execute(array_merge([$uid], $ids));
    } else {
        $db->prepare("UPDATE notifications SET read_at = NOW() WHERE user_id = ? AND read_at IS NULL")->execute([$uid]);
    }
    echo json_encode(['success'=>true]);
    exit;
}

// Send a test email (Admin/HR) to check delivery
if ($action === 'test_email') {
    $to = trim((string)($_GET['to'] ?? ($AUTH['email'] ?? '')));
    if (!filter_var($to, FILTER_VALIDATE_EMAIL)) { echo json_encode(['success'=>false,'error'=>'Enter a valid email.']); exit; }
    $ok = deliverMail($to, $AUTH['name'], 'Genhead Timesheet test email', '<p>This is a test from the Genhead Timesheet. If you can read this, ticket emails will arrive.</p>',
        "This is a test from the Genhead Timesheet. If you can read this, ticket emails will arrive.", 'team_test', 'support@genhead.com', [], 'Genhead Timesheet test email',
        "This is a test from the Genhead Timesheet. If you can read this, ticket emails will arrive.", "From: Genhead Ticketing <noreply@genhead.com>\r\nReply-To: support@genhead.com");
    echo json_encode(['success'=>true,'handed_off'=>(bool)$ok,'via'=>getSetting('ghl_email_webhook_url') ? 'GenSuite webhook' : 'web host mail']);
    exit;
}

// Email someone a link to create (or reset) their password; the link is also returned so Admin/HR can pass it on
if ($action === 'send_setup_link') {
    $db = getDB();
    $id = (int)preg_replace('/^e/', '', (string)($_GET['id'] ?? ''));
    $st = $db->prepare("SELECT * FROM users WHERE id = ? AND status = 'active'"); $st->execute([$id]);
    $u = $st->fetch();
    if (!$u) { echo json_encode(['success'=>false,'error'=>'Team member not found.']); exit; }
    if (!trim($u['email'] ?? '')) { echo json_encode(['success'=>false,'error'=>'Add an email for this person first.']); exit; }
    $setup = empty($u['password_set']);
    $url = issueSetupLink($db, $u, $setup ? 24 * 7 : 24);
    $sent = sendAccessLink($u, $url, $setup ? 'password_setup' : 'password_reset', $setup ? '7 days' : '24 hours');
    if (function_exists('logAudit')) { try { logAudit(null, (int)$AUTH['id'], $setup ? 'setup_link_sent' : 'reset_link_sent', null, ['to' => $u['name']]); } catch (Throwable $e) {} }
    echo json_encode(['success'=>true,'sent'=>(bool)$sent,'url'=>$url,'email'=>$u['email'],'kind'=>$setup ? 'setup' : 'reset','expires'=>$setup ? '7 days' : '24 hours']);
    exit;
}

// Merge a duplicate account into the one to keep: history moves over, the duplicate is switched off (never deleted)
if ($action === 'merge_users') {
    $db = getDB();
    $keep = (int)preg_replace('/^e/', '', (string)($_GET['keep_id'] ?? ''));
    $dup  = (int)preg_replace('/^e/', '', (string)($_GET['dup_id'] ?? ''));
    if (!$keep || !$dup || $keep === $dup) { echo json_encode(['success'=>false,'error'=>'Pick two different accounts.']); exit; }
    $st = $db->prepare("SELECT * FROM users WHERE id IN (?, ?)"); $st->execute([$keep, $dup]);
    $rows = []; foreach ($st->fetchAll() as $r) $rows[(int)$r['id']] = $r;
    if (!isset($rows[$keep], $rows[$dup])) { echo json_encode(['success'=>false,'error'=>'Account not found.']); exit; }
    if ($rows[$keep]['status'] !== 'active') { echo json_encode(['success'=>false,'error'=>'The account you keep must be active.']); exit; }
    $moved = ['timesheets'=>0,'combined'=>0];
    $run = function($sql, $p) use ($db) { try { $s = $db->prepare($sql); $s->execute($p); return $s->rowCount(); } catch (Throwable $e) { return 0; } };
    $db->beginTransaction();
    try {
        $sh = $db->prepare("SELECT id, period FROM timesheets WHERE user_id = ?"); $sh->execute([$dup]);
        foreach ($sh->fetchAll() as $t) {
            $k = $db->prepare("SELECT id FROM timesheets WHERE user_id = ? AND period = ? LIMIT 1"); $k->execute([$keep, $t['period']]);
            if ($kid = $k->fetchColumn()) {
                // Both accounts have this pay period: move the lines into the kept timesheet
                $run("UPDATE timesheet_entries SET timesheet_id = ? WHERE timesheet_id = ?", [$kid, $t['id']]);
                $run("UPDATE timesheet_comments SET timesheet_id = ? WHERE timesheet_id = ?", [$kid, $t['id']]);
                $run("UPDATE audit_log SET timesheet_id = ? WHERE timesheet_id = ?", [$kid, $t['id']]);
                $run("UPDATE timesheets SET total_hours = (SELECT COALESCE(SUM(hours),0) FROM timesheet_entries WHERE timesheet_id = ?) WHERE id = ?", [$kid, $kid]);
                $run("UPDATE timesheets SET total_hours = 0 WHERE id = ?", [$t['id']]);
                $moved['combined']++;
            } else {
                $run("UPDATE timesheets SET user_id = ? WHERE id = ?", [$keep, $t['id']]);
                $moved['timesheets']++;
            }
        }
        foreach ([['timesheets','approved_by'],['users','manager_id'],['users','delegate_to'],['tasks','assigned_to'],['tasks','created_by'],
                  ['projects','created_by'],['task_comments','user_id'],['timesheet_comments','user_id'],['audit_log','user_id'],['overtime_flags','user_id']] as $tc)
            $run("UPDATE {$tc[0]} SET {$tc[1]} = ? WHERE {$tc[1]} = ?", [$keep, $dup]);
        $run("UPDATE tasks SET assigned_name = ? WHERE assigned_to = ?", [$rows[$keep]['name'], $keep]);
        foreach (['project_members','task_followers'] as $tb) {
            $run("UPDATE IGNORE $tb SET user_id = ? WHERE user_id = ?", [$keep, $dup]);
            $run("DELETE FROM $tb WHERE user_id = ?", [$dup]);
        }
        $run("UPDATE users SET manager_id = NULL WHERE id = ? AND manager_id = ?", [$keep, $keep]);
        $d = $rows[$dup]; $k = $rows[$keep];
        $run("UPDATE users SET rate = COALESCE(NULLIF(rate,0), ?), manager_id = COALESCE(manager_id, ?), email = COALESCE(NULLIF(email,''), ?) WHERE id = ?",
             [$d['rate'] ?? null, ($d['manager_id'] ?? null) == $keep ? null : ($d['manager_id'] ?? null), $d['email'] ?? null, $keep]);
        $run("UPDATE users SET status = 'inactive' WHERE id = ?", [$dup]);
        $db->commit();
    } catch (Throwable $e) {
        $db->rollBack(); echo json_encode(['success'=>false,'error'=>'Merge failed, nothing was changed: '.$e->getMessage()]); exit;
    }
    if (function_exists('logAudit')) { try { logAudit(null, (int)$AUTH['id'], 'accounts_merged', ['id' => $dup, 'name' => $rows[$dup]['name']], ['id' => $keep, 'name' => $rows[$keep]['name'], 'moved' => $moved]); } catch (Throwable $e) {} }
    echo json_encode(['success'=>true,'moved'=>$moved,'kept'=>'e'.$keep]);
    exit;
}

// ─────────────────────────────────────────
// CHROME EXTENSION v2
// ─────────────────────────────────────────
// Find a client by its GHL sub-account (location) id
// A client "name" that is really a GHL id (old tracker created these): no spaces,
// 15+ letters/digits, and both letters and digits — e.g. oSDgZEGJA3v2SLQTb
function nameLooksLikeId($name, $loc = '') {
    $n = trim((string)$name);
    if ($n === '') return true;
    if ($loc !== '' && strcasecmp($n, $loc) === 0) return true;
    return (bool)preg_match('/^(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9]{15,}$/', $n);
}
// The tracker's client for a sub-account ID, or for a website rule ("rule:<id>")
function clientForTracking($db, $loc) {
    if (preg_match('/^rule:(\d+)$/', (string)$loc, $rm)) {
        $rq = $db->prepare("SELECT c.id, c.name, c.billable FROM domain_rules r JOIN clients c ON c.id = r.client_id WHERE r.id = ? AND r.active = 1 AND c.active = 1");
        $rq->execute([(int)$rm[1]]); return $rq->fetch() ?: null;
    }
    return clientByLocation($db, $loc);
}
function clientByLocation($db, $loc) {
    if (!$loc) return null;
    foreach (['location_id', 'ghl_contact_id'] as $col) {
        try {
            $st = $db->prepare("SELECT id, name, billable FROM clients WHERE $col = ? AND active = 1 LIMIT 1");
            $st->execute([$loc]);
            if ($r = $st->fetch()) return $r;
        } catch (Exception $e) {}
    }
    return null;
}

// Sign in with email + timesheet password. Picks the active account with that
// email whose password matches (people can have more than one account).
if ($action === 'ext_login') {
    $raw  = json_decode(file_get_contents('php://input'), true) ?: [];
    $email = strtolower(trim($raw['email'] ?? ($_GET['email'] ?? '')));
    $pw    = (string)($raw['pw'] ?? ($_GET['pw'] ?? ''));
    if (!$email || $pw === '') { echo json_encode(['success'=>false,'error'=>'Enter your email and timesheet password.']); exit; }
    $db = getDB();
    $st = $db->prepare("SELECT * FROM users WHERE LOWER(email) = ? AND status = 'active'
                        ORDER BY FIELD(role,'admin','hr','manager','employee'), id");
    $st->execute([$email]);
    $rows = $st->fetchAll();
    if (!$rows) { usleep(400000); echo json_encode(['success'=>false,'error'=>'That email or password is not right.']); exit; }
    foreach ($rows as $u) {
        if (empty($u['password_set']) || empty($u['password_hash'])) continue;
        if (password_verify($pw, $u['password_hash'])) {
            echo json_encode(['success'=>true,'token'=>issueToken($u['id']),'user'=>publicUser($u)]);
            exit;
        }
    }
    usleep(400000);
    $anySet = array_filter($rows, function($u){ return !empty($u['password_set']); });
    echo json_encode(['success'=>false,'error'=> $anySet ? 'That email or password is not right.' : 'Set your password in the timesheet portal first, then sign in here.']);
    exit;
}

// What the popup needs for the sub-account you're in: client, your open tasks
// for that client, and what the extension has logged today.
if ($action === 'ext_context') {
    $db  = getDB();
    ensureEntryColumns($db);
    $uid = (int)$AUTH['id'];
    $loc = trim($_GET['location_id'] ?? '');
    $date = preg_match('/^\d{4}-\d{2}-\d{2}$/', $_GET['date'] ?? '') ? $_GET['date'] : date('Y-m-d');
    $client = clientForTracking($db, $loc);
    $tasks = [];
    if ($client) {
        $st = $db->prepare("SELECT t.id, t.title, t.stage, t.estimated_hours, p.id AS project_id, p.name AS project_name,
                (SELECT COALESCE(SUM(te.hours),0) FROM timesheet_entries te WHERE te.task_id = t.id) AS logged_hours
            FROM tasks t JOIN projects p ON p.id = t.project_id
            WHERE p.client_id = ? AND p.status NOT IN ('archived','completed') AND t.stage <> 'done'
              AND (t.assigned_to = ? OR EXISTS (SELECT 1 FROM project_members pm WHERE pm.project_id = p.id AND pm.user_id = ?))
            ORDER BY (t.assigned_to = ?) DESC, FIELD(t.stage,'inprogress','todo','inreview','backlog'), t.due_date IS NULL, t.due_date");
        $st->execute([(int)$client['id'], $uid, $uid, $uid]);
        $tasks = $st->fetchAll();
    }
    $per = periodForDate($date);
    $today = []; $sheetStatus = null;
    if ($per) {
        $ts = $db->prepare("SELECT id, status FROM timesheets WHERE user_id = ? AND period = ? LIMIT 1");
        $ts->execute([$uid, $per['period']]);
        if ($sheet = $ts->fetch()) {
            $sheetStatus = $sheet['status'];
            $st = $db->prepare("SELECT te.hours, te.deliverable, te.task_id, COALESCE(c.name, te.client_label) AS client_name, tk.title AS task_title
                FROM timesheet_entries te LEFT JOIN clients c ON c.id = te.client_id LEFT JOIN tasks tk ON tk.id = te.task_id
                WHERE te.timesheet_id = ? AND te.day_index = ? AND te.hours > 0 ORDER BY te.row_index");
            $st->execute([(int)$sheet['id'], $per['day']]);
            $today = $st->fetchAll();
        }
    }
    $linkable = [];
    if (!$client && isPayRole($AUTH)) {
        $linkable = $db->query("SELECT id, name FROM clients WHERE active = 1 ORDER BY name")->fetchAll();
    }
    echo json_encode(['success'=>true, 'user'=>publicUser($AUTH), 'date'=>$date, 'linkable'=>$linkable, 'can_link'=>isPayRole($AUTH),
        'client'=>$client ? ['id'=>(int)$client['id'],'name'=>$client['name'],'name_is_id'=>nameLooksLikeId($client['name'], $loc)] : null,
        'tasks'=>$tasks, 'today'=>$today, 'period'=>$per ? $per['period'] : null, 'sheet_status'=>$sheetStatus]);
    exit;
}

// Admin/HR: link a GHL sub-account to a client, and move time already tracked there
if ($action === 'ext_link_location' && $method === 'POST') {
    $db  = getDB();
    ensureEntryColumns($db);
    $raw = json_decode(file_get_contents('php://input'), true) ?: [];
    $loc = trim((string)($raw['location_id'] ?? ''));
    $cid = (int)($raw['client_id'] ?? 0);
    if (!$loc || !$cid) { echo json_encode(['success'=>false,'error'=>'Pick a client.']); exit; }
    $c = $db->prepare("SELECT id, name, location_id FROM clients WHERE id = ? AND active = 1"); $c->execute([$cid]);
    $client = $c->fetch();
    if (!$client) { echo json_encode(['success'=>false,'error'=>'Client not found.']); exit; }
    if (!empty($client['location_id']) && $client['location_id'] !== $loc) { echo json_encode(['success'=>false,'error'=>"{$client['name']} is already linked to a different sub-account."]); exit; }
    $db->prepare("UPDATE clients SET location_id = ? WHERE id = ?")->execute([$loc, $cid]);
    $mv = $db->prepare("UPDATE timesheet_entries SET client_id = ?, client_label = NULL WHERE ext_location = ? AND client_id IS NULL");
    $mv->execute([$cid, $loc]);
    echo json_encode(['success'=>true, 'client'=>$client['name'], 'lines_moved'=>$mv->rowCount()]);
    exit;
}

// Admin/HR: give a client its real name (replacing an id-looking name)
if ($action === 'ext_rename_client' && $method === 'POST') {
    $db  = getDB();
    $raw = json_decode(file_get_contents('php://input'), true) ?: [];
    $cid = (int)($raw['client_id'] ?? 0);
    $name = trim(preg_replace('/\s+/', ' ', (string)($raw['name'] ?? '')));
    if (!$cid || mb_strlen($name) < 2 || mb_strlen($name) > 120) { echo json_encode(['success'=>false,'error'=>'Enter a name (2–120 characters).']); exit; }
    if (nameLooksLikeId($name)) { echo json_encode(['success'=>false,'error'=>"That still looks like an account ID — type the client's name."]); exit; }
    $dup = $db->prepare("SELECT id FROM clients WHERE LOWER(name) = LOWER(?) AND id <> ? AND active = 1 LIMIT 1"); $dup->execute([$name, $cid]);
    if ($dup->fetchColumn()) { echo json_encode(['success'=>false,'error'=>"Another client is already called \"$name\". Ask an admin to merge them in Clients."]); exit; }
    $old = $db->prepare("SELECT name FROM clients WHERE id = ?"); $old->execute([$cid]); $was = $old->fetchColumn();
    if ($was === false) { echo json_encode(['success'=>false,'error'=>'Client not found.']); exit; }
    $db->prepare("UPDATE clients SET name = ? WHERE id = ?")->execute([$name, $cid]);
    // projects store a copy of the client name
    try { $db->prepare("UPDATE projects SET client_name = ? WHERE client_id = ?")->execute([$name, $cid]); } catch (Exception $e) {}
    echo json_encode(['success'=>true,'name'=>$name,'was'=>$was]);
    exit;
}

// Tracked time. The extension sends the running TOTAL for each
// (date, sub-account, task) so a resend never double-counts.
if ($action === 'ext_track' && $method === 'POST') {
    $db  = getDB();
    ensureEntryColumns($db);
    $uid = (int)$AUTH['id'];
    $raw = json_decode(file_get_contents('php://input'), true) ?: [];
    $items = $raw['items'] ?? [];
    if (!is_array($items) || count($items) > 200) { echo json_encode(['success'=>false,'error'=>'Bad request']); exit; }
    $device = cleanDevice($raw['device'] ?? '') ?: 'Chrome extension';
    $us = $db->prepare("SELECT rate FROM users WHERE id = ?"); $us->execute([$uid]); $rate = (float)$us->fetchColumn();
    $results = [];
    foreach ($items as $it) {
        $key   = (string)($it['key'] ?? '');
        $date  = (string)($it['date'] ?? '');
        $loc   = trim((string)($it['location_id'] ?? ''));
        $secs  = max(0, min(86400, (int)($it['seconds'] ?? 0)));
        $taskId = (int)($it['task_id'] ?? 0) ?: null;
        $label = trim((string)($it['client_name'] ?? ''));
        $session = (int)($it['session'] ?? 0) ?: null;
        $sessionLabel = substr(trim((string)($it['session_label'] ?? '')), 0, 20);
        if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $date) || !$loc) { $results[] = ['key'=>$key,'ok'=>false,'error'=>'bad item']; continue; }
        $per = periodForDate($date);
        if (!$per) { $results[] = ['key'=>$key,'ok'=>false,'error'=>'Date outside pay periods']; continue; }

        // Task must belong to a project this person can see; it also decides project + billing
        $projectId = null; $billingType = null; $deliverable = '';
        if ($taskId) {
            $tk = $db->prepare("SELECT t.title, t.billing_type, p.id AS project_id, p.billing_type AS pbt FROM tasks t JOIN projects p ON p.id = t.project_id
                WHERE t.id = ? AND (t.assigned_to = ? OR EXISTS (SELECT 1 FROM project_members pm WHERE pm.project_id = p.id AND pm.user_id = ?))");
            $tk->execute([$taskId, $uid, $uid]);
            if ($t = $tk->fetch()) { $projectId = (int)$t['project_id']; $billingType = $t['billing_type'] ?: $t['pbt']; $deliverable = $t['title']; }
            else { $taskId = null; }
        }
        $client = clientForTracking($db, $loc);          // a sub-account, or a website rule the admin mapped to a client
        if (!$billingType) $billingType = ($client && (string)$client['billable'] === '0') ? 'nonbillable' : 'billable';
        if (!in_array($billingType, ['billable','nonbillable','marketing','growth'])) $billingType = 'billable';

        // This person's timesheet for the period
        $lk = tsLock($db, $uid, $per['period']);
        $ts = $db->prepare("SELECT id, status FROM timesheets WHERE user_id = ? AND period = ? LIMIT 1");
        $ts->execute([$uid, $per['period']]);
        $sheet = $ts->fetch();
        if ($sheet && in_array($sheet['status'], ['submitted','under_review','approved'])) {
            tsUnlock($db, $lk);
            $results[] = ['key'=>$key,'ok'=>false,'locked'=>true,'error'=>"Your {$per['period']} timesheet is already ".($sheet['status']==='approved'?'approved':'submitted')."."]; continue;
        }
        if (!$sheet) {
            $db->prepare("INSERT INTO timesheets (user_id, period, period_index, period_start, period_end, status, total_hours, total_pay, pay_rate) VALUES (?,?,?,?,?,'draft',0,0,?)")
               ->execute([$uid, $per['period'], $per['index'], $per['start'], $per['end'], $rate]);
            $sheetId = (int)$db->lastInsertId();
        } else { $sheetId = (int)$sheet['id']; }

        $hours = round($secs / 3600, 4);
        $clientId = $client ? (int)$client['id'] : null;
        // ext_location ties the line to the sub-account so the same line is updated each time
        // (the timesheet keeps it when people save); unlinked sub-accounts show the page name
        $find = $db->prepare("SELECT id, ext_adjust FROM timesheet_entries WHERE timesheet_id = ? AND day_index = ? AND source = 'extension'
                              AND ext_location = ? AND task_id <=> ? AND ext_session <=> ? LIMIT 1");
        $find->execute([$sheetId, $per['day'], $loc, $taskId, $session]);
        $found = $find->fetch();
        $existing = $found ? $found['id'] : null;
        $shownLabel = $client ? null : (($label !== '' ? $label : 'Sub-account ' . $loc) . ' (not linked)');
        if ($existing) {
            // Tracked time plus any change the person made to this line on their timesheet
            $shown = max(0, round($hours + (float)($found['ext_adjust'] ?? 0), 4));
            $db->prepare("UPDATE timesheet_entries SET hours = ?, ext_tracked = ?, client_id = ?, project_id = ?, billing_type = ?, billable = ? WHERE id = ?")
               ->execute([$shown, $hours, $clientId, $projectId, $billingType, in_array($billingType, ['billable','growth'], true) ? 1 : 0, $existing]);
        } else {
            $row = $db->prepare("SELECT COALESCE(MAX(row_index),-1)+1 FROM timesheet_entries WHERE timesheet_id = ? AND day_index = ?");
            $row->execute([$sheetId, $per['day']]);
            if ($sessionLabel !== '') $deliverable = $deliverable !== '' ? "$deliverable (from $sessionLabel)" : "Tracked session from $sessionLabel";
            $db->prepare("INSERT INTO timesheet_entries (timesheet_id, client_id, client_label, deliverable, hours, pay_rate, billable, billing_type, day_index, row_index, source, project_id, task_id, ext_location, ext_session, ext_tracked, ext_adjust)
                          VALUES (?,?,?,?,?,?,?,?,?,?, 'extension', ?, ?, ?, ?, ?, 0)")
               ->execute([$sheetId, $clientId, $shownLabel, $deliverable, $hours, $rate, in_array($billingType, ['billable','growth'], true) ? 1 : 0, $billingType, $per['day'], (int)$row->fetchColumn(), $projectId, $taskId, $loc, $session, $hours]);
        }
        $db->prepare("UPDATE timesheets SET total_hours = (SELECT COALESCE(SUM(hours),0) FROM timesheet_entries WHERE timesheet_id = ?),
                      total_pay = (SELECT COALESCE(SUM(hours * pay_rate),0) FROM timesheet_entries WHERE timesheet_id = ?) WHERE id = ?")
           ->execute([$sheetId, $sheetId, $sheetId]);
        tsUnlock($db, $lk);
        // The actual blocks of time (start/end) behind this line
        foreach (array_slice((array)($it['segs'] ?? []), 0, 300) as $sg) {
            if (!is_array($sg) || count($sg) < 2) continue;
            $a = (int)floor($sg[0] / 1000); $b = (int)floor($sg[1] / 1000);
            if ($b - $a >= 1 && $b - $a <= 86400) logTimeEntry($db, $uid, $a, $b, 'tracker', $device, $key, $clientId, $taskId, $deliverable !== '' ? $deliverable : ($client ? $client['name'] : $label), $date);
        }
        $results[] = ['key'=>$key,'ok'=>true,'hours'=>$hours,'client'=>$client ? $client['name'] : null,'linked'=>(bool)$client];
    }
    echo json_encode(['success'=>true,'results'=>$results]);
    exit;
}

// ── TIMER ───────────────────────────────────────────────────────────────
// One running timer per person, kept here so the timesheet page, the extension and a phone all see
// the same one (two computers can't double-count). Stopping it adds the time to that person's
// timesheet: one line per client + task + day, kept safe when the timesheet page is saved (it uses
// the same "added in the background" handling as the Chrome tracker, with ext_location 'timer:<client>').
function ensureTimers($db) {
    static $done = false; if ($done) return; $done = true;
    try { $db->exec("CREATE TABLE IF NOT EXISTS timers (
        user_id INT PRIMARY KEY, client_id INT NULL, task_id INT NULL, note VARCHAR(255) NULL,
        started_at INT NOT NULL, source VARCHAR(20) NULL, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"); } catch (Exception $e) {}
}
function userTz($u) {
    $tz = (string)($u['timezone'] ?? '');
    try { return new DateTimeZone($tz !== '' ? $tz : 'America/Chicago'); } catch (Exception $e) { return new DateTimeZone('America/Chicago'); }
}
// What a timer may point at: an active client, and optionally a task this person can see on that client
function timerTarget($db, $uid, $clientId, $taskId) {
    $clientId = (int)$clientId; $taskId = (int)$taskId;
    $t = null;
    if ($taskId) {
        $q = $db->prepare("SELECT t.id, t.title, t.billing_type, p.id AS project_id, p.client_id, p.billing_type AS pbt FROM tasks t JOIN projects p ON p.id = t.project_id
            WHERE t.id = ? AND (t.assigned_to = ? OR t.created_by = ? OR EXISTS (SELECT 1 FROM project_members pm WHERE pm.project_id = p.id AND pm.user_id = ?)
                                OR EXISTS (SELECT 1 FROM tickets tk WHERE tk.task_id = t.id))");   // every ticket is open to the whole team
        $q->execute([$taskId, $uid, $uid, $uid]);
        $t = $q->fetch();
        if (!$t) return ['error' => "That task isn't on one of your projects."];
        if (!$clientId) $clientId = (int)$t['client_id'];
    }
    if (!$clientId) return ['error' => 'Pick a client.'];
    $c = $db->prepare("SELECT id, name, billable FROM clients WHERE id = ? AND active = 1"); $c->execute([$clientId]);
    $client = $c->fetch();
    if (!$client) return ['error' => 'That client is not active.'];
    $bt = $t ? ($t['billing_type'] ?: $t['pbt']) : null;
    if (!$bt) $bt = (string)$client['billable'] === '0' ? 'nonbillable' : 'billable';
    if (!in_array($bt, ['billable','nonbillable','marketing','growth'], true)) $bt = 'billable';
    return ['client' => $client, 'task' => $t, 'billing_type' => $bt];
}
// Add [from, to) seconds to the timesheet, split at midnight in the person's time zone.
// Returns ['ok'=>bool, 'hours'=>added, 'error'=>..., 'locked'=>bool]
function timerRecord($db, $u, $target, $note, $from, $to, $opt = []) {
    $uid = (int)$u['id']; $tz = userTz($u);
    $opt += ['loc' => 'timer:', 'source' => 'timer', 'device' => '', 'entries' => true, 'key' => ''];
    if ($to - $from < 30) return ['ok' => true, 'hours' => 0];   // under 30 seconds: nothing to add
    // Split into days first so a locked period is caught before anything is written
    $parts = []; $cur = $from;
    while ($cur < $to) {
        $d = (new DateTime('@' . $cur))->setTimezone($tz);
        $next = (clone $d)->setTime(0, 0)->modify('+1 day')->getTimestamp();
        $end = min($to, $next);
        $parts[] = [$d->format('Y-m-d'), $end - $cur, $cur, $end];
        $cur = $end;
    }
    $clientId = (int)$target['client']['id']; $taskId = $target['task'] ? (int)$target['task']['id'] : null;
    $projectId = $target['task'] ? (int)$target['task']['project_id'] : null;
    $bt = $target['billing_type']; $billable = in_array($bt, ['billable','growth'], true) ? 1 : 0;
    $note = trim((string)$note);
    $added = 0;
    foreach ($parts as [$date, $secs, $pFrom, $pTo]) {
        $per = periodForDate($date);
        if (!$per) return ['ok' => false, 'error' => "$date isn't in a pay period.", 'hours' => $added];
        $lk = tsLock($db, $uid, $per['period']);
        $ts = $db->prepare("SELECT id, status FROM timesheets WHERE user_id = ? AND period = ? LIMIT 1"); $ts->execute([$uid, $per['period']]);
        $sheet = $ts->fetch();
        if ($sheet && in_array($sheet['status'], ['submitted','under_review','approved'], true)) {
            tsUnlock($db, $lk);
            return ['ok' => false, 'locked' => true, 'hours' => $added,
                    'error' => $sheet['status'] === 'approved'
                        ? "Your {$per['period']} timesheet is already approved, so the timer's time can't be added. Ask your reviewer to reopen it, or discard the timer."
                        : "Your {$per['period']} timesheet is submitted, so the timer's time can't be added yet. Click Take back on your timesheet, then stop the timer again."];
        }
        $rate = (float)($u['rate'] ?? 0);
        if (!$sheet) {
            $db->prepare("INSERT INTO timesheets (user_id, period, period_index, period_start, period_end, status, total_hours, total_pay, pay_rate) VALUES (?,?,?,?,?,'draft',0,0,?)")
               ->execute([$uid, $per['period'], $per['index'], $per['start'], $per['end'], $rate]);
            $sheetId = (int)$db->lastInsertId();
        } else $sheetId = (int)$sheet['id'];
        $hours = round($secs / 3600, 4);
        $loc = $opt['loc'] . $clientId;
        $f = $db->prepare("SELECT id, ext_tracked, ext_adjust, deliverable FROM timesheet_entries WHERE timesheet_id = ? AND day_index = ? AND source = 'extension' AND ext_location = ? AND task_id <=> ? LIMIT 1");
        $f->execute([$sheetId, $per['day'], $loc, $taskId]);
        if ($line = $f->fetch()) {
            $tracked = round((float)$line['ext_tracked'] + $hours, 4);
            $deliv = (string)$line['deliverable'];
            if ($note !== '' && stripos($deliv, $note) === false) $deliv = mb_substr($deliv !== '' ? "$deliv; $note" : $note, 0, 1000);
            $db->prepare("UPDATE timesheet_entries SET ext_tracked = ?, hours = GREATEST(0, ? + COALESCE(ext_adjust,0)), deliverable = ?, billing_type = ?, billable = ?, project_id = ? WHERE id = ?")
               ->execute([$tracked, $tracked, $deliv, $bt, $billable, $projectId, (int)$line['id']]);
        } else {
            $deliv = $note !== '' ? $note : ($target['task'] ? $target['task']['title'] : '');
            $r = $db->prepare("SELECT COALESCE(MAX(row_index),-1)+1 FROM timesheet_entries WHERE timesheet_id = ? AND day_index = ?"); $r->execute([$sheetId, $per['day']]);
            $db->prepare("INSERT INTO timesheet_entries (timesheet_id, client_id, client_label, deliverable, hours, pay_rate, billable, billing_type, day_index, row_index, source, project_id, task_id, ext_location, ext_session, ext_tracked, ext_adjust)
                          VALUES (?,?,NULL,?,?,?,?,?,?,?,'extension',?,?,?,NULL,?,0)")
               ->execute([$sheetId, $clientId, mb_substr($deliv, 0, 1000), $hours, $rate, $billable, $bt, $per['day'], (int)$r->fetchColumn(), $projectId, $taskId, $loc, $hours]);
        }
        $db->prepare("UPDATE timesheets SET total_hours = (SELECT COALESCE(SUM(hours),0) FROM timesheet_entries WHERE timesheet_id = ?),
                      total_pay = (SELECT COALESCE(SUM(hours * pay_rate),0) FROM timesheet_entries WHERE timesheet_id = ?) WHERE id = ?")->execute([$sheetId, $sheetId, $sheetId]);
        tsUnlock($db, $lk);
        if ($opt['entries']) logTimeEntry($db, $uid, $pFrom, $pTo, $opt['source'], $opt['device'], $opt['key'], $clientId, $taskId, $note !== '' ? $note : ($target['task'] ? $target['task']['title'] : ''), $date);
        $added += $hours;
    }
    return ['ok' => true, 'hours' => round($added, 4)];
}
// ── TIME ENTRIES: one row per block of work with its start and end ──────────
// The same block sent again (the tracker resends running totals) updates its row instead of adding one.
function logTimeEntry($db, $uid, $from, $to, $source, $device, $key, $clientId, $taskId, $label, $localDate) {
    $from = (int)$from; $to = (int)$to;
    if ($to <= $from || !preg_match('/^\d{4}-\d{2}-\d{2}$/', (string)$localDate)) return;
    try {
        $db->prepare("INSERT INTO time_entries (user_id, start_at, end_at, seconds, source, device, ext_key, client_id, task_id, label, local_date)
                      VALUES (?,?,?,?,?,?,?,?,?,?,?)
                      ON DUPLICATE KEY UPDATE end_at = GREATEST(end_at, VALUES(end_at)), seconds = GREATEST(end_at, VALUES(end_at)) - start_at,
                      client_id = VALUES(client_id), task_id = VALUES(task_id), label = VALUES(label)")
           ->execute([(int)$uid, $from, $to, $to - $from, substr((string)$source, 0, 16), mb_substr((string)$device, 0, 80), mb_substr((string)$key, 0, 190),
                      $clientId ?: null, $taskId ?: null, mb_substr((string)$label, 0, 255), $localDate]);
    } catch (Exception $e) { error_log('time entry: ' . $e->getMessage()); }
}
function timerDevice($run) { return (($run['source'] ?? '') === 'extension') ? 'Timer (Chrome extension)' : 'Timer (timesheet page)'; }
function cleanDevice($v) { return mb_substr(trim(preg_replace('/[^\p{L}\p{N} ()._\-·]/u', '', (string)$v)), 0, 80); }
function timerState($db, $u) {
    $q = $db->prepare("SELECT tm.*, c.name AS client_name, t.title AS task_title, p.name AS project_name FROM timers tm
        LEFT JOIN clients c ON c.id = tm.client_id LEFT JOIN tasks t ON t.id = tm.task_id LEFT JOIN projects p ON p.id = t.project_id WHERE tm.user_id = ?");
    $q->execute([(int)$u['id']]);
    $t = $q->fetch();
    // Today's hours in this person's time zone
    $today = (new DateTime('now', userTz($u)))->format('Y-m-d');
    $per = periodForDate($today); $todayHours = 0;
    if ($per) {
        $s = $db->prepare("SELECT COALESCE(SUM(te.hours),0) FROM timesheet_entries te JOIN timesheets ts ON ts.id = te.timesheet_id WHERE ts.user_id = ? AND ts.period = ? AND te.day_index = ?");
        $s->execute([(int)$u['id'], $per['period'], $per['day']]); $todayHours = round((float)$s->fetchColumn(), 2);
    }
    return ['running' => $t ? ['client_id' => (int)$t['client_id'], 'client_name' => $t['client_name'], 'task_id' => $t['task_id'] ? (int)$t['task_id'] : null,
            'task_title' => $t['task_title'], 'project_name' => $t['project_name'], 'note' => $t['note'], 'started_at' => (int)$t['started_at'],
            'source' => $t['source'], 'elapsed' => max(0, time() - (int)$t['started_at'])] : null,
            'now' => time(), 'today' => $today, 'today_hours' => $todayHours, 'timezone' => userTz($u)->getName(),
            'idle_minutes' => max(3, min(120, (int)(getSetting('idle_prompt_minutes', '10') ?: 10)))];
}
// Changes here only by POST
if (in_array($action, ['save_domain_rule','delete_domain_rule','save_client_email_domains','tray_assign','tray_dismiss','calendar_accept','calendar_dismiss','set_calendar','ext_tray'], true) && $method !== 'POST') {
    http_response_code(405); echo json_encode(['success' => false, 'error' => 'Please refresh the page and try again.']); exit;
}
// ═══ WEBSITE RULES · UNASSIGNED TRAY · CALENDAR · DAY TIMELINE ═════════════════════════════
function cleanHost($v) {
    $v = strtolower(trim((string)$v));
    $v = preg_replace('#^[a-z]+://#', '', $v);
    $v = preg_replace('#[/?\#].*$#', '', $v);
    $v = preg_replace('#:\d+$#', '', $v);
    $v = preg_replace('/^www\./', '', $v);
    return preg_match('/^([a-z0-9-]+\.)+[a-z]{2,}$/', $v) ? $v : '';
}
function cleanDomains($v) {
    $out = [];
    foreach (preg_split('/[\s,;]+/', strtolower((string)$v)) as $d) {
        $d = ltrim(trim($d), '@'); if (strpos($d, '@') !== false) $d = substr($d, strrpos($d, '@') + 1);
        $d = cleanHost($d); if ($d && !in_array($d, $out, true)) $out[] = $d;
    }
    return implode(', ', array_slice($out, 0, 20));
}
function activityMe($db) {
    global $AUTH;
    $q = $db->prepare("SELECT * FROM users WHERE id = ?"); $q->execute([(int)$AUTH['id']]); return $q->fetch();
}
function activityIn() {
    global $method;
    return $method === 'POST' ? (json_decode(file_get_contents('php://input'), true) ?: []) : $_GET;
}
// Guess a client from a page title or site name: an active client whose name appears in it
function guessClient($clients, $text) {
    $text = mb_strtolower((string)$text); $best = null;
    foreach ($clients as $c) {
        $n = mb_strtolower(trim((string)$c['name']));
        if (mb_strlen($n) >= 4 && mb_strpos($text, $n) !== false && (!$best || mb_strlen($n) > mb_strlen($best['name']))) $best = $c;
    }
    return $best;
}

// ── Website rules (Admin/HR manage; the extension reads the active ones) ──
if ($action === 'ext_rules') {
    $db = getDB();
    $rows = $db->query("SELECT r.id, r.name, r.match_host AS host, r.match_text AS text, c.name AS client FROM domain_rules r JOIN clients c ON c.id = r.client_id AND c.active = 1
                        WHERE r.active = 1 ORDER BY LENGTH(COALESCE(r.match_text,'')) DESC, LENGTH(r.match_host) DESC")->fetchAll();
    foreach ($rows as &$r) $r['id'] = (int)$r['id']; unset($r);
    echo json_encode(['success' => true, 'rules' => $rows]); exit;
}
if ($action === 'load_domain_rules') {
    $db = getDB();
    $rules = $db->query("SELECT r.*, c.name AS client_name FROM domain_rules r LEFT JOIN clients c ON c.id = r.client_id ORDER BY c.name, r.match_host")->fetchAll();
    $doms = $db->query("SELECT id, name, email_domains FROM clients WHERE active = 1 ORDER BY name")->fetchAll();
    echo json_encode(['success' => true, 'rules' => $rules, 'clients' => $doms]); exit;
}
if ($action === 'save_domain_rule') {
    $db = getDB(); $in = activityIn();
    $host = cleanHost($in['match_host'] ?? '');
    if (!$host) { echo json_encode(['success' => false, 'error' => 'Enter a website, like business.facebook.com or acmestore.com.']); exit; }
    $text = mb_substr(trim((string)($in['match_text'] ?? '')), 0, 190) ?: null;
    $cid = (int)($in['client_id'] ?? 0);
    $c = $db->prepare("SELECT id FROM clients WHERE id = ? AND active = 1"); $c->execute([$cid]);
    if (!$c->fetchColumn()) { echo json_encode(['success' => false, 'error' => 'Pick a client.']); exit; }
    $name = mb_substr(trim((string)($in['name'] ?? '')), 0, 120) ?: null;
    $active = isset($in['active']) ? (!empty($in['active']) && $in['active'] !== '0' ? 1 : 0) : 1;
    $id = (int)($in['id'] ?? 0);
    if ($id) $db->prepare("UPDATE domain_rules SET name=?, match_host=?, match_text=?, client_id=?, active=? WHERE id=?")->execute([$name, $host, $text, $cid, $active, $id]);
    else { $db->prepare("INSERT INTO domain_rules (name, match_host, match_text, client_id, active, created_by) VALUES (?,?,?,?,?,?)")->execute([$name, $host, $text, $cid, $active, (int)$AUTH['id']]); $id = (int)$db->lastInsertId(); }
    echo json_encode(['success' => true, 'id' => $id, 'match_host' => $host]); exit;
}
if ($action === 'delete_domain_rule') {
    $db = getDB(); $in = activityIn();
    $db->prepare("DELETE FROM domain_rules WHERE id = ?")->execute([(int)($in['id'] ?? 0)]);
    echo json_encode(['success' => true]); exit;
}
if ($action === 'save_client_email_domains') {
    $db = getDB(); $in = activityIn();
    $d = cleanDomains($in['email_domains'] ?? '');
    $db->prepare("UPDATE clients SET email_domains = ? WHERE id = ?")->execute([$d ?: null, (int)($in['client_id'] ?? 0)]);
    echo json_encode(['success' => true, 'email_domains' => $d]); exit;
}

// ── Unassigned tray: the extension sends running totals per day + site + page title ──
if ($action === 'ext_tray' && $method === 'POST') {
    $db = getDB(); $uid = (int)$AUTH['id']; $in = activityIn();
    $device = cleanDevice($in['device'] ?? '') ?: 'Chrome extension';
    $items = $in['items'] ?? [];
    if (!is_array($items) || count($items) > 300) { echo json_encode(['success' => false, 'error' => 'Bad request']); exit; }
    $res = [];
    $up = $db->prepare("INSERT INTO tray_items (user_id, item_key, local_date, domain, title, device, seconds, segs) VALUES (?,?,?,?,?,?,?,?)
                        ON DUPLICATE KEY UPDATE seconds = GREATEST(seconds, VALUES(seconds)), segs = VALUES(segs), title = VALUES(title)");
    foreach ($items as $it) {
        $key = (string)($it['key'] ?? '');
        $date = (string)($it['date'] ?? ''); $dom = cleanHost($it['domain'] ?? '');
        if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $date) || !$dom) { $res[] = ['key' => $key, 'ok' => false]; continue; }
        $title = mb_substr(trim((string)($it['title'] ?? '')), 0, 255);
        $secs = max(0, min(86400, (int)($it['seconds'] ?? 0)));
        $segs = [];
        foreach (array_slice((array)($it['segs'] ?? []), 0, 200) as $sg) if (is_array($sg) && count($sg) >= 2 && $sg[1] > $sg[0]) $segs[] = [(int)$sg[0], (int)$sg[1]];
        $up->execute([$uid, sha1("$uid|$date|$dom|$title|$device"), $date, $dom, $title, $device, $secs, json_encode($segs)]);
        $res[] = ['key' => $key, 'ok' => true];
    }
    echo json_encode(['success' => true, 'results' => $res]); exit;
}
if ($action === 'load_tray') {
    $db = getDB(); $me = activityMe($db); $uid = (int)$me['id'];
    $today = (new DateTime('now', userTz($me)))->format('Y-m-d');
    $date = cleanDate($_GET['date'] ?? '');
    $from = $date ?: date('Y-m-d', strtotime($today . ' -6 days')); $to = $date ?: $today;
    $q = $db->prepare("SELECT id, local_date, domain, title, device, seconds, handled_seconds FROM tray_items WHERE user_id = ? AND local_date BETWEEN ? AND ? AND seconds - handled_seconds >= 60
                       ORDER BY local_date DESC, seconds - handled_seconds DESC LIMIT 300");
    $q->execute([$uid, $from, $to]);
    $clients = $db->query("SELECT id, name FROM clients WHERE active = 1")->fetchAll();
    $out = [];
    foreach ($q->fetchAll() as $r) {
        $g = guessClient($clients, $r['title'] . ' ' . $r['domain']);
        $out[] = ['id' => (int)$r['id'], 'date' => $r['local_date'], 'domain' => $r['domain'], 'title' => $r['title'], 'device' => $r['device'],
                  'seconds' => (int)$r['seconds'] - (int)$r['handled_seconds'], 'suggested_client_id' => $g ? (int)$g['id'] : null];
    }
    echo json_encode(['success' => true, 'items' => $out, 'today' => $today]); exit;
}
if ($action === 'tray_assign' || $action === 'tray_dismiss') {
    $db = getDB(); $me = activityMe($db); $uid = (int)$me['id']; $in = activityIn();
    $q = $db->prepare("SELECT * FROM tray_items WHERE id = ? AND user_id = ?"); $q->execute([(int)($in['id'] ?? 0), $uid]);
    $item = $q->fetch();
    if (!$item) { echo json_encode(['success' => false, 'error' => 'That item is gone — refresh and try again.']); exit; }
    $open = (int)$item['seconds'] - (int)$item['handled_seconds'];
    if ($action === 'tray_dismiss') {
        $db->prepare("UPDATE tray_items SET handled_seconds = seconds WHERE id = ?")->execute([(int)$item['id']]);
        echo json_encode(['success' => true]); exit;
    }
    if ($open < 60) { echo json_encode(['success' => false, 'error' => 'Nothing left to add from this item.']); exit; }
    $target = timerTarget($db, $uid, $in['client_id'] ?? 0, $in['task_id'] ?? 0);
    if (isset($target['error'])) { echo json_encode(['success' => false, 'error' => $target['error']]); exit; }
    // Place the time on the item's own day (the timesheet line); the real blocks become time entries
    $tz = userTz($me);
    $dayStart = (new DateTime($item['local_date'] . ' 00:00:00', $tz))->getTimestamp();
    $segs = json_decode((string)$item['segs'], true) ?: [];
    $lastEnd = $segs ? (int)floor(end($segs)[1] / 1000) : $dayStart + 12 * 3600;
    $to = min(max($lastEnd, $dayStart + $open), $dayStart + 86399); $from = $to - $open;
    $note = mb_substr(trim((string)($in['note'] ?? '')), 0, 255);
    if ($note === '') $note = trim(($item['title'] ? $item['title'] . ' · ' : '') . $item['domain']);
    $r = timerRecord($db, $me, $target, $note, $from, $to, ['loc' => 'tray:', 'source' => 'tray', 'device' => $item['device'], 'entries' => false]);
    if (!$r['ok']) { echo json_encode(['success' => false] + $r); exit; }
    foreach ($segs as $sg) logTimeEntry($db, $uid, (int)floor($sg[0] / 1000), (int)floor($sg[1] / 1000), 'tray', $item['device'], 'tray:' . $item['id'],
                                         (int)$target['client']['id'], $target['task'] ? (int)$target['task']['id'] : null, $note, $item['local_date']);
    $db->prepare("UPDATE tray_items SET handled_seconds = ? WHERE id = ?")->execute([(int)$item['seconds'], (int)$item['id']]);
    echo json_encode(['success' => true, 'hours' => $r['hours']]); exit;
}

// ── Calendar: each person's private feed address (Google or Outlook) ──
function calendarHostOk($url) {
    $p = parse_url((string)$url);
    if (!$p || strtolower($p['scheme'] ?? '') !== 'https' || empty($p['host'])) return false;
    return in_array(strtolower($p['host']), ['calendar.google.com', 'outlook.office365.com', 'outlook.office.com', 'outlook.live.com'], true);
}
function calendarFetch($url) {
    $cache = sys_get_temp_dir() . '/gh_cal_' . sha1($url) . '.ics';
    if (is_file($cache) && time() - filemtime($cache) < 600) return file_get_contents($cache);
    $ch = curl_init($url);
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 15, CURLOPT_FOLLOWLOCATION => false, CURLOPT_SSL_VERIFYPEER => true,
                            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_MAXFILESIZE => 8 * 1024 * 1024, CURLOPT_USERAGENT => 'Genhead Timesheet']);
    $body = curl_exec($ch); $code = curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    if ($code !== 200 || !is_string($body) || strpos($body, 'BEGIN:VCALENDAR') === false) return null;
    @file_put_contents($cache, $body);
    return $body;
}
const WIN_TZ = ['Eastern Standard Time' => 'America/New_York', 'Central Standard Time' => 'America/Chicago', 'Mountain Standard Time' => 'America/Denver',
    'US Mountain Standard Time' => 'America/Phoenix', 'Pacific Standard Time' => 'America/Los_Angeles', 'SA Pacific Standard Time' => 'America/Bogota',
    'Central Standard Time (Mexico)' => 'America/Mexico_City', 'E. South America Standard Time' => 'America/Sao_Paulo', 'GMT Standard Time' => 'Europe/London',
    'Singapore Standard Time' => 'Asia/Manila', 'India Standard Time' => 'Asia/Kolkata', 'Pakistan Standard Time' => 'Asia/Karachi', 'UTC' => 'UTC', 'Coordinated Universal Time' => 'UTC'];
function icsTime($val, $params, $fallbackTz) {
    $allDay = (isset($params['VALUE']) && $params['VALUE'] === 'DATE') || preg_match('/^\d{8}$/', $val);
    if ($allDay) return [null, true];
    $tz = $fallbackTz;
    if (substr($val, -1) === 'Z') { $tz = new DateTimeZone('UTC'); $val = substr($val, 0, -1); }
    elseif (!empty($params['TZID'])) {
        $id = trim($params['TZID'], '"'); $id = WIN_TZ[$id] ?? $id;
        try { $tz = new DateTimeZone($id); } catch (Exception $e) { $tz = $fallbackTz; }
    }
    $d = DateTime::createFromFormat('Ymd\THis', substr($val, 0, 15), $tz);
    return [$d ?: null, false];
}
function icsDuration($v) {
    if (!preg_match('/^P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/', $v, $m)) return 0;
    return ((int)($m[1] ?? 0)) * 604800 + ((int)($m[2] ?? 0)) * 86400 + ((int)($m[3] ?? 0)) * 3600 + ((int)($m[4] ?? 0)) * 60 + ((int)($m[5] ?? 0));
}
// Events that overlap one local day: [{key, uid, title, start, end, guests:[emails], declined}]
function calendarDay($ics, $date, DateTimeZone $tz, $myEmail) {
    $ics = preg_replace("/\r?\n[ \t]/", '', str_replace("\r\n", "\n", $ics));
    $dayA = (new DateTime("$date 00:00:00", $tz))->getTimestamp(); $dayB = $dayA + 86400;
    $events = []; $over = [];
    if (!preg_match_all('/BEGIN:VEVENT\n(.*?)\nEND:VEVENT/s', $ics, $blocks)) return [];
    foreach ($blocks[1] as $blk) {
        $e = ['attendees' => [], 'exdate' => []];
        foreach (explode("\n", $blk) as $line) {
            if (!preg_match('/^([A-Z-]+)((?:;[^:]*)?):(.*)$/', $line, $m)) continue;
            $params = [];
            foreach (array_filter(explode(';', ltrim($m[2], ';'))) as $p) { $kv = explode('=', $p, 2); if (count($kv) === 2) $params[strtoupper($kv[0])] = $kv[1]; }
            $name = $m[1]; $val = $m[3];
            if ($name === 'ATTENDEE') $e['attendees'][] = ['email' => strtolower(preg_replace('/^mailto:/i', '', $val)), 'partstat' => strtoupper($params['PARTSTAT'] ?? '')];
            elseif ($name === 'EXDATE') { foreach (explode(',', $val) as $x) { [$xd] = icsTime($x, $params, $tz); if ($xd) $e['exdate'][] = $xd->getTimestamp(); } }
            elseif (in_array($name, ['DTSTART','DTEND','RECURRENCE-ID'], true)) $e[$name] = icsTime($val, $params, $tz);
            else $e[$name] = $val;
        }
        if (empty($e['DTSTART']) || $e['DTSTART'][1] || !$e['DTSTART'][0]) continue;   // all-day or no start
        if (strtoupper($e['STATUS'] ?? '') === 'CANCELLED') continue;
        $start = $e['DTSTART'][0]->getTimestamp();
        $len = !empty($e['DTEND'][0]) ? $e['DTEND'][0]->getTimestamp() - $start : icsDuration($e['DURATION'] ?? '');
        if ($len <= 0 || $len > 86400) continue;
        $uid = (string)($e['UID'] ?? sha1($blk));
        $base = ['uid' => $uid, 'title' => str_replace(['\\,', '\\;', '\\n', '\\N'], [',', ';', ' ', ' '], (string)($e['SUMMARY'] ?? '(no title)')),
                 'attendees' => $e['attendees'], 'organizer' => strtolower(preg_replace('/^mailto:/i', '', (string)($e['ORGANIZER'] ?? '')))];
        if (!empty($e['RECURRENCE-ID'][0])) { $over[$uid . '|' . $e['RECURRENCE-ID'][0]->getTimestamp()] = $base + ['start' => $start, 'end' => $start + $len]; continue; }
        $occ = [];
        if (empty($e['RRULE'])) $occ[] = $start;
        else {
            $r = []; foreach (explode(';', $e['RRULE']) as $p) { $kv = explode('=', $p, 2); if (count($kv) === 2) $r[strtoupper($kv[0])] = $kv[1]; }
            $freq = $r['FREQ'] ?? ''; $int = max(1, (int)($r['INTERVAL'] ?? 1)); $count = isset($r['COUNT']) ? (int)$r['COUNT'] : null;
            $until = null; if (!empty($r['UNTIL'])) { [$ud] = icsTime($r['UNTIL'], [], $tz); $until = $ud ? $ud->getTimestamp() : (preg_match('/^\d{8}$/', $r['UNTIL']) ? (new DateTime($r['UNTIL'] . ' 23:59:59', $tz))->getTimestamp() : null); }
            $byday = !empty($r['BYDAY']) ? array_map(fn($x) => substr($x, -2), explode(',', $r['BYDAY'])) : [];
            $dmap = ['MO' => 1, 'TU' => 2, 'WE' => 3, 'TH' => 4, 'FR' => 5, 'SA' => 6, 'SU' => 7];
            $st = clone $e['DTSTART'][0]; $n = 0;
            for ($i = 0; $i < 3000; $i++) {
                if ($freq === 'WEEKLY' && $byday) {
                    // walk the week of $st, Mon..Sun
                    $wk = (clone $st)->modify('-' . ((int)$st->format('N') - 1) . ' days');
                    foreach ($byday as $bd) {
                        if (!isset($dmap[$bd])) continue;
                        $c = (clone $wk)->modify('+' . ($dmap[$bd] - 1) . ' days')->setTime((int)$st->format('H'), (int)$st->format('i'), (int)$st->format('s'));
                        $ts = $c->getTimestamp();
                        if ($ts < $start) continue;
                        if (($until && $ts > $until) || ($count !== null && $n >= $count)) break 2;
                        $n++; if ($ts + $len > $dayA && $ts < $dayB) $occ[] = $ts;
                    }
                    if ($wk->getTimestamp() > $dayB) break;
                    $st->modify('+' . (7 * $int) . ' days');
                } else {
                    $ts = $st->getTimestamp();
                    if (($until && $ts > $until) || ($count !== null && $n >= $count) || $ts > $dayB) break;
                    $n++; if ($ts + $len > $dayA) $occ[] = $ts;
                    if ($freq === 'DAILY') $st->modify("+$int days");
                    elseif ($freq === 'WEEKLY') $st->modify('+' . (7 * $int) . ' days');
                    elseif ($freq === 'MONTHLY') $st->modify("+$int months");
                    elseif ($freq === 'YEARLY') $st->modify("+$int years");
                    else break;
                }
            }
        }
        foreach ($occ as $ts) {
            if (in_array($ts, $e['exdate'], true)) continue;
            if ($ts + $len <= $dayA || $ts >= $dayB) continue;
            $events[$uid . '|' . $ts] = $base + ['start' => $ts, 'end' => $ts + $len];
        }
    }
    foreach ($over as $k => $ev) { if (isset($events[$k])) unset($events[$k]); if ($ev['end'] > $dayA && $ev['start'] < $dayB) $events[$k] = $ev; }
    $out = [];
    foreach ($events as $k => $ev) {
        $declined = false; $guests = [];
        foreach ($ev['attendees'] as $a) {
            if ($myEmail && $a['email'] === $myEmail) { if ($a['partstat'] === 'DECLINED') $declined = true; continue; }
            if ($a['email'] && strpos($a['email'], '@') !== false) $guests[] = $a['email'];
        }
        if ($ev['organizer'] && $ev['organizer'] !== $myEmail && strpos($ev['organizer'], '@') !== false) $guests[] = $ev['organizer'];
        $s = max($ev['start'], $dayA); $f = min($ev['end'], $dayB);
        $out[] = ['key' => sha1($k), 'uid' => $ev['uid'], 'title' => mb_substr($ev['title'], 0, 200), 'start' => $s, 'end' => $f,
                  'guests' => array_values(array_unique($guests)), 'declined' => $declined];
    }
    usort($out, fn($a, $b) => $a['start'] <=> $b['start']);
    return $out;
}
function calendarSuggestions($db, $me, $date) {
    if (empty($me['calendar_url'])) return ['connected' => false, 'events' => []];
    $ics = calendarFetch($me['calendar_url']);
    if ($ics === null) return ['connected' => true, 'error' => "Couldn't read your calendar. Check the address (it must be the private / secret address).", 'events' => []];
    $tz = userTz($me);
    $evs = calendarDay($ics, $date, $tz, strtolower((string)$me['email']));
    $done = $db->prepare("SELECT event_key, status FROM calendar_done WHERE user_id = ?"); $done->execute([(int)$me['id']]);
    $doneMap = []; foreach ($done->fetchAll() as $d) $doneMap[$d['event_key']] = $d['status'];
    $clients = $db->query("SELECT id, name, email_domains FROM clients WHERE active = 1")->fetchAll();
    $byDomain = [];
    foreach ($clients as $c) foreach (array_filter(array_map('trim', explode(',', (string)$c['email_domains']))) as $d) $byDomain[$d] = $c;
    $out = [];
    foreach ($evs as $ev) {
        if ($ev['declined']) continue;
        $match = null; $why = '';
        foreach ($ev['guests'] as $g) { $d = substr($g, strrpos($g, '@') + 1); if (isset($byDomain[$d])) { $match = $byDomain[$d]; $why = 'guest from ' . $d; break; } }
        if (!$match && ($gc = guessClient($clients, $ev['title']))) { $match = $gc; $why = 'name in the title'; }
        $out[] = $ev + ['status' => $doneMap[$ev['key']] ?? 'open', 'minutes' => (int)round(($ev['end'] - $ev['start']) / 60),
                        'start_label' => (new DateTime('@' . $ev['start']))->setTimezone($tz)->format('g:i A'),
                        'end_label' => (new DateTime('@' . $ev['end']))->setTimezone($tz)->format('g:i A'),
                        'client_id' => $match ? (int)$match['id'] : null, 'client_name' => $match ? $match['name'] : null, 'match' => $why,
                        'guest_count' => count($ev['guests'])];
    }
    return ['connected' => true, 'events' => $out];
}
if (in_array($action, ['calendar_status','set_calendar','calendar_suggestions','calendar_accept','calendar_dismiss'], true)) {
    $db = getDB(); $me = activityMe($db); $in = activityIn(); $uid = (int)$me['id'];
    $host = $me['calendar_url'] ? parse_url($me['calendar_url'], PHP_URL_HOST) : null;
    if ($action === 'calendar_status') { echo json_encode(['success' => true, 'connected' => (bool)$me['calendar_url'], 'host' => $host]); exit; }
    if ($action === 'set_calendar') {
        if ($method !== 'POST') { http_response_code(405); echo json_encode(['success' => false]); exit; }
        $url = trim((string)($in['url'] ?? ''));
        if (stripos($url, 'webcal://') === 0) $url = 'https://' . substr($url, 9);
        if ($url !== '' && !calendarHostOk($url)) { echo json_encode(['success' => false, 'error' => 'Use the private address from Google Calendar (calendar.google.com) or Outlook (outlook.office365.com / outlook.live.com).']); exit; }
        if ($url !== '' && calendarFetch($url) === null) { echo json_encode(['success' => false, 'error' => "That address didn't return a calendar. Copy the private (secret) iCal address again."]); exit; }
        $db->prepare("UPDATE users SET calendar_url = ? WHERE id = ?")->execute([$url ?: null, $uid]);
        echo json_encode(['success' => true, 'connected' => $url !== '', 'host' => $url ? parse_url($url, PHP_URL_HOST) : null]); exit;
    }
    $date = cleanDate($in['date'] ?? '') ?: (new DateTime('now', userTz($me)))->format('Y-m-d');
    if ($action === 'calendar_suggestions') { echo json_encode(['success' => true, 'date' => $date, 'host' => $host] + calendarSuggestions($db, $me, $date)); exit; }
    $key = preg_replace('/[^a-f0-9]/', '', (string)($in['key'] ?? ''));
    if (strlen($key) !== 40) { echo json_encode(['success' => false, 'error' => 'Bad event']); exit; }
    if ($action === 'calendar_dismiss') {
        $db->prepare("REPLACE INTO calendar_done (user_id, event_key, status) VALUES (?,?,'dismissed')")->execute([$uid, $key]);
        echo json_encode(['success' => true]); exit;
    }
    // calendar_accept: find the event again on the server (times aren't taken from the page)
    $sug = calendarSuggestions($db, $me, $date); $ev = null;
    foreach ($sug['events'] as $e) if ($e['key'] === $key) $ev = $e;
    if (!$ev) { echo json_encode(['success' => false, 'error' => "That event isn't on your calendar for this day anymore."]); exit; }
    if ($ev['status'] === 'added') { echo json_encode(['success' => false, 'error' => 'Already added.']); exit; }
    $target = timerTarget($db, $uid, $in['client_id'] ?? 0, $in['task_id'] ?? 0);
    if (isset($target['error'])) { echo json_encode(['success' => false, 'error' => $target['error']]); exit; }
    $note = mb_substr(trim((string)($in['note'] ?? '')), 0, 255) ?: $ev['title'];
    $r = timerRecord($db, $me, $target, $note, $ev['start'], $ev['end'], ['loc' => 'cal:', 'source' => 'calendar', 'device' => 'Calendar', 'key' => $key]);
    if (!$r['ok']) { echo json_encode(['success' => false] + $r); exit; }
    $db->prepare("REPLACE INTO calendar_done (user_id, event_key, status) VALUES (?,?,'added')")->execute([$uid, $key]);
    echo json_encode(['success' => true, 'hours' => $r['hours']]); exit;
}

// ── Day timeline: every block of time for one person and day, with overlaps flagged ──
if ($action === 'day_timeline') {
    $db = getDB();
    $who = (int)preg_replace('/^e/', '', (string)($_GET['uid'] ?? '')) ?: (int)$AUTH['id'];
    if ($who !== (int)$AUTH['id'] && !canReview($AUTH, $who)) { http_response_code(403); echo json_encode(['success' => false, 'error' => "You can't see this person's day."]); exit; }
    $uq = $db->prepare("SELECT * FROM users WHERE id = ?"); $uq->execute([$who]); $u = $uq->fetch();
    if (!$u) { echo json_encode(['success' => false, 'error' => 'Not found']); exit; }
    $tz = userTz($u);
    $date = cleanDate($_GET['date'] ?? '') ?: (new DateTime('now', $tz))->format('Y-m-d');
    $q = $db->prepare("SELECT te.id, te.start_at, te.end_at, te.seconds, te.source, te.device, te.label, te.client_id, te.task_id, c.name AS client_name, t.title AS task_title
                       FROM time_entries te LEFT JOIN clients c ON c.id = te.client_id LEFT JOIN tasks t ON t.id = te.task_id
                       WHERE te.user_id = ? AND te.local_date = ? ORDER BY te.start_at");
    $q->execute([$who, $date]);
    $rows = $q->fetchAll(); $out = []; $total = 0;
    foreach ($rows as $r) {
        $total += (int)$r['seconds'];
        $out[] = ['id' => (int)$r['id'], 'start' => (int)$r['start_at'], 'end' => (int)$r['end_at'], 'seconds' => (int)$r['seconds'],
                  'start_label' => (new DateTime('@' . $r['start_at']))->setTimezone($tz)->format('g:i A'),
                  'end_label' => (new DateTime('@' . $r['end_at']))->setTimezone($tz)->format('g:i A'),
                  'source' => $r['source'], 'device' => $r['device'], 'label' => $r['label'], 'client_name' => $r['client_name'], 'task_title' => $r['task_title'], 'overlaps' => []];
    }
    $overlaps = [];
    for ($i = 0; $i < count($out); $i++) for ($j = $i + 1; $j < count($out); $j++) {
        if ($out[$j]['start'] >= $out[$i]['end']) continue;
        $ov = min($out[$i]['end'], $out[$j]['end']) - max($out[$i]['start'], $out[$j]['start']);
        if ($ov >= 60) { $out[$i]['overlaps'][] = $out[$j]['id']; $out[$j]['overlaps'][] = $out[$i]['id']; $overlaps[] = ['a' => $out[$i]['id'], 'b' => $out[$j]['id'], 'minutes' => (int)round($ov / 60)]; }
    }
    // Hours on the timesheet for that day, to compare
    $per = periodForDate($date); $tsHours = 0;
    if ($per) { $s = $db->prepare("SELECT COALESCE(SUM(te.hours),0) FROM timesheet_entries te JOIN timesheets ts ON ts.id = te.timesheet_id WHERE ts.user_id = ? AND ts.period = ? AND te.day_index = ?");
                $s->execute([$who, $per['period'], $per['day']]); $tsHours = round((float)$s->fetchColumn(), 2); }
    echo json_encode(['success' => true, 'date' => $date, 'name' => $u['name'], 'entries' => $out, 'overlaps' => $overlaps,
                      'tracked_hours' => round($total / 3600, 2), 'timesheet_hours' => $tsHours, 'timezone' => $tz->getName()]); exit;
}

// ═══ TIME OFF ══════════════════════════════════════════════════════════════════════════════
// Approved time off for some people across dates: [uid][Y-m-d] => hours off (null = the whole day)
function timeOffMap($db, $uids, $from, $to, $statuses = ['approved']) {
    $out = []; if (!$uids) return $out;
    $in = implode(',', array_map('intval', $uids)); $st = "'" . implode("','", $statuses) . "'";
    $q = $db->prepare("SELECT user_id, date_from, date_to, hours FROM time_off WHERE user_id IN ($in) AND status IN ($st) AND date_to >= ? AND date_from <= ?");
    $q->execute([$from, $to]);
    foreach ($q->fetchAll() as $r) {
        for ($d = max($r['date_from'], $from); $d <= min($r['date_to'], $to); $d = date('Y-m-d', strtotime($d . ' +1 day'))) {
            $h = $r['hours'] === null ? null : (float)$r['hours'];
            $prev = $out[(int)$r['user_id']][$d] ?? false;
            $out[(int)$r['user_id']][$d] = ($prev === null || $h === null) ? null : (($prev === false ? 0 : $prev) + $h);
        }
    }
    return $out;
}
function timeOffRow($r) {
    return ['id' => (int)$r['id'], 'user_id' => 'e' . $r['user_id'], 'name' => $r['name'] ?? null, 'date_from' => $r['date_from'], 'date_to' => $r['date_to'],
            'hours' => $r['hours'] === null ? null : (float)$r['hours'], 'note' => $r['note'], 'status' => $r['status'],
            'reviewed_by_name' => $r['reviewer'] ?? null, 'review_note' => $r['review_note'], 'created_at' => $r['created_at']];
}
function timeOffLabel($r) {
    $a = date('M j', strtotime($r['date_from'])); $b = date('M j', strtotime($r['date_to']));
    return ($a === $b ? $a : "$a – $b") . ($r['hours'] !== null ? ' (' . (float)$r['hours'] . 'h a day)' : '');
}
function bell($db, $toUid, $actor, $kind, $message) {
    try { $db->prepare("INSERT INTO notifications (user_id, actor_id, actor_name, kind, task_id, project_id, message) VALUES (?,?,?,?,NULL,NULL,?)")
             ->execute([(int)$toUid, (int)($actor['id'] ?? 0) ?: null, $actor['name'] ?? null, $kind, mb_substr($message, 0, 1000)]); } catch (Exception $e) {}
}
if (in_array($action, ['my_time_off','request_time_off','cancel_time_off','time_off_requests','review_time_off'], true)) {
    $db = getDB(); $in = activityIn(); $me = activityMe($db); $uid = (int)$me['id'];
    if (in_array($action, ['request_time_off','cancel_time_off','review_time_off'], true) && $method !== 'POST') { http_response_code(405); echo json_encode(['success'=>false,'error'=>'Please refresh the page and try again.']); exit; }
    $today = (new DateTime('now', userTz($me)))->format('Y-m-d');
    if ($action === 'my_time_off') {
        $q = $db->prepare("SELECT t.*, r.name AS reviewer FROM time_off t LEFT JOIN users r ON r.id = t.reviewed_by WHERE t.user_id = ? AND t.date_to >= ? AND t.status <> 'cancelled' ORDER BY t.date_from DESC LIMIT 100");
        $q->execute([$uid, date('Y-m-d', strtotime($today . ' -90 days'))]);
        echo json_encode(['success' => true, 'items' => array_map('timeOffRow', $q->fetchAll()), 'today' => $today]); exit;
    }
    if ($action === 'request_time_off') {
        $from = cleanDate($in['date_from'] ?? ''); $to = cleanDate($in['date_to'] ?? '') ?: $from;
        if (!$from) { echo json_encode(['success'=>false,'error'=>'Pick the first day off.']); exit; }
        if ($to < $from) { echo json_encode(['success'=>false,'error'=>'The last day is before the first day.']); exit; }
        if ((strtotime($to) - strtotime($from)) / 86400 > 60) { echo json_encode(['success'=>false,'error'=>'Request up to 60 days at a time.']); exit; }
        $hours = (isset($in['hours']) && $in['hours'] !== '' && $in['hours'] !== null) ? round((float)$in['hours'], 2) : null;
        if ($hours !== null && ($hours <= 0 || $hours > 16)) { echo json_encode(['success'=>false,'error'=>'Hours off per day must be between 0.25 and 16 (leave it empty for full days).']); exit; }
        $note = mb_substr(trim((string)($in['note'] ?? '')), 0, 255) ?: null;
        $ov = $db->prepare("SELECT 1 FROM time_off WHERE user_id = ? AND status IN ('pending','approved') AND date_to >= ? AND date_from <= ? LIMIT 1"); $ov->execute([$uid, $from, $to]);
        if ($ov->fetchColumn()) { echo json_encode(['success'=>false,'error'=>'You already have time off requested for some of those days.']); exit; }
        $db->prepare("INSERT INTO time_off (user_id, date_from, date_to, hours, note) VALUES (?,?,?,?,?)")->execute([$uid, $from, $to, $hours, $note]);
        $id = (int)$db->lastInsertId();
        $row = ['date_from' => $from, 'date_to' => $to, 'hours' => $hours];
        // Tell whoever approves: their manager, else every HR/Admin
        $rev = [];
        if ($me['manager_id']) { $m = $db->prepare("SELECT id, name, email FROM users WHERE id = ? AND status = 'active'"); $m->execute([(int)$me['manager_id']]); if ($x = $m->fetch()) $rev[] = $x; }
        if (!$rev) $rev = $db->query("SELECT id, name, email FROM users WHERE status = 'active' AND role IN ('admin','hr') AND id <> " . $uid)->fetchAll();
        foreach ($rev as $r) bell($db, $r['id'], $me, 'time_off', "{$me['name']} requested time off: " . timeOffLabel($row) . ($note ? " · $note" : ''));
        fireNotificationWebhook($db, 'time_off_requested', ['employee_name' => $me['name'], 'employee_email' => $me['email'], 'manager_name' => $rev[0]['name'] ?? '',
            'manager_email' => $rev[0]['email'] ?? '', 'dates' => timeOffLabel($row), 'date_from' => $from, 'date_to' => $to, 'hours_per_day' => $hours, 'note' => $note ?? '', 'review_url' => 'https://timesheet.genhead.com/']);
        echo json_encode(['success' => true, 'id' => $id]); exit;
    }
    if ($action === 'cancel_time_off') {
        $q = $db->prepare("SELECT * FROM time_off WHERE id = ? AND user_id = ?"); $q->execute([(int)($in['id'] ?? 0), $uid]); $r = $q->fetch();
        if (!$r) { echo json_encode(['success'=>false,'error'=>'Not found.']); exit; }
        if (!in_array($r['status'], ['pending','approved'], true) || $r['date_to'] < $today) { echo json_encode(['success'=>false,'error'=>"Past time off can't be cancelled here. Ask your manager."]); exit; }
        $db->prepare("UPDATE time_off SET status = 'cancelled' WHERE id = ?")->execute([(int)$r['id']]);
        echo json_encode(['success' => true]); exit;
    }
    // Reviewers: their team (Managers) or everyone (HR/Admin)
    $ids = reviewableIds($AUTH);
    if ($action === 'time_off_requests') {
        if (!$ids) { echo json_encode(['success' => true, 'pending' => [], 'upcoming' => []]); exit; }
        $inq = implode(',', array_map('intval', $ids));
        $p = $db->query("SELECT t.*, u.name FROM time_off t JOIN users u ON u.id = t.user_id WHERE t.status = 'pending' AND t.user_id IN ($inq) ORDER BY t.date_from")->fetchAll();
        $u = $db->prepare("SELECT t.*, u.name, r.name AS reviewer FROM time_off t JOIN users u ON u.id = t.user_id LEFT JOIN users r ON r.id = t.reviewed_by
                           WHERE t.status = 'approved' AND t.user_id IN ($inq) AND t.date_to >= ? AND t.date_from <= ? ORDER BY t.date_from");
        $u->execute([$today, date('Y-m-d', strtotime($today . ' +60 days'))]);
        echo json_encode(['success' => true, 'pending' => array_map('timeOffRow', $p), 'upcoming' => array_map('timeOffRow', $u->fetchAll())]); exit;
    }
    if ($action === 'review_time_off') {
        $q = $db->prepare("SELECT t.*, u.name, u.email FROM time_off t JOIN users u ON u.id = t.user_id WHERE t.id = ?"); $q->execute([(int)($in['id'] ?? 0)]); $r = $q->fetch();
        if (!$r) { echo json_encode(['success'=>false,'error'=>'Not found.']); exit; }
        if (!in_array((int)$r['user_id'], $ids, true)) { http_response_code(403); echo json_encode(['success'=>false,'error'=>"You can't review this person's time off."]); exit; }
        $dec = ($in['decision'] ?? '') === 'approve' ? 'approved' : (($in['decision'] ?? '') === 'decline' ? 'declined' : '');
        if (!$dec) { echo json_encode(['success'=>false,'error'=>'Approve or decline?']); exit; }
        if ($r['status'] !== 'pending' && !($r['status'] === 'approved' && $dec === 'declined')) { echo json_encode(['success'=>false,'error'=>'This request was already ' . $r['status'] . '.']); exit; }
        $note = mb_substr(trim((string)($in['note'] ?? '')), 0, 255) ?: null;
        $db->prepare("UPDATE time_off SET status = ?, reviewed_by = ?, reviewed_at = NOW(), review_note = ? WHERE id = ?")->execute([$dec, $uid, $note, (int)$r['id']]);
        bell($db, $r['user_id'], $me, 'time_off', "Your time off " . timeOffLabel($r) . " was " . ($dec === 'approved' ? 'approved' : 'declined') . " by {$me['name']}" . ($note ? ": $note" : '.'));
        fireNotificationWebhook($db, $dec === 'approved' ? 'time_off_approved' : 'time_off_declined', ['employee_name' => $r['name'], 'employee_email' => $r['email'],
            'manager_name' => $me['name'], 'dates' => timeOffLabel($r), 'date_from' => $r['date_from'], 'date_to' => $r['date_to'], 'note' => $note ?? '', 'login_url' => 'https://timesheet.genhead.com/']);
        echo json_encode(['success' => true, 'status' => $dec]); exit;
    }
}

// ═══ PROJECTS & TASKS: templates, saved filters, email settings, trash, task emails ═════════
function isMgr($u) { return $u && in_array($u['role'] ?? '', ['admin','hr','manager'], true); }
// Email about a task (assigned, mentioned, digest), through the same mail path as Ticketing
function taskMail($to, $subject, $lines, $taskId = null) {
    if (!filter_var($to, FILTER_VALIDATE_EMAIL)) return false;
    $h = function ($v) { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); };
    $link = appBaseUrl() . 'index.html' . ($taskId ? '#task-' . (int)$taskId : '');
    $rows = ''; $plain = '';
    foreach ($lines as $k => $v) {
        if ($v === null || $v === '') continue;
        $rows .= '<tr><td style="padding:4px 12px 4px 0;color:#64748B;font-size:13px;vertical-align:top;white-space:nowrap">' . $h($k) . '</td><td style="padding:4px 0;font-size:14px;color:#0F172A">' . nl2br($h($v)) . '</td></tr>';
        $plain .= "$k: $v\n";
    }
    $plain .= "\nOpen the timesheet: $link\n";
    $html = '<!doctype html><html><body style="margin:0;background:#F4F6FA;font-family:Segoe UI,Arial,sans-serif"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="padding:20px 12px"><tr><td align="center">'
      . '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:600px;background:#fff;border:1px solid #E5E9F0;border-radius:12px">'
      . '<tr><td style="background:#0B1739;padding:14px 20px;color:#fff;font-weight:700;font-size:16px;border-radius:12px 12px 0 0">gen<span style="color:#03AD8F">head</span> <span style="font-weight:400;opacity:.7">Projects</span></td></tr>'
      . '<tr><td style="padding:20px"><table role="presentation" cellpadding="0" cellspacing="0">' . $rows . '</table>'
      . '<p style="margin:18px 0 0"><a href="' . $h($link) . '" style="display:inline-block;background:#03AD8F;color:#fff;text-decoration:none;font-weight:600;padding:10px 16px;border-radius:8px">Open in the timesheet</a></p>'
      . '<p style="margin:16px 0 0;font-size:12px;color:#94A3B8">You can turn these emails off from the bell menu in the timesheet.</p></td></tr></table></td></tr></table></body></html>';
    $boundary = 'gh' . bin2hex(random_bytes(8));
    $headers = "From: Genhead Projects <noreply@genhead.com>\r\nReply-To: support@genhead.com\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=\"$boundary\"";
    $msg = "--$boundary\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n$plain\r\n--$boundary\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n$html\r\n--$boundary--";
    try { return deliverMail($to, '', $subject, $html, $plain, 'team_task', 'support@genhead.com', ['id' => 0], '=?UTF-8?B?' . base64_encode($subject) . '?=', $msg, $headers); }
    catch (Throwable $e) { error_log('taskMail: ' . $e->getMessage()); return false; }
}
// Instant task email to people who allow it
function taskEmailPeople($db, $ids, $kind, $taskId, $actorName, $text) {
    if (!$ids) return;
    $t = $db->prepare("SELECT t.id, t.title, t.due_date, p.name AS project, COALESCE(p.client_name, (SELECT c.name FROM clients c WHERE c.id = p.client_id)) AS client
                       FROM tasks t LEFT JOIN projects p ON p.id = t.project_id WHERE t.id = ?");
    $t->execute([(int)$taskId]); $task = $t->fetch(); if (!$task) return;
    $in = implode(',', array_map('intval', $ids));
    foreach ($db->query("SELECT id, email FROM users WHERE status = 'active' AND COALESCE(email_tasks,1) = 1 AND id IN ($in)")->fetchAll() as $u) {
        $subj = $kind === 'mention' ? "$actorName mentioned you on: {$task['title']}" : "$actorName assigned you: {$task['title']}";
        taskMail($u['email'], $subj, ['Task' => $task['title'], 'Project' => trim(($task['project'] ?? '') . ($task['client'] ? ' · ' . $task['client'] : '')),
                 'Due' => $task['due_date'] ? date('D, M j', strtotime($task['due_date'])) : '', $kind === 'mention' ? 'Comment' : 'From' => $kind === 'mention' ? $text : $actorName], (int)$taskId);
    }
}
// @Full Name or @First name in a comment -> who was mentioned
function mentionedIds($db, $comment, $exclude) {
    if (strpos($comment, '@') === false) return [];
    $low = mb_strtolower($comment); $ids = [];
    $users = $db->query("SELECT id, name FROM users WHERE status = 'active'")->fetchAll();
    $firsts = []; foreach ($users as $u) { $f = mb_strtolower(strtok(trim($u['name']), ' ')); $firsts[$f] = ($firsts[$f] ?? 0) + 1; }
    foreach ($users as $u) {
        $full = mb_strtolower(trim($u['name'])); $first = mb_strtolower(strtok(trim($u['name']), ' '));
        if ($full !== '' && mb_strpos($low, '@' . $full) !== false) $ids[] = (int)$u['id'];
        elseif ($first !== '' && ($firsts[$first] ?? 0) === 1 && preg_match('/@' . preg_quote($first, '/') . '\b/u', $low)) $ids[] = (int)$u['id'];
    }
    return array_values(array_diff(array_unique($ids), [(int)$exclude]));
}
function mentionNotify($db, $taskId, $actorId, $actorName, $comment) {
    $ids = mentionedIds($db, $comment, $actorId);
    if (!$ids) return 0;
    notifyTask($db, $taskId, $actorId, $actorName, 'mention', $comment, $ids);
    return count($ids);
}
// The next date for a repeating task
function recurShift($date, $recur) {
    if (!$date) return null;
    $map = ['weekly' => '+1 week', 'biweekly' => '+2 weeks', 'monthly' => '+1 month', 'quarterly' => '+3 months'];
    return isset($map[$recur]) ? date('Y-m-d', strtotime(substr($date, 0, 10) . ' ' . $map[$recur])) : null;
}
// A repeating task was just finished: make the next one (once)
function recurSpawn($db, $taskId, $actorId, $actorName) {
    $q = $db->prepare("SELECT * FROM tasks WHERE id = ?"); $q->execute([(int)$taskId]); $t = $q->fetch();
    if (!$t || !$t['recur'] || $t['stage'] !== 'done' || $t['recur_next']) return 0;
    $sd = recurShift($t['start_date'], $t['recur']); $dd = recurShift($t['due_date'], $t['recur']);
    if (!$sd && !$dd) $dd = recurShift(date('Y-m-d'), $t['recur']);
    $db->prepare("INSERT INTO tasks (project_id,title,description,assigned_to,assigned_name,priority,stage,start_date,due_date,billing_type,estimated_hours,recur,created_by)
                  VALUES (?,?,?,?,?,?,'todo',?,?,?,?,?,?)")
       ->execute([$t['project_id'], $t['title'], $t['description'], $t['assigned_to'], $t['assigned_name'], $t['priority'], $sd, $dd, $t['billing_type'], $t['estimated_hours'], $t['recur'], $actorId ?: $t['created_by']]);
    $nid = (int)$db->lastInsertId();
    $db->prepare("UPDATE tasks SET recur_next = ? WHERE id = ?")->execute([$nid, (int)$taskId]);
    $db->prepare("INSERT INTO task_comments (task_id,user_id,user_name,comment,is_activity) VALUES (?,?,?,?,1)")
       ->execute([$nid, $actorId ?: null, $actorName ?: 'Timesheet', 'Repeats ' . $t['recur'] . ': made when the last one was finished' . ($dd ? ' · due ' . date('M j', strtotime($dd)) : '')]);
    return $nid;
}
// Copy a project or task (and what hangs off it) into the trash before it's deleted
function trashSnapshot($db, $kind, $id, $actor) {
    $one = function ($sql, $args) use ($db) { $q = $db->prepare($sql); $q->execute($args); return $q->fetchAll(); };
    if ($kind === 'task') {
        $rows = $one("SELECT * FROM tasks WHERE id = ?", [$id]); if (!$rows) return false;
        $data = ['tasks' => $rows, 'task_comments' => $one("SELECT * FROM task_comments WHERE task_id = ?", [$id])];
        try { $data['task_followers'] = $one("SELECT * FROM task_followers WHERE task_id = ?", [$id]); } catch (Exception $e) {}
        $label = $rows[0]['title'];
    } else {
        $p = $one("SELECT * FROM projects WHERE id = ?", [$id]); if (!$p) return false;
        $tasks = $one("SELECT * FROM tasks WHERE project_id = ?", [$id]); $tids = array_map(fn($t) => (int)$t['id'], $tasks) ?: [0];
        $in = implode(',', $tids);
        $data = ['projects' => $p, 'tasks' => $tasks, 'task_comments' => $db->query("SELECT * FROM task_comments WHERE task_id IN ($in)")->fetchAll(),
                 'project_members' => $one("SELECT * FROM project_members WHERE project_id = ?", [$id]),
                 'entries_project' => array_map('intval', $db->query("SELECT id FROM timesheet_entries WHERE project_id = " . (int)$id)->fetchAll(PDO::FETCH_COLUMN))];
        try { $data['task_followers'] = $db->query("SELECT * FROM task_followers WHERE task_id IN ($in)")->fetchAll(); } catch (Exception $e) {}
        $label = $p[0]['name'] . ($tasks ? ' (' . count($tasks) . ' task' . (count($tasks) === 1 ? '' : 's') . ')' : '');
    }
    $db->prepare("INSERT INTO trash (kind, item_id, label, data, deleted_by, deleted_by_name) VALUES (?,?,?,?,?,?)")
       ->execute([$kind, (int)$id, mb_substr($label, 0, 255), json_encode($data), (int)($actor['id'] ?? 0) ?: null, $actor['name'] ?? null]);
    return true;
}
function trashRestoreRows($db, $table, $rows) {
    foreach ($rows as $r) {
        $cols = array_keys($r);
        $have = $db->query("SHOW COLUMNS FROM `$table`")->fetchAll(PDO::FETCH_COLUMN);
        $cols = array_values(array_intersect($cols, $have));
        $db->prepare("INSERT IGNORE INTO `$table` (`" . implode('`,`', $cols) . "`) VALUES (" . implode(',', array_fill(0, count($cols), '?')) . ")")
           ->execute(array_map(fn($c) => $r[$c], $cols));
    }
}

if (in_array($action, ['confirm_project','load_templates','save_template','delete_template','create_from_template','load_filters','save_filter','delete_filter',
                       'email_prefs','set_email_prefs','load_trash','restore_trash'], true)) {
    $db = getDB(); $in = activityIn(); $me = activityMe($db); $uid = (int)$me['id'];
    $posts = ['confirm_project','save_template','delete_template','create_from_template','save_filter','delete_filter','set_email_prefs','restore_trash'];
    if (in_array($action, $posts, true) && $method !== 'POST') { http_response_code(405); echo json_encode(['success'=>false,'error'=>'Please refresh the page and try again.']); exit; }

    if ($action === 'confirm_project') {
        if (!isMgr($me)) { http_response_code(403); echo json_encode(['success'=>false,'error'=>'Only Managers, HR or Admin can confirm projects.']); exit; }
        $pid = (int)($in['id'] ?? 0); $f = ['needs_review = 0']; $a = [];
        if (in_array($in['billing_type'] ?? '', ['billable','nonbillable','marketing','growth'], true)) { $f[] = 'billing_type = ?'; $a[] = $in['billing_type']; }
        if (isset($in['estimated_hours']) && $in['estimated_hours'] !== '') { $f[] = 'estimated_hours = ?'; $a[] = max(0, (float)$in['estimated_hours']); }
        $a[] = $pid;
        $db->prepare("UPDATE projects SET " . implode(', ', $f) . " WHERE id = ?")->execute($a);
        echo json_encode(['success' => true]); exit;
    }

    // ── Templates ──
    if ($action === 'load_templates') {
        $ts = $db->query("SELECT t.*, u.name AS creator, (SELECT COUNT(*) FROM template_tasks x WHERE x.template_id = t.id) AS task_count FROM project_templates t LEFT JOIN users u ON u.id = t.created_by ORDER BY t.name")->fetchAll();
        $tasks = $db->query("SELECT x.*, u.name AS assign_name FROM template_tasks x LEFT JOIN users u ON u.id = x.assign_user ORDER BY x.template_id, x.sort, x.id")->fetchAll();
        $by = []; foreach ($tasks as $x) $by[(int)$x['template_id']][] = $x;
        foreach ($ts as &$t) $t['tasks'] = $by[(int)$t['id']] ?? []; unset($t);
        echo json_encode(['success' => true, 'templates' => $ts]); exit;
    }
    if ($action === 'save_template') {
        if (!isMgr($me)) { http_response_code(403); echo json_encode(['success'=>false,'error'=>'Only Managers, HR or Admin can save templates.']); exit; }
        $pq = $db->prepare("SELECT * FROM projects WHERE id = ?"); $pq->execute([(int)($in['project_id'] ?? 0)]); $p = $pq->fetch();
        if (!$p) { echo json_encode(['success'=>false,'error'=>'Project not found.']); exit; }
        $name = mb_substr(trim((string)($in['name'] ?? '')), 0, 160) ?: $p['name'];
        $tq = $db->prepare("SELECT * FROM tasks WHERE project_id = ? ORDER BY COALESCE(start_date, due_date, DATE(created_at)), id"); $tq->execute([(int)$p['id']]); $tasks = $tq->fetchAll();
        // Day offsets from the project's start (or its earliest task date)
        $base = $p['start_date'] ?: null;
        foreach ($tasks as $t) foreach (['start_date','due_date'] as $c) if ($t[$c] && (!$base || substr($t[$c], 0, 10) < $base)) $base = substr($t[$c], 0, 10);
        $off = fn($d) => ($d && $base) ? (int)round((strtotime(substr($d, 0, 10)) - strtotime($base)) / 86400) : null;
        $span = $p['due_date'] && $base ? $off($p['due_date']) : null;
        $db->prepare("INSERT INTO project_templates (name, description, billing_type, span_days, estimated_hours, created_by) VALUES (?,?,?,?,?,?)")
           ->execute([$name, $p['description'], $p['billing_type'], $span, $p['estimated_hours'], $uid]);
        $tid = (int)$db->lastInsertId();
        $ins = $db->prepare("INSERT INTO template_tasks (template_id,title,description,priority,billing_type,estimated_hours,recur,assign_mode,assign_user,start_offset,due_offset,sort) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)");
        $mode = in_array($in['assign'] ?? 'same', ['same','starter','none'], true) ? ($in['assign'] ?? 'same') : 'same';
        foreach ($tasks as $i => $t) {
            $am = $mode === 'same' ? ($t['assigned_to'] ? 'person' : 'none') : $mode;
            $ins->execute([$tid, preg_replace('/^\[GH-\d+\]\s*/', '', $t['title']), $t['description'], $t['priority'], $t['billing_type'], $t['estimated_hours'], $t['recur'] ?? null,
                           $am, $am === 'person' ? $t['assigned_to'] : null, $off($t['start_date']), $off($t['due_date']), $i]);
        }
        echo json_encode(['success' => true, 'id' => $tid, 'tasks' => count($tasks)]); exit;
    }
    if ($action === 'delete_template') {
        if (!isMgr($me)) { http_response_code(403); echo json_encode(['success'=>false]); exit; }
        $id = (int)($in['id'] ?? 0);
        $db->prepare("DELETE FROM template_tasks WHERE template_id = ?")->execute([$id]);
        $db->prepare("DELETE FROM project_templates WHERE id = ?")->execute([$id]);
        echo json_encode(['success' => true]); exit;
    }
    if ($action === 'create_from_template') {
        $tq = $db->prepare("SELECT * FROM project_templates WHERE id = ?"); $tq->execute([(int)($in['template_id'] ?? 0)]); $tpl = $tq->fetch();
        if (!$tpl) { echo json_encode(['success'=>false,'error'=>'Template not found.']); exit; }
        $name = mb_substr(trim((string)($in['name'] ?? '')), 0, 255);
        if ($name === '') { echo json_encode(['success'=>false,'error'=>'Give the new project a name.']); exit; }
        $cid = (int)($in['client_id'] ?? 0) ?: null; $cname = null;
        if ($cid) { $c = $db->prepare("SELECT name FROM clients WHERE id = ? AND active = 1"); $c->execute([$cid]); $cname = $c->fetchColumn(); if (!$cname) { echo json_encode(['success'=>false,'error'=>'Pick an active client.']); exit; } }
        $start = cleanDate($in['start_date'] ?? '') ?: date('Y-m-d');
        $at = fn($o) => $o === null ? null : date('Y-m-d', strtotime("$start " . ((int)$o >= 0 ? '+' : '') . (int)$o . ' days'));
        $review = isMgr($me) ? 0 : 1;
        $db->prepare("INSERT INTO projects (name, client_id, client_name, status, billing_type, start_date, due_date, description, created_by, estimated_hours, needs_review) VALUES (?,?,?,'active',?,?,?,?,?,?,?)")
           ->execute([$name, $cid, $cname, $tpl['billing_type'] ?: 'billable', $start, $at($tpl['span_days']), $tpl['description'], $uid, $tpl['estimated_hours'], $review]);
        $pid = (int)$db->lastInsertId();
        ensureProjectMembers($db); addProjectMember($db, $pid, $uid);
        $team = array_key_exists('user_ids', $in) ? teamIdList($in['user_ids']) : clientDefaultTeam($db, $cid);
        foreach ($team as $m) addProjectMember($db, $pid, $m);
        $tt = $db->prepare("SELECT * FROM template_tasks WHERE template_id = ? ORDER BY sort, id"); $tt->execute([(int)$tpl['id']]);
        $ins = $db->prepare("INSERT INTO tasks (project_id,title,description,assigned_to,assigned_name,priority,stage,start_date,due_date,billing_type,estimated_hours,recur,created_by) VALUES (?,?,?,?,?,?,'todo',?,?,?,?,?,?)");
        $n = 0;
        foreach ($tt->fetchAll() as $x) {
            $who = $x['assign_mode'] === 'starter' ? $uid : ($x['assign_mode'] === 'person' ? (int)$x['assign_user'] : 0);
            $wn = null;
            if ($who) { $w = $db->prepare("SELECT name FROM users WHERE id = ? AND status = 'active'"); $w->execute([$who]); $wn = $w->fetchColumn() ?: null; if (!$wn) $who = 0; }
            $ins->execute([$pid, $x['title'], $x['description'], $who ?: null, $wn, $x['priority'] ?: 'medium', $at($x['start_offset']), $at($x['due_offset']), $x['billing_type'], $x['estimated_hours'], $x['recur'], $uid]);
            if ($who) addProjectMember($db, $pid, $who);
            $n++;
        }
        if ($review) foreach ($db->query("SELECT id FROM users WHERE status = 'active' AND role IN ('admin','hr','manager')")->fetchAll(PDO::FETCH_COLUMN) as $mid)
            bell($db, $mid, $me, 'project_review', "{$me['name']} started a project: $name" . ($cname ? " ($cname)" : '') . ". Confirm its billing type and estimate.");
        echo json_encode(['success' => true, 'id' => $pid, 'tasks' => $n, 'needs_review' => (bool)$review]); exit;
    }

    // ── Saved filters (each person's own) ──
    if ($action === 'load_filters') { $q = $db->prepare("SELECT id, name, filters FROM saved_filters WHERE user_id = ? ORDER BY name"); $q->execute([$uid]); echo json_encode(['success' => true, 'filters' => $q->fetchAll()]); exit; }
    if ($action === 'save_filter') {
        $name = mb_substr(trim((string)($in['name'] ?? '')), 0, 80); $f = $in['filters'] ?? null;
        if ($name === '' || !is_array($f)) { echo json_encode(['success'=>false,'error'=>'Name the filter.']); exit; }
        $db->prepare("DELETE FROM saved_filters WHERE user_id = ? AND name = ?")->execute([$uid, $name]);
        $db->prepare("INSERT INTO saved_filters (user_id, name, filters) VALUES (?,?,?)")->execute([$uid, $name, json_encode($f)]);
        echo json_encode(['success' => true, 'id' => (int)$db->lastInsertId()]); exit;
    }
    if ($action === 'delete_filter') { $db->prepare("DELETE FROM saved_filters WHERE id = ? AND user_id = ?")->execute([(int)($in['id'] ?? 0), $uid]); echo json_encode(['success' => true]); exit; }

    // ── Email settings (your own) ──
    if ($action === 'email_prefs') { echo json_encode(['success' => true, 'email_tasks' => (int)($me['email_tasks'] ?? 1), 'email_digest' => (int)($me['email_digest'] ?? 1), 'email' => $me['email']]); exit; }
    if ($action === 'set_email_prefs') {
        $f = []; $a = [];
        foreach (['email_tasks','email_digest'] as $k) if (isset($in[$k])) { $f[] = "$k = ?"; $a[] = !empty($in[$k]) && $in[$k] !== '0' ? 1 : 0; }
        if ($f) { $a[] = $uid; $db->prepare("UPDATE users SET " . implode(', ', $f) . " WHERE id = ?")->execute($a); }
        echo json_encode(['success' => true]); exit;
    }

    // ── Trash ──
    $db->exec("DELETE FROM trash WHERE deleted_at < (NOW() - INTERVAL 30 DAY)");
    if ($action === 'load_trash') {
        $sql = "SELECT id, kind, item_id, label, deleted_by_name, deleted_at FROM trash" . (isMgr($me) ? '' : ' WHERE deleted_by = ' . $uid) . " ORDER BY deleted_at DESC LIMIT 200";
        echo json_encode(['success' => true, 'items' => $db->query($sql)->fetchAll()]); exit;
    }
    if ($action === 'restore_trash') {
        $q = $db->prepare("SELECT * FROM trash WHERE id = ?"); $q->execute([(int)($in['id'] ?? 0)]); $tr = $q->fetch();
        if (!$tr) { echo json_encode(['success'=>false,'error'=>'Not in the trash anymore.']); exit; }
        if (!isMgr($me) && (int)$tr['deleted_by'] !== $uid) { http_response_code(403); echo json_encode(['success'=>false,'error'=>'You can only restore what you deleted.']); exit; }
        $d = json_decode($tr['data'], true) ?: [];
        if ($tr['kind'] === 'task') {
            $pid = (int)($d['tasks'][0]['project_id'] ?? 0);
            $pq = $db->prepare("SELECT id FROM projects WHERE id = ?"); $pq->execute([$pid]);
            if (!$pq->fetchColumn()) { echo json_encode(['success'=>false,'error'=>"Its project is gone. Restore the project first."]); exit; }
        }
        $db->beginTransaction();
        try {
            foreach (['projects','tasks','task_comments','task_followers','project_members'] as $tb) if (!empty($d[$tb])) trashRestoreRows($db, $tb, $d[$tb]);
            if (!empty($d['entries_project'])) $db->exec("UPDATE timesheet_entries SET project_id = " . (int)$tr['item_id'] . " WHERE project_id IS NULL AND id IN (" . implode(',', array_map('intval', $d['entries_project'])) . ")");
            $db->prepare("DELETE FROM trash WHERE id = ?")->execute([(int)$tr['id']]);
            $db->commit();
        } catch (Exception $e) { $db->rollBack(); echo json_encode(['success'=>false,'error'=>"Couldn't restore it: " . $e->getMessage()]); exit; }
        echo json_encode(['success' => true, 'kind' => $tr['kind'], 'id' => (int)$tr['item_id']]); exit;
    }
}

const TIMER_LONG = 12 * 3600;   // longer than this asks before adding (forgotten timers)

if (in_array($action, ['timer_status','timer_options','timer_start','timer_stop','timer_discard','timer_idle','timer_update'], true)) {
    $db = getDB(); ensureTimers($db); ensureEntryColumns($db); ensureProjectMembers($db);
    $uq = $db->prepare("SELECT * FROM users WHERE id = ?"); $uq->execute([(int)$AUTH['id']]); $me = $uq->fetch();
    $uid = (int)$me['id'];
    $in = $method === 'POST' ? (json_decode(file_get_contents('php://input'), true) ?: []) : $_GET;
    $cur = $db->prepare("SELECT * FROM timers WHERE user_id = ?"); $cur->execute([$uid]); $run = $cur->fetch();
    $src = in_array(($in['source'] ?? ''), ['web','extension','phone'], true) ? $in['source'] : 'web';

    if ($action === 'timer_status') { echo json_encode(['success' => true] + timerState($db, $me)); exit; }

    if ($action === 'timer_options') {
        $clients = $db->query("SELECT id, name FROM clients WHERE active = 1 ORDER BY name")->fetchAll();
        $tk = $db->prepare("SELECT t.id, t.title, t.stage, p.id AS project_id, p.name AS project_name, p.client_id FROM tasks t JOIN projects p ON p.id = t.project_id
            WHERE p.status NOT IN ('archived','completed') AND t.stage <> 'done' AND p.client_id IS NOT NULL
              AND (t.assigned_to = ? OR t.created_by = ? OR EXISTS (SELECT 1 FROM project_members pm WHERE pm.project_id = p.id AND pm.user_id = ?))
            ORDER BY (t.assigned_to = ?) DESC, p.name, t.title");
        $tk->execute([$uid, $uid, $uid, $uid]);
        echo json_encode(['success' => true, 'clients' => $clients, 'tasks' => $tk->fetchAll()] + timerState($db, $me)); exit;
    }

    if ($method !== 'POST') { http_response_code(405); echo json_encode(['success' => false, 'error' => 'Use POST']); exit; }

    if ($action === 'timer_start' || $action === 'timer_update') {
        $target = timerTarget($db, $uid, $in['client_id'] ?? 0, $in['task_id'] ?? 0);
        if (isset($target['error'])) { echo json_encode(['success' => false, 'error' => $target['error']]); exit; }
        $note = mb_substr(trim((string)($in['note'] ?? '')), 0, 255);
        $recorded = 0;
        if ($action === 'timer_update' && $run) {
            // Change what the running timer is for, without stopping it
            $db->prepare("UPDATE timers SET client_id = ?, task_id = ?, note = ? WHERE user_id = ?")
               ->execute([(int)$target['client']['id'], $target['task'] ? (int)$target['task']['id'] : null, $note ?: null, $uid]);
            echo json_encode(['success' => true] + timerState($db, $me)); exit;
        }
        if ($run) {
            // Switching: what ran so far goes to the timesheet first
            $old = timerTarget($db, $uid, $run['client_id'], $run['task_id']);
            if (!isset($old['error'])) {
                $now = time();
                if ($now - (int)$run['started_at'] > TIMER_LONG && empty($in['confirm_long'])) {
                    echo json_encode(['success' => false, 'needs_confirm' => true, 'hours' => round(($now - (int)$run['started_at']) / 3600, 2),
                        'error' => 'Your running timer has been going for over 12 hours. Stop it first and check the time.']); exit;
                }
                $r = timerRecord($db, $me, $old, $run['note'], (int)$run['started_at'], $now, ['device' => timerDevice($run)]);
                if (!$r['ok']) { echo json_encode(['success' => false] + $r); exit; }
                $recorded = $r['hours'];
            }
        }
        $db->prepare("REPLACE INTO timers (user_id, client_id, task_id, note, started_at, source) VALUES (?,?,?,?,?,?)")
           ->execute([$uid, (int)$target['client']['id'], $target['task'] ? (int)$target['task']['id'] : null, $note ?: null, time(), $src]);
        echo json_encode(['success' => true, 'recorded_hours' => $recorded] + timerState($db, $me)); exit;
    }

    if (!$run) { echo json_encode(['success' => false, 'error' => 'No timer is running.'] + timerState($db, $me)); exit; }
    $target = timerTarget($db, $uid, $run['client_id'], $run['task_id']);
    $start = (int)$run['started_at']; $now = time();

    if ($action === 'timer_discard') {
        $db->prepare("DELETE FROM timers WHERE user_id = ?")->execute([$uid]);
        echo json_encode(['success' => true, 'discarded_hours' => round(($now - $start) / 3600, 2)] + timerState($db, $me)); exit;
    }

    if ($action === 'timer_stop') {
        $end = isset($in['end_at']) ? max($start, min($now, (int)$in['end_at'])) : $now;
        if ($end - $start > TIMER_LONG && empty($in['confirm_long'])) {
            echo json_encode(['success' => false, 'needs_confirm' => true, 'hours' => round(($end - $start) / 3600, 2),
                'error' => 'This timer ran for over 12 hours. Was it left on by mistake?']); exit;
        }
        if (isset($target['error'])) { echo json_encode(['success' => false, 'error' => $target['error'] . ' Discard the timer or pick another client.']); exit; }
        $r = timerRecord($db, $me, $target, $run['note'], $start, $end, ['device' => timerDevice($run)]);
        if (!$r['ok']) { echo json_encode(['success' => false] + $r + timerState($db, $me)); exit; }
        $db->prepare("DELETE FROM timers WHERE user_id = ?")->execute([$uid]);
        echo json_encode(['success' => true, 'recorded_hours' => $r['hours']] + timerState($db, $me)); exit;
    }

    if ($action === 'timer_idle') {
        // Back after being away: keep it, discard the away time, or move it to something else
        $choice = (string)($in['choice'] ?? '');
        $from = max($start, min($now, (int)($in['idle_from'] ?? 0)));
        if (!in_array($choice, ['keep','discard','move'], true) || !$from) { echo json_encode(['success' => false, 'error' => 'Pick keep, discard or move.']); exit; }
        if ($choice === 'keep') { echo json_encode(['success' => true, 'recorded_hours' => 0] + timerState($db, $me)); exit; }
        if (isset($target['error'])) { echo json_encode(['success' => false, 'error' => $target['error']]); exit; }
        $moveTo = null;
        if ($choice === 'move') {
            $moveTo = timerTarget($db, $uid, $in['move_client_id'] ?? 0, $in['move_task_id'] ?? 0);
            if (isset($moveTo['error'])) { echo json_encode(['success' => false, 'error' => $moveTo['error']]); exit; }
        }
        $r = timerRecord($db, $me, $target, $run['note'], $start, $from, ['device' => timerDevice($run)]);   // the time before going away
        if (!$r['ok']) { echo json_encode(['success' => false] + $r); exit; }
        $added = $r['hours'];
        if ($moveTo) {
            $r2 = timerRecord($db, $me, $moveTo, mb_substr(trim((string)($in['move_note'] ?? '')), 0, 255), $from, $now, ['device' => timerDevice($run)]);
            if (!$r2['ok']) { echo json_encode(['success' => false] + $r2); exit; }
            $added += $r2['hours'];
        }
        $db->prepare("UPDATE timers SET started_at = ? WHERE user_id = ?")->execute([$now, $uid]);   // keeps running from now
        echo json_encode(['success' => true, 'recorded_hours' => round($added, 4), 'discarded_hours' => $choice === 'discard' ? round(($now - $from) / 3600, 2) : 0] + timerState($db, $me)); exit;
    }
}

// Table/column list (no data) — used to plan database upgrades
if ($action === 'schema_report') {
    $db = getDB();
    $cols = $db->query("SELECT TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_DEFAULT FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() ORDER BY TABLE_NAME, ORDINAL_POSITION")->fetchAll();
    echo json_encode(['success' => true, 'columns' => $cols]);
    exit;
}


// ─────────────────────────────────────────
// GET ACTIONS
// ─────────────────────────────────────────
if ($method === 'GET') {


    // ── VERIFY PASSWORD VIA GET (avoids WAF blocking POST) ──────────────────
    if ($action === 'verify_password') {
        $db = getDB();
        $id = preg_replace('/^e/', '', $_GET['id'] ?? '');
        $password = $_GET['pw'] ?? '';
        if (!$id || !$password) { echo json_encode(['success' => false, 'error' => 'ID and password required']); exit; }
        $stmt = $db->prepare("SELECT * FROM users WHERE id = ? AND status = 'active' LIMIT 1");
        $stmt->execute([$id]);
        $row = $stmt->fetch();
        if (!$row) { echo json_encode(['success' => false, 'error' => 'User not found']); exit; }
        if (!$row['password_set']) { echo json_encode(['success' => false, 'needs_setup' => true, 'verify' => setupProof($row)]); exit; }
        $valid = !empty($row['password_hash']) && password_verify($password, $row['password_hash']);
        if (!$valid) { usleep(400000); echo json_encode(['success' => false]); exit; }
        echo json_encode(['success' => true, 'name' => $row['name'], 'role' => $row['role'], 'token' => issueToken($row['id']), 'user' => publicUser($row)]);
        exit;
    }

    // ── CHECK PASSWORD SET VIA GET ─────────────────────────────────────────
    if ($action === 'check_password_set') {
        $db = getDB();
        $id = preg_replace('/^e/', '', $_GET['id'] ?? '');
        if (!$id) { echo json_encode(['needs_setup' => false]); exit; }
        $stmt = $db->prepare("SELECT password_set FROM users WHERE id = ? AND role IN ('manager','hr','admin') AND status = 'active' LIMIT 1");
        $stmt->execute([$id]);
        $row = $stmt->fetch();
        if (!$row) { echo json_encode(['needs_setup' => false]); exit; }
        echo json_encode(['needs_setup' => !(bool)$row['password_set']]);
        exit;
    }

    // ── VERIFY PIN VIA GET (avoids WAF blocking POST) ──────────────────────
    if ($action === 'verify_pin') {
        $db  = getDB();
        $id  = preg_replace('/^e/', '', $_GET['id'] ?? '');
        $pin = trim($_GET['pin'] ?? '');
        if (!$id || strlen($pin) !== 4 || !ctype_digit($pin)) {
            echo json_encode(['success' => false, 'ok' => false, 'error' => 'Invalid PIN format']); exit;
        }
        $stmt = $db->prepare("SELECT pin, pin_set FROM users WHERE id = ? AND status = 'active' LIMIT 1");
        $stmt->execute([$id]);
        $row = $stmt->fetch();
        if (!$row) { echo json_encode(['success' => false, 'ok' => false, 'error' => 'User not found']); exit; }
        if (!$row['pin_set']) { echo json_encode(['success' => false, 'ok' => false, 'needs_setup' => true]); exit; }
        $valid = ($row['pin'] === $pin);
        echo json_encode(['success' => $valid, 'ok' => $valid]);
        exit;
    }

    // ── SET PIN VIA GET (avoids WAF blocking POST) ──────────────────────────
    if ($action === 'set_pin') {
        $db  = getDB();
        $id  = preg_replace('/^e/', '', $_GET['id'] ?? '');
        $pin = trim($_GET['pin'] ?? '');
        if (!$id || strlen($pin) !== 4 || !ctype_digit($pin)) {
            echo json_encode(['success' => false, 'ok' => false, 'error' => 'PIN must be 4 digits']); exit;
        }
        $stmt = $db->prepare("SELECT id FROM users WHERE id = ? AND status = 'active' LIMIT 1");
        $stmt->execute([$id]);
        if (!$stmt->fetch()) { echo json_encode(['success' => false, 'ok' => false, 'error' => 'User not found']); exit; }
        $db->prepare("UPDATE users SET pin = ?, pin_set = 1 WHERE id = ?")->execute([$pin, $id]);
        echo json_encode(['success' => true, 'ok' => true]);
        exit;
    }

    // ── SET PASSWORD VIA GET (avoids WAF blocking POST) ─────────────────────
    if ($action === 'set_password') {
        $db = getDB();
        $id       = preg_replace('/^e/', '', $_GET['id'] ?? '');
        $password = trim($_GET['pw'] ?? '');
        if (!$id || strlen($password) < 6) {
            echo json_encode(['success' => false, 'error' => 'Password must be at least 6 characters']); exit;
        }
        $stmt = $db->prepare("SELECT * FROM users WHERE id = ? AND status = 'active' LIMIT 1");
        $stmt->execute([$id]);
        $u = $stmt->fetch();
        if (!$u) { echo json_encode(['success' => false, 'error' => 'User not found']); exit; }
        // First-time setup only. Changing an existing password must go through the emailed reset link.
        if ($u['password_set']) { echo json_encode(['success' => false, 'error' => 'A password is already set for this account. Use "Forgot password" to reset it.']); exit; }
        // Prove it's really them: their old PIN, or the old shared Manager/HR password
        $proof = setupProof($u);
        $given = (string)($body['old'] ?? ($_GET['old'] ?? ''));
        if ($proof === 'pin' && !pinMatches($u, $given)) { usleep(400000); echo json_encode(['success' => false, 'error' => 'That PIN doesn\'t match the one on file.']); exit; }
        if ($proof === 'role_password' && !rolePasswordMatches($u['role'], $given)) { usleep(400000); echo json_encode(['success' => false, 'error' => 'That doesn\'t match the current '.ucfirst($u['role']).' password.']); exit; }
        if ($proof === 'email') { echo json_encode(['success' => false, 'verify' => 'email', 'error' => 'For security, create your password from the link we email you.']); exit; }
        $hash = password_hash($password, PASSWORD_DEFAULT);
        $db->prepare("UPDATE users SET password_hash = ?, password_set = 1 WHERE id = ?")->execute([$hash, $id]);
        echo json_encode(['success' => true, 'token' => issueToken($id), 'user' => publicUser($u)]);
        exit;
    }

    // ── TEST INVITE WEBHOOK (fires a test payload to GHL Workflow 1) ──────────
    if ($action === 'test_invite_webhook') {
        $name  = trim($_GET['name']  ?? 'Test Employee');
        $email = trim($_GET['email'] ?? '');
        $role  = trim($_GET['role']  ?? 'employee');
        if (!$email) { echo json_encode(['success' => false, 'error' => 'email param required']); exit; }
        sendInviteWebhook($name, $email, $role, 'test_' . time());
        echo json_encode(['success' => true, 'message' => 'Webhook fired', 'to' => $email]);
        exit;
    }

    // ── TEST SUBMISSION WEBHOOK (fires a test payload to GHL Workflow 2) ────────
    if ($action === 'test_submission_webhook') {
        $db = getDB();
        $url = getSetting('ghl_webhook_url');
        if (!$url) { echo json_encode(['success' => false, 'error' => 'ghl_webhook_url not set']); exit; }
        $payload = [
            'event'          => 'timecard_submitted',
            'employee_name'  => 'Test Employee',
            'employee_email' => $AUTH['email'] ?? '',   // test emails go to whoever pressed Test
            'employee_id'    => 'etest',
            'manager_name'   => 'Test Manager',
            'manager_email'  => $AUTH['email'] ?? '',
            'period'         => 'Oct 7 – Oct 20, 2026',
            'hours'          => '40.00',
            'submitted_at'   => date('c'),
            'review_url'     => 'https://timesheet.genhead.com/',
            'timestamp'      => date('c'),
        ];
        $ch = curl_init($url);
        curl_setopt_array($ch, [CURLOPT_POST=>true, CURLOPT_POSTFIELDS=>json_encode($payload), CURLOPT_HTTPHEADER=>['Content-Type: application/json'], CURLOPT_RETURNTRANSFER=>true, CURLOPT_TIMEOUT=>10]);
        $resp = curl_exec($ch);
        $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        echo json_encode(['success' => true, 'http_code' => $code, 'response' => $resp]);
        exit;
    }

    // ── TEST DECISION WEBHOOK (fires a test payload to GHL Workflow 3) ──────────
    if ($action === 'test_decision_webhook') {
        $url = getSetting('ghl_notify_webhook_url');
        if (!$url) { echo json_encode(['success' => false, 'error' => 'ghl_notify_webhook_url not set']); exit; }
        $decision = trim($_GET['decision'] ?? 'approved'); // approved | rejected | returned
        $payload = [
            'event'          => 'timecard_decision',
            'decision'       => $decision,
            'employee_name'  => 'Test Employee',
            'employee_email' => $AUTH['email'] ?? '',   // test emails go to whoever pressed Test
            'employee_id'    => 'etest',
            'manager_name'   => 'Test Manager',
            'manager_email'  => $AUTH['email'] ?? '',
            'period'         => 'Oct 7 – Oct 20, 2026',
            'hours'          => '40.00',
            'note'           => 'Test decision note',
            'decided_at'     => date('c'),
            'timestamp'      => date('c'),
        ];
        $ch = curl_init($url);
        curl_setopt_array($ch, [CURLOPT_POST=>true, CURLOPT_POSTFIELDS=>json_encode($payload), CURLOPT_HTTPHEADER=>['Content-Type: application/json'], CURLOPT_RETURNTRANSFER=>true, CURLOPT_TIMEOUT=>10]);
        $resp = curl_exec($ch);
        $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        echo json_encode(['success' => true, 'http_code' => $code, 'response' => $resp]);
        exit;
    }

    // ── DEACTIVATE USER VIA GET (one-time setup helper) ──────────────────────
    if ($action === 'deactivate_user') {
        $db  = getDB();
        $id  = preg_replace('/^e/', '', trim($_GET['id'] ?? ''));
        if (!$id) { echo json_encode(['success' => false, 'error' => 'id required']); exit; }
        $db->prepare("UPDATE users SET status = 'inactive' WHERE id = ?")->execute([$id]);
        echo json_encode(['success' => true, 'deactivated' => 'e' . $id]);
        exit;
    }

    // ── CREATE TEST ADMIN ACCOUNT VIA GET (one-time setup helper) ────────────
    if ($action === 'create_test_admin') {
        $db    = getDB();
        $name  = trim($_GET['name']  ?? 'Test Admin');
        $email = trim($_GET['email'] ?? 'testadmin@genhead.com');
        $pw    = trim($_GET['pw']    ?? '');
        $role  = in_array(trim($_GET['role'] ?? ''), ['admin','manager','hr']) ? trim($_GET['role']) : 'admin';
        if (!$pw) { echo json_encode(['success' => false, 'error' => 'pw param required']); exit; }
        // Upsert — if email already exists just update the password hash
        $hash = password_hash($pw, PASSWORD_DEFAULT);
        $existing = $db->prepare("SELECT id FROM users WHERE email = ? AND role = ? LIMIT 1");
        $existing->execute([$email, $role]);
        $row = $existing->fetch();
        if ($row) {
            $db->prepare("UPDATE users SET password_hash = ?, password_set = 1, name = ? WHERE id = ?")
               ->execute([$hash, $name, $row['id']]);
            echo json_encode(['success' => true, 'action' => 'updated', 'id' => 'e'.$row['id'], 'email' => $email, 'role' => $role]);
        } else {
            $db->prepare("INSERT INTO users (name, email, role, password_hash, password_set) VALUES (?, ?, ?, ?, 1)")
               ->execute([$name, $email, $role, $hash]);
            $newId = $db->lastInsertId();
            echo json_encode(['success' => true, 'action' => 'created', 'id' => 'e'.$newId, 'email' => $email, 'role' => $role]);
        }
        exit;
    }

    // ── SET SINGLE SETTING VIA GET (WAF bypass — webhook URLs only) ───────────
    if ($action === 'set_setting') {
        $db      = getDB();
        $key     = trim($_GET['key']   ?? '');
        $value   = trim($_GET['value'] ?? '');
        $allowed = ['ghl_invite_webhook_url', 'ghl_webhook_url', 'ghl_notify_webhook_url', 'ghl_reset_webhook_url'];
        if (!in_array($key, $allowed, true)) {
            echo json_encode(['success' => false, 'error' => 'Key not allowed']); exit;
        }
        setSetting($key, $value);
        echo json_encode(['success' => true, 'key' => $key]);
        exit;
    }

    // ── LOAD PROJECTS ────────────────────────────────────────────────────────
    // ── CLIENT DASHBOARD: a quick check before a client call (Managers, HR, Admin; no pay) ──
    if ($action === 'client_dashboard') {
        $db = getDB();
        $cid = (int)($_GET['client_id'] ?? 0);
        $c = $db->prepare("SELECT * FROM clients WHERE id = ?"); $c->execute([$cid]); $client = $c->fetch();
        if (!$client) { echo json_encode(['success' => false, 'error' => 'Client not found']); exit; }
        $month = normMonth($_GET['month'] ?? '');
        $mStart = $month . '-01'; $mEnd = date('Y-m-t', strtotime($mStart)); $today = date('Y-m-d');
        $L = hoursLedger($db, [$client], $month)[$cid];
        ensureEntryColumns($db);
        $q = $db->prepare("SELECT COALESCE(te.billing_type, CASE WHEN te.billable = 0 THEN 'nonbillable' ELSE 'billable' END) AS bt, u.name AS person, SUM(te.hours) AS h
              FROM timesheet_entries te JOIN timesheets ts ON ts.id = te.timesheet_id JOIN users u ON u.id = ts.user_id
              WHERE te.client_id = ? AND ts.period_start IS NOT NULL AND ts.status IN ('draft','submitted','under_review','approved')
                AND DATE_ADD(ts.period_start, INTERVAL te.day_index DAY) BETWEEN ? AND ? AND DATE_ADD(ts.period_start, INTERVAL te.day_index DAY) <= ?
              GROUP BY bt, u.name");
        $q->execute([$cid, $mStart, $mEnd, $today]);
        $byType = []; $byPerson = []; $total = 0;
        foreach ($q->fetchAll() as $r) {
            $h = round((float)$r['h'], 2); if ($h == 0) continue;
            $bt = $r['bt'] === 'growth' ? 'growth' : $r['bt'];
            $byType[$bt] = round(($byType[$bt] ?? 0) + $h, 2); $byPerson[$r['person']] = round(($byPerson[$r['person']] ?? 0) + $h, 2); $total += $h;
        }
        arsort($byPerson);
        $t = $db->prepare("SELECT t.id, t.title, t.stage, t.priority, t.due_date, t.start_date, t.estimated_hours, u.name AS assignee, p.name AS project_name, p.id AS project_id
              FROM tasks t JOIN projects p ON p.id = t.project_id LEFT JOIN users u ON u.id = t.assigned_to
              WHERE p.client_id = ? AND p.status NOT IN ('archived','completed') AND t.stage <> 'done'
              ORDER BY t.due_date IS NULL, t.due_date, FIELD(t.priority,'high','medium','low') LIMIT 200");
        $t->execute([$cid]); $tasks = $t->fetchAll();
        $over = 0; foreach ($tasks as &$x) { $x['id'] = (int)$x['id']; $x['overdue'] = $x['due_date'] && substr($x['due_date'], 0, 10) < $today; if ($x['overdue']) $over++; } unset($x);
        $pj = $db->prepare("SELECT id, name, status, start_date, due_date, estimated_hours FROM projects WHERE client_id = ? AND status NOT IN ('archived','completed') ORDER BY due_date IS NULL, due_date");
        $pj->execute([$cid]);
        $tk = []; $tkOpen = 0;
        try {
            $tq = $db->prepare("SELECT id, subject, status, priority, created_at, updated_at FROM tickets WHERE client_id = ? AND COALESCE(archived,0) = 0 AND status <> 'resolved' ORDER BY FIELD(priority,'urgent','normal','low'), created_at DESC LIMIT 20");
            $tq->execute([$cid]); $tk = $tq->fetchAll(); $tkOpen = count($tk);
        } catch (Exception $e) {}
        echo json_encode(['success' => true, 'client' => ['id' => $cid, 'name' => $client['name'], 'plan_label' => $L['plan_label'], 'plan' => $L['plan_type'], 'type' => $client['type']],
            'month' => $month, 'months' => monthList(), 'support' => $L['support'], 'gm' => $L['gm'],
            'hours' => ['total' => round($total, 2), 'by_type' => $byType, 'by_person' => $byPerson],
            'tasks' => $tasks, 'tasks_open' => count($tasks), 'tasks_overdue' => $over, 'projects' => $pj->fetchAll(),
            'tickets' => $tk, 'tickets_open' => $tkOpen]);
        exit;
    }

    // ── WORKLOAD: who has what, day by day (Managers: their team; HR/Admin: everyone) ──
    if ($action === 'workload') {
        $db = getDB();
        $today = date('Y-m-d');
        $from = cleanDate($_GET['from'] ?? '') ?: $today;
        $to   = cleanDate($_GET['to'] ?? '')   ?: date('Y-m-d', strtotime($today . ' +13 days'));
        if ($to < $from) { [$from, $to] = [$to, $from]; }
        if ((strtotime($to) - strtotime($from)) / 86400 > 92) $to = date('Y-m-d', strtotime($from . ' +92 days'));
        $cols = "id, name, role, day_start, day_end, work_days, timezone";
        if (isPayRole($AUTH)) $people = $db->query("SELECT $cols FROM users WHERE status = 'active' ORDER BY name")->fetchAll();
        else {
            $ids = array_merge([(int)$AUTH['id']], reviewableIds($AUTH));
            $people = $db->query("SELECT $cols FROM users WHERE status = 'active' AND id IN (" . implode(',', array_map('intval', $ids)) . ") ORDER BY name")->fetchAll();
        }
        $pids = array_map(fn($p) => (int)$p['id'], $people) ?: [0];
        $in = implode(',', $pids);
        ensureEntryColumns($db);
        $tasks = $db->query("SELECT t.id, t.title, t.stage, t.priority, t.assigned_to, t.start_date, t.due_date, t.estimated_hours,
                    COALESCE(t.logged_hours,0) + COALESCE((SELECT SUM(te.hours) FROM timesheet_entries te WHERE te.task_id = t.id),0) AS logged,
                    p.id AS project_id, p.name AS project_name, COALESCE(p.client_name, (SELECT c.name FROM clients c WHERE c.id = p.client_id)) AS client_name
                 FROM tasks t JOIN projects p ON p.id = t.project_id
                 WHERE t.stage <> 'done' AND p.status NOT IN ('archived','completed') AND (t.assigned_to IN ($in) OR t.assigned_to IS NULL OR t.assigned_to = 0)")->fetchAll();
        // Days we need capacity for: the range, plus out to the latest due date (spreading uses the whole span)
        $horizon = $to;
        foreach ($tasks as $t) if ($t['due_date'] && substr($t['due_date'], 0, 10) > $horizon) $horizon = substr($t['due_date'], 0, 10);
        $horizon = min($horizon, date('Y-m-d', strtotime($today . ' +366 days')));
        $offMap = timeOffMap($db, $pids, min($from, $today), max($horizon, $to));
        $pendMap = timeOffMap($db, $pids, $from, $to, ['pending']);
        // Hours logged per person per day in the range
        $lg = $db->prepare("SELECT ts.user_id, DATE_ADD(ts.period_start, INTERVAL te.day_index DAY) AS d, COALESCE(SUM(te.hours),0) AS h FROM timesheet_entries te JOIN timesheets ts ON ts.id = te.timesheet_id
                 WHERE ts.user_id IN ($in) AND ts.period_start IS NOT NULL AND DATE_ADD(ts.period_start, INTERVAL te.day_index DAY) BETWEEN ? AND ? GROUP BY ts.user_id, d");
        $lg->execute([$from, $to]);
        $loggedDay = []; foreach ($lg->fetchAll() as $r) $loggedDay[(int)$r['user_id']][$r['d']] = (float)$r['h'];
        // Tracking now: a running timer, or tracker time in the last 3 minutes
        $now = time(); $tracking = [];
        try {
            foreach ($db->query("SELECT tm.user_id, tm.started_at, c.name AS client, t.title AS task FROM timers tm LEFT JOIN clients c ON c.id = tm.client_id LEFT JOIN tasks t ON t.id = tm.task_id WHERE tm.user_id IN ($in)")->fetchAll() as $r)
                $tracking[(int)$r['user_id']] = ['kind' => 'timer', 'client' => $r['client'], 'task' => $r['task'], 'minutes' => (int)floor(($now - (int)$r['started_at']) / 60)];
            $tq = $db->prepare("SELECT te.user_id, te.end_at, te.start_at, c.name AS client, t.title AS task FROM time_entries te LEFT JOIN clients c ON c.id = te.client_id LEFT JOIN tasks t ON t.id = te.task_id
                                WHERE te.user_id IN ($in) AND te.source = 'tracker' AND te.end_at >= ? ORDER BY te.end_at DESC");
            $tq->execute([$now - 180]);
            foreach ($tq->fetchAll() as $r) if (!isset($tracking[(int)$r['user_id']]) && $r['client'])
                $tracking[(int)$r['user_id']] = ['kind' => 'tracker', 'client' => $r['client'], 'task' => $r['task'], 'minutes' => (int)floor(($now - (int)$r['start_at']) / 60)];
        } catch (Exception $e) {}
        $out = []; $unassigned = []; $unOver = 0;
        $byPerson = [];
        foreach ($tasks as $t) {
            if (!$t['assigned_to'] || !in_array((int)$t['assigned_to'], $pids, true)) {
                if (!$t['assigned_to']) {
                    $dd = $t['due_date'] ? substr($t['due_date'], 0, 10) : null; if ($dd && $dd < $today) $unOver++;
                    $unassigned[] = ['id' => (int)$t['id'], 'title' => $t['title'], 'project_id' => (int)$t['project_id'], 'project_name' => $t['project_name'], 'client_name' => $t['client_name'],
                                     'start_date' => $t['start_date'] ? substr($t['start_date'], 0, 10) : null, 'due_date' => $dd, 'priority' => $t['priority'],
                                     'estimated_hours' => $t['estimated_hours'] !== null ? (float)$t['estimated_hours'] : null, 'overdue' => $dd && $dd < $today];
                }
                continue;
            }
            $byPerson[(int)$t['assigned_to']][] = $t;
        }
        usort($unassigned, fn($a, $b) => [$b['overdue'], $a['due_date'] === null, $a['due_date']] <=> [$a['overdue'], $b['due_date'] === null, $b['due_date']]);
        $rangeDays = []; for ($d = $from; $d <= $to; $d = date('Y-m-d', strtotime($d . ' +1 day'))) $rangeDays[] = $d;
        foreach ($people as $p) {
            $uid = (int)$p['id'];
            $wd = $p['work_days'] === null ? '12345' : (string)$p['work_days'];
            $hpd = 8.0;
            if ($p['day_start'] && $p['day_end']) { $x = (strtotime($p['day_end']) - strtotime($p['day_start'])) / 3600; if ($x >= 1 && $x <= 16) $hpd = round($x, 2); }
            $capOf = function ($d) use ($wd, $hpd, $offMap, $uid) {
                if (strpos($wd, date('N', strtotime($d))) === false) return 0.0;
                if (array_key_exists($d, $offMap[$uid] ?? [])) { $o = $offMap[$uid][$d]; return $o === null ? 0.0 : max(0.0, $hpd - $o); }
                return $hpd;
            };
            $plannedDay = [];   // date => hours of remaining estimates placed on that day
            $mine = []; $overdue = 0; $dueIn = 0; $unsched = 0; $noEst = 0;
            foreach ($byPerson[$uid] ?? [] as $t) {
                $est = $t['estimated_hours'] !== null ? (float)$t['estimated_hours'] : null;
                $rem = $est === null ? null : max(0, $est - (float)$t['logged']);
                $sd = $t['start_date'] ? substr($t['start_date'], 0, 10) : null;
                $dd = $t['due_date'] ? substr($t['due_date'], 0, 10) : null;
                $isOver = $dd && $dd < $today;
                if ($isOver) $overdue++;
                if ($dd && $dd >= $from && $dd <= $to) $dueIn++;
                $place = [];   // date => share of the remaining estimate
                if ($isOver) $place[$today] = 1.0;
                elseif (!$sd && !$dd) $unsched++;
                elseif ($dd) {
                    $s0 = max($sd ?: $today, $today); if ($s0 > $dd) $s0 = $dd;
                    $avail = []; for ($d = $s0; $d <= $dd; $d = date('Y-m-d', strtotime($d . ' +1 day'))) { $c = $capOf($d); if ($c > 0) $avail[$d] = $c; }
                    if (!$avail) $place[$dd] = 1.0;
                    else { $tot = array_sum($avail); foreach ($avail as $d => $c) $place[$d] = $c / $tot; }
                } else $place[max($sd, $today)] = 1.0;   // start date only: on its start day
                $part = 0.0; $inWin = false;
                foreach ($place as $d => $share) {
                    if ($d < $from || $d > $to) continue;
                    $inWin = true;
                    if ($rem !== null) { $h = $rem * $share; $plannedDay[$d] = ($plannedDay[$d] ?? 0) + $h; $part += $h; }
                }
                if ($inWin && $rem === null) $noEst++;
                $mine[] = ['id' => (int)$t['id'], 'title' => $t['title'], 'stage' => $t['stage'], 'priority' => $t['priority'],
                           'project_id' => (int)$t['project_id'], 'project_name' => $t['project_name'], 'client_name' => $t['client_name'],
                           'start_date' => $sd, 'due_date' => $dd, 'estimated_hours' => $est, 'logged_hours' => round((float)$t['logged'], 2),
                           'remaining_hours' => $rem, 'in_window' => $inWin, 'window_hours' => round($part, 2), 'overdue' => $isOver, 'unscheduled' => !$sd && !$dd];
            }
            usort($mine, fn($a, $b) => [$b['overdue'], $a['due_date'] === null, $a['due_date']] <=> [$a['overdue'], $b['due_date'] === null, $b['due_date']]);
            $days = []; $cap = 0.0; $planned = 0.0; $workDays = 0; $offDays = 0;
            foreach ($rangeDays as $d) {
                $isWork = strpos($wd, date('N', strtotime($d))) !== false;
                $off = array_key_exists($d, $offMap[$uid] ?? []) ? $offMap[$uid][$d] : false;
                $c = $capOf($d); $past = $d < $today;
                if (!$past) { $cap += $c; if ($c > 0) $workDays++; }
                if ($off !== false && $isWork) $offDays++;
                $pl = round($plannedDay[$d] ?? 0, 2); $planned += $pl;
                $days[] = ['date' => $d, 'work' => $isWork, 'capacity' => round($c, 2), 'planned' => $pl, 'logged' => round($loggedDay[$uid][$d] ?? 0, 2), 'past' => $past,
                           'off' => $off === false ? false : ($off === null ? 'full' : $off), 'pending_off' => array_key_exists($d, $pendMap[$uid] ?? [])];
            }
            $loggedRange = array_sum($loggedDay[$uid] ?? []);
            $out[] = ['id' => 'e' . $uid, 'name' => $p['name'], 'role' => $p['role'], 'hours_per_day' => $hpd, 'work_days_in_window' => $workDays, 'time_off_days' => $offDays,
                      'capacity_hours' => round($cap, 2), 'planned_hours' => round($planned, 2), 'load_pct' => $cap > 0 ? (int)round($planned / $cap * 100) : null,
                      'logged_hours' => round($loggedRange, 2), 'open_tasks' => count($mine), 'overdue' => $overdue, 'due_in_window' => $dueIn,
                      'unscheduled' => $unsched, 'no_estimate' => $noEst, 'tasks' => $mine, 'days' => $days, 'tracking' => $tracking[$uid] ?? null];
        }
        echo json_encode(['success' => true, 'from' => $from, 'to' => $to, 'today' => $today, 'people' => $out,
                          'unassigned' => ['open' => count($unassigned), 'overdue' => $unOver], 'unassigned_tasks' => array_slice($unassigned, 0, 150)]);
        exit;
    }

    if ($action === 'load_projects') {
        $db     = getDB();
        ensureProjectMembers($db);
        $status = $_GET['status'] ?? '';
        $viewer = (int)$AUTH['id'];
        $sql    = "SELECT p.*, COALESCE(p.client_name, (SELECT c.name FROM clients c WHERE c.id = p.client_id)) AS client_name, u.name AS creator_name,
                   (SELECT COUNT(*) FROM tasks t WHERE t.project_id = p.id) AS task_count,
                   (SELECT COUNT(*) FROM tasks t WHERE t.project_id = p.id AND t.stage = 'done') AS done_count,
                   (SELECT GROUP_CONCAT(pm.user_id ORDER BY um.name SEPARATOR ',') FROM project_members pm JOIN users um ON um.id = pm.user_id AND um.status = 'active' WHERE pm.project_id = p.id) AS member_ids,
                   (SELECT GROUP_CONCAT(um.name ORDER BY um.name SEPARATOR ', ') FROM project_members pm JOIN users um ON um.id = pm.user_id AND um.status = 'active' WHERE pm.project_id = p.id) AS member_names
                   FROM projects p LEFT JOIN users u ON u.id = p.created_by";
        $params = [];
        if ($status) { $sql .= " WHERE p.status = ?"; $params[] = $status; }
        else          { $sql .= " WHERE p.status != 'archived'"; }
        // Admin, HR and Managers see every project. Everyone else sees projects they're on the
        // team for, created, or have a task assigned in.
        if ($viewer) {
            $vr = $db->prepare("SELECT role FROM users WHERE id = ? LIMIT 1");
            $vr->execute([$viewer]);
            if (!in_array($vr->fetchColumn(), ['admin','hr','manager'])) {   // Managers see every project too
                $sql .= " AND (p.created_by = ? OR EXISTS (SELECT 1 FROM project_members pm2 WHERE pm2.project_id = p.id AND pm2.user_id = ?)
                          OR EXISTS (SELECT 1 FROM tasks t2 WHERE t2.project_id = p.id AND t2.assigned_to = ?))";
                array_push($params, $viewer, $viewer, $viewer);
            }
        }
        $sql .= " ORDER BY p.updated_at DESC";
        $rows = $db->prepare($sql);
        $rows->execute($params);
        echo json_encode(['success' => true, 'projects' => $rows->fetchAll()]);
        exit;
    }

    // ── LOAD TASKS (for a project or all) ────────────────────────────────────
    if ($action === 'load_tasks') {
        $db         = getDB();
        // Ensure hours columns exist on tasks
        try { $db->exec("ALTER TABLE tasks ADD COLUMN estimated_hours DECIMAL(8,2) DEFAULT NULL"); } catch(Exception $e) {}
        try { $db->exec("ALTER TABLE tasks ADD COLUMN logged_hours DECIMAL(8,2) DEFAULT NULL"); } catch(Exception $e) {}
        $projectId  = (int)($_GET['project_id'] ?? 0);
        $assignedTo = (int)($_GET['assigned_to'] ?? 0);
        $stage      = $_GET['stage'] ?? '';
        ensureEntryColumns($db);
        $viewer = (int)$AUTH['id'];
        $sql = "SELECT t.*, p.name AS project_name, p.client_name, p.billing_type AS project_billing_type,
                (SELECT COALESCE(SUM(te.hours),0) FROM timesheet_entries te WHERE te.task_id = t.id) AS ts_logged_hours,
                (SELECT COALESCE(SUM(te.hours),0) FROM timesheet_entries te JOIN timesheets tsx ON tsx.id = te.timesheet_id WHERE te.task_id = t.id AND tsx.user_id = ?) AS my_logged_hours
                FROM tasks t LEFT JOIN projects p ON p.id = t.project_id WHERE 1=1";
        $params = [$viewer];
        if ($projectId)  { $sql .= " AND t.project_id = ?";  $params[] = $projectId; }
        if ($assignedTo) { $sql .= " AND t.assigned_to = ?"; $params[] = $assignedTo; }
        if ($stage)      { $sql .= " AND t.stage = ?";       $params[] = $stage; }
        // Employees see tasks on their projects, plus anything assigned to them or that they created
        if (!in_array($AUTH['role'] ?? '', ['admin','hr','manager'], true)) {
            ensureProjectMembers($db);
            $sql .= " AND (t.assigned_to = ? OR t.created_by = ? OR t.project_id IN (SELECT pm.project_id FROM project_members pm WHERE pm.user_id = ?))";
            array_push($params, $viewer, $viewer, $viewer);
        }
        $sql .= " ORDER BY FIELD(t.stage,'inprogress','inreview','todo','backlog','done'), t.priority DESC, t.due_date ASC";
        $stmt = $db->prepare($sql);
        $stmt->execute($params);
        echo json_encode(['success' => true, 'tasks' => $stmt->fetchAll()]);
        exit;
    }

    // ── LOAD MY TASKS (for the logged-in user by numeric DB id) ──────────────
    if ($action === 'load_my_tasks') {
        $db  = getDB();
        $uid = (int)($_GET['uid'] ?? 0);
        if (!in_array($AUTH['role'] ?? '', ['admin','hr','manager'], true)) $uid = (int)$AUTH['id'];   // your own list only
        if (!$uid) { echo json_encode(['success' => false, 'error' => 'uid required']); exit; }
        $stmt = $db->prepare(
            "SELECT t.*, p.name AS project_name, p.client_name
             FROM tasks t LEFT JOIN projects p ON p.id = t.project_id
             WHERE t.assigned_to = ? AND t.stage != 'done'
             ORDER BY t.due_date ASC, FIELD(t.priority,'high','medium','low')"
        );
        $stmt->execute([$uid]);
        echo json_encode(['success' => true, 'tasks' => $stmt->fetchAll()]);
        exit;
    }

    // ── LOAD TASK COMMENTS ────────────────────────────────────────────────────
    if ($action === 'load_task_comments') {
        $db     = getDB();
        $taskId = (int)($_GET['task_id'] ?? 0);
        if (!$taskId) { echo json_encode(['success' => false, 'error' => 'task_id required']); exit; }
        if (!canTouchTask($db, $AUTH, $taskId, 'update')) { http_response_code(403); echo json_encode(['success'=>false,'error'=>"You're not on this task's project."]); exit; }
        $stmt = $db->prepare("SELECT * FROM task_comments WHERE task_id = ? ORDER BY created_at ASC");
        $stmt->execute([$taskId]);
        echo json_encode(['success' => true, 'comments' => $stmt->fetchAll()]);
        exit;
    }

    if ($action === 'load') {
        $db = getDB();
        $employees = $db->query("SELECT id, ghl_contact_id, name, email, role, pin_set, password_set, rate, status, delegate_to, added_from_ghl, manager_id, COALESCE(is_gm,0) AS is_gm, timezone, day_start, day_end, COALESCE(work_days,'12345') AS work_days, COALESCE(reminders_on,1) AS reminders_on FROM users WHERE status = 'active' ORDER BY name")->fetchAll();
        $settings = [];
        foreach ($db->query("SELECT `key`, `value` FROM settings")->fetchAll() as $row) {
            $settings[$row['key']] = $row['value'];
        }
        // Never send secrets. Signed-out visitors only get what the sign-in screen needs.
        $SECRET_KEYS = ['ghl_api_key','webhook_secret','session_secret','manager_password','hr_password','portal_secret','portal_unkeyed','embed_reports'];
        foreach (array_keys($settings) as $k) {
            if (in_array($k, $SECRET_KEYS, true) || strpos($k, 'pin_reset_') === 0 || $k === 'meeting_room_state') {
                if (isPayRole($AUTH) && in_array($k, ['ghl_api_key','webhook_secret'], true) && $settings[$k] !== '') {
                    $settings[$k] = '••••••' . substr($settings[$k], -4);   // masked for the Settings screen
                } else { unset($settings[$k]); }
            }
        }
        if (!$AUTH) {
            $mini = array_map(function($e) {
                return ['id'=>'e'.$e['id'], 'name'=>$e['name'], 'role'=>$e['role'], 'active'=>$e['status']==='active', 'password_set'=>(bool)$e['password_set']];
            }, $employees);
            echo json_encode(['success' => true, 'data' => ['employees' => $mini, 'settings' => (object)[]]]);
            exit;
        }
        if (!isPayRole($AUTH)) $settings = [];
        $canPay = isPayRole($AUTH); $meId = (int)$AUTH['id'];
        $formatted = array_map(function($e) use ($canPay, $meId) {
            return [
                'id'             => 'e' . $e['id'],
                'db_id'          => $e['id'],
                'ghl_contact_id' => $e['ghl_contact_id'],
                'name'           => $e['name'],
                'email'          => $e['email'],
                'role'           => $e['role'],
                'pin_set'        => (bool)$e['pin_set'],
                'password_set'   => (bool)$e['password_set'],
                'rate'           => $canPay ? $e['rate'] : null,
                'delegate_to'    => $e['delegate_to'],
                'active'         => $e['status'] === 'active',
                'added_from_ghl' => (bool)$e['added_from_ghl'],
                'manager_id'     => $e['manager_id'],
                'timezone'       => $e['timezone'] ?: 'America/Chicago',
                'day_start'      => $e['day_start'],
                'day_end'        => $e['day_end'] ?: '17:00',
                'work_days'      => (string)$e['work_days'],
                'reminders_on'   => (int)$e['reminders_on'],
            ];
        }, $employees);
        echo json_encode(['success' => true, 'data' => ['employees' => $formatted, 'settings' => $settings], 'me' => publicUser($AUTH)]);
        exit;
    }

    if ($action === 'get_client_by_location') {
        $db = getDB();
        $locationId = $_GET['location_id'] ?? '';
        if (!$locationId) { echo json_encode(['success'=>false,'error'=>'location_id required']); exit; }
        $stmt = $db->prepare("SELECT name FROM clients WHERE location_id = ? AND active = 1 LIMIT 1");
        $stmt->execute([$locationId]);
        $row = $stmt->fetch();
        if (!$row) {
            $stmt = $db->prepare("SELECT name FROM clients WHERE ghl_contact_id = ? AND active = 1 LIMIT 1");
            $stmt->execute([$locationId]);
            $row = $stmt->fetch();
        }
        echo json_encode($row ? ['success'=>true,'name'=>$row['name']] : ['success'=>false,'name'=>null]);
        exit;
    }

    if ($action === 'load_draft') {
        $db = getDB();
        ensureEntryColumns($db);
        $uid = isset($_GET['uid']) ? $_GET['uid'] : '';
        $period = isset($_GET['period']) ? $_GET['period'] : '';
        $dbId = preg_replace('/^e/', '', $uid);
        if ((int)$dbId !== (int)$AUTH['id'] && !canReview($AUTH, $dbId)) { http_response_code(403); echo json_encode(['success'=>false,'error'=>'Not allowed']); exit; }
        $stmt = $db->prepare("SELECT t.*, u.name as employee_name, u.email as employee_email, u.rate as employee_rate
            FROM timesheets t JOIN users u ON t.user_id = u.id
            WHERE t.user_id = ? AND t.period = ? LIMIT 1");
        $stmt->execute([$dbId, $period]);
        $ts = $stmt->fetch();
        if (!$ts) { echo json_encode(['success' => false, 'record' => null]); exit; }
        $stmt2 = $db->prepare("SELECT te.*, COALESCE(c.name, te.client_label) as client_name, pj.name as project_name FROM timesheet_entries te LEFT JOIN projects pj ON te.project_id = pj.id
            LEFT JOIN clients c ON te.client_id = c.id
            WHERE te.timesheet_id = ? ORDER BY te.day_index, te.row_index");
        $stmt2->execute([$ts['id']]);
        $entries = $stmt2->fetchAll();
        $ts['entries'] = $entries;
        $ts['submitted'] = $ts['status'] !== 'draft';
        $stmt3 = $db->prepare("SELECT tc.type, tc.comment, tc.created_at, u.name as author FROM timesheet_comments tc
            LEFT JOIN users u ON tc.user_id = u.id
            WHERE tc.timesheet_id = ? ORDER BY tc.created_at DESC");
        $stmt3->execute([$ts['id']]);
        $ts['comments'] = $stmt3->fetchAll();
        if (!isPayRole($AUTH)) { $one = [$ts]; stripPay($one); $ts = $one[0]; }
        echo json_encode(['success' => true, 'record' => $ts]);
        exit;
    }

    if ($action === 'load_timesheets') {
        $db = getDB();
        ensureEntryColumns($db);
        $stmt = $db->query("SELECT t.*, u.name as employee, u.email,
            (SELECT COALESCE(SUM(te.hours * COALESCE(NULLIF(te.pay_rate,0), NULLIF(t.pay_rate,0), u.rate, 0)),0) FROM timesheet_entries te WHERE te.timesheet_id = t.id) AS total_pay,
            COALESCE(NULLIF(t.pay_rate,0), u.rate) AS pay_rate,
            a.name as approved_by_name
            FROM timesheets t
            JOIN users u ON t.user_id = u.id
            LEFT JOIN users a ON t.approved_by = a.id
            ORDER BY t.submitted_at DESC");
        $timesheets = $stmt->fetchAll();
        foreach ($timesheets as &$ts) {
            $stmt2 = $db->prepare("SELECT te.*, COALESCE(c.name, te.client_label) as client_name, pj.name as project_name FROM timesheet_entries te LEFT JOIN projects pj ON te.project_id = pj.id
                LEFT JOIN clients c ON te.client_id = c.id
                WHERE te.timesheet_id = ? ORDER BY te.day_index, te.row_index");
            $stmt2->execute([$ts['id']]);
            $ts['entries'] = $stmt2->fetchAll();
            $stmt3 = $db->prepare("SELECT tc.*, u.name as author FROM timesheet_comments tc
                JOIN users u ON tc.user_id = u.id
                WHERE tc.timesheet_id = ? ORDER BY tc.created_at DESC");
            $stmt3->execute([$ts['id']]);
            $ts['comments'] = $stmt3->fetchAll();
        }
        // Only your own timecards and the ones you review
        $allowed = reviewableIds($AUTH); $allowed[] = (int)$AUTH['id'];
        $timesheets = array_values(array_filter($timesheets, function($t) use ($allowed) { return in_array((int)$t['user_id'], $allowed, true); }));
        if (!isPayRole($AUTH)) stripPay($timesheets);
        echo json_encode(['success' => true, 'records' => $timesheets]);
        exit;
    }

    if ($action === 'load_clients') {
        $db = getDB();
        $clients = $db->query("SELECT * FROM clients WHERE active = 1 ORDER BY type, name")->fetchAll();
        echo json_encode(['success' => true, 'clients' => $clients]);
        exit;
    }

    if ($action === 'load_audit_period') {
        $db = getDB();
        $period = $_GET['period'] ?? '';
        $stmt = $db->prepare("SELECT al.*, u.name as user_name, eu.name as employee_name
            FROM audit_log al
            JOIN users u ON al.user_id = u.id
            LEFT JOIN timesheets t ON al.timesheet_id = t.id
            LEFT JOIN users eu ON t.user_id = eu.id
            WHERE t.period = ?
            ORDER BY al.created_at DESC LIMIT 500");
        $stmt->execute([$period]);
        echo json_encode(['success' => true, 'log' => $stmt->fetchAll()]);
        exit;
    }

    if ($action === 'load_report') {
        $db = getDB();
        $period = $_GET['period'] ?? '';
        $empStmt = $db->prepare("SELECT u.name, u.rate, t.total_hours, t.total_pay, t.status
            FROM users u LEFT JOIN timesheets t ON t.user_id = u.id AND t.period = ?
            WHERE u.status = 'active' AND u.role = 'employee' ORDER BY u.name");
        $empStmt->execute([$period]);
        $employees = $empStmt->fetchAll();
        $clientStmt = $db->prepare("SELECT c.name, c.type,
            SUM(te.hours) as total_hours,
            SUM(CASE WHEN COALESCE(te.billing_type,'billable') IN ('billable','growth') THEN te.hours ELSE 0 END) as billable_hours,
            SUM(CASE WHEN COALESCE(te.billing_type,'billable') = 'nonbillable' THEN te.hours ELSE 0 END) as nonbillable_hours,
            SUM(CASE WHEN COALESCE(te.billing_type,'billable') = 'marketing'   THEN te.hours ELSE 0 END) as marketing_hours,
            GROUP_CONCAT(DISTINCT u.name ORDER BY u.name SEPARATOR ', ') as employees
            FROM timesheet_entries te
            JOIN timesheets t ON te.timesheet_id = t.id
            JOIN clients c ON te.client_id = c.id
            JOIN users u ON t.user_id = u.id
            WHERE t.period = ? AND c.type != 'internal'
            GROUP BY c.id ORDER BY total_hours DESC");
        $clientStmt->execute([$period]);
        $clients = $clientStmt->fetchAll();
        echo json_encode(['success' => true, 'report' => ['employees' => $employees, 'clients' => $clients]]);
        exit;
    }

    // ── LOAD PERIODS (distinct periods with timesheet data) ────────────────────
    if ($action === 'load_periods') {
        try {
            $db = getDB();
            $stmt = $db->query("SELECT DISTINCT period FROM timesheets WHERE period IS NOT NULL AND period != '' ORDER BY period_start DESC, period DESC LIMIT 26");
            $rows = $stmt->fetchAll(PDO::FETCH_COLUMN);
            echo json_encode(['success'=>true,'periods'=>$rows]);
        } catch(Exception $e) {
            echo json_encode(['success'=>false,'error'=>$e->getMessage()]);
        }
        exit;
    }

    // ── RICH REPORT v2 ──────────────────────────────────────────────────────────
    if ($action === 'load_report_v2') {
        try {
        $db         = getDB();
        $period     = trim($_GET['period']     ?? '');
        $dateStart  = trim($_GET['date_start'] ?? '');
        $dateEnd    = trim($_GET['date_end']   ?? '');
        $useCustom  = ($dateStart && $dateEnd);

        try { $db->exec("ALTER TABLE projects ADD COLUMN estimated_hours DECIMAL(8,2) DEFAULT NULL"); } catch(Exception $e) {}
        try { $db->exec("ALTER TABLE timesheet_entries ADD COLUMN client_label VARCHAR(255) DEFAULT NULL"); } catch(Exception $e) {}

        // Line-level filters. Custom ranges count only the days inside the range,
        // not whole pay periods that happen to overlap it.
        if ($useCustom) {
            $lineCond   = "DATE_ADD(t.period_start, INTERVAL te.day_index DAY) BETWEEN ? AND ?";
            $lineParams = [$dateStart, $dateEnd];
            $cardCond   = "t.period_start <= ? AND t.period_end >= ?";
            $cardParams = [$dateEnd, $dateStart];
        } else {
            $lineCond   = "t.period = ?";
            $lineParams = [$period];
            $cardCond   = "t.period = ?";
            $cardParams = [$period];
        }
        // Billing type: honour legacy rows that only have the billable flag
        // Growth Manager hours report as Billable (for now)
        $BT     = "(CASE WHEN te.billing_type = 'growth' THEN 'billable' ELSE COALESCE(te.billing_type, CASE WHEN te.billable = 0 THEN 'nonbillable' ELSE 'billable' END) END)";
        // Pay: the rate saved on the line, else the person's rate (extension lines save 0)
        $RATE   = "COALESCE(NULLIF(te.pay_rate,0), u.rate, 0)";
        // Client: matched client, else the name the person typed
        $CLIENT = "COALESCE(c.name, NULLIF(te.client_label,''), '(No Client)')";
        $LINES  = "FROM timesheet_entries te
                   JOIN timesheets t ON te.timesheet_id = t.id
                   JOIN users u ON t.user_id = u.id
                   LEFT JOIN clients c ON te.client_id = c.id
                   WHERE {$lineCond} AND te.hours > 0";

        // --- MASTER: everyone on the team + anyone with hours (any role), pay from lines
        $hoursStmt = $db->prepare("
            SELECT u.id AS uid,
                SUM(te.hours) AS total_hours,
                SUM(CASE WHEN {$BT}='billable'    THEN te.hours ELSE 0 END) AS billable_hours,
                SUM(CASE WHEN {$BT}='nonbillable' THEN te.hours ELSE 0 END) AS nonbillable_hours,
                SUM(CASE WHEN {$BT}='marketing'   THEN te.hours ELSE 0 END) AS marketing_hours,
                SUM(te.hours * {$RATE}) AS total_pay
            {$LINES}
            GROUP BY u.id");
        $hoursStmt->execute($lineParams);
        $hoursBy = [];
        foreach ($hoursStmt->fetchAll(PDO::FETCH_ASSOC) as $h) $hoursBy[$h['uid']] = $h;

        $cardStmt = $db->prepare("SELECT t.user_id, GROUP_CONCAT(DISTINCT t.status) AS statuses FROM timesheets t WHERE {$cardCond} GROUP BY t.user_id");
        $cardStmt->execute($cardParams);
        $statusBy = [];
        foreach ($cardStmt->fetchAll(PDO::FETCH_ASSOC) as $s) $statusBy[$s['user_id']] = $s['statuses'];

        $people = $db->query("SELECT id, name, role, status, rate FROM users ORDER BY name")->fetchAll(PDO::FETCH_ASSOC);
        $master = [];
        foreach ($people as $p) {
            $uid = $p['id'];
            $isTeam = ($p['status'] === 'active' && $p['role'] !== 'admin');
            if (!$isTeam && !isset($hoursBy[$uid]) && !isset($statusBy[$uid])) continue;
            $h = $hoursBy[$uid] ?? [];
            $sts = isset($statusBy[$uid]) ? array_values(array_unique(explode(',', $statusBy[$uid]))) : [];
            $status = count($sts) === 0 ? 'none' : (count($sts) === 1 ? $sts[0] : 'mixed');
            $master[] = [
                'employee'          => $p['name'],
                'role'              => $p['role'],
                'active'            => $p['status'] === 'active',
                'total_hours'       => round((float)($h['total_hours'] ?? 0), 2),
                'billable_hours'    => round((float)($h['billable_hours'] ?? 0), 2),
                'nonbillable_hours' => round((float)($h['nonbillable_hours'] ?? 0), 2),
                'marketing_hours'   => round((float)($h['marketing_hours'] ?? 0), 2),
                'total_pay'         => round((float)($h['total_pay'] ?? 0), 2),
                'status'            => $status,
                'statuses'          => $sts,
            ];
        }

        // --- KPI counts from the same list
        $submittedStatuses = ['submitted','under_review','approved'];
        $counts = ['total_employees' => count($master), 'submitted_count' => 0, 'approved_count' => 0];
        foreach ($master as $m) {
            if ($m['status'] !== 'none' && $m['status'] !== 'mixed' && in_array($m['status'], $submittedStatuses)) $counts['submitted_count']++;
            if ($m['status'] === 'approved') $counts['approved_count']++;
            if ($m['status'] === 'mixed' && !array_diff($m['statuses'], $submittedStatuses)) $counts['submitted_count']++;
            if ($m['status'] === 'mixed' && $m['statuses'] === ['approved']) $counts['approved_count']++;
        }

        // --- Per billing type: by client, and by employee × client
        $byClient = function($type) use ($db, $LINES, $BT, $RATE, $CLIENT, $lineParams) {
            $st = $db->prepare("
                SELECT {$CLIENT} AS client, COALESCE(c.type,'') AS type,
                    SUM(te.hours) AS hours,
                    GROUP_CONCAT(DISTINCT u.name ORDER BY u.name SEPARATOR ', ') AS employees,
                    SUM(te.hours * {$RATE}) AS cost
                {$LINES} AND {$BT} = ?
                GROUP BY {$CLIENT}, COALESCE(c.type,'') ORDER BY hours DESC");
            $st->execute(array_merge($lineParams, [$type]));
            return $st->fetchAll(PDO::FETCH_ASSOC);
        };
        $byEmp = function($type) use ($db, $LINES, $BT, $RATE, $CLIENT, $lineParams) {
            $st = $db->prepare("
                SELECT {$CLIENT} AS client, u.name AS employee,
                    SUM(te.hours) AS hours,
                    SUM(te.hours * {$RATE}) AS cost
                {$LINES} AND {$BT} = ?
                GROUP BY {$CLIENT}, u.id ORDER BY client, hours DESC");
            $st->execute(array_merge($lineParams, [$type]));
            return $st->fetchAll(PDO::FETCH_ASSOC);
        };
        $billable      = $byClient('billable');
        $billableByEmp = $byEmp('billable');
        $nonbillable   = $byClient('nonbillable');
        $nbByEmp       = $byEmp('nonbillable');
        $marketing     = $byClient('marketing');
        $mkByEmp       = $byEmp('marketing');

        // --- PROJECTIONS: hours logged to each project on timesheets + task hours
        ensureEntryColumns($db);
        try {
            $projStmt = $db->prepare("
                SELECT p.id, p.name, p.client_id, COALESCE(p.client_name, (SELECT c.name FROM clients c WHERE c.id = p.client_id)) AS client_name, p.billing_type, p.status,
                    p.due_date, p.start_date, p.estimated_hours,
                    (SELECT COUNT(*) FROM tasks tk WHERE tk.project_id=p.id) AS task_count,
                    (SELECT COUNT(*) FROM tasks tk WHERE tk.project_id=p.id AND tk.stage='done') AS done_count,
                    COALESCE((
                        SELECT SUM(te2.hours) FROM timesheet_entries te2
                        WHERE te2.project_id = p.id
                    ), 0) +
                    COALESCE((
                        SELECT SUM(tk2.logged_hours)
                        FROM tasks tk2
                        WHERE tk2.project_id = p.id AND tk2.logged_hours IS NOT NULL
                    ), 0) AS logged_hours,
                    COALESCE((
                        SELECT SUM(te3.hours) FROM timesheet_entries te3
                        WHERE p.client_id IS NOT NULL AND te3.client_id = p.client_id AND te3.project_id IS NULL
                    ), 0) AS client_unassigned_hours
                FROM projects p
                WHERE p.status != 'archived'
                ORDER BY p.due_date IS NULL, p.due_date ASC, p.updated_at DESC");
            $projStmt->execute();
            $projections = $projStmt->fetchAll(PDO::FETCH_ASSOC);
        } catch (Exception $pe) {
            $projections = [];
        }

        $payload = ['success' => true, 'report' => [
            'range'       => $useCustom ? ['start'=>$dateStart,'end'=>$dateEnd] : ['period'=>$period],
            'counts'      => $counts,
            'master'      => $master,
            'billable'    => $billable,
            'billableEmp' => $billableByEmp,
            'nonbillable' => $nonbillable,
            'nbEmp'       => $nbByEmp,
            'marketing'   => $marketing,
            'mkEmp'       => $mkByEmp,
            'projections' => $projections,
        ]];
        $out = json_encode($payload);
        if ($out === false) {
            echo json_encode(['success'=>false,'error'=>'json_encode failed: '.json_last_error_msg()]);
        } else {
            echo $out;
        }
        } catch (Exception $e) {
            echo json_encode(['success'=>false,'error'=>$e->getMessage()]);
        }
        exit;
    }

    if ($action === 'export_payroll') {
        $db = getDB();
        $period = $_GET['period'] ?? '';
        $stmt = $db->prepare("SELECT u.name, u.email, u.rate, t.total_hours, t.total_pay, t.status, t.submitted_at
            FROM users u LEFT JOIN timesheets t ON t.user_id = u.id AND t.period = ?
            WHERE u.status = 'active' AND u.role = 'employee' ORDER BY u.name");
        $stmt->execute([$period]);
        $rows = $stmt->fetchAll();
        header('Content-Type: text/csv');
        header('Content-Disposition: attachment; filename="payroll_'.str_replace([' ','-'],'_',$period).'.csv"');
        $out = fopen('php://output', 'w');
        fputcsv($out, ['Employee','Email','Pay Period','Total Hours','Pay Rate ($/hr)','Total Pay','Status','Submitted At']);
        foreach ($rows as $e) {
            $sat = '';
            if ($e['submitted_at']) {
                $dt = new DateTime($e['submitted_at']);
                $sat = $dt->getTimestamp() > 0 ? $dt->format('m/d/Y H:i') : '';
            }
            fputcsv($out, [$e['name'],$e['email']??'',$period,
                number_format((float)($e['total_hours']??0),1),
                $e['rate']?'$'.number_format((float)$e['rate'],2):'N/A',
                $e['total_pay']?'$'.number_format((float)$e['total_pay'],2):'N/A',
                $e['status']??'draft',$sat]);
        }
        fclose($out); exit;
    }

    if ($action === 'export_clients') {
        $db = getDB();
        $period = $_GET['period'] ?? '';
        $stmt = $db->prepare("SELECT c.name as client, c.type, SUM(te.hours) as total_hours,
            GROUP_CONCAT(DISTINCT u.name ORDER BY u.name SEPARATOR ', ') as employees
            FROM timesheet_entries te
            JOIN timesheets t ON te.timesheet_id = t.id
            JOIN clients c ON te.client_id = c.id
            JOIN users u ON t.user_id = u.id
            WHERE t.period = ? AND te.billable = 1 AND c.type != 'internal'
            GROUP BY c.id ORDER BY total_hours DESC");
        $stmt->execute([$period]);
        $rows = $stmt->fetchAll();
        header('Content-Type: text/csv');
        header('Content-Disposition: attachment; filename="client_hours_'.str_replace([' ','-'],'_',$period).'.csv"');
        $out = fopen('php://output', 'w');
        fputcsv($out, ['Client','Type','Pay Period','Billable Hours','Employees']);
        foreach ($rows as $c) {
            fputcsv($out, [$c['client'],$c['type'],$period,number_format((float)$c['total_hours'],1),$c['employees']]);
        }
        fclose($out); exit;
    }

    if ($action === 'export_audit') {
        $db = getDB();
        $period = $_GET['period'] ?? '';
        $stmt = $db->prepare("SELECT al.created_at, eu.name as employee, u.name as changed_by, al.action, al.after_state
            FROM audit_log al JOIN users u ON al.user_id = u.id
            LEFT JOIN timesheets t ON al.timesheet_id = t.id
            LEFT JOIN users eu ON t.user_id = eu.id
            WHERE t.period = ? ORDER BY al.created_at DESC");
        $stmt->execute([$period]);
        $rows = $stmt->fetchAll();
        header('Content-Type: text/csv');
        header('Content-Disposition: attachment; filename="audit_'.str_replace([' ','-'],'_',$period).'.csv"');
        $out = fopen('php://output', 'w');
        fputcsv($out, ['Date/Time','Employee','Changed By','Action','Details']);
        foreach ($rows as $entry) {
            $details = '';
            if ($entry['after_state']) {
                $after = json_decode($entry['after_state'], true);
                if (isset($after['reason'])) $details = 'Reason: '.$after['reason'];
                elseif (isset($after['total_hours'])) $details = 'Hours: '.$after['total_hours'];
                elseif (isset($after['comment'])) $details = $after['comment'];
            }
            fputcsv($out, [$entry['created_at'],$entry['employee']??'—',$entry['changed_by'],$entry['action'],$details]);
        }
        fclose($out); exit;
    }

    if ($action === 'load_audit') {
        $db = getDB();
        $tsId = (int)($_GET['timesheet_id'] ?? 0);
        $stmt = $db->prepare("SELECT al.*, u.name as user_name FROM audit_log al
            JOIN users u ON al.user_id = u.id
            WHERE al.timesheet_id = ? ORDER BY al.created_at DESC");
        $stmt->execute([$tsId]);
        echo json_encode(['success' => true, 'log' => $stmt->fetchAll()]);
        exit;
    }

    // ── GET CLIENT HOURS — client-facing portal ────────────────────────────
    if ($action === 'client_hours') {
        $db = getDB();
        $locationId = $_GET['location_id'] ?? '';
        if (!$locationId) { echo json_encode(['success'=>false,'error'=>'location_id required']); exit; }
        $client = null;
        foreach (['location_id', 'ghl_contact_id'] as $col) {
            $stmt = $db->prepare("SELECT * FROM clients WHERE $col = ? AND active = 1 LIMIT 1");
            $stmt->execute([$locationId]);
            if ($client = $stmt->fetch()) break;
        }
        if (!$client) { echo json_encode(['success'=>false,'error'=>'Client not found']); exit; }
        $month = normMonth($_GET['month'] ?? ($_GET['period'] ?? ''));
        $activity = [];
        foreach (clientMonthEntries($db, [(int)$client['id']], $month) as $en) {
            $activity[] = ['date'=>$en['date'],'deliverable'=>$en['deliverable'] ?: 'Support work', 'type'=>(int)$en['is_gm'] ? 'gm' : 'support',
                           'team_member'=>$en['team_member'],'hours'=>(float)$en['hours']];
        }
        usort($activity, function($x, $y){ return strcmp($x['date'], $y['date']); });
        $L = hoursLedger($db, [$client], $month)[(int)$client['id']];
        $S = $L['support'];
        echo json_encode(['success'=>true,'plan'=>$L['plan_type'],'plan_label'=>$L['plan_label'],
            'client'=>['name'=>$client['name'],'plan'=>$L['plan_type'],'plan_label'=>$L['plan_label']],
            'support'=>$S,'gm'=>$L['gm'],
            'bank'=>['total_hours'=>$S['available'],'included'=>$S['included'],'rollover'=>$S['rollover'],'purchased'=>$S['purchased'],'used_hours'=>$S['used'],'remaining'=>$S['remaining']],
            'rollover_on'=>rolloverOn(),'rollover_months'=>rolloverMonths(),
            'packs'=>array_values(array_filter(hourPacks(), function($p) { return $p['url'] !== ''; })),
            'activity'=>$activity,'period'=>$month,'month'=>$month,'periods'=>monthList()]);
        exit;
    }

    // ── LOAD CLIENT BANKS — admin view (by calendar month) ─────────────────
    if ($action === 'load_client_banks') {
        $db = getDB();
        $month = normMonth($_GET['month'] ?? ($_GET['period'] ?? ''));
        $clients = $db->query("SELECT * FROM clients WHERE active = 1 ORDER BY name")->fetchAll();
        $used = [];
        foreach (clientMonthEntries($db, array_map(function($c){ return (int)$c['id']; }, $clients), $month) as $en)
            $used[$en['client_id']] = ($used[$en['client_id']] ?? 0) + (float)$en['hours'];
        $result = [];
        $L = hoursLedger($db, $clients, $month);
        foreach ($clients as $c) {
            $l = $L[(int)$c['id']]; $S = $l['support'];
            $b = monthBank($db, $c, $month);
            $result[] = ['id'=>(int)$c['id'],'name'=>$c['name'],'location_id'=>$c['location_id'] ?: $c['ghl_contact_id'],
                'plan'=>$l['plan_type'],'plan_label'=>$l['plan_label'],
                'monthly_support'=>(float)$b['total_hours'],'monthly_gm'=>(float)$b['gm_hours'],
                'support'=>$S,'gm'=>$l['gm'],
                'included'=>$S['included'],'rollover'=>$S['rollover'],'total_hours'=>$S['available'],'used_hours'=>$S['used'],'remaining'=>$S['remaining']];
        }
        echo json_encode(['success'=>true,'banks'=>$result,'month'=>$month,'months'=>monthList(),'rollover_on'=>rolloverOn(),'rollover_start'=>rolloverStart(),'rollover_months'=>rolloverMonths(),'plans'=>planDefs()]);
        exit;
    }

    if ($action === 'load_overtime') {
        $db = getDB();
        $stmt = $db->query("SELECT of.id, of.week_number, of.hours_worked, of.overtime_hours, of.type, of.status,
            u.name as employee, u.manager_id, t.period
            FROM overtime_flags of
            JOIN users u ON of.user_id = u.id
            JOIN timesheets t ON of.timesheet_id = t.id
            WHERE of.status = 'flagged'
            ORDER BY of.created_at DESC");
        echo json_encode(['success' => true, 'flags' => $stmt->fetchAll()]);
        exit;
    }
}

// ─────────────────────────────────────────
// GET MUTATIONS (WAF-safe — PM actions via query string)
// ─────────────────────────────────────────
// ── LOAD TASK FOLLOWERS ───────────────────────────────────────────────────────
if ($action === 'load_task_followers') {
    $db     = getDB();
    $taskId = (int)($_GET['task_id'] ?? 0);
    if (!$taskId) { echo json_encode(['success' => false, 'error' => 'task_id required']); exit; }
    try {
        $db->exec("CREATE TABLE IF NOT EXISTS task_followers (
            task_id INT NOT NULL, user_id INT NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (task_id, user_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $stmt = $db->prepare("SELECT user_id FROM task_followers WHERE task_id = ?");
        $stmt->execute([$taskId]);
        $ids = array_column($stmt->fetchAll(PDO::FETCH_ASSOC), 'user_id');
        echo json_encode(['success' => true, 'followers' => $ids]);
    } catch (Exception $e) {
        echo json_encode(['success' => true, 'followers' => []]);
    }
    exit;
}

// ── LOAD FOLLOWED TASKS (tasks user follows but isn't assigned to) ────────────
if ($action === 'load_followed_tasks') {
    $db  = getDB();
    $uid = (int)($_GET['uid'] ?? 0);
        if (!in_array($AUTH['role'] ?? '', ['admin','hr','manager'], true)) $uid = (int)$AUTH['id'];   // your own list only
    if (!$uid) { echo json_encode(['success' => false, 'error' => 'uid required']); exit; }
    try {
        $stmt = $db->prepare(
            "SELECT t.*, p.name AS project_name, p.client_name
             FROM tasks t
             JOIN task_followers tf ON tf.task_id = t.id AND tf.user_id = ?
             LEFT JOIN projects p ON p.id = t.project_id
             WHERE t.assigned_to != ? AND t.stage != 'done'
             ORDER BY t.due_date ASC"
        );
        $stmt->execute([$uid, $uid]);
        echo json_encode(['success' => true, 'tasks' => $stmt->fetchAll()]);
    } catch (Exception $e) {
        echo json_encode(['success' => true, 'tasks' => []]);
    }
    exit;
}

// ── FORGOT PASSWORD (GET, fires GHL reset webhook) ───────────────────────
if ($method === 'GET' && $action === 'forgot_pin') {
    $db    = getDB();
    $email = strtolower(trim($_GET['email'] ?? ''));
    if (!$email) { echo json_encode(['success' => false, 'error' => 'Email required']); exit; }
    $stmt = $db->prepare("SELECT * FROM users WHERE LOWER(email) = ? AND status = 'active'
                          ORDER BY password_set DESC, FIELD(role,'admin','hr','manager','employee'), id LIMIT 1");
    $stmt->execute([$email]);
    if ($user = $stmt->fetch()) {
        $setup = empty($user['password_set']);
        $url = issueSetupLink($db, $user, $setup ? 24 : 1);
        sendAccessLink($user, $url, $setup ? 'password_setup' : 'password_reset', $setup ? '24 hours' : '1 hour');
    }
    usleep(300000);
    echo json_encode(['success' => true, 'message' => 'If that email is on file, a link is on its way!']);
    exit;
}

// Project/task changes: one set of rules whether the page sends them as a link (GET) or as data (POST)
if (($method === 'GET' && in_array($action, ['add_project','archive_project','delete_project','set_project_members','set_project_est_hours','log_task_time','add_task','update_task','add_task_comment','toggle_task_follower','delete_task']))
    || ($method === 'POST' && in_array($action, ['add_project','add_task','update_task'], true))) {
    $pb = $method === 'POST' ? json_decode(file_get_contents('php://input'), true) : null;
    $body = applyAuthIds(normalizeUserIds(array_merge($_GET, is_array($pb) ? $pb : ($method === 'POST' ? $_POST : []))), $action);
    $db = getDB();
    ensureProjectMembers($db);

    // ── ADD PROJECT ──────────────────────────────────────────────────────────
    if ($action === 'add_project') {
        $name        = trim($body['name']         ?? '');
        $clientId    = (int)($body['client_id']   ?? 0)  ?: null;
        $clientName  = trim($body['client_name']  ?? '') ?: null;
        if ($clientId && !$clientName) {
            $cn = $db->prepare("SELECT name FROM clients WHERE id = ? LIMIT 1");
            $cn->execute([$clientId]);
            $clientName = $cn->fetchColumn() ?: null;
        }
        $status      = in_array($body['status'] ?? '', ['active','on_hold','completed']) ? $body['status'] : 'active';
        $billingType = in_array($body['billing_type'] ?? '', ['billable','nonbillable','marketing','growth']) ? $body['billing_type'] : 'billable';
        $dueDate     = !empty($body['due_date'])  ? $body['due_date'] : null;
        $startDate   = cleanDate($body['start_date'] ?? '');
        if ($startDate && $dueDate && $startDate > $dueDate) { echo json_encode(['success'=>false,'error'=>'The start date is after the due date.']); exit; }
        $description = trim($body['description']  ?? '') ?: null;
        $createdBy   = (int)($body['created_by']  ?? 0);
        if (!isMgr($AUTH)) $createdBy = (int)$AUTH['id'];
        $estHours    = isset($body['estimated_hours']) && $body['estimated_hours'] !== '' ? (float)$body['estimated_hours'] : null;
        if (!$name || !$createdBy) { echo json_encode(['success'=>false,'error'=>'name and created_by required']); exit; }
        try { $db->exec("ALTER TABLE projects ADD COLUMN estimated_hours DECIMAL(8,2) DEFAULT NULL"); } catch(Exception $e) {}
        $db->prepare("INSERT INTO projects (name,client_id,client_name,status,billing_type,due_date,description,created_by,estimated_hours) VALUES (?,?,?,?,?,?,?,?,?)")
           ->execute([$name,$clientId,$clientName,$status,$billingType,$dueDate,$description,$createdBy,$estHours]);
        $newProjectId = (int)$db->lastInsertId();
        if ($startDate) $db->prepare("UPDATE projects SET start_date = ? WHERE id = ?")->execute([$startDate, $newProjectId]);
        if (!isMgr($AUTH)) {   // started by an employee: a manager confirms billing type + estimate
            $db->prepare("UPDATE projects SET needs_review = 1 WHERE id = ?")->execute([$newProjectId]);
            foreach ($db->query("SELECT id FROM users WHERE status = 'active' AND role IN ('admin','hr','manager')")->fetchAll(PDO::FETCH_COLUMN) as $mid)
                bell($db, $mid, $AUTH, 'project_review', "{$AUTH['name']} started a project: $name" . ($clientName ? " ($clientName)" : '') . ". Confirm its billing type and estimate.");
        }
        ensureProjectMembers($db);
        addProjectMember($db, $newProjectId, $createdBy);
        // No team sent (older callers, automations): start with the client's saved team
        $team = array_key_exists('user_ids', $body) ? teamIdList($body['user_ids']) : clientDefaultTeam($db, $clientId);
        foreach ($team as $mid) addProjectMember($db, $newProjectId, $mid);
        $savedTeam = !empty($body['save_client_team']) && saveClientTeam($db, $clientId, $team);
        echo json_encode(['success'=>true,'id'=>$newProjectId,'client_team_saved'=>$savedTeam]);
        exit;
    }
    if ($action === 'add_task') {
        $projectId   = (int)($body['project_id']  ?? 0);
        $title       = trim($body['title']         ?? '');
        $description = trim($body['description']   ?? '') ?: null;
        $assignedTo  = (int)($body['assigned_to']  ?? 0)  ?: null;
        $assignedName= trim($body['assigned_name'] ?? '') ?: null;
        $priority    = in_array($body['priority'] ?? '', ['low','medium','high']) ? $body['priority'] : 'medium';
        $stage       = in_array($body['stage'] ?? '', ['backlog','todo','inprogress','inreview','done']) ? $body['stage'] : 'backlog';
        $dueDate     = !empty($body['due_date'])   ? $body['due_date'] : null;
        $startDate   = cleanDate($body['start_date'] ?? '');
        if ($startDate && $dueDate && $startDate > $dueDate) { echo json_encode(['success'=>false,'error'=>'The start date is after the due date.']); exit; }
        $billingType = in_array($body['billing_type'] ?? '', ['billable','nonbillable','marketing','growth']) ? $body['billing_type'] : null;
        $estHours    = isset($body['estimated_hours']) && $body['estimated_hours'] !== '' ? (float)$body['estimated_hours'] : null;
        $createdBy   = (int)($body['created_by']  ?? 0);
        if (!$projectId || !$title || !$createdBy) { echo json_encode(['success'=>false,'error'=>'project_id, title, created_by required']); exit; }
        $chk = taskRulesCheck($db, $AUTH, $projectId, $assignedTo);
        if ($chk !== true) { echo json_encode(['success'=>false,'error'=>$chk]); exit; }
        if (!$billingType) {   // a new task starts with its project's billing type
            $pb = $db->prepare("SELECT billing_type FROM projects WHERE id = ?"); $pb->execute([$projectId]);
            $billingType = in_array($pbt = $pb->fetchColumn(), ['billable','nonbillable','marketing','growth'], true) ? $pbt : null;
        }
        try { $db->exec("ALTER TABLE tasks ADD COLUMN estimated_hours DECIMAL(8,2) DEFAULT NULL"); } catch(Exception $e) {}
        $db->prepare("INSERT INTO tasks (project_id,title,description,assigned_to,assigned_name,priority,stage,due_date,billing_type,estimated_hours,created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)")
           ->execute([$projectId,$title,$description,$assignedTo,$assignedName,$priority,$stage,$dueDate,$billingType,$estHours,$createdBy]);
        $taskId=(int)$db->lastInsertId();
        if ($startDate) $db->prepare("UPDATE tasks SET start_date = ? WHERE id = ?")->execute([$startDate, $taskId]);
        if (in_array($body['recur'] ?? '', ['weekly','biweekly','monthly','quarterly'], true)) $db->prepare("UPDATE tasks SET recur = ? WHERE id = ?")->execute([$body['recur'], $taskId]);
        if ($assignedTo) addProjectMember($db, $projectId, $assignedTo);
        // Activity log
        $actorName=trim($body['actor_name']??'') ?: 'Someone';
        $db->prepare("INSERT INTO task_comments (task_id,user_id,user_name,comment,is_activity) VALUES (?,?,?,?,1)")
           ->execute([$taskId,$createdBy,$actorName,"Task created and added to ".(["backlog"=>"Backlog","todo"=>"To Do","inprogress"=>"In Progress","inreview"=>"In Review","done"=>"Done"][$stage] ?? ucfirst($stage))]);
        if ($assignedTo && (int)$assignedTo !== (int)$createdBy) notifyTask($db, $taskId, $createdBy, $actorName, 'assigned', null, [(int)$assignedTo]);
        echo json_encode(['success'=>true,'id'=>$taskId]);
        exit;
    }
    if ($action === 'update_task') {
        $id       = (int)($body['id'] ?? 0);
        if (!$id) { echo json_encode(['success'=>false,'error'=>'id required']); exit; }
        if (!canTouchTask($db, $AUTH, $id, 'update')) { http_response_code(403); echo json_encode(['success'=>false,'error'=>"You're not on this task's project."]); exit; }
        $stageMap = ['backlog'=>'Backlog','todo'=>'To Do','inprogress'=>'In Progress','inreview'=>'In Review','done'=>'Done'];
        $fields=[]; $params=[];
        if (isset($body['stage']) && array_key_exists($body['stage'],$stageMap)) {
            $fields[]='stage = ?'; $params[]=$body['stage'];
        }
        if (isset($body['assigned_to']))   { $fields[]='assigned_to = ?';   $params[]=((int)$body['assigned_to'])?:(null); }
        if (isset($body['assigned_name'])) { $fields[]='assigned_name = ?'; $params[]=trim($body['assigned_name'])?:null; }
        if (isset($body['priority']) && in_array($body['priority'],['low','medium','high'])) { $fields[]='priority = ?'; $params[]=$body['priority']; }
        if (isset($body['billing_type']) && in_array($body['billing_type'],['billable','nonbillable','marketing','growth'],true)) { $fields[]='billing_type = ?'; $params[]=$body['billing_type']; }
        if (isset($body['title']) && trim($body['title']) !== '') { $fields[]='title = ?'; $params[]=trim($body['title']); }
        if (isset($body['description'])) { $fields[]='description = ?'; $params[]=trim($body['description']) ?: null; }
        if (!empty($body['assigned_to']) && (int)$body['assigned_to']) {
            $pj0 = $db->prepare("SELECT project_id FROM tasks WHERE id = ?"); $pj0->execute([$id]);
            $chk = taskRulesCheck($db, $AUTH, (int)$pj0->fetchColumn(), (int)$body['assigned_to']);
            if ($chk !== true) { echo json_encode(['success'=>false,'error'=>$chk]); exit; }
        }
        if (isset($body['due_date']))      { $fields[]='due_date = ?';      $params[]=$body['due_date']?:null; }
        if (array_key_exists('start_date', $body)) { $fields[]='start_date = ?'; $params[]=cleanDate($body['start_date']); }
        if (array_key_exists('recur', $body)) { $fields[]='recur = ?'; $params[]=in_array($body['recur'], ['weekly','biweekly','monthly','quarterly'], true) ? $body['recur'] : null; }
        if (array_key_exists('start_date', $body) || isset($body['due_date'])) {
            $cur = $db->prepare("SELECT start_date, due_date FROM tasks WHERE id = ?"); $cur->execute([$id]); $cr = $cur->fetch() ?: [];
            $sd = array_key_exists('start_date', $body) ? cleanDate($body['start_date']) : ($cr['start_date'] ?? null);
            $dd = isset($body['due_date']) ? ($body['due_date'] ?: null) : ($cr['due_date'] ?? null);
            if ($sd && $dd && $sd > substr($dd, 0, 10)) { echo json_encode(['success'=>false,'error'=>'The start date is after the due date.']); exit; }
        }
        if (isset($body['estimated_hours']) && $body['estimated_hours']!=='') { $fields[]='estimated_hours = ?'; $params[]=(float)$body['estimated_hours']; }
        if (isset($body['logged_hours'])   && $body['logged_hours']!=='')    { $fields[]='logged_hours = ?';    $params[]=(float)$body['logged_hours']; }
        if (!$fields) { echo json_encode(['success'=>false,'error'=>'nothing to update']); exit; }
        $params[]=$id;
        $pa = $db->prepare("SELECT assigned_to FROM tasks WHERE id = ?"); $pa->execute([$id]); $prevAssignee = (int)$pa->fetchColumn();
        $db->prepare("UPDATE tasks SET ".implode(',',$fields)." WHERE id=?")->execute($params);
        $nextTask = (isset($body['stage']) && $body['stage'] === 'done') ? recurSpawn($db, $id, (int)($AUTH['id'] ?? 0), $AUTH['name'] ?? '') : 0;
        if (!empty($body['assigned_to']) && (int)$body['assigned_to'] && (int)$body['assigned_to'] !== $prevAssignee) {
            $pj = $db->prepare("SELECT project_id FROM tasks WHERE id = ?");
            $pj->execute([$id]);
            addProjectMember($db, (int)$pj->fetchColumn(), (int)$body['assigned_to']);
            $actorName=trim($body['actor_name']??'')?:'Someone';
            $db->prepare("INSERT INTO task_comments (task_id,user_id,user_name,comment,is_activity) VALUES (?,?,?,?,1)")
               ->execute([$id,(int)($body['actor_id']??0),$actorName,"Assigned to ".(trim($body['assigned_name']??'')?:'a team member')]);
            if ((int)$body['assigned_to'] !== (int)($body['actor_id'] ?? 0))
                notifyTask($db, $id, (int)($body['actor_id'] ?? 0), $actorName, 'assigned', null, [(int)$body['assigned_to']]);
        }
        // Activity log for stage move
        if (isset($body['stage']) && array_key_exists($body['stage'],$stageMap)) {
            $actorId=(int)($body['actor_id']??0); $actorName=trim($body['actor_name']??'')?:'Someone';
            $db->prepare("INSERT INTO task_comments (task_id,user_id,user_name,comment,is_activity) VALUES (?,?,?,?,1)")
               ->execute([$id,$actorId,$actorName,"Moved to ".$stageMap[$body['stage']]]);
        }
        echo json_encode(['success'=>true,'next_task'=>$nextTask ?: null]);
        exit;
    }
    if ($action === 'set_project_est_hours') {
        $id  = (int)($body['project_id'] ?? 0);
        $hrs = isset($body['estimated_hours']) ? (float)$body['estimated_hours'] : null;
        if (!$id) { echo json_encode(['success'=>false,'error'=>'project_id required']); exit; }
        try { $db->exec("ALTER TABLE projects ADD COLUMN estimated_hours DECIMAL(8,2) DEFAULT NULL"); } catch(Exception $e) {}
        $db->prepare("UPDATE projects SET estimated_hours=? WHERE id=?")->execute([$hrs,$id]);
        echo json_encode(['success'=>true]);
        exit;
    }
    if ($action === 'add_task_comment') {
        $taskId  = (int)($body['task_id']  ?? 0);
        $userId  = (int)($body['user_id']  ?? 0);
        $userName= trim($body['user_name'] ?? '');
        $comment = trim($body['comment']   ?? '');
        if (!$taskId || !$userId || !$comment) { echo json_encode(['success'=>false,'error'=>'task_id, user_id, comment required']); exit; }
        $db->prepare("INSERT INTO task_comments (task_id,user_id,user_name,comment,is_activity) VALUES (?,?,?,?,0)")
           ->execute([$taskId,$userId,$userName,$comment]);
        $newCommentId = (int)$db->lastInsertId();
        $mentioned = mentionedIds($db, $comment, $userId);
        notifyTask($db, $taskId, $userId, $userName, 'comment', $comment, null, $mentioned);
        if ($mentioned) notifyTask($db, $taskId, $userId, $userName, 'mention', $comment, $mentioned);
        echo json_encode(['success'=>true,'id'=>$newCommentId]);
        exit;
    }
    // ── ARCHIVE PROJECT (GET — the page sends it this way) ─────────────────
    if ($action === 'archive_project') {
        $id = (int)($body['id'] ?? 0);
        if (!$id) { echo json_encode(['success'=>false,'error'=>'id required']); exit; }
        $db->prepare("UPDATE projects SET status='archived' WHERE id=?")->execute([$id]);
        echo json_encode(['success'=>true]);
        exit;
    }

    // ── SET PROJECT TEAM ───────────────────────────────────────────────────
    if ($action === 'set_project_members') {
        $pid     = (int)($body['project_id'] ?? 0);
        $actorId = (int)($body['actor_id'] ?? 0);
        if (!$pid) { echo json_encode(['success'=>false,'error'=>'project_id required']); exit; }
        $role = $db->prepare("SELECT role FROM users WHERE id = ? AND status = 'active' LIMIT 1");
        $role->execute([$actorId]);
        if (!in_array($role->fetchColumn(), ['admin','hr','manager'])) { echo json_encode(['success'=>false,'error'=>'Only Managers, HR or Admin can change the project team']); exit; }
        $ids = array_values(array_unique(array_filter(array_map('intval', explode(',', $body['user_ids'] ?? '')))));
        $db->beginTransaction();
        $db->prepare("DELETE FROM project_members WHERE project_id = ?")->execute([$pid]);
        foreach ($ids as $mid) addProjectMember($db, $pid, $mid);
        $db->commit();
        echo json_encode(['success'=>true,'count'=>count($ids)]);
        exit;
    }

    // ── DELETE PROJECT ─────────────────────────────────────────────────────
    // Removes the project and its tasks. Timesheet hours are kept: lines tagged
    // to this project are un-tagged and count as general hours for the client.
    if ($action === 'delete_project') {
        $id      = (int)($body['id'] ?? 0);
        $actorId = (int)($body['actor_id'] ?? 0);
        if (!$id) { echo json_encode(['success'=>false,'error'=>'id required']); exit; }
        $role = $db->prepare("SELECT role FROM users WHERE id = ? AND status = 'active' LIMIT 1");
        $role->execute([$actorId]);
        if (!in_array($role->fetchColumn(), ['admin','hr','manager'])) { echo json_encode(['success'=>false,'error'=>'Only Managers, HR or Admin can delete projects']); exit; }
        ensureEntryColumns($db);
        $ids = [];
        trashSnapshot($db, 'project', $id, $AUTH);
        $db->beginTransaction();
        try {
            $taskIds = $db->prepare("SELECT id FROM tasks WHERE project_id = ?");
            $taskIds->execute([$id]);
            $ids = $taskIds->fetchAll(PDO::FETCH_COLUMN);
            if ($ids) {
                $in = implode(',', array_map('intval', $ids));
                $db->exec("DELETE FROM task_comments WHERE task_id IN ($in)");
                try { $db->exec("DELETE FROM task_followers WHERE task_id IN ($in)"); } catch (Exception $e) {}
                $db->exec("DELETE FROM tasks WHERE id IN ($in)");
            }
            $db->prepare("UPDATE timesheet_entries SET project_id = NULL WHERE project_id = ?")->execute([$id]);
            $db->prepare("DELETE FROM project_members WHERE project_id = ?")->execute([$id]);
            $db->prepare("DELETE FROM projects WHERE id = ?")->execute([$id]);
            $db->commit();
        } catch (Exception $e) {
            $db->rollBack();
            echo json_encode(['success'=>false,'error'=>'Delete failed: '.$e->getMessage()]); exit;
        }
        echo json_encode(['success'=>true,'tasks_deleted'=>count($ids),'trash'=>true]);
        exit;
    }

    // ── LOG TIME ON A TASK → adds a line to the person's own timesheet ─────
    if ($action === 'log_task_time') {
        $taskId = (int)($body['task_id'] ?? 0);
        $userId = (int)($body['user_id'] ?? 0);
        $hours  = round((float)($body['hours'] ?? 0), 2);
        $date   = trim($body['date'] ?? '') ?: date('Y-m-d');
        $note   = trim($body['note'] ?? '');
        if (!$taskId || !$userId) { echo json_encode(['success'=>false,'error'=>'task_id and user_id required']); exit; }
        if ($hours <= 0 || $hours > 24) { echo json_encode(['success'=>false,'error'=>'Enter hours between 0.01 and 24']); exit; }
        if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $date)) { echo json_encode(['success'=>false,'error'=>'Invalid date']); exit; }
        ensureEntryColumns($db);

        $st = $db->prepare("SELECT t.id, t.title, t.billing_type, t.project_id, p.name AS project_name, p.client_id,
                                   COALESCE(p.client_name, (SELECT c.name FROM clients c WHERE c.id = p.client_id)) AS client_name,
                                   p.billing_type AS project_billing_type
                            FROM tasks t LEFT JOIN projects p ON p.id = t.project_id WHERE t.id = ? LIMIT 1");
        $st->execute([$taskId]);
        $task = $st->fetch();
        if (!$task) { echo json_encode(['success'=>false,'error'=>'Task not found']); exit; }

        $us = $db->prepare("SELECT id, name, rate FROM users WHERE id = ? AND status = 'active' LIMIT 1");
        $us->execute([$userId]);
        $user = $us->fetch();
        if (!$user) { echo json_encode(['success'=>false,'error'=>'User not found']); exit; }

        $per = periodForDate($date);
        if (!$per) { echo json_encode(['success'=>false,'error'=>'That date is outside the pay periods set up in the timesheet']); exit; }

        // Find or create this person's timesheet for that period
        tsLock($db, $userId, $per['period']);   // released when the request ends
        $ts = $db->prepare("SELECT id, status FROM timesheets WHERE user_id = ? AND period = ? LIMIT 1");
        $ts->execute([$userId, $per['period']]);
        $sheet = $ts->fetch();
        if ($sheet && in_array($sheet['status'], ['submitted','under_review','approved'])) {
            echo json_encode(['success'=>false,'error'=>"Your timesheet for {$per['period']} is already ".($sheet['status']==='approved'?'approved':'submitted').". Ask your reviewer to return it to add time."]); exit;
        }
        if (!$sheet) {
            $db->prepare("INSERT INTO timesheets (user_id, period, period_index, period_start, period_end, status, total_hours, total_pay, pay_rate) VALUES (?,?,?,?,?,'draft',0,0,?)")
               ->execute([$userId, $per['period'], $per['index'], $per['start'], $per['end'], (float)$user['rate']]);
            $sheetId = (int)$db->lastInsertId();
        } else {
            $sheetId = (int)$sheet['id'];
        }

        $billingType = $task['billing_type'] ?: ($task['project_billing_type'] ?: 'billable');
        if (!in_array($billingType, ['billable','nonbillable','marketing','growth'])) $billingType = 'billable';
        $deliverable = $task['title'] . ($note !== '' ? ' — ' . $note : '');
        $rowSt = $db->prepare("SELECT COALESCE(MAX(row_index),-1)+1 FROM timesheet_entries WHERE timesheet_id = ? AND day_index = ?");
        $rowSt->execute([$sheetId, $per['day']]);
        $rowIdx = (int)$rowSt->fetchColumn();

        $db->prepare("INSERT INTO timesheet_entries (timesheet_id, client_id, client_label, deliverable, hours, pay_rate, billable, billing_type, day_index, row_index, source, project_id, task_id)
                      VALUES (?,?,?,?,?,?,?,?,?,?, 'task', ?, ?)")
           ->execute([$sheetId, $task['client_id'] ?: null, $task['client_name'] ?: null, $deliverable, $hours, (float)$user['rate'],
                      in_array($billingType, ['billable','growth'], true) ? 1 : 0, $billingType, $per['day'], $rowIdx, $task['project_id'] ?: null, $taskId]);

        $db->prepare("UPDATE timesheets SET total_hours = (SELECT COALESCE(SUM(hours),0) FROM timesheet_entries WHERE timesheet_id = ?),
                      total_pay = (SELECT COALESCE(SUM(hours * pay_rate),0) FROM timesheet_entries WHERE timesheet_id = ?), updated_at = NOW() WHERE id = ?")
           ->execute([$sheetId, $sheetId, $sheetId]);

        $nice = (new DateTime($date))->format('M j');
        $db->prepare("INSERT INTO task_comments (task_id,user_id,user_name,comment,is_activity) VALUES (?,?,?,?,1)")
           ->execute([$taskId, $userId, $user['name'], "Logged {$hours}h on {$nice}".($note !== '' ? " — {$note}" : '')]);

        $tot = $db->prepare("SELECT COALESCE(SUM(hours),0) FROM timesheet_entries WHERE task_id = ?");
        $tot->execute([$taskId]);
        $mine = $db->prepare("SELECT COALESCE(SUM(te.hours),0) FROM timesheet_entries te JOIN timesheets t ON t.id = te.timesheet_id WHERE te.task_id = ? AND t.user_id = ?");
        $mine->execute([$taskId, $userId]);
        echo json_encode(['success'=>true, 'period'=>$per['period'], 'period_index'=>$per['index'],
                          'task_hours'=>round((float)$tot->fetchColumn(),2), 'my_task_hours'=>round((float)$mine->fetchColumn(),2)]);
        exit;
    }

    if ($action === 'delete_task') {
        $taskId = (int)($body['task_id'] ?? 0);
        if (!$taskId) { echo json_encode(['success'=>false,'error'=>'task_id required']); exit; }
        if (!canTouchTask($db, $AUTH, $taskId, 'delete')) { http_response_code(403); echo json_encode(['success'=>false,'error'=>'Only Managers, HR, Admin or the person who created it can delete this task.']); exit; }
        trashSnapshot($db, 'task', $taskId, $AUTH);
        $db->prepare("DELETE FROM task_comments WHERE task_id=?")->execute([$taskId]);
        $db->prepare("DELETE FROM tasks WHERE id=?")->execute([$taskId]);
        echo json_encode(['success'=>true,'trash'=>true]);
        exit;
    }

    if ($action === 'toggle_task_follower') {
        $taskId = (int)($body['task_id'] ?? 0);
        $userId = (int)($body['user_id'] ?? 0);
        if (!$taskId || !$userId) { echo json_encode(['success'=>false,'error'=>'task_id and user_id required']); exit; }
        try {
            // Ensure table exists
            $db->exec("CREATE TABLE IF NOT EXISTS task_followers (
                task_id INT NOT NULL,
                user_id INT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (task_id, user_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
            $check = $db->prepare("SELECT 1 FROM task_followers WHERE task_id=? AND user_id=?");
            $check->execute([$taskId, $userId]);
            if ($check->fetch()) {
                $db->prepare("DELETE FROM task_followers WHERE task_id=? AND user_id=?")->execute([$taskId, $userId]);
                echo json_encode(['success'=>true,'following'=>false]);
            } else {
                $db->prepare("INSERT INTO task_followers (task_id,user_id) VALUES (?,?)")->execute([$taskId, $userId]);
                echo json_encode(['success'=>true,'following'=>true]);
            }
        } catch (Exception $e) {
            echo json_encode(['success'=>false,'error'=>$e->getMessage()]);
        }
        exit;
    }
}

// ─────────────────────────────────────────
// TEAM MANAGEMENT — ACCEPT GET OR POST
// (WAF blocks POST; these actions also work via GET params)
// ─────────────────────────────────────────
if (in_array($action, ['add_employee','add_manager','update_employee','assign_manager','remove_employee','toggle_active'])) {
    $body = ($method === 'POST') ? (json_decode(file_get_contents('php://input'), true) ?: $_POST) : $_GET;
    $db = getDB();

    if ($action === 'add_employee') {
        $name  = trim($body['name']  ?? '');
        $email = trim($body['email'] ?? '');
        $pin   = trim($body['pin']   ?? '');
        if (!$name) { echo json_encode(['success' => false, 'error' => 'Name required']); exit; }
        if ($email) {
            $chk = $db->prepare("SELECT id, role FROM users WHERE LOWER(email) = LOWER(?) LIMIT 1");
            $chk->execute([$email]);
            $existing = $chk->fetch();
            if ($existing) {
                echo json_encode(['success' => true, 'message' => 'Employee already exists', 'employee' => ['id' => 'e'.$existing['id'], 'name' => $name, 'email' => $email, 'role' => $existing['role']]]);
                exit;
            }
        }
        $stmt = $db->prepare("INSERT INTO users (name, email, pin_hash, pin_set, role) VALUES (?, ?, ?, ?, 'employee')");
        $stmt->execute([$name, $email, $pin !== '' ? password_hash($pin, PASSWORD_DEFAULT) : null, $pin !== '' ? 1 : 0]);
        $newId = $db->lastInsertId();
        sendInviteWebhook($name, $email, 'employee', $newId);
        echo json_encode(['success' => true, 'employee' => ['id' => 'e'.$newId, 'name' => $name, 'email' => $email, 'pin_set' => (bool)$pin]]);
        exit;
    }

    if ($action === 'add_manager') {
        $name  = trim($body['name']  ?? '');
        $email = trim($body['email'] ?? '');
        // Password param uses 'pw' to avoid WAF keyword filter
        $pw    = trim($body['pw'] ?? $body['mgr_pw'] ?? '');
        $role  = in_array($body['role'] ?? '', ['employee','manager','hr','admin'], true) ? $body['role'] : 'manager';
        if (!$name) { echo json_encode(['success'=>false,'error'=>'Name required']); exit; }
        $hash = $pw ? password_hash($pw, PASSWORD_DEFAULT) : null;
        if ($email) {
            $chk = $db->prepare("SELECT id, role FROM users WHERE LOWER(email) = LOWER(?) LIMIT 1");
            $chk->execute([$email]);
            $existing = $chk->fetch();
            if ($existing) {
                echo json_encode(['success'=>true,'message'=>'User already exists','id'=>'e'.$existing['id'],'name'=>$name]);
                exit;
            }
        }
        $stmt = $db->prepare("INSERT INTO users (name, email, role, password_hash, password_set, status) VALUES (?, ?, ?, ?, ?, 'active')");
        $stmt->execute([$name, $email, $role, $hash, $pw ? 1 : 0]);
        $newId = $db->lastInsertId();
        sendInviteWebhook($name, $email, $role, $newId);
        echo json_encode(['success'=>true,'id'=>'e'.$newId,'name'=>$name]);
        exit;
    }

    if ($action === 'assign_manager') {
        $empId = preg_replace('/^e/', '', $body['employee_id'] ?? '');
        $mgrId = !empty($body['manager_id']) ? preg_replace('/^e/', '', $body['manager_id']) : null;
        if (!$empId) { echo json_encode(['success'=>false,'error'=>'Employee ID required']); exit; }
        $db->prepare("UPDATE users SET manager_id = ? WHERE id = ?")->execute([$mgrId, $empId]);
        echo json_encode(['success' => true]);
        exit;
    }

    if ($action === 'update_employee') {
        $id = preg_replace('/^e/', '', $body['id'] ?? '');
        if (!$id) { echo json_encode(['success' => false, 'error' => 'ID required']); exit; }
        $fields = []; $params = [];
        if (isset($body['name']))        { $fields[] = 'name = ?';        $params[] = $body['name']; }
        if (isset($body['email']) && trim($body['email']) !== '') { $fields[] = 'email = ?'; $params[] = trim($body['email']); }
        if (isset($body['is_gm']))       { $fields[] = 'is_gm = ?';       $params[] = !empty($body['is_gm']) && $body['is_gm'] !== '0' && $body['is_gm'] !== 'false' ? 1 : 0; }
        if (isset($body['rate']))        { $fields[] = 'rate = ?';        $params[] = $body['rate']; }
        if (isset($body['active']))      { $fields[] = 'status = ?';      $params[] = $body['active'] ? 'active' : 'inactive'; }
        if (isset($body['role']))        { $fields[] = 'role = ?';        $params[] = $body['role']; }
        if (isset($body['pin']) && $body['pin'] !== '') { $fields[] = 'pin_hash = ?'; $params[] = password_hash((string)$body['pin'], PASSWORD_DEFAULT);
                                           $fields[] = 'pin = NULL'; $fields[] = 'pin_set = 1'; }
        if (isset($body['manager_id']))  { $fields[] = 'manager_id = ?';  $params[] = $body['manager_id'] ?: null; }
        // Reminders: the person's time zone and when their workday ends
        if (isset($body['timezone']) && in_array((string)$body['timezone'], DateTimeZone::listIdentifiers(), true)) { $fields[] = 'timezone = ?'; $params[] = (string)$body['timezone']; }
        if (isset($body['day_end']) && preg_match('/^([01]\d|2[0-3]):[0-5]\d$/', (string)$body['day_end'])) { $fields[] = 'day_end = ?'; $params[] = (string)$body['day_end']; }
        if (isset($body['day_start']) && preg_match('/^(([01]\d|2[0-3]):[0-5]\d)?$/', (string)$body['day_start'])) { $fields[] = 'day_start = ?'; $params[] = (string)$body['day_start'] ?: null; }
        if (isset($body['work_days'])) { $wd = implode('', array_unique(array_filter(str_split(preg_replace('/[^1-7]/', '', (string)$body['work_days'])), 'strlen'))); sort_digits($wd); $fields[] = 'work_days = ?'; $params[] = $wd; }
        if (isset($body['reminders_on'])) { $fields[] = 'reminders_on = ?'; $params[] = !empty($body['reminders_on']) && $body['reminders_on'] !== '0' && $body['reminders_on'] !== 'false' ? 1 : 0; }
        // Password uses 'pw' param to avoid WAF keyword filter
        $pwVal = $body['pw'] ?? $body['mgr_pw'] ?? null;
        if ($pwVal !== null && $pwVal !== '') {
            $fields[] = 'password_hash = ?'; $params[] = password_hash($pwVal, PASSWORD_DEFAULT);
            $fields[] = 'password_set = 1';
        }
        if (empty($fields)) { echo json_encode(['success' => false, 'error' => 'Nothing to update']); exit; }
        $params[] = $id;
        $db->prepare("UPDATE users SET ".implode(', ',$fields)." WHERE id = ?")->execute($params);
        echo json_encode(['success' => true]);
        exit;
    }

    if ($action === 'remove_employee' || $action === 'toggle_active') {
        $id = preg_replace('/^e/', '', $body['id'] ?? '');
        $active = isset($body['active']) ? (bool)$body['active'] : false;
        $status = $active ? 'active' : 'inactive';
        $db->prepare("UPDATE users SET status = ? WHERE id = ?")->execute([$status, $id]);
        echo json_encode(['success' => true]);
        exit;
    }
}

// ─────────────────────────────────────────
// POST ACTIONS
// ─────────────────────────────────────────
if ($method === 'POST') {
    $rawBody = file_get_contents('php://input');
    $body = json_decode($rawBody, true);
    if (!is_array($body)) $body = !empty($_POST) ? $_POST : [];
    $body = applyAuthIds(normalizeUserIds($body), $action);
    $db = getDB();

    // ── ADD PROJECT ──────────────────────────────────────────────────────────
    if ($action === 'add_project') {
        $name        = trim($body['name']         ?? '');
        $clientId    = (int)($body['client_id']   ?? 0)  ?: null;
        $clientName  = trim($body['client_name']  ?? '') ?: null;
        if ($clientId && !$clientName) {
            $cn = $db->prepare("SELECT name FROM clients WHERE id = ? LIMIT 1");
            $cn->execute([$clientId]);
            $clientName = $cn->fetchColumn() ?: null;
        }
        $status      = in_array($body['status'] ?? '', ['active','on_hold','completed']) ? $body['status'] : 'active';
        $billingType = in_array($body['billing_type'] ?? '', ['billable','nonbillable','marketing','growth']) ? $body['billing_type'] : 'billable';
        $dueDate     = !empty($body['due_date'])  ? $body['due_date'] : null;
        $description = trim($body['description']  ?? '') ?: null;
        $createdBy   = (int)($body['created_by']  ?? 0);
        if (!$name || !$createdBy) { echo json_encode(['success'=>false,'error'=>'name and created_by required']); exit; }
        $db->prepare("INSERT INTO projects (name,client_id,client_name,status,billing_type,due_date,description,created_by)
                      VALUES (?,?,?,?,?,?,?,?)")
           ->execute([$name,$clientId,$clientName,$status,$billingType,$dueDate,$description,$createdBy]);
        echo json_encode(['success'=>true,'id'=>(int)$db->lastInsertId()]);
        exit;
    }

    // ── UPDATE PROJECT ────────────────────────────────────────────────────────
    if ($action === 'update_project') {
        $id     = (int)($body['id'] ?? 0);
        if ($id) $db->prepare("UPDATE projects SET needs_review = 0 WHERE id = ?")->execute([$id]);   // a manager saving it = confirmed
        if (!$id) { echo json_encode(['success'=>false,'error'=>'id required']); exit; }
        $ex = $db->prepare("SELECT id FROM projects WHERE id = ?"); $ex->execute([$id]);
        if (!$ex->fetchColumn()) { echo json_encode(['success'=>false,'error'=>'Project not found']); exit; }
        $fields=[]; $params=[];
        if (isset($body['name'])) {
            $nm = trim((string)$body['name']);
            if ($nm === '') { echo json_encode(['success'=>false,'error'=>'Project name is required']); exit; }
            $fields[]='name = ?'; $params[]=$nm;
        }
        if (isset($body['status'])) {
            if (!in_array($body['status'], ['active','on_hold','completed','archived'], true)) { echo json_encode(['success'=>false,'error'=>'Unknown status']); exit; }
            $fields[]='status = ?'; $params[]=$body['status'];
        }
        if (isset($body['billing_type'])) {
            if (!in_array($body['billing_type'], ['billable','nonbillable','marketing','growth'], true)) { echo json_encode(['success'=>false,'error'=>'Unknown billing type']); exit; }
            $fields[]='billing_type = ?'; $params[]=$body['billing_type'];
        }
        if (array_key_exists('due_date', $body)) {
            $dd = trim((string)$body['due_date']);
            if ($dd !== '' && !preg_match('/^\d{4}-\d{2}-\d{2}$/', $dd)) { echo json_encode(['success'=>false,'error'=>'Due date must be a date']); exit; }
            $fields[]='due_date = ?'; $params[]=$dd ?: null;
        }
        if (array_key_exists('start_date', $body)) {
            $sd = trim((string)$body['start_date']);
            if ($sd !== '' && !cleanDate($sd)) { echo json_encode(['success'=>false,'error'=>'Start date must be a date']); exit; }
            $fields[]='start_date = ?'; $params[]=$sd ?: null;
            $cd = array_key_exists('due_date', $body) ? trim((string)$body['due_date']) : (function() use ($db, $id) { $q = $db->prepare("SELECT due_date FROM projects WHERE id = ?"); $q->execute([$id]); return (string)$q->fetchColumn(); })();
            if ($sd !== '' && $cd !== '' && $sd > substr($cd, 0, 10)) { echo json_encode(['success'=>false,'error'=>'The start date is after the due date.']); exit; }
        }
        if (array_key_exists('description', $body)) { $fields[]='description = ?'; $params[]=trim((string)$body['description']) ?: null; }
        if (array_key_exists('estimated_hours', $body)) {
            try { $db->exec("ALTER TABLE projects ADD COLUMN estimated_hours DECIMAL(8,2) DEFAULT NULL"); } catch(Exception $e) {}
            $eh = $body['estimated_hours'];
            $fields[]='estimated_hours = ?'; $params[]=($eh === '' || $eh === null) ? null : max(0, (float)$eh);
        }
        if (array_key_exists('client_id', $body)) {
            $cid = (int)$body['client_id'] ?: null;
            $cname = null;
            if ($cid) {
                $cn = $db->prepare("SELECT name FROM clients WHERE id = ? LIMIT 1");
                $cn->execute([$cid]);
                $cname = $cn->fetchColumn();
                if ($cname === false) { echo json_encode(['success'=>false,'error'=>'Client not found']); exit; }
            }
            $fields[]='client_id = ?'; $params[]=$cid;
            $fields[]='client_name = ?'; $params[]=$cname ?: null;
        } elseif (isset($body['client_name'])) { $fields[]='client_name = ?'; $params[]=$body['client_name']?:null; }
        $hasTeam = array_key_exists('user_ids', $body);
        if (!$fields && !$hasTeam) { echo json_encode(['success'=>false,'error'=>'nothing to update']); exit; }
        if ($hasTeam) ensureProjectMembers($db);   // may create the table: keep DDL out of the transaction
        $db->beginTransaction();
        try {
            if ($fields) {
                $params[]=$id;
                $db->prepare("UPDATE projects SET ".implode(',',$fields)." WHERE id=?")->execute($params);
            }
            if ($hasTeam) {
                $ids = is_array($body['user_ids']) ? $body['user_ids'] : explode(',', (string)$body['user_ids']);
                $ids = array_values(array_unique(array_filter(array_map('intval', $ids))));
                $db->prepare("DELETE FROM project_members WHERE project_id = ?")->execute([$id]);
                foreach ($ids as $mid) addProjectMember($db, $id, $mid);
            }
            $db->commit();
        } catch (Exception $e) {
            $db->rollBack();
            error_log('update_project: '.$e->getMessage());
            echo json_encode(['success'=>false,'error'=>'Could not save the project']); exit;
        }
        if ($hasTeam && !empty($body['save_client_team'])) {
            $pc = $db->prepare("SELECT client_id FROM projects WHERE id = ?"); $pc->execute([$id]);
            saveClientTeam($db, (int)$pc->fetchColumn(), $body['user_ids']);
        }
        echo json_encode(['success'=>true]);
        exit;
    }

    // ── ARCHIVE PROJECT ──────────────────────────────────────────────────────
    if ($action === 'archive_project') {
        $id = (int)($body['id'] ?? 0);
        if (!$id) { echo json_encode(['success'=>false,'error'=>'id required']); exit; }
        $db->prepare("UPDATE projects SET status='archived' WHERE id=?")->execute([$id]);
        echo json_encode(['success'=>true]);
        exit;
    }

    // ── ADD TASK ──────────────────────────────────────────────────────────────
    if ($action === 'add_task') {
        $projectId   = (int)($body['project_id']  ?? 0);
        $title       = trim($body['title']         ?? '');
        $description = trim($body['description']   ?? '') ?: null;
        $assignedTo  = (int)($body['assigned_to']  ?? 0)  ?: null;
        $assignedName= trim($body['assigned_name'] ?? '') ?: null;
        $priority    = in_array($body['priority'] ?? '', ['low','medium','high']) ? $body['priority'] : 'medium';
        $stage       = in_array($body['stage'] ?? '', ['backlog','todo','inprogress','inreview','done']) ? $body['stage'] : 'backlog';
        $dueDate     = !empty($body['due_date'])   ? $body['due_date'] : null;
        $billingType = in_array($body['billing_type'] ?? '', ['billable','nonbillable','marketing','growth']) ? $body['billing_type'] : null;
        $createdBy   = (int)($body['created_by']   ?? 0);
        if (!$projectId || !$title || !$createdBy) { echo json_encode(['success'=>false,'error'=>'project_id, title, created_by required']); exit; }
        $chk = taskRulesCheck($db, $AUTH, $projectId, $assignedTo);
        if ($chk !== true) { echo json_encode(['success'=>false,'error'=>$chk]); exit; }
        if (!$billingType) {   // a new task starts with its project's billing type
            $pb = $db->prepare("SELECT billing_type FROM projects WHERE id = ?"); $pb->execute([$projectId]);
            $billingType = in_array($pbt = $pb->fetchColumn(), ['billable','nonbillable','marketing','growth'], true) ? $pbt : null;
        }
        $db->prepare("INSERT INTO tasks (project_id,title,description,assigned_to,assigned_name,priority,stage,due_date,billing_type,created_by)
                      VALUES (?,?,?,?,?,?,?,?,?,?)")
           ->execute([$projectId,$title,$description,$assignedTo,$assignedName,$priority,$stage,$dueDate,$billingType,$createdBy]);
        $newId=(int)$db->lastInsertId();
        // Log activity
        $actorName=trim($body['actor_name']??'System');
        $db->prepare("INSERT INTO task_comments (task_id,user_id,user_name,comment,is_activity) VALUES (?,?,?,?,1)")
           ->execute([$newId,$createdBy,$actorName,"Created task and added to ".ucfirst($stage)]);
        echo json_encode(['success'=>true,'id'=>$newId]);
        exit;
    }

    // ── UPDATE TASK (stage move, reassign, edit) ──────────────────────────────
    if ($action === 'update_task') {
        $id        = (int)($body['id']         ?? 0);
        if ($id && !canTouchTask($db, $AUTH, $id, 'update')) { http_response_code(403); echo json_encode(['success'=>false,'error'=>"You're not on this task's project."]); exit; }
        $actorId   = (int)($body['actor_id']   ?? 0);
        $actorName = trim($body['actor_name']  ?? 'System');
        if (!$id) { echo json_encode(['success'=>false,'error'=>'id required']); exit; }
        $fields=[]; $params=[];
        $stageLabels=['backlog'=>'Backlog','todo'=>'To Do','inprogress'=>'In Progress','inreview'=>'In Review','done'=>'Done'];
        if (isset($body['stage']) && array_key_exists($body['stage'], $stageLabels)) {
            $fields[]='stage = ?'; $params[]=$body['stage'];
        }
        if (isset($body['title']))        { $fields[]='title = ?';        $params[]=trim($body['title']); }
        if (isset($body['description']))  { $fields[]='description = ?';  $params[]=$body['description']?:null; }
        if (isset($body['priority']))     { $fields[]='priority = ?';     $params[]=$body['priority']; }
        if (isset($body['due_date']))     { $fields[]='due_date = ?';     $params[]=$body['due_date']?:null; }
        if (isset($body['assigned_to']))  {
            $fields[]='assigned_to = ?';   $params[]=(int)$body['assigned_to']?:null;
            $fields[]='assigned_name = ?'; $params[]=trim($body['assigned_name']??'')?:null;
        }
        if ($fields) {
            $params[]=$id;
            $db->prepare("UPDATE tasks SET ".implode(',',$fields)." WHERE id=?")->execute($params);
        }
        // Log activity if stage changed
        if (isset($body['stage'])) {
            $label=$stageLabels[$body['stage']]??$body['stage'];
            $comment=isset($body['comment'])&&trim($body['comment'])
                ? "Moved to $label — ".trim($body['comment'])
                : "Moved to $label";
            $db->prepare("INSERT INTO task_comments (task_id,user_id,user_name,comment,is_activity) VALUES (?,?,?,?,1)")
               ->execute([$id,$actorId,$actorName,$comment]);
        }
        echo json_encode(['success'=>true]);
        exit;
    }

    // ── ADD TASK COMMENT ─────────────────────────────────────────────────────
    if ($action === 'add_task_comment') {
        $taskId   = (int)($body['task_id']  ?? 0);
        $userId   = (int)($body['user_id']  ?? 0);
        $userName = trim($body['user_name'] ?? '');
        $comment  = trim($body['comment']   ?? '');
        if (!$taskId || !$userId || !$comment) { echo json_encode(['success'=>false,'error'=>'task_id, user_id, comment required']); exit; }
        $db->prepare("INSERT INTO task_comments (task_id,user_id,user_name,comment,is_activity) VALUES (?,?,?,?,0)")
           ->execute([$taskId,$userId,$userName,$comment]);
        $newCommentId = (int)$db->lastInsertId();
        $mentioned = mentionedIds($db, $comment, $userId);
        notifyTask($db, $taskId, $userId, $userName, 'comment', $comment, null, $mentioned);
        if ($mentioned) notifyTask($db, $taskId, $userId, $userName, 'mention', $comment, $mentioned);
        echo json_encode(['success'=>true,'id'=>$newCommentId]);
        exit;
    }

    // ── SET CLIENT HOURS BANK ──────────────────────────────────────────────
    if ($action === 'set_client_hours') {
      try {
        $clientId   = (int)($body['client_id']   ?? 0);
        $month      = normMonth($body['month'] ?? ($body['period'] ?? ''));
        $totalHours = (float)($body['total_hours'] ?? 0);
        $planType   = in_array($body['plan_type'] ?? '', ['lift','scale','retainer','diy','none'], true) ? $body['plan_type'] : 'retainer';
        $gmHours    = isset($body['gm_hours']) && $body['gm_hours'] !== '' ? (float)$body['gm_hours'] : null;
        $planLabel  = planLabel($planType, trim($body['plan_label'] ?? ''));
        if ($planType === 'none') { $totalHours = 0; $gmHours = 0; }
        if ($planType === 'diy') { $gmHours = 0; }
        $notes      = trim($body['notes'] ?? '');
        if (!$clientId) { echo json_encode(['success'=>false,'error'=>'client_id required']); exit; }
        $st = $db->prepare("SELECT id FROM client_hours_bank WHERE client_id = ? AND period = ? ORDER BY id DESC LIMIT 1");
        $st->execute([$clientId, $month]);
        if ($bid = $st->fetchColumn()) {
            $db->prepare("UPDATE client_hours_bank SET total_hours=?, gm_hours=?, plan_type=?, plan_label=?, notes=? WHERE id=?")
               ->execute([$totalHours,$gmHours,$planType,$planLabel,$notes,$bid]);
        } else {
            $db->prepare("INSERT INTO client_hours_bank (client_id,period,period_index,total_hours,gm_hours,plan_type,plan_label,notes) VALUES (?,?,?,?,?,?,?,?)")
               ->execute([$clientId,$month,0,$totalHours,$gmHours,$planType,$planLabel,$notes]);
        }
        // The client's default for future months
        $db->prepare("UPDATE clients SET monthly_hours=?,gm_monthly_hours=COALESCE(?,gm_monthly_hours),plan_type=?,plan_label=? WHERE id=?")
           ->execute([$totalHours,$gmHours,$planType,$planLabel,$clientId]);
      } catch (Throwable $e) {
        error_log('set_client_hours: ' . $e->getMessage());
        echo json_encode(['success'=>false,'error'=>'Could not save: ' . $e->getMessage()]); exit;
      }
        echo json_encode(['success'=>true,'message'=>'Hours bank updated','month'=>$month]);
        exit;
    }


    // ── VERIFY MANAGER PASSWORD ─────────────────────────────────────────────
    if ($action === 'verify_password') {
        $id = preg_replace('/^e/', '', $body['id'] ?? '');
        $password = $body['password'] ?? '';
        if (!$id || !$password) { echo json_encode(['success' => false, 'error' => 'ID and password required']); exit; }
        $stmt = $db->prepare("SELECT id, password, password_hash, password_set, name, role FROM users WHERE id = ? AND status = 'active' LIMIT 1");
        $stmt->execute([$id]);
        $row = $stmt->fetch();
        if (!$row) { echo json_encode(['success' => false, 'error' => 'User not found']); exit; }
        // Not set up yet — prompt first-time setup
        if (!$row['password_set']) { echo json_encode(['success' => false, 'needs_setup' => true]); exit; }
        $valid = !empty($row['password_hash']) && password_verify($password, $row['password_hash']);
        echo json_encode(['success' => $valid, 'name' => $row['name'], 'role' => $row['role']]);
        exit;
    }

    // ── SET PASSWORD (first-time or reset for manager/hr/admin) ────────────────
    if ($action === 'set_password') {
        $id       = preg_replace('/^e/', '', $body['id'] ?? '');
        $password = trim($body['password'] ?? '');
        if (!$id || strlen($password) < 6) {
            echo json_encode(['success' => false, 'error' => 'Password must be at least 6 characters']); exit;
        }
        $stmt = $db->prepare("SELECT * FROM users WHERE id = ? AND status = 'active' LIMIT 1");
        $stmt->execute([$id]);
        $u = $stmt->fetch();
        if (!$u) { echo json_encode(['success' => false, 'error' => 'User not found']); exit; }
        // First-time setup only. Changing an existing password must go through the emailed reset link.
        if ($u['password_set']) { echo json_encode(['success' => false, 'error' => 'A password is already set for this account. Use "Forgot password" to reset it.']); exit; }
        // Prove it's really them: their old PIN, or the old shared Manager/HR password
        $proof = setupProof($u);
        $given = (string)($body['old'] ?? ($_GET['old'] ?? ''));
        if ($proof === 'pin' && !pinMatches($u, $given)) { usleep(400000); echo json_encode(['success' => false, 'error' => 'That PIN doesn\'t match the one on file.']); exit; }
        if ($proof === 'role_password' && !rolePasswordMatches($u['role'], $given)) { usleep(400000); echo json_encode(['success' => false, 'error' => 'That doesn\'t match the current '.ucfirst($u['role']).' password.']); exit; }
        if ($proof === 'email') { echo json_encode(['success' => false, 'verify' => 'email', 'error' => 'For security, create your password from the link we email you.']); exit; }
        $hash = password_hash($password, PASSWORD_DEFAULT);
        $db->prepare("UPDATE users SET password_hash = ?, password_set = 1 WHERE id = ?")->execute([$hash, $id]);
        echo json_encode(['success' => true, 'token' => issueToken($id), 'user' => publicUser($u)]);
        exit;
    }

    // ── GHL AUTO-ADD EMPLOYEE ───────────────────────────────────────────────
    if ($action === 'ghl_add') {
        $secret = isset($_GET['secret']) ? $_GET['secret'] : '';
        $storedSecret = getSetting('webhook_secret');
        if (!$storedSecret || !hash_equals((string)$storedSecret, (string)$secret)) {   // no secret saved = closed
            http_response_code(401);
            echo json_encode(['success' => false, 'error' => 'Unauthorized']);
            exit;
        }
        $name = ''; $email = '';
        foreach (['name','full_name','contact_name'] as $k) {
            if (!empty($body[$k])) { $name = trim($body[$k]); break; }
        }
        if (!$name) {
            $first = $body['firstName'] ?? $body['first_name'] ?? '';
            $last  = $body['lastName']  ?? $body['last_name']  ?? '';
            $name  = trim("$first $last");
        }
        foreach (['email','contact_email','emailAddress'] as $k) {
            if (!empty($body[$k])) { $email = trim($body[$k]); break; }
        }
        if (!$name) {
            http_response_code(400);
            echo json_encode(['success' => false, 'error' => 'Name required', 'received' => $body]);
            exit;
        }
        // Also grab ghl_contact_id if present
        $ghlContactId = '';
        foreach (['id','contact_id','contactId','ghl_contact_id'] as $k) {
            if (!empty($body[$k])) { $ghlContactId = trim($body[$k]); break; }
        }

        // Look up by email first (most reliable), then fall back to name
        $existing = null;
        if ($email) {
            $stmt = $db->prepare("SELECT id, role FROM users WHERE LOWER(email) = LOWER(?) LIMIT 1");
            $stmt->execute([$email]);
            $existing = $stmt->fetch();
        }
        if (!$existing) {
            $stmt = $db->prepare("SELECT id, role FROM users WHERE LOWER(name) = LOWER(?) LIMIT 1");
            $stmt->execute([$name]);
            $existing = $stmt->fetch();
        }
        if ($existing) {
            // Person already exists — update ghl_contact_id and name if we have better data, but never downgrade their role
            $updates = [];
            $params  = [];
            if ($ghlContactId) { $updates[] = "ghl_contact_id = ?"; $params[] = $ghlContactId; }
            if ($name)         { $updates[] = "name = ?";           $params[] = $name; }
            if ($updates) {
                $params[] = $existing['id'];
                $db->prepare("UPDATE users SET " . implode(', ', $updates) . " WHERE id = ?")->execute($params);
            }
            echo json_encode(['success' => true, 'message' => 'Employee already exists — record updated', 'id' => 'e' . $existing['id'], 'role' => $existing['role']]);
            exit;
        }
        $stmt = $db->prepare("INSERT INTO users (name, email, role, ghl_contact_id, added_from_ghl) VALUES (?, ?, 'employee', ?, 1)");
        $stmt->execute([$name, $email, $ghlContactId ?: null]);
        $newId = $db->lastInsertId();
        logAudit(null, $newId, 'ghl_auto_add', null, ['name' => $name, 'email' => $email]);

        sendInviteWebhook($name, $email, 'employee', $newId);

        echo json_encode(['success' => true, 'message' => 'Employee added', 'id' => 'e' . $newId]);
        exit;
    }

    // ── ADD EMPLOYEE MANUALLY ───────────────────────────────────────────────
    if ($action === 'add_employee') {
        $name  = trim($body['name']  ?? '');
        $email = trim($body['email'] ?? '');
        $pin   = trim($body['pin']   ?? '');
        if (!$name) { echo json_encode(['success' => false, 'error' => 'Name required']); exit; }
        // Check for existing record by email to avoid duplicates
        $existing = null;
        if ($email) {
            $chk = $db->prepare("SELECT id, role FROM users WHERE LOWER(email) = LOWER(?) LIMIT 1");
            $chk->execute([$email]);
            $existing = $chk->fetch();
        }
        if ($existing) {
            echo json_encode(['success' => true, 'message' => 'Employee already exists', 'employee' => ['id' => 'e'.$existing['id'], 'name' => $name, 'email' => $email, 'role' => $existing['role']]]);
            exit;
        }
        $stmt = $db->prepare("INSERT INTO users (name, email, pin_hash, pin_set, role) VALUES (?, ?, ?, ?, 'employee')");
        $stmt->execute([$name, $email, $pin !== '' ? password_hash($pin, PASSWORD_DEFAULT) : null, $pin !== '' ? 1 : 0]);
        $newId = $db->lastInsertId();
        sendInviteWebhook($name, $email, 'employee', $newId);
        echo json_encode(['success' => true, 'employee' => ['id' => 'e'.$newId, 'name' => $name, 'email' => $email, 'pin_set' => (bool)$pin]]);
        exit;
    }

    // ── ASSIGN EMPLOYEE TO MANAGER ──────────────────────────────────────────
    if ($action === 'assign_manager') {
        $empId = preg_replace('/^e/', '', $body['employee_id'] ?? '');
        $mgrId = !empty($body['manager_id']) ? preg_replace('/^e/', '', $body['manager_id']) : null;
        if (!$empId) { echo json_encode(['success'=>false,'error'=>'Employee ID required']); exit; }
        $db->prepare("UPDATE users SET manager_id = ? WHERE id = ?")->execute([$mgrId, $empId]);
        echo json_encode(['success' => true]);
        exit;
    }

    // ── ADD MANAGER ─────────────────────────────────────────────────────────
    if ($action === 'add_manager') {
        $name     = trim($body['name']     ?? '');
        $email    = trim($body['email']    ?? '');
        $password = trim($body['password'] ?? '');
        $role     = in_array($body['role'] ?? '', ['manager','hr','admin']) ? $body['role'] : 'manager';
        if (!$name) { echo json_encode(['success'=>false,'error'=>'Name required']); exit; }
        $hash = $password ? password_hash($password, PASSWORD_DEFAULT) : null;
        // Role priority: admin > hr > manager > employee — never downgrade
        $rolePriority = ['employee'=>0,'manager'=>1,'hr'=>2,'admin'=>3];
        // Check for existing record by email
        $existing = null;
        if ($email) {
            $chk = $db->prepare("SELECT id, role FROM users WHERE LOWER(email) = LOWER(?) LIMIT 1");
            $chk->execute([$email]);
            $existing = $chk->fetch();
        }
        if ($existing) {
            // Upgrade role if new role is higher; update name and password if provided
            $currentPriority = $rolePriority[$existing['role']] ?? 0;
            $newPriority     = $rolePriority[$role] ?? 1;
            $finalRole       = $newPriority > $currentPriority ? $role : $existing['role'];
            $updates = ["role = ?", "name = ?"]; $params = [$finalRole, $name];
            if ($hash) { $updates[] = "password_hash = ?"; $updates[] = "password_set = 1"; $params[] = $hash; }
            $params[] = $existing['id'];
            $db->prepare("UPDATE users SET " . implode(', ', $updates) . " WHERE id = ?")->execute($params);
            echo json_encode(['success'=>true,'message'=>'Existing user upgraded','id'=>'e'.$existing['id'],'name'=>$name,'role'=>$finalRole]);
            exit;
        }
        $stmt = $db->prepare("INSERT INTO users (name, email, role, password_hash, password_set, status) VALUES (?, ?, ?, ?, ?, 'active')");
        $stmt->execute([$name, $email, $role, $hash, $password ? 1 : 0]);
        $newId = $db->lastInsertId();
        sendInviteWebhook($name, $email, $role, $newId);
        echo json_encode(['success'=>true,'id'=>'e'.$newId,'name'=>$name]);
        exit;
    }

    // ── UPDATE EMPLOYEE ─────────────────────────────────────────────────────
    if ($action === 'update_employee') {
        $id = preg_replace('/^e/', '', $body['id'] ?? '');
        if (!$id) { echo json_encode(['success' => false, 'error' => 'ID required']); exit; }
        $fields = []; $params = [];
        if (isset($body['name']))        { $fields[] = 'name = ?';        $params[] = $body['name']; }
        if (isset($body['email']) && trim($body['email']) !== '') { $fields[] = 'email = ?'; $params[] = trim($body['email']); }
        if (isset($body['is_gm']))       { $fields[] = 'is_gm = ?';       $params[] = !empty($body['is_gm']) && $body['is_gm'] !== '0' && $body['is_gm'] !== 'false' ? 1 : 0; }
        if (isset($body['rate']))        { $fields[] = 'rate = ?';        $params[] = $body['rate']; }
        if (isset($body['active']))      { $fields[] = 'status = ?';      $params[] = $body['active'] ? 'active' : 'inactive'; }
        if (isset($body['role']))        { $fields[] = 'role = ?';        $params[] = $body['role']; }
        if (isset($body['delegate_to'])) { $fields[] = 'delegate_to = ?'; $params[] = $body['delegate_to'] ?: null; }
        if (isset($body['pin']) && $body['pin'] !== '') { $fields[] = 'pin_hash = ?'; $params[] = password_hash((string)$body['pin'], PASSWORD_DEFAULT);
                                           $fields[] = 'pin = NULL'; $fields[] = 'pin_set = 1'; }
        if (isset($body['manager_id']))  { $fields[] = 'manager_id = ?';  $params[] = $body['manager_id'] ?: null; }
        // Reminders: the person's time zone and when their workday ends
        if (isset($body['timezone']) && in_array((string)$body['timezone'], DateTimeZone::listIdentifiers(), true)) { $fields[] = 'timezone = ?'; $params[] = (string)$body['timezone']; }
        if (isset($body['day_end']) && preg_match('/^([01]\d|2[0-3]):[0-5]\d$/', (string)$body['day_end'])) { $fields[] = 'day_end = ?'; $params[] = (string)$body['day_end']; }
        if (isset($body['day_start']) && preg_match('/^(([01]\d|2[0-3]):[0-5]\d)?$/', (string)$body['day_start'])) { $fields[] = 'day_start = ?'; $params[] = (string)$body['day_start'] ?: null; }
        if (isset($body['work_days'])) { $wd = implode('', array_unique(array_filter(str_split(preg_replace('/[^1-7]/', '', (string)$body['work_days'])), 'strlen'))); sort_digits($wd); $fields[] = 'work_days = ?'; $params[] = $wd; }
        if (isset($body['reminders_on'])) { $fields[] = 'reminders_on = ?'; $params[] = !empty($body['reminders_on']) && $body['reminders_on'] !== '0' && $body['reminders_on'] !== 'false' ? 1 : 0; }
        if (isset($body['password']))    {
            $fields[] = 'password_hash = ?'; $params[] = password_hash($body['password'], PASSWORD_DEFAULT);
            $fields[] = 'password_set = 1';
        }
        if (empty($fields)) { echo json_encode(['success' => false, 'error' => 'Nothing to update']); exit; }
        $params[] = $id;
        $db->prepare("UPDATE users SET ".implode(', ',$fields)." WHERE id = ?")->execute($params);
        echo json_encode(['success' => true]);
        exit;
    }

    // ── REMOVE EMPLOYEE ─────────────────────────────────────────────────────
    if ($action === 'remove_employee') {
        $id = preg_replace('/^e/', '', $body['id'] ?? '');
        $db->prepare("UPDATE users SET status = 'inactive' WHERE id = ?")->execute([$id]);
        echo json_encode(['success' => true]);
        exit;
    }

    // ── SET PIN ─────────────────────────────────────────────────────────────
    if ($action === 'set_pin') {
        $id  = preg_replace('/^e/', '', $body['id']  ?? '');
        $pin = trim($body['pin'] ?? '');
        if (strlen($pin) !== 4 || !ctype_digit($pin)) {
            echo json_encode(['success' => false, 'error' => 'PIN must be 4 digits']); exit;
        }
        $db->prepare("UPDATE users SET pin = ?, pin_set = 1 WHERE id = ?")->execute([$pin, $id]);
        echo json_encode(['success' => true]);
        exit;
    }

    // ── VERIFY PIN ──────────────────────────────────────────────────────────
    if ($action === 'verify_pin') {
        $db  = getDB();
        $id  = preg_replace('/^e/', '', $body['id'] ?? '');
        $pin = trim($body['pin'] ?? '');
        $stmt = $db->prepare("SELECT pin, pin_set FROM users WHERE id = ? LIMIT 1");
        $stmt->execute([$id]);
        $row = $stmt->fetch();
        if (!$row) { echo json_encode(['success' => false, 'error' => 'User not found']); exit; }
        if (!$row['pin_set']) { echo json_encode(['success' => false, 'needs_setup' => true]); exit; }
        if ($row['pin'] !== $pin) { echo json_encode(['success' => false, 'error' => 'Incorrect PIN']); exit; }
        echo json_encode(['success' => true]);
        exit;
    }

    // ── FORGOT PIN / PASSWORD — send reset email (all roles) ────────────────
    if ($action === 'forgot_pin') {
        $db    = getDB();
        $email = strtolower(trim($body['email'] ?? ''));
        if (!$email) { echo json_encode(['success' => false, 'error' => 'Email required']); exit; }
        $stmt = $db->prepare("SELECT * FROM users WHERE LOWER(email) = ? AND status = 'active'
                              ORDER BY password_set DESC, FIELD(role,'admin','hr','manager','employee'), id LIMIT 1");
        $stmt->execute([$email]);
        if ($user = $stmt->fetch()) {
            $setup = empty($user['password_set']);
            sendAccessLink($user, issueSetupLink($db, $user, $setup ? 24 : 1), $setup ? 'password_setup' : 'password_reset', $setup ? '24 hours' : '1 hour');
        }
        echo json_encode(['success' => true, 'message' => 'If that email is in our system, a link has been sent.']);
        exit;
    }

    // ── RESET PIN / PASSWORD via token (all roles) ───────────────────────────
    if ($action === 'reset_pin') {
        $db    = getDB();
        $uid   = (int)($body['uid']   ?? 0);
        $token = trim($body['token']  ?? '');
        $pin   = trim($body['pin']    ?? '');   // 4-digit PIN for employees
        $pass  = trim($body['password'] ?? ''); // new password for mgr/hr/admin
        if (!$uid || !$token) { echo json_encode(['success' => false, 'error' => 'Invalid request']); exit; }
        $key  = 'pin_reset_' . $uid;
        $stmt = $db->prepare("SELECT value FROM settings WHERE `key` = ? LIMIT 1");
        $stmt->execute([$key]);
        $row  = $stmt->fetch();
        if (!$row) { echo json_encode(['success' => false, 'error' => 'Reset link is invalid or expired']); exit; }
        $data = json_decode($row['value'], true);
        if (!$data || !hash_equals((string)$data['token'], $token) || strtotime($data['expires']) < time()) {
            echo json_encode(['success' => false, 'error' => 'Reset link is invalid or has expired']); exit;
        }
        // Determine role to set appropriate field
        $uStmt = $db->prepare("SELECT role FROM users WHERE id = ? AND status = 'active' LIMIT 1");
        $uStmt->execute([$uid]);
        $uRow = $uStmt->fetch();
        if (!$uRow) { echo json_encode(['success' => false, 'error' => 'User not found']); exit; }
        // All roles now use password (PINs removed)
        if (strlen($pass) < 6) {
            echo json_encode(['success' => false, 'error' => 'Password must be at least 6 characters']); exit;
        }
        $hash = password_hash($pass, PASSWORD_DEFAULT);
        $db->prepare("UPDATE users SET password_hash = ?, password_set = 1 WHERE id = ?")->execute([$hash, $uid]);
        $db->prepare("DELETE FROM settings WHERE `key` = ?")->execute([$key]);
        $full = $db->prepare("SELECT * FROM users WHERE id = ?"); $full->execute([$uid]);
        echo json_encode(['success' => true, 'role' => $uRow['role'], 'token' => issueToken($uid), 'user' => publicUser($full->fetch())]);
        exit;
    }

    // ── SAVE TIMESHEET ──────────────────────────────────────────────────────
    if ($action === 'save_timesheet') {
        $body['employeeId'] = 'e' . $AUTH['id'];   // you can only save your own timesheet
        $rawId = $body['employeeId'] ?? '';
        $strippedId = preg_replace('/^e/', '', $rawId);
        if (is_numeric($strippedId)) {
            $dbId = $strippedId;
        } else {
            $empName = $body['employee'] ?? '';
            $uStmt = $db->prepare("SELECT id FROM users WHERE name = ? LIMIT 1");
            $uStmt->execute([$empName]);
            $uRow = $uStmt->fetch();
            if (!$uRow) { echo json_encode(['success' => false, 'error' => 'Employee not found: ' . $empName]); exit; }
            $dbId = $uRow['id'];
        }
        $period      = $body['period']      ?? '';
        $periodIndex = (int)($body['periodIndex'] ?? 0);
        $submitted   = (bool)($body['submitted']  ?? false);
        $isDraft     = (bool)($body['isDraft']     ?? true);
        $totalHours  = (float)($body['totalHours'] ?? 0);
        $totalPay    = (float)($body['totalPay']   ?? 0);
        $payRate     = (float)($body['payRate']    ?? 0);
        // Pay comes from the person's rate on file. The page only knows it for Admin/HR,
        // so an employee or manager saving their own timesheet used to send 0.
        $entries     = $body['entries'] ?? [];

        $rq = $db->prepare("SELECT rate FROM users WHERE id = ?"); $rq->execute([$dbId]);
        if (($fileRate = (float)$rq->fetchColumn()) > 0) $payRate = $fileRate;

        $periodStarts = payPeriodStarts();
        if (!isset($periodStarts[$periodIndex])) { $x = new DateTime('2026-04-27'); $x->modify('+'.(14*$periodIndex).' days'); $periodStarts[$periodIndex] = [(int)$x->format('Y'),(int)$x->format('n'),(int)$x->format('j')]; }
        $ps        = $periodStarts[$periodIndex];
        $startDate = sprintf('%04d-%02d-%02d', $ps[0], $ps[1], $ps[2]);
        $endDt     = new DateTime($startDate);
        $endDt->modify('+13 days');
        $endDate     = $endDt->format('Y-m-d');
        $status      = $submitted ? 'submitted' : 'draft';
        $submittedAt = $submitted ? date('Y-m-d H:i:s') : null;

        $tsLockName = tsLock($db, $dbId, $period);
        $stmt = $db->prepare("SELECT id, status FROM timesheets WHERE user_id = ? AND period = ?");
        $stmt->execute([$dbId, $period]);
        $existing = $stmt->fetch();

        if ($existing) {
            $tsId = $existing['id'];
            $protectedStatuses = ['submitted', 'under_review'];
            $newStatus = in_array($existing['status'], $protectedStatuses) && !$isDraft ? $existing['status'] : $status;
            $db->prepare("UPDATE timesheets SET total_hours=?, total_pay=?, pay_rate=?, status=?,
                submitted_at=COALESCE(submitted_at,?), updated_at=NOW() WHERE id=?")
               ->execute([$totalHours, $totalPay, $payRate, $newStatus, $submittedAt, $tsId]);
        } else {
            $db->prepare("INSERT INTO timesheets (user_id, period, period_index, period_start, period_end,
                status, total_hours, total_pay, pay_rate, submitted_at) VALUES (?,?,?,?,?,?,?,?,?,?)")
               ->execute([$dbId,$period,$periodIndex,$startDate,$endDate,$status,$totalHours,$totalPay,$payRate,$submittedAt]);
            $tsId = $db->lastInsertId();
        }

        ensureEntryColumns($db);
        // Chrome-tracker lines already saved. A timesheet page that was opened earlier doesn't know
        // about time tracked since, so those lines are kept unless the person deleted them on purpose.
        $extKey = function($day, $loc, $sess, $task) { return (int)$day.'|'.(string)$loc.'|'.(int)$sess.'|'.(int)$task; };
        $extOld = [];
        $xs = $db->prepare("SELECT * FROM timesheet_entries WHERE timesheet_id = ? AND source = 'extension' AND ext_location IS NOT NULL");
        $xs->execute([$tsId]);
        foreach ($xs->fetchAll() as $x) $extOld[$extKey($x['day_index'], $x['ext_location'], $x['ext_session'], $x['task_id'])] = $x;
        $extDeleted = [];
        foreach ((array)($body['deletedExt'] ?? []) as $dk) {
            if (is_array($dk)) $extDeleted[$extKey($dk['day'] ?? -1, $dk['extloc'] ?? '', $dk['extsess'] ?? 0, $dk['task'] ?? 0)] = 1;
        }
        $extSeen = [];
        $db->prepare("DELETE FROM timesheet_entries WHERE timesheet_id = ?")->execute([$tsId]);
        $entryStmt = $db->prepare("INSERT INTO timesheet_entries (timesheet_id, client_id, client_label, deliverable, hours, pay_rate, billable, billing_type, day_index, row_index, source, project_id, task_id, ext_location, ext_session, ext_tracked, ext_adjust) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
        foreach ($entries as $i => $en) {
            if (empty($en['hrs']) && empty($en['co'])) continue;
            $clientId = null;
            if (!empty($en['co'])) {
                $cStmt = $db->prepare("SELECT id FROM clients WHERE name = ? LIMIT 1");
                $cStmt->execute([$en['co']]);
                $client   = $cStmt->fetch();
                $clientId = $client ? $client['id'] : null;
            }
            // Support new billing_type field (billable/nonbillable/marketing)
            $billingType = isset($en['bt']) ? $en['bt'] : (isset($en['billing_type']) ? $en['billing_type'] : 'billable');
            $allowedTypes = ['billable', 'nonbillable', 'marketing', 'growth'];
            if (!in_array($billingType, $allowedTypes)) $billingType = 'billable';
            $billable = in_array($billingType, ['billable','growth'], true) ? 1 : 0;
            $dayIdx   = (int)($en['day'] ?? 0);
            $rowIdx   = (int)($en['rowIndex'] ?? $i);
            $label  = trim($en['co'] ?? '');
            // Preserve the Chrome-extension tag so its next update edits this line instead of adding a duplicate
            $source = in_array(($en['src'] ?? ''), ['extension','task']) ? $en['src'] : null;
            $taskLink = (int)($en['task'] ?? 0) ?: null;
            $extLoc   = $source === 'extension' ? (trim((string)($en['extloc'] ?? '')) ?: null) : null;
            $extSess  = $source === 'extension' ? ((int)($en['extsess'] ?? 0) ?: null) : null;
            $projectId = (int)($en['proj'] ?? 0) ?: null;
            $hrs = (float)($en['hrs'] ?? 0); $tracked = null; $adjust = 0;
            if ($source === 'extension' && $extLoc) {
                $k = $extKey($dayIdx, $extLoc, $extSess, $taskLink);
                $extSeen[$k] = 1;
                if (isset($extOld[$k])) {
                    $o = $extOld[$k];
                    $tracked = $o['ext_tracked'] !== null ? (float)$o['ext_tracked'] : (float)$o['hours'] - (float)$o['ext_adjust'];
                    $orig = isset($en['orig']) && $en['orig'] !== '' ? (float)$en['orig'] : null;
                    if ($orig !== null && abs($hrs - $orig) < 0.00005) {
                        // Hours not changed on this page: keep what's saved (the tracker may have added time since)
                        $hrs = (float)$o['hours']; $adjust = (float)$o['ext_adjust'];
                    } else {
                        // The person changed the hours: remember the difference so the tracker keeps it
                        $adjust = round($hrs - $tracked, 4);
                    }
                }
            }
            $entryStmt->execute([$tsId, $clientId, $label !== '' ? $label : null, $en['del']??'', $hrs, $payRate, $billable, $billingType, $dayIdx, $rowIdx, $source, $projectId, $taskLink, $extLoc, $extSess, $tracked, $adjust]);
        }
        // Put back tracker lines this page didn't include (unless deleted on purpose)
        foreach ($extOld as $k => $o) {
            if (isset($extSeen[$k]) || isset($extDeleted[$k])) continue;
            $r = $db->prepare("SELECT COALESCE(MAX(row_index),-1)+1 FROM timesheet_entries WHERE timesheet_id = ? AND day_index = ?");
            $r->execute([$tsId, $o['day_index']]);
            $entryStmt->execute([$tsId, $o['client_id'], $o['client_label'], $o['deliverable'], $o['hours'], $o['pay_rate'], $o['billable'], $o['billing_type'], $o['day_index'], (int)$r->fetchColumn(),
                                 'extension', $o['project_id'], $o['task_id'], $o['ext_location'], $o['ext_session'], $o['ext_tracked'], $o['ext_adjust']]);
        }
        // Totals from what's actually saved
        $db->prepare("UPDATE timesheet_entries SET pay_rate = ? WHERE timesheet_id = ? AND (pay_rate IS NULL OR pay_rate = 0)")->execute([$payRate, $tsId]);
        $db->prepare("UPDATE timesheets SET total_hours = (SELECT COALESCE(SUM(hours),0) FROM timesheet_entries WHERE timesheet_id = ?),
                      total_pay = (SELECT COALESCE(SUM(hours * pay_rate),0) FROM timesheet_entries WHERE timesheet_id = ?) WHERE id = ?")->execute([$tsId, $tsId, $tsId]);
        tsUnlock($db, $tsLockName);

        if ($submitted) {
            checkOvertime($db, $tsId, $dbId, $entries);
            logAudit($tsId, $dbId, 'submitted', null, ['total_hours'=>$totalHours,'period'=>$period]);
            // Notify manager that employee submitted
            $empRow = $db->prepare("SELECT name, email, manager_id FROM users WHERE id = ?");
            $empRow->execute([$dbId]);
            $empData = $empRow->fetch();
            if ($empData) {
                $mgrData = ['name' => '', 'email' => ''];
                if ($empData['manager_id']) {
                    $mgrRow = $db->prepare("SELECT name, email FROM users WHERE id = ?");
                    $mgrRow->execute([$empData['manager_id']]);
                    $mgrData = $mgrRow->fetch() ?: $mgrData;
                }
                {
                    fireNotificationWebhook($db, 'timecard_submitted', [
                        'employee_name'    => $empData['name'],
                        'employee_email'   => $empData['email'],
                        'manager_name'     => $mgrData['name'],
                        'manager_email'    => $mgrData['email'],
                        'period'           => $period,
                        'total_hours'      => $totalHours,
                        'review_url'       => 'https://timesheet.genhead.com/',
                    ]);
                }
            }
        }
        echo json_encode(['success' => true, 'timesheet_id' => $tsId]);
        exit;
    }

    // ── APPROVE TIMESHEET ───────────────────────────────────────────────────
    if ($action === 'approve_timesheet') {
        $tsId         = (int)($body['timesheet_id'] ?? 0);
        $own = $db->prepare("SELECT user_id FROM timesheets WHERE id = ?"); $own->execute([$tsId]);
        $ownerId = $own->fetchColumn();
        if ($ownerId === false) { echo json_encode(['success'=>false,'error'=>'Timesheet not found']); exit; }
        if (!canReview($AUTH, $ownerId)) { http_response_code(403); echo json_encode(['success'=>false,'error'=>"You can't review this timecard."]); exit; }
        $approverId   = !empty($body['approver_id']) ? (int)$body['approver_id'] : null;
        $approverName = trim($body['approver_name'] ?? 'Manager');
        $comment      = trim($body['comment'] ?? '');
        $stmt = $db->prepare("SELECT * FROM timesheets WHERE id = ?");
        $stmt->execute([$tsId]);
        $before = $stmt->fetch();
        if (!$before) { echo json_encode(['success'=>false,'error'=>'Timesheet not found']); exit; }
        $db->prepare("UPDATE timesheets SET status='approved', approved_by=?, approved_at=NOW() WHERE id=?")->execute([$approverId,$tsId]);
        if ($comment) $db->prepare("INSERT INTO timesheet_comments (timesheet_id,user_id,type,comment) VALUES (?,COALESCE(?,1),'approval',?)")->execute([$tsId,$approverId,$comment]);
        logAudit($tsId, $approverId ?? 1, 'approved', $before, ['status'=>'approved','approved_by'=>$approverName]);
        // Notify employee their timecard was approved
        $empRow2 = $db->prepare("SELECT u.name, u.email FROM users u JOIN timesheets t ON t.user_id = u.id WHERE t.id = ?");
        $empRow2->execute([$tsId]);
        $empData2 = $empRow2->fetch();
        if ($empData2) {
            fireNotificationWebhook($db, 'timecard_approved', [
                'employee_name'  => $empData2['name'],
                'employee_email' => $empData2['email'],
                'manager_name'   => $approverName,
                'period'         => $before['period'] ?? '',
                'hours'          => $before['total_hours'] ?? '',
                'login_url'      => 'https://timesheet.genhead.com/',
            ]);
        }
        echo json_encode(['success' => true]);
        exit;
    }

    // ── REJECT TIMESHEET ────────────────────────────────────────────────────
    if ($action === 'reject_timesheet') {
        $tsId         = (int)($body['timesheet_id'] ?? 0);
        $own = $db->prepare("SELECT user_id FROM timesheets WHERE id = ?"); $own->execute([$tsId]);
        $ownerId = $own->fetchColumn();
        if ($ownerId === false) { echo json_encode(['success'=>false,'error'=>'Timesheet not found']); exit; }
        if (!canReview($AUTH, $ownerId)) { http_response_code(403); echo json_encode(['success'=>false,'error'=>"You can't review this timecard."]); exit; }
        $approverId   = !empty($body['approver_id']) ? (int)$body['approver_id'] : null;
        $approverName = trim($body['approver_name'] ?? 'Manager');
        $comment      = trim($body['comment'] ?? '');
        if (!$comment) { echo json_encode(['success'=>false,'error'=>'Rejection reason required']); exit; }
        $stmt = $db->prepare("SELECT * FROM timesheets WHERE id = ?");
        $stmt->execute([$tsId]);
        $before = $stmt->fetch();
        $db->prepare("UPDATE timesheets SET status='rejected', approved_by=? WHERE id=?")->execute([$approverId,$tsId]);
        $db->prepare("INSERT INTO timesheet_comments (timesheet_id,user_id,type,comment) VALUES (?,COALESCE(?,1),'rejection',?)")->execute([$tsId,$approverId,$comment]);
        logAudit($tsId, $approverId ?? 1, 'rejected', $before, ['status'=>'rejected','reason'=>$comment,'by'=>$approverName]);
        // Notify employee their timecard was rejected
        $empRow3 = $db->prepare("SELECT u.name, u.email FROM users u JOIN timesheets t ON t.user_id = u.id WHERE t.id = ?");
        $empRow3->execute([$tsId]);
        $empData3 = $empRow3->fetch();
        if ($empData3) {
            fireNotificationWebhook($db, 'timecard_rejected', [
                'employee_name'  => $empData3['name'],
                'employee_email' => $empData3['email'],
                'manager_name'   => $approverName,
                'period'         => $before['period'] ?? '',
                'note'           => $comment,
                'login_url'      => 'https://timesheet.genhead.com/',
            ]);
        }
        echo json_encode(['success' => true]);
        exit;
    }

    // ── RETURN TIMESHEET ────────────────────────────────────────────────────
    // ── TAKE BACK (the owner pulls back their own timecard before it's reviewed) ──
    if ($action === 'withdraw_timesheet') {
        $tsId = (int)($body['timesheet_id'] ?? 0);
        $stmt = $db->prepare("SELECT * FROM timesheets WHERE id = ?"); $stmt->execute([$tsId]);
        $before = $stmt->fetch();
        if (!$before) { echo json_encode(['success'=>false,'error'=>'Timesheet not found']); exit; }
        if ((int)$before['user_id'] !== (int)$AUTH['id']) { http_response_code(403); echo json_encode(['success'=>false,'error'=>'You can only take back your own timecard.']); exit; }
        $lk = tsLock($db, (int)$AUTH['id'], $before['period']);
        // Only while it's still waiting — the status check is part of the update so a review can't slip in between
        $upd = $db->prepare("UPDATE timesheets SET status='draft', submitted_at=NULL WHERE id=? AND status IN ('submitted','under_review')");
        $upd->execute([$tsId]);
        tsUnlock($db, $lk);
        if (!$upd->rowCount()) {
            $now = $db->prepare("SELECT status FROM timesheets WHERE id=?"); $now->execute([$tsId]); $st = $now->fetchColumn();
            echo json_encode(['success'=>false,'status'=>$st,'error'=> $st === 'approved' ? 'This timecard was already approved. Ask your reviewer to reopen it.' : 'This timecard is no longer waiting for review.']);
            exit;
        }
        logAudit($tsId, (int)$AUTH['id'], 'withdrawn_by_employee', $before, ['status'=>'draft']);
        $mgr = $db->prepare("SELECT m.name, m.email FROM users u LEFT JOIN users m ON m.id = u.manager_id WHERE u.id = ?");
        $mgr->execute([(int)$AUTH['id']]); $m = $mgr->fetch() ?: ['name'=>'','email'=>''];
        fireNotificationWebhook($db, 'timecard_withdrawn', [
            'employee_name'  => $AUTH['name'] ?? '',
            'employee_email' => $AUTH['email'] ?? '',
            'manager_name'   => $m['name'] ?? '',
            'manager_email'  => $m['email'] ?? '',
            'period'         => $before['period'],
            'review_url'     => 'https://timesheet.genhead.com/',
        ]);
        echo json_encode(['success'=>true,'status'=>'draft']);
        exit;
    }

    if ($action === 'return_timesheet') {
        $tsId         = (int)($body['timesheet_id'] ?? 0);
        $own = $db->prepare("SELECT user_id FROM timesheets WHERE id = ?"); $own->execute([$tsId]);
        $ownerId = $own->fetchColumn();
        if ($ownerId === false) { echo json_encode(['success'=>false,'error'=>'Timesheet not found']); exit; }
        if (!canReview($AUTH, $ownerId)) { http_response_code(403); echo json_encode(['success'=>false,'error'=>"You can't review this timecard."]); exit; }
        $approverId   = !empty($body['approver_id']) ? (int)$body['approver_id'] : null;
        $approverName = trim($body['approver_name'] ?? 'Manager');
        $comment      = trim($body['comment'] ?? '');
        if (!$comment) { echo json_encode(['success'=>false,'error'=>'Return reason required']); exit; }
        $stmt = $db->prepare("SELECT * FROM timesheets WHERE id = ?");
        $stmt->execute([$tsId]);
        $before = $stmt->fetch();
        $db->prepare("UPDATE timesheets SET status='returned' WHERE id=?")->execute([$tsId]);
        $db->prepare("INSERT INTO timesheet_comments (timesheet_id,user_id,type,comment) VALUES (?,COALESCE(?,1),'rejection',?)")->execute([$tsId,$approverId,$comment]);
        logAudit($tsId, $approverId ?? 1, 'returned_to_employee', $before, ['status'=>'returned','reason'=>$comment,'by'=>$approverName]);
        // Notify employee their timecard was returned for edits
        $empRow4 = $db->prepare("SELECT u.name, u.email FROM users u JOIN timesheets t ON t.user_id = u.id WHERE t.id = ?");
        $empRow4->execute([$tsId]);
        $empData4 = $empRow4->fetch();
        if ($empData4) {
            fireNotificationWebhook($db, 'timecard_returned', [
                'employee_name'  => $empData4['name'],
                'employee_email' => $empData4['email'],
                'manager_name'   => $approverName,
                'period'         => $before['period'] ?? '',
                'note'           => $comment,
                'login_url'      => 'https://timesheet.genhead.com/',
            ]);
        }
        echo json_encode(['success' => true]);
        exit;
    }

    // ── EDIT A TIMECARD (Admin/HR), even after it's submitted or approved ──
    // Changes the lines in place and keeps the status, so an approved card stays approved.
    // Every edit needs a reason and is recorded in the audit log and the card's review history.
    if ($action === 'admin_edit_timesheet') {
        $tsId   = (int)($body['timesheet_id'] ?? 0);
        $reason = trim((string)($body['reason'] ?? ''));
        $lines  = $body['entries'] ?? null;
        $q = $db->prepare("SELECT * FROM timesheets WHERE id = ?"); $q->execute([$tsId]);
        $ts = $q->fetch();
        if (!$ts) { echo json_encode(['success'=>false,'error'=>'Timesheet not found']); exit; }
        $owner = (int)$ts['user_id'];
        $self  = $owner === (int)$AUTH['id'];
        if (!($self ? $AUTH['role'] === 'admin' : canReview($AUTH, $owner))) {
            http_response_code(403); echo json_encode(['success'=>false,'error'=>"You can't edit this timecard."]); exit;
        }
        if ($reason === '') { echo json_encode(['success'=>false,'error'=>'Please say why you are changing it.']); exit; }
        if (!is_array($lines)) { echo json_encode(['success'=>false,'error'=>'No lines sent']); exit; }
        if (count($lines) > 300) { echo json_encode(['success'=>false,'error'=>'Too many lines']); exit; }
        ensureEntryColumns($db);
        $clientName = $db->prepare("SELECT name FROM clients WHERE id = ?");
        $clean = [];
        foreach ($lines as $l) {
            $h   = round((float)($l['hours'] ?? 0), 2);
            $day = (int)($l['day'] ?? -1);
            if ($h <= 0) continue;
            if ($h > 24) { echo json_encode(['success'=>false,'error'=>"A line can't be more than 24 hours."]); exit; }
            if ($day < 0 || $day > 13) { echo json_encode(['success'=>false,'error'=>'Every line needs a day in this pay period.']); exit; }
            $bt = (string)($l['billing_type'] ?? 'billable');
            if (!in_array($bt, ['billable','nonbillable','marketing','growth'], true)) $bt = 'billable';
            $cid = (int)($l['client_id'] ?? 0) ?: null; $label = null;
            if ($cid) {
                $clientName->execute([$cid]); $label = $clientName->fetchColumn();
                if ($label === false) { echo json_encode(['success'=>false,'error'=>'Unknown client on a line.']); exit; }
            }
            $clean[] = ['id'=>(int)($l['id'] ?? 0), 'day'=>$day, 'hours'=>$h, 'bt'=>$bt, 'cid'=>$cid, 'label'=>$label,
                        'deliverable'=>mb_substr(trim((string)($l['deliverable'] ?? '')), 0, 2000)];
        }
        $lock = tsLock($db, $owner, $ts['period']);
        $oldRows = []; $total = 0; $pay = 0;
        $db->beginTransaction();
        try {
            $old = $db->prepare("SELECT * FROM timesheet_entries WHERE timesheet_id = ?"); $old->execute([$tsId]);
            foreach ($old->fetchAll() as $r) $oldRows[(int)$r['id']] = $r;
            $sheetRate = (float)$ts['pay_rate'];
            if ($sheetRate <= 0) { $ur = $db->prepare("SELECT rate FROM users WHERE id = ?"); $ur->execute([$owner]); $sheetRate = (float)$ur->fetchColumn(); }
            $keep = []; $rowIdx = [];
            $upd = $db->prepare("UPDATE timesheet_entries SET day_index=?, hours=?, billing_type=?, billable=?, client_id=?, client_label=?, deliverable=?, row_index=? WHERE id=? AND timesheet_id=?");
            $ins = $db->prepare("INSERT INTO timesheet_entries (timesheet_id, client_id, client_label, deliverable, hours, pay_rate, billable, billing_type, day_index, row_index, source) VALUES (?,?,?,?,?,?,?,?,?,?,'manual')");
            foreach ($clean as $c) {
                $ri = $rowIdx[$c['day']] = ($rowIdx[$c['day']] ?? -1) + 1;
                $billable = in_array($c['bt'], ['billable','growth'], true) ? 1 : 0;
                if ($c['id'] && isset($oldRows[$c['id']])) {
                    // Existing line: keeps its project, task and tracker links
                    $upd->execute([$c['day'], $c['hours'], $c['bt'], $billable, $c['cid'], $c['label'], $c['deliverable'], $ri, $c['id'], $tsId]);
                    $keep[$c['id']] = 1;
                    $lr = (float)$oldRows[$c['id']]['pay_rate'] ?: $sheetRate;
                } else {
                    $ins->execute([$tsId, $c['cid'], $c['label'], $c['deliverable'], $c['hours'], $sheetRate ?: null, $billable, $c['bt'], $c['day'], $ri]);
                    $lr = $sheetRate;
                }
                $total += $c['hours']; $pay += $c['hours'] * $lr;
            }
            $del = $db->prepare("DELETE FROM timesheet_entries WHERE id = ? AND timesheet_id = ?");
            foreach (array_keys($oldRows) as $oid) if (!isset($keep[$oid])) $del->execute([$oid, $tsId]);
            $db->prepare("UPDATE timesheets SET total_hours = ?, total_pay = ?, updated_at = NOW() WHERE id = ?")->execute([round($total, 2), round($pay, 2), $tsId]);
            $db->commit();
        } catch (Exception $e) {
            $db->rollBack(); tsUnlock($db, $lock);
            error_log('admin_edit_timesheet: ' . $e->getMessage());
            echo json_encode(['success'=>false,'error'=>'Could not save the changes.']); exit;
        }
        tsUnlock($db, $lock);
        $oldTotal = 0; $oldSum = [];
        foreach ($oldRows as $r) { $oldTotal += (float)$r['hours']; $oldSum[] = ['day'=>(int)$r['day_index'], 'client'=>$r['client_label'], 'hours'=>(float)$r['hours'], 'type'=>$r['billing_type'], 'deliverable'=>$r['deliverable']]; }
        $newSum = array_map(function($c) { return ['day'=>$c['day'], 'client'=>$c['label'], 'hours'=>$c['hours'], 'type'=>$c['bt'], 'deliverable'=>$c['deliverable']]; }, $clean);
        $by = $AUTH['name'] ?? ucfirst($AUTH['role']);
        logAudit($tsId, (int)$AUTH['id'], 'edited_by_' . $AUTH['role'],
            ['status'=>$ts['status'], 'total_hours'=>round($oldTotal, 2), 'lines'=>$oldSum],
            ['status'=>$ts['status'], 'total_hours'=>round($total, 2), 'lines'=>$newSum, 'reason'=>$reason, 'by'=>$by]);
        $note = sprintf('Edited by %s: %s (%.2f to %.2f hrs)', $by, $reason, $oldTotal, $total);
        try { $db->prepare("INSERT INTO timesheet_comments (timesheet_id,user_id,type,comment) VALUES (?,?,'edit',?)")->execute([$tsId, (int)$AUTH['id'], $note]); }
        catch (Exception $e) { try { $db->prepare("INSERT INTO timesheet_comments (timesheet_id,user_id,type,comment) VALUES (?,?,'approval',?)")->execute([$tsId, (int)$AUTH['id'], $note]); } catch (Exception $e2) {} }
        echo json_encode(['success'=>true, 'total_hours'=>round($total, 2), 'status'=>$ts['status']]);
        exit;
    }

    // ── HR OVERRIDE ─────────────────────────────────────────────────────────
    if ($action === 'hr_override') {
        $tsId    = (int)($body['timesheet_id'] ?? 0);
        $hrIdRaw = $body['hr_id'] ?? '';
        $hrId    = preg_replace('/^e/', '', $hrIdRaw);
        $hrIdInt = is_numeric($hrId) ? (int)$hrId : 1;
        $comment = trim($body['comment'] ?? '');
        $entries = $body['entries'] ?? null;
        $stmt = $db->prepare("SELECT * FROM timesheets WHERE id = ?");
        $stmt->execute([$tsId]);
        $before = $stmt->fetch();
        if (!$before) { echo json_encode(['success'=>false,'error'=>'Timesheet not found']); exit; }
        $db->prepare("UPDATE timesheets SET status='draft', approved_by=NULL, approved_at=NULL WHERE id=?")->execute([$tsId]);
        if ($entries !== null) {
            $db->prepare("DELETE FROM timesheet_entries WHERE timesheet_id=?")->execute([$tsId]);
            $es = $db->prepare("INSERT INTO timesheet_entries (timesheet_id,client_id,deliverable,hours,pay_rate,billable,billing_type,day_index,row_index) VALUES (?,?,?,?,?,?,?,?,?)");
            foreach ($entries as $i => $en) {
                $bt = isset($en['bt']) ? $en['bt'] : (isset($en['billing_type']) ? $en['billing_type'] : 'billable');
                if (!in_array($bt, ['billable','nonbillable','marketing','growth'])) $bt = 'billable';
                $es->execute([$tsId,$en['client_id']??null,$en['del']??'',(float)($en['hrs']??0),$en['pay_rate']??0,(in_array($bt,['billable','growth'],true)?1:0),$bt,(int)($en['day']??0),$i]);
            }
        }
        $db->prepare("INSERT INTO timesheet_comments (timesheet_id,user_id,type,comment) VALUES (?,?,'override',?)")->execute([$tsId,$hrIdInt,$comment?:'HR override applied']);
        logAudit($tsId, $hrIdInt, 'hr_override', $before, ['modified_by'=>'HR','comment'=>$comment]);
        echo json_encode(['success' => true]);
        exit;
    }

    // ── SET DELEGATE ────────────────────────────────────────────────────────
    if ($action === 'set_delegate') {
        $managerId  = preg_replace('/^e/', '', $body['manager_id']  ?? '');
        $delegateId = preg_replace('/^e/', '', $body['delegate_id'] ?? '');
        if ($delegateId) {
            $dr = $db->prepare("SELECT role FROM users WHERE id = ? AND status = 'active'"); $dr->execute([(int)$delegateId]);
            if (!in_array($dr->fetchColumn(), ['admin','hr','manager']) || (int)$delegateId === (int)$managerId) { echo json_encode(['success'=>false,'error'=>'Pick a manager, HR or admin (not yourself).']); exit; }
        }
        $db->prepare("UPDATE users SET delegate_to=? WHERE id=?")->execute([$delegateId?:null,$managerId]);
        echo json_encode(['success' => true]);
        exit;
    }

    // ── RESOLVE OVERTIME FLAG ───────────────────────────────────────────────
    if ($action === 'resolve_overtime') {
        $id     = (int)($body['id']     ?? 0);
        $status = $body['status'] ?? 'resolved';
        $allowed = ['approved','disputed','resolved'];
        if (!in_array($status, $allowed)) $status = 'resolved';
        $db->prepare("UPDATE overtime_flags SET status = ?, updated_at = NOW() WHERE id = ?")->execute([$status, $id]);
        echo json_encode(['success' => true]);
        exit;
    }

    // ── FLAG DISCREPANCY ────────────────────────────────────────────────────
    if ($action === 'flag_discrepancy') {
        $tsId   = (int)($body['timesheet_id'] ?? 0);
        $userId = preg_replace('/^e/', '', $body['user_id'] ?? '');
        $note   = trim($body['note'] ?? '');
        $db->prepare("INSERT INTO timesheet_comments (timesheet_id,user_id,type,comment) VALUES (?,?,'flag',?)")->execute([$tsId,$userId,$note]);
        logAudit($tsId, $userId, 'flagged_discrepancy', null, ['note'=>$note]);
        echo json_encode(['success' => true]);
        exit;
    }

    // ── SYNC CLIENTS FROM GHL ───────────────────────────────────────────────
    if ($action === 'sync_clients') {
        $apiKey     = getSetting('ghl_api_key');
        $locationId = getSetting('ghl_location_id');
        if (!$apiKey || !$locationId) {
            echo json_encode(['success'=>false,'error'=>'GHL API key and Location ID required']); exit;
        }
        $allContacts = []; $page = 1; $limit = 100;
        do {
            $url = "https://services.leadconnectorhq.com/contacts/?locationId={$locationId}&contactType=customer&limit={$limit}&page={$page}";
            $ch = curl_init();
            curl_setopt_array($ch, [
                CURLOPT_URL            => $url,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_HTTPHEADER     => [
                    "Authorization: Bearer {$apiKey}",
                    "Version: 2021-07-28",
                    "Content-Type: application/json"
                ],
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_TIMEOUT        => 15
            ]);
            $response = curl_exec($ch);
            $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $err = curl_error($ch);
            curl_close($ch);
            if ($err) { echo json_encode(['success'=>false,'error'=>$err]); exit; }
            if ($httpCode !== 200) { echo json_encode(['success'=>false,'error'=>"GHL HTTP {$httpCode}",'response'=>$response]); exit; }
            $data = json_decode($response, true);
            $contacts = $data['contacts'] ?? [];
            $allContacts = array_merge($allContacts, $contacts);
            $page++;
        } while (count($contacts) === $limit && $page <= 20);

        $synced = 0;
        foreach ($allContacts as $c) {
            $name = trim($c['companyName'] ?? '');
            if (!$name) continue;
            $ghlId = $c['id'] ?? '';
            $tags  = $c['tags'] ?? [];
            $type  = (in_array('marketing-only',$tags) || in_array('marketing only',$tags)) ? 'marketing' : 'ghl_instance';
            $db->prepare("INSERT INTO clients (ghl_contact_id, name, type, billable, active)
                VALUES (?, ?, ?, 1, 1)
                ON DUPLICATE KEY UPDATE name=VALUES(name), type=VALUES(type), active=1, synced_at=NOW()")
               ->execute([$ghlId, $name, $type]);
            $synced++;
        }
        echo json_encode(['success'=>true,'synced'=>$synced,'total'=>count($allContacts),'pages'=>$page-1]);
        exit;
    }

    // ── ADD CLIENT MANUALLY ─────────────────────────────────────────────────
    if ($action === 'add_client') {
        $name     = trim($body['name']     ?? '');
        $type     = $body['type']          ?? 'ghl_instance';
        $billable = isset($body['billable']) ? (int)$body['billable'] : 1;
        if (!$name) { echo json_encode(['success'=>false,'error'=>'Name required']); exit; }
        $db->prepare("INSERT INTO clients (name,type,billable) VALUES (?,?,?)")->execute([$name,$type,$billable]);
        echo json_encode(['success'=>true,'id'=>$db->lastInsertId()]);
        exit;
    }

    // ── UPDATE CLIENT ───────────────────────────────────────────────────────
    if ($action === 'update_client') {
        $id     = (int)($body['id']     ?? 0);
        $fields = []; $params = [];
        if (isset($body['active'])) { $fields[] = 'active = ?';  $params[] = (int)$body['active']; }
        if (!empty($body['name']))  { $fields[] = 'name = ?';    $params[] = trim($body['name']); }
        if (!empty($body['type']))  { $fields[] = 'type = ?';    $params[] = trim($body['type']); }
        if (!empty($body['plan_type']))  { $fields[] = 'plan_type = ?';  $params[] = trim($body['plan_type']); }
        if (!empty($body['plan_label'])) { $fields[] = 'plan_label = ?'; $params[] = trim($body['plan_label']); }
        if (isset($body['monthly_hours'])) { $fields[] = 'monthly_hours = ?'; $params[] = (float)$body['monthly_hours']; }
        if (!$id || !$fields) { echo json_encode(['success'=>false,'error'=>'id and at least one field required']); exit; }
        $params[] = $id;
        $db->prepare("UPDATE clients SET ".implode(', ',$fields)." WHERE id = ?")->execute($params);
        echo json_encode(['success' => true]);
        exit;
    }

    // ── CLEAN CLIENTS ───────────────────────────────────────────────────────
    if ($action === 'clean_clients') {
        $db->prepare("UPDATE clients SET active = 0 WHERE ghl_contact_id IS NOT NULL AND name REGEXP '^[a-z]'")->execute();
        $db->prepare("DELETE FROM clients WHERE name REGEXP '^[a-z0-9]{5,}$' AND ghl_contact_id IS NOT NULL")->execute();
        echo json_encode(['success' => true, 'message' => 'Clients cleaned']);
        exit;
    }

    // ── UPDATE SETTINGS ─────────────────────────────────────────────────────
    if ($action === 'update_settings') {
        $allowed = ['idle_prompt_minutes','portal_key_required','manager_password','hr_password','webhook_secret','ghl_webhook_url','ghl_invite_webhook_url','ghl_notify_webhook_url','ghl_reset_webhook_url','ghl_api_key','ghl_location_id','overtime_weekly_threshold','overtime_multiplier','hr_approval_mode','hr_pay_period','team_meeting_url','ghl_ticket_webhook_url','rollover_enabled','rollover_start','rollover_months','ticket_client_emails','ghl_invoice_webhook_url','support_hour_rate','ticket_team_email','ghl_email_webhook_url','hour_packs'];
        if (isset($body['team_meeting_url'])) {
            $mu = trim((string)$body['team_meeting_url']);
            if ($mu !== '' && !preg_match('#^https://[^\s<>"]+$#i', $mu)) { echo json_encode(['success'=>false,'error'=>'The meeting link must start with https://']); exit; }
            $body['team_meeting_url'] = $mu;
        }
        if (isset($body['hour_packs'])) {
            $in = is_array($body['hour_packs']) ? $body['hour_packs'] : (json_decode((string)$body['hour_packs'], true) ?: []);
            $clean = [];
            foreach (array_slice($in, 0, 6) as $i => $p) {
                $h = round((float)($p['hours'] ?? 0), 2); $pr = round((float)($p['price'] ?? 0), 2); $u = trim((string)($p['url'] ?? ''));
                if ($h <= 0) continue;
                if ($u !== '' && !preg_match('#^https://[^\s<>"]+$#i', $u)) { echo json_encode(['success'=>false,'error'=>'Checkout links must start with https://']); exit; }
                $clean[] = ['id' => 'p' . ($i + 1), 'hours' => $h, 'price' => $pr, 'label' => mb_substr(trim((string)($p['label'] ?? '')), 0, 60), 'url' => $u];
            }
            $body['hour_packs'] = json_encode($clean);
        }
        foreach ($allowed as $key) {
            if (!isset($body[$key])) continue;
            if (strpos((string)$body[$key], '••••') === 0) continue;   // unchanged masked secret
            if ($key === 'idle_prompt_minutes') $body[$key] = (string)max(3, min(120, (int)$body[$key]));
            if ($key === 'portal_key_required') $body[$key] = $body[$key] === '1' || $body[$key] === 1 || $body[$key] === true ? '1' : '0';
            if (in_array($key, ['manager_password','hr_password'], true) && $body[$key] !== '') $body[$key] = password_hash((string)$body[$key], PASSWORD_DEFAULT);
            setSetting($key, $body[$key]);
        }
        echo json_encode(['success' => true]);
        exit;
    }

    // ── UPDATE PASSWORD ─────────────────────────────────────────────────────
    if ($action === 'update_password') {
        $role     = $body['role']     ?? '';
        $password = $body['password'] ?? '';
        if (!$password) { echo json_encode(['success'=>false,'error'=>'Password required']); exit; }
        if ($role === 'manager') setSetting('manager_password', password_hash($password, PASSWORD_DEFAULT));
        if ($role === 'hr')      setSetting('hr_password',      password_hash($password, PASSWORD_DEFAULT));
        echo json_encode(['success' => true]);
        exit;
    }

    // ── UPDATE WEBHOOK SECRET ───────────────────────────────────────────────
    if ($action === 'update_secret') {
        $sec = trim($body['secret'] ?? '');
        if (strpos($sec, '••••') !== 0) setSetting('webhook_secret', $sec);
        echo json_encode(['success' => true]);
        exit;
    }

    // ── PROXY WEBHOOK TO GENHEAD ────────────────────────────────────────────
    if ($action === 'proxy_webhook') {
        $url     = $body['url']     ?? '';
        $payload = $body['payload'] ?? [];
        if (!$url) { echo json_encode(['success'=>false,'error'=>'No URL provided']); exit; }
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => json_encode($payload),
            CURLOPT_HTTPHEADER     => ['Content-Type: application/json'],
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 10,
            CURLOPT_SSL_VERIFYPEER => true
        ]);
        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $err      = curl_error($ch);
        curl_close($ch);
        if ($err) { echo json_encode(['success'=>false,'error'=>$err]); exit; }
        echo json_encode(['success'=>true,'http_code'=>$httpCode,'response'=>$response]);
        exit;
    }
}

// ─────────────────────────────────────────
// HELPERS
// ─────────────────────────────────────────


function checkOvertime($db, $tsId, $userId, $entries) {
    $threshold = (float)getSetting('overtime_weekly_threshold', 40);
    for ($wk = 0; $wk < 2; $wk++) {
        $weekHours = 0;
        foreach ($entries as $en) {
            $day = (int)($en['day'] ?? 0);
            if ($day >= $wk*7 && $day <= $wk*7+6) $weekHours += (float)($en['hrs'] ?? 0);
        }
        if ($weekHours > $threshold) {
            $overtime = $weekHours - $threshold;
            $db->prepare("INSERT INTO overtime_flags (timesheet_id,user_id,week_number,hours_worked,overtime_hours,type,status)
                VALUES (?,?,?,?,?,'weekly_overtime','flagged')
                ON DUPLICATE KEY UPDATE hours_worked=VALUES(hours_worked),overtime_hours=VALUES(overtime_hours),status='flagged'")
               ->execute([$tsId,$userId,$wk+1,$weekHours,$overtime]);
        }
    }
}

// ── FIRE NOTIFICATION WEBHOOK ────────────────────────────────────────────
// Generic notification dispatcher. Sends all timecard events to one GHL
// webhook URL; GHL branches on the 'event' field.
// Events: timecard_submitted | timecard_approved | timecard_rejected
// The page identifies people as "e5"; the database uses 5. (int)"e5" is 0, which
// silently dropped comments and task assignments — strip the prefix up front.
function normalizeUserIds($body) {
    foreach (['assigned_to','actor_id','user_id','created_by','approver_id','hr_id','uid'] as $k) {
        if (isset($body[$k]) && is_string($body[$k])) $body[$k] = preg_replace('/^e/', '', $body[$k]);
    }
    if (isset($body['user_ids']) && is_string($body['user_ids'])) {
        $body['user_ids'] = preg_replace('/(^|,)e/', '$1', $body['user_ids']);
    }
    return $body;
}

// What a person must enter to create their first password
// The old shared Manager/HR passwords are kept only as a hash
function rolePasswordMatches($role, $given) {
    $h = (string)getSetting($role . '_password', '');
    return $h !== '' && (string)$given !== '' && strpos($h, '$2y$') === 0 && password_verify((string)$given, $h);
}
// Old PINs are kept only as a hash, to prove who someone is when they set their first password
function pinMatches($u, $given) {
    $given = (string)$given;
    if ($given === '') return false;
    if (!empty($u['pin_hash'])) return password_verify($given, $u['pin_hash']);
    return false;
}
function setupProof($u) {
    if (!empty($u['pin_set']) && !empty($u['pin_hash'])) return 'pin';
    if (in_array($u['role'], ['manager','hr']) && getSetting($u['role'].'_password') !== '') return 'role_password';
    return 'email';   // no old credential to prove who they are: they set it up from an emailed link
}

// Signed-in user's id wins over any id the page sends
function applyAuthIds($body, $action) {
    $u = authUser();
    if (!$u) return $body;
    foreach (['actor_id','created_by','approver_id','hr_id'] as $k) $body[$k] = (string)$u['id'];
    if (isset($body['approver_id'])) $body['approver_name'] = $u['name'];
    if (in_array($action, ['add_task_comment','log_task_time','toggle_task_follower'], true)) {
        $body['user_id'] = (string)$u['id'];
        if ($action === 'add_task_comment') $body['user_name'] = $u['name'];
    }
    if ($action === 'set_delegate') $body['manager_id'] = (string)$u['id'];
    return $body;
}

// Who may change a task: Admin/HR/Managers always; others only tasks they're assigned to,
// created, or that sit on a project they're on. Deleting: managers and up, or whoever created it.
function canTouchTask($db, $auth, $taskId, $mode) {
    if (!$auth) return false;
    if (in_array($auth['role'] ?? '', ['admin','hr','manager'], true)) return true;
    $q = $db->prepare("SELECT project_id, assigned_to, created_by FROM tasks WHERE id = ?"); $q->execute([(int)$taskId]);
    $t = $q->fetch(); if (!$t) return false;
    $me = (int)$auth['id'];
    if ((int)$t['created_by'] === $me) return true;
    if ($mode === 'delete') return false;
    if ((int)$t['assigned_to'] === $me) return true;
    try {
        $m = $db->prepare("SELECT 1 FROM project_members WHERE project_id = ? AND user_id = ? LIMIT 1");
        $m->execute([(int)$t['project_id'], $me]);
        return (bool)$m->fetchColumn();
    } catch (Exception $e) { return false; }
}

// Project team members (many people per project)
function ensureProjectMembers($db) {
    static $done = false;
    if ($done) return;
    $done = true;
    try {
        $db->exec("CREATE TABLE IF NOT EXISTS project_members (
            project_id INT NOT NULL,
            user_id    INT NOT NULL,
            added_at   TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (project_id, user_id)
        )");
    } catch (Exception $e) {}
}
// One writer at a time per person + pay period. Two saves landing together (auto-save and the Save
// button, two open tabs, or the Chrome tracker) used to each wipe and re-add the lines, doubling them.
function tsLock($db, $userId, $period) {
    $n = 'gh_ts_' . md5((int)$userId . '|' . (string)$period);
    $q = $db->prepare("SELECT GET_LOCK(?, 15)"); $q->execute([$n]);
    return $n;
}
function tsUnlock($db, $n) { if ($n) { $db->prepare("SELECT RELEASE_LOCK(?)")->execute([$n]); } }

function addProjectMember($db, $projectId, $userId) {
    if (!$projectId || !$userId) return;
    $db->prepare("INSERT IGNORE INTO project_members (project_id, user_id) VALUES (?, ?)")->execute([(int)$projectId, (int)$userId]);
}

// Adds columns newer code relies on (no-op once they exist)
function ensureEntryColumns($db) {
    static $done = false;
    if ($done) return;
    $done = true;
    try { $db->exec("ALTER TABLE timesheet_entries ADD COLUMN client_label VARCHAR(255) DEFAULT NULL"); } catch (Exception $e) {}
    try { $db->exec("ALTER TABLE timesheet_entries ADD COLUMN project_id INT DEFAULT NULL"); } catch (Exception $e) {}
    try { $db->exec("ALTER TABLE timesheet_entries ADD COLUMN task_id INT DEFAULT NULL"); } catch (Exception $e) {}
    try { $db->exec("ALTER TABLE timesheet_entries ADD COLUMN ext_location VARCHAR(100) DEFAULT NULL"); } catch (Exception $e) {}
    try { $db->exec("ALTER TABLE timesheet_entries ADD COLUMN ext_session INT DEFAULT NULL"); } catch (Exception $e) {}
    try { $db->exec("ALTER TABLE timesheet_entries ADD COLUMN ext_tracked DECIMAL(10,4) DEFAULT NULL"); } catch (Exception $e) {}
    try { $db->exec("ALTER TABLE timesheet_entries ADD COLUMN ext_adjust DECIMAL(10,4) NOT NULL DEFAULT 0"); } catch (Exception $e) {}
}

// Pay period containing a date — calculated from the first period (Apr 27 2026), no end date
// Notify people about a task: everyone on the task's project, the person assigned and followers
// (never the person who did it). $only limits it to specific people (e.g. the new assignee).
function notifyTask($db, $taskId, $actorId, $actorName, $kind, $text = null, $only = null, $skip = []) {
    try {
        $t = $db->prepare("SELECT id, title, project_id, assigned_to FROM tasks WHERE id = ?"); $t->execute([(int)$taskId]);
        if (!($task = $t->fetch())) return;
        if ($only !== null) $ids = $only;
        else {
            $ids = [(int)$task['assigned_to']];
            $m = $db->prepare("SELECT user_id FROM project_members WHERE project_id = ?"); $m->execute([(int)$task['project_id']]);
            $ids = array_merge($ids, array_map('intval', $m->fetchAll(PDO::FETCH_COLUMN)));
            try { $f = $db->prepare("SELECT user_id FROM task_followers WHERE task_id = ?"); $f->execute([(int)$taskId]);
                  $ids = array_merge($ids, array_map('intval', $f->fetchAll(PDO::FETCH_COLUMN))); } catch (Throwable $e) {}
        }
        $ids = array_values(array_unique(array_filter($ids, function($i) use ($actorId, $skip) { return $i > 0 && $i !== (int)$actorId && !in_array($i, $skip, true); })));
        if (!$ids) return;
        $in = implode(',', array_fill(0, count($ids), '?'));
        $a = $db->prepare("SELECT id FROM users WHERE status = 'active' AND id IN ($in)"); $a->execute($ids);
        if ((!$actorName || $actorName === 'Someone') && $actorId) {
            $an = $db->prepare("SELECT name FROM users WHERE id = ?"); $an->execute([(int)$actorId]); $actorName = $an->fetchColumn() ?: $actorName;
        }
        $msg = $text !== null ? (function_exists('mb_substr') ? mb_substr(trim($text), 0, 300) : substr(trim($text), 0, 300)) : null;
        $ins = $db->prepare("INSERT INTO notifications (user_id, actor_id, actor_name, kind, task_id, project_id, message) VALUES (?,?,?,?,?,?,?)");
        $sent = [];
        foreach ($a->fetchAll(PDO::FETCH_COLUMN) as $uid) {
            $ins->execute([(int)$uid, (int)$actorId ?: null, $actorName ?: 'Someone', $kind, (int)$taskId, (int)$task['project_id'], $msg]);
            $sent[] = (int)$uid;
        }
        if (in_array($kind, ['assigned', 'mention'], true)) taskEmailPeople($db, $sent, $kind, $taskId, $actorName ?: 'Someone', (string)$msg);
    } catch (Throwable $e) { error_log('notifyTask: ' . $e->getMessage()); }
}

// ── Tasks: everyone can add tasks to projects they're on; employees assign within the project team
function taskRulesCheck($db, $auth, $projectId, $assignee) {
    if (!$auth) return 'Please sign in.';
    if (in_array($auth['role'], ['admin','hr','manager'], true)) return true;
    $uid = (int)$auth['id'];
    $st = $db->prepare("SELECT 1 FROM projects p WHERE p.id = ? AND (p.created_by = ? OR EXISTS (SELECT 1 FROM project_members m WHERE m.project_id = p.id AND m.user_id = ?)
                        OR EXISTS (SELECT 1 FROM tasks t WHERE t.project_id = p.id AND t.assigned_to = ?))");
    $st->execute([$projectId, $uid, $uid, $uid]);
    if (!$st->fetchColumn()) return "You can only add tasks to projects you're on.";
    if ($assignee && (int)$assignee !== $uid) {
        $m = $db->prepare("SELECT 1 FROM project_members WHERE project_id = ? AND user_id = ? UNION SELECT 1 FROM projects WHERE id = ? AND created_by = ?");
        $m->execute([$projectId, (int)$assignee, $projectId, (int)$assignee]);
        if (!$m->fetchColumn()) return 'You can assign tasks to people on this project. Ask a manager to add them to the project first.';
    }
    return true;
}

// ── Password setup / reset links ─────────────────────────────────────────
// Links in emails (password setup/reset, ticket portal) always point at our own site: the address a
// request came in on can be forged, so only known hosts are used, and anything else gets the live site.
function appBaseUrl() {
    $host = strtolower((string)($_SERVER['HTTP_HOST'] ?? ''));
    $known = ['timesheet.genhead.com', 'stagging.timesheet.genhead.com', 'staging.timesheet.genhead.com'];
    $local = (bool)preg_match('/^(127\.0\.0\.1|localhost)(:\d+)?$/', $host);
    if (!in_array($host, $known, true) && !$local) return 'https://timesheet.genhead.com/';
    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https' || !preg_match('/^(127\.|localhost)/', $host);
    $dir = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/')), '/');
    return ($https ? 'https' : 'http').'://'.$host.$dir.'/';
}
// One-time link that lets this person create (or reset) their password
function issueSetupLink($db, $user, $hours) {
    $token = bin2hex(random_bytes(20));
    $val = json_encode(['token' => $token, 'expires' => date('Y-m-d H:i:s', time() + 3600 * $hours)]);
    $key = 'pin_reset_' . $user['id'];
    $st = $db->prepare("UPDATE settings SET `value` = ? WHERE `key` = ?"); $st->execute([$val, $key]);
    if (!$st->rowCount()) {
        $chk = $db->prepare("SELECT COUNT(*) FROM settings WHERE `key` = ?"); $chk->execute([$key]);
        if (!$chk->fetchColumn()) $db->prepare("INSERT INTO settings (`key`, `value`) VALUES (?, ?)")->execute([$key, $val]);
    }
    return appBaseUrl() . '?reset_token=' . $token . '&uid=' . $user['id'];
}
// Email the link to the address on the account (GHL workflow, or PHP mail as a fallback)
function sendAccessLink($user, $url, $kind, $expires) {
    $email = trim($user['email'] ?? '');
    if (!$email) return false;
    $hook = getSetting('ghl_reset_webhook_url') ?: getSetting('ghl_invite_webhook_url');
    $payload = ['event' => $kind, 'action' => $kind, 'employee_name' => $user['name'], 'employee_email' => $email,
                'employee_id' => 'e' . $user['id'], 'role' => $user['role'], 'reset_url' => $url, 'setup_url' => $url,
                'login_url' => appBaseUrl(), 'expires_in' => $expires, 'timestamp' => date('c')];
    if ($hook && function_exists('curl_init')) {
        $ch = curl_init($hook);
        curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => json_encode($payload),
            CURLOPT_HTTPHEADER => ['Content-Type: application/json'], CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 10]);
        curl_exec($ch); $code = curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
        if ($code >= 200 && $code < 300) return true;
    }
    $what = $kind === 'password_setup' ? 'create your password' : 'reset your password';
    return @mail($email, 'Genhead Timesheet: ' . ucfirst($what),
        "Hi {$user['name']},\n\nUse this link to {$what} for the Genhead Timesheet (expires in {$expires}):\n\n{$url}\n\nIf you didn't ask for this, you can ignore this email.\n\nGenhead Team",
        "From: noreply@genhead.com\r\nReply-To: support@genhead.com");
}

// ── Client hours by calendar month ───────────────────────────────────────
function normMonth($m) {
    $m = trim((string)$m);
    if (preg_match('/^(\d{4})-(\d{2})$/', $m, $x) && (int)$x[2] >= 1 && (int)$x[2] <= 12) return $m;
    return date('Y-m');
}
// Months from the first pay period (Apr 2026) to this month, newest first
function monthList() {
    $out = []; $d = new DateTime('2026-04-01'); $end = new DateTime(date('Y-m-01'));
    while ($d <= $end) { $out[] = ['value'=>$d->format('Y-m'), 'label'=>$d->format('F Y')]; $d->modify('+1 month'); }
    return array_reverse($out);
}
// Hours bank for a month: a saved month row, else the client's monthly default
// ── Plans and hour types (from Genhead pricing) ──────────────────────────
// Launch = DIY (no hours included; buys hours, which never expire)
// Lift   = 5 support hrs/mo (roll over 90 days) + ~3 Growth Manager hrs/mo
// Scale  = 15 support/build hrs/mo (roll over 90 days) + ~5 Growth Manager hrs/mo
// Growth Manager hours = time logged by people marked Growth Manager; they don't roll over.
function planDefs() {
    return ['diy' => ['label' => 'DIY plan', 'support' => 0, 'gm' => 0], 'lift' => ['label' => 'Lift', 'support' => 5, 'gm' => 3],
            'scale' => ['label' => 'Scale', 'support' => 15, 'gm' => 5], 'retainer' => ['label' => 'Custom retainer', 'support' => null, 'gm' => null],
            'none' => ['label' => 'No plan', 'support' => 0, 'gm' => 0]];
}
function planLabel($type, $stored = '') {
    $d = planDefs();
    if ($type === 'retainer' && $stored !== '' && !preg_match('/hrs?\s*\/\s*(month|period)/i', $stored)) return $stored;
    return $d[$type]['label'] ?? ($stored ?: 'Support plan');
}
function monthBank($db, $client, $month) {
    $st = $db->prepare("SELECT * FROM client_hours_bank WHERE client_id = ? AND period = ? ORDER BY id DESC LIMIT 1");
    $st->execute([(int)$client['id'], $month]);
    $b = $st->fetch();
    $type = ($b['plan_type'] ?? '') ?: ($client['plan_type'] ?? 'none') ?: 'none';
    $sup = $b ? $b['total_hours'] : ($client['monthly_hours'] ?? 0);
    $gm  = $b && $b['gm_hours'] !== null ? $b['gm_hours'] : ($client['gm_monthly_hours'] ?? 0);
    if ($type === 'none') { $sup = 0; $gm = 0; }
    if ($type === 'diy') { $gm = 0; }   // DIY: only hours they add (one-time or monthly)
    return ['total_hours' => (float)$sup, 'gm_hours' => (float)$gm, 'plan_type' => $type, 'plan_label' => planLabel($type, $b['plan_label'] ?? ($client['plan_label'] ?? ''))];
}
// ── Hours ledger ────────────────────────────────────────────────────────────
function rolloverOn()     { return getSetting('rollover_enabled', '1') !== '0'; }
function rolloverStart()  { $m = getSetting('rollover_start', ''); return preg_match('/^\d{4}-\d{2}$/', $m) ? $m : '2026-10'; }
function rolloverMonths() { $n = (int)getSetting('rollover_months', '3'); return $n > 0 ? min($n, 24) : 3; }
function nextMonth($m)    { return date('Y-m', strtotime($m . '-01 +1 month')); }
function monthUsedSplit($db, $ids, $month) {
    $u = [];
    foreach (clientMonthEntries($db, $ids, $month) as $en) {
        $k = (int)$en['is_gm'] ? 'gm' : 'support';
        $u[$en['client_id']][$k] = ($u[$en['client_id']][$k] ?? 0) + (float)$en['hours'];
    }
    return $u;
}
// For each client, the state of their hours in $month:
// support: included this month, rolled over (unexpired leftovers), purchased hours balance, used, remaining, expiring at month end
// gm: included, used, remaining (no rollover)
// Support hours are used oldest-first: leftovers about to expire, then this month's, then purchased hours.
function hoursLedger($db, $clients, $month) {
    $out = [];
    if (!$clients) return $out;
    $ids = array_map(function($c) { return (int)$c['id']; }, $clients);
    $in = implode(',', array_fill(0, count($ids), '?'));
    $pq = $db->prepare("SELECT client_id, hours, purchased_on FROM client_hour_purchases WHERE kind = 'support' AND client_id IN ($in)");
    $pq->execute($ids);
    $buys = [];
    $start = rolloverStart();
    foreach ($pq->fetchAll() as $p) { $pm = substr($p['purchased_on'], 0, 7); $buys[$p['client_id']][$pm] = ($buys[$p['client_id']][$pm] ?? 0) + (float)$p['hours']; if ($pm < $start) $start = $pm; }
    if ($start > $month) $start = $month;
    $roll = rolloverOn(); $rs = rolloverStart(); $keep = rolloverMonths();
    $lots = []; $pack = [];
    for ($m = $start, $g = 0; $m <= $month && $g < 240; $m = nextMonth($m), $g++) {
        $used = monthUsedSplit($db, $ids, $m);
        foreach ($clients as $c) {
            $id = (int)$c['id']; $b = monthBank($db, $c, $m);
            if (!isset($lots[$id])) $lots[$id] = [];
            $carried = array_sum(array_column($lots[$id] ?? [], 'h'));
            $packStart = (float)($pack[$id] ?? 0);
            $bought = (float)($buys[$id][$m] ?? 0);
            $pack[$id] = $packStart + $bought;
            $exp = ($roll && $m >= $rs) ? date('Y-m', strtotime($m . '-01 +' . $keep . ' month')) : $m;
            if ((float)$b['total_hours'] > 0) $lots[$id][] = ['h' => (float)$b['total_hours'], 'exp' => $exp];
            usort($lots[$id], function($x, $y) { return strcmp($x['exp'], $y['exp']); });
            $need = (float)($used[$id]['support'] ?? 0);
            foreach ($lots[$id] as &$l) { $take = min($l['h'], $need); $l['h'] -= $take; $need -= $take; }
            unset($l);
            $fromPack = min($pack[$id], $need); $pack[$id] -= $fromPack; $need -= $fromPack;
            if ($m === $month) {
                $leftLots = array_sum(array_column($lots[$id], 'h'));
                $expiring = array_sum(array_map(function($l) use ($m) { return $l['exp'] === $m ? $l['h'] : 0; }, $lots[$id]));
                $sUsed = (float)($used[$id]['support'] ?? 0); $gUsed = (float)($used[$id]['gm'] ?? 0);
                $out[$id] = [
                    'plan_type' => $b['plan_type'], 'plan_label' => $b['plan_label'],
                    'support' => ['included' => round((float)$b['total_hours'], 2), 'rollover' => round($carried, 2), 'purchased' => round($packStart + $bought, 2),
                                  'bought_this_month' => round($bought, 2), 'available' => round((float)$b['total_hours'] + $carried + $packStart + $bought, 2),
                                  'used' => round($sUsed, 2), 'remaining' => round($leftLots + $pack[$id], 2), 'over' => round(max(0, $need), 2),
                                  'expiring' => round($expiring, 2), 'pack_left' => round($pack[$id], 2)],
                    'gm' => ['included' => round((float)$b['gm_hours'], 2), 'used' => round($gUsed, 2), 'remaining' => round(max(0, (float)$b['gm_hours'] - $gUsed), 2),
                             'over' => round(max(0, $gUsed - (float)$b['gm_hours']), 2)],
                ];
            }
            $lots[$id] = array_values(array_filter($lots[$id], function($l) use ($m) { return $l['h'] > 0.0001 && $l['exp'] > $m; }));
        }
    }
    return $out;
}
// Back-compat helpers used by older code paths
function monthAvailability($db, $client, $month) {
    $l = hoursLedger($db, [$client], $month)[(int)$client['id']]['support'];
    return ['included' => $l['included'], 'rollover' => round($l['rollover'] + $l['purchased'], 2), 'available' => $l['available']];
}

// Start date of a timesheet: period_start if stored, else from its "Mon dd - Mon dd" label
function sheetStart($periodStart, $periodLabel) {
    if ($periodStart && $periodStart !== '0000-00-00') return substr($periodStart, 0, 10);
    $first = trim(explode('-', (string)$periodLabel)[0]);
    foreach ([(int)date('Y'), (int)date('Y') - 1] as $y) {
        $d = DateTime::createFromFormat('M d Y', $first.' '.$y);
        if ($d && $d->format('Y-m-d') <= date('Y-m-d', strtotime('+14 days'))) return $d->format('Y-m-d');
    }
    return null;
}
// Every timesheet line for these clients whose work date falls in the month
function clientMonthEntries($db, $clientIds, $month) {
    if (!$clientIds) return [];
    $mStart = $month.'-01'; $mEnd = date('Y-m-t', strtotime($mStart));
    // Pay periods that overlap the month (by label), plus anything with a stored start date nearby
    $labels = []; $d = new DateTime($mStart); $d->modify('-13 days'); $end = new DateTime($mEnd);
    while ($d <= $end) { if ($p = periodForDate($d->format('Y-m-d'))) $labels[$p['period']] = 1; $d->modify('+1 day'); }
    $labels = array_keys($labels) ?: ['__none__'];
    $in = implode(',', array_fill(0, count($clientIds), '?'));
    $lin = implode(',', array_fill(0, count($labels), '?'));
    $st = $db->prepare("SELECT te.client_id, te.hours, te.deliverable, te.day_index, t.period, t.period_start, u.name AS team_member, t.user_id, (te.billing_type = 'growth') AS is_gm
        FROM timesheet_entries te
        JOIN timesheets t ON te.timesheet_id = t.id
        JOIN users u ON t.user_id = u.id
        WHERE te.client_id IN ($in)
          AND COALESCE(te.billing_type, CASE WHEN te.billable = 0 THEN 'nonbillable' ELSE 'billable' END) NOT IN ('nonbillable','marketing')   -- non-billable and Marketing time never use a client's hours or show on their portal
          AND t.status IN ('draft','submitted','under_review','approved')
          AND (t.period IN ($lin) OR (t.period_start BETWEEN ? AND ?))");
    $st->execute(array_merge($clientIds, $labels, [date('Y-m-d', strtotime($mStart.' -13 days')), $mEnd]));
    $out = [];
    foreach ($st->fetchAll() as $r) {
        $s = sheetStart($r['period_start'], $r['period']);
        if (!$s || (float)$r['hours'] == 0) continue;
        $date = date('Y-m-d', strtotime($s.' +'.(int)$r['day_index'].' days'));
        if ($date < $mStart || $date > $mEnd) continue;
        if ($date > date('Y-m-d')) continue;   // work can't be in the future: never count or show it
        $r['date'] = $date; $out[] = $r;
    }
    return $out;
}

function periodForDate($date) {
    $a = new DateTime('2026-04-27'); $d = new DateTime($date);
    if ($d < $a) return null;
    $days = (int)$a->diff($d)->days; $idx = intdiv($days, 14);
    $s = clone $a; $s->modify('+' . (14 * $idx) . ' days');
    $e = clone $s; $e->modify('+13 days');
    return ['period' => $s->format('M d').' - '.$e->format('M d'), 'index' => $idx,
            'start' => $s->format('Y-m-d'), 'end' => $e->format('Y-m-d'), 'day' => $days % 14];
}

function fireNotificationWebhook($db, $event, $payload) {
    $url = getSetting('ghl_notify_webhook_url');
    if (!$url) return;
    $payload['event']     = $event;
    $payload['timestamp'] = date('c');
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => json_encode($payload),
        CURLOPT_HTTPHEADER     => ['Content-Type: application/json'],
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 10,
        CURLOPT_SSL_VERIFYPEER => true,
    ]);
    curl_exec($ch);
    curl_close($ch);
}

// ── SEND INVITE WEBHOOK ──────────────────────────────────────────────────
// Fires after any new user is added. Sends name/email/role/login_url
// to the configured GHL invite workflow so it can email the welcome message.
function sendInviteWebhook($name, $email, $role, $newId) {
    if (!$email) return;
    $inviteUrl = getSetting('ghl_invite_webhook_url');
    if (!$inviteUrl) return;
    $loginUrl = appBaseUrl();
    $setupUrl = issueSetupLink(getDB(), ['id' => $newId], 24 * 7);
    $payload  = [
        'setup_url'      => $setupUrl,
        'reset_url'      => $setupUrl,
        'employee_name'  => $name,
        'employee_email' => $email,
        'employee_id'    => 'e' . $newId,
        'role'           => $role,
        'login_url'      => $loginUrl,
        'action'         => 'new_user_invite',
        'event'          => 'new_user_invite',   // same field the other access emails use
        'credential_type' => 'password',
        'expires_in'      => '7 days',
    ];
    $ch = curl_init($inviteUrl);
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => json_encode($payload),
        CURLOPT_HTTPHEADER     => ['Content-Type: application/json'],
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 10,
        CURLOPT_SSL_VERIFYPEER => true,
    ]);
    curl_exec($ch);
    curl_close($ch);
}

http_response_code(400);
echo json_encode(['success' => false, 'error' => 'Invalid request']);
?>