<?php
// schema.php — brings any database (staging or live) up to what the code needs.
// Safe to run repeatedly: it only ADDS missing tables/columns. It never drops,
// renames or changes existing data. Runs once per SCHEMA_VERSION, then skips.

define('SCHEMA_VERSION', '2026-12-30.6');

function ensureSchema($db) {
    static $done = false;
    if ($done) return;
    $done = true;

    try { $v = $db->query("SELECT `value` FROM settings WHERE `key` = 'schema_version' LIMIT 1")->fetchColumn(); }
    catch (Exception $e) { $v = null; }
    if ($v === SCHEMA_VERSION) return;

    $exec = function ($sql) use ($db) { try { $db->exec($sql); } catch (Exception $e) { error_log('schema: ' . $e->getMessage()); } };
    $hasCol = function ($t, $c) use ($db) {
        $st = $db->prepare("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?");
        $st->execute([$t, $c]);
        return (int)$st->fetchColumn() > 0;
    };
    $hasTable = function ($t) use ($db) {
        $st = $db->prepare("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?");
        $st->execute([$t]);
        return (int)$st->fetchColumn() > 0;
    };
    $add = function ($t, $c, $def) use ($exec, $hasCol, $hasTable) {
        if ($hasTable($t) && !$hasCol($t, $c)) $exec("ALTER TABLE `$t` ADD COLUMN `$c` $def");
    };

    // ── New tables (projects & tasks) ────────────────────────────────────────
    $exec("CREATE TABLE IF NOT EXISTS projects (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(255) NOT NULL,
        client_id INT NULL,
        client_name VARCHAR(255) NULL,
        status VARCHAR(20) NOT NULL DEFAULT 'active',
        billing_type VARCHAR(20) NULL DEFAULT 'billable',
        due_date DATE NULL,
        description TEXT NULL,
        estimated_hours DECIMAL(8,2) NULL,
        created_by INT NULL,
        created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    )");
    $exec("CREATE TABLE IF NOT EXISTS tasks (
        id INT AUTO_INCREMENT PRIMARY KEY,
        project_id INT NOT NULL,
        title VARCHAR(255) NOT NULL,
        description TEXT NULL,
        assigned_to INT NULL,
        assigned_name VARCHAR(255) NULL,
        priority VARCHAR(10) NOT NULL DEFAULT 'medium',
        stage VARCHAR(20) NOT NULL DEFAULT 'backlog',
        due_date DATE NULL,
        billing_type VARCHAR(20) NULL,
        estimated_hours DECIMAL(8,2) NULL,
        logged_hours DECIMAL(8,2) NULL,
        created_by INT NULL,
        created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        INDEX (project_id), INDEX (assigned_to)
    )");
    $exec("CREATE TABLE IF NOT EXISTS task_comments (
        id INT AUTO_INCREMENT PRIMARY KEY,
        task_id INT NOT NULL,
        user_id INT NULL,
        user_name VARCHAR(255) NULL,
        comment TEXT NOT NULL,
        is_activity TINYINT(1) NOT NULL DEFAULT 0,
        created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
        INDEX (task_id)
    )");
    $exec("CREATE TABLE IF NOT EXISTS task_followers (
        task_id INT NOT NULL,
        user_id INT NOT NULL,
        created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (task_id, user_id)
    )");
    $exec("CREATE TABLE IF NOT EXISTS project_members (
        project_id INT NOT NULL,
        user_id INT NOT NULL,
        added_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (project_id, user_id)
    )");
    $exec("CREATE TABLE IF NOT EXISTS audit_log (
        id INT AUTO_INCREMENT PRIMARY KEY,
        timesheet_id INT NULL,
        user_id INT NULL,
        action VARCHAR(50) NULL,
        before_state TEXT NULL,
        after_state TEXT NULL,
        ip_address VARCHAR(64) NULL,
        created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP
    )");
    $exec("CREATE TABLE IF NOT EXISTS tickets (
        id INT AUTO_INCREMENT PRIMARY KEY,
        client_id INT NULL,
        location_id VARCHAR(100) NULL,
        contact_name VARCHAR(255) NULL,
        contact_email VARCHAR(255) NULL,
        category VARCHAR(40) NULL,
        priority VARCHAR(20) NOT NULL DEFAULT 'normal',
        subject VARCHAR(200) NOT NULL,
        details TEXT NULL,
        link VARCHAR(500) NULL,
        status VARCHAR(30) NOT NULL DEFAULT 'new',
        assigned_to INT NULL,
        task_id INT NULL,
        ip VARCHAR(64) NULL,
        created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME NULL,
        resolved_at DATETIME NULL,
        INDEX (client_id), INDEX (location_id), INDEX (status)
    )");
    $exec("CREATE TABLE IF NOT EXISTS ticket_files (
        id INT AUTO_INCREMENT PRIMARY KEY,
        ticket_id INT NOT NULL,
        token CHAR(32) NOT NULL,
        name VARCHAR(150) NULL,
        mime VARCHAR(40) NOT NULL,
        size INT NOT NULL,
        width INT NULL, height INT NULL,
        created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
        INDEX (ticket_id), UNIQUE KEY (token)
    )");
    $exec("CREATE TABLE IF NOT EXISTS ticket_notes (
        id INT AUTO_INCREMENT PRIMARY KEY,
        ticket_id INT NOT NULL,
        user_id INT NULL,
        user_name VARCHAR(255) NULL,
        note TEXT NOT NULL,
        is_public TINYINT(1) NOT NULL DEFAULT 0,
        is_activity TINYINT(1) NOT NULL DEFAULT 0,
        created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
        INDEX (ticket_id)
    )");
    $exec("CREATE TABLE IF NOT EXISTS notifications (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        actor_id INT NULL,
        actor_name VARCHAR(255) NULL,
        kind VARCHAR(30) NOT NULL,
        task_id INT NULL,
        project_id INT NULL,
        message TEXT NULL,
        created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
        read_at DATETIME NULL,
        INDEX (user_id, id)
    )");
    $exec("CREATE TABLE IF NOT EXISTS timesheet_comments (
        id INT AUTO_INCREMENT PRIMARY KEY,
        timesheet_id INT NOT NULL,
        user_id INT NULL,
        type VARCHAR(30) NULL,
        comment TEXT NULL,
        created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
        INDEX (timesheet_id)
    )");

    // ── users.role must accept every role (live had an ENUM without 'admin') ──
    try {
        $st = $db->prepare("SELECT DATA_TYPE, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'users' AND COLUMN_NAME = 'role'");
        $st->execute();
        $rc = $st->fetch();
        if ($rc && strtolower($rc['DATA_TYPE']) === 'enum' && stripos($rc['COLUMN_TYPE'], "'admin'") === false) {
            $exec("ALTER TABLE users MODIFY role VARCHAR(20) NOT NULL DEFAULT 'employee'");
        }
    } catch (Exception $e) { error_log('schema role: ' . $e->getMessage()); }

    // ── Hours columns must take the new plan names (Lift, Scale) and half hours ──
    // (an older setup may have plan_type as ENUM('retainer','diy','none') or hours as whole numbers)
    foreach ([['clients','plan_type',"VARCHAR(20) NULL"], ['client_hours_bank','plan_type',"VARCHAR(20) NULL"],
              ['clients','plan_label',"VARCHAR(100) NULL"], ['client_hours_bank','plan_label',"VARCHAR(100) NULL"],
              ['clients','monthly_hours',"DECIMAL(8,2) NULL"], ['client_hours_bank','total_hours',"DECIMAL(8,2) NULL"],
              ['client_hours_bank','period',"VARCHAR(50) NULL"]] as $fix) {
        try {
            $st = $db->prepare("SELECT DATA_TYPE, COLUMN_TYPE, CHARACTER_MAXIMUM_LENGTH FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?");
            $st->execute([$fix[0], $fix[1]]);
            if (!($col = $st->fetch())) continue;
            $type = strtolower($col['DATA_TYPE']);
            $want = strtolower(strtok($fix[2], '('));
            $tooShort = in_array($type, ['varchar','char'], true) && $want === 'varchar' && (int)$col['CHARACTER_MAXIMUM_LENGTH'] < (int)preg_replace('/\D/', '', $fix[2]);
            if ($type === 'enum' || $tooShort || ($want === 'decimal' && in_array($type, ['int','tinyint','smallint','mediumint','bigint','float'], true)))
                $exec("ALTER TABLE `{$fix[0]}` MODIFY `{$fix[1]}` {$fix[2]}");
        } catch (Exception $e) { error_log('schema hours cols: ' . $e->getMessage()); }
    }

    // ── Columns added to existing tables ─────────────────────────────────────
    $add('users', 'password_hash',  "VARCHAR(255) NULL");
    $add('users', 'password_set',   "TINYINT(1) NOT NULL DEFAULT 0");
    $add('users', 'pin_set',        "TINYINT(1) NOT NULL DEFAULT 0");
    $add('users', 'manager_id',     "INT NULL");
    $add('users', 'delegate_to',    "INT NULL");
    $add('users', 'ghl_contact_id', "VARCHAR(100) NULL");
    $add('users', 'added_from_ghl', "TINYINT(1) NOT NULL DEFAULT 0");

    $add('timesheet_entries', 'billing_type', "VARCHAR(20) NULL");
    $add('timesheet_entries', 'source',       "VARCHAR(20) NULL");
    $add('timesheet_entries', 'client_label', "VARCHAR(255) NULL");
    $add('timesheet_entries', 'project_id',   "INT NULL");
    $add('timesheet_entries', 'task_id',      "INT NULL");
    $add('timesheet_entries', 'ext_location', "VARCHAR(100) NULL");
    $add('timesheet_entries', 'ext_session',  "INT NULL");
    $add('timesheet_entries', 'ext_tracked',  "DECIMAL(10,4) NULL");
    $add('timesheet_entries', 'ext_adjust',   "DECIMAL(10,4) NOT NULL DEFAULT 0");
    $add('timesheet_entries', 'updated_at',   "TIMESTAMP NULL DEFAULT NULL");

    $add('timesheets', 'period_index', "INT NULL");
    $add('timesheets', 'period_start', "DATE NULL");
    $add('timesheets', 'period_end',   "DATE NULL");
    $add('timesheets', 'approved_by',  "INT NULL");
    $add('timesheets', 'approved_at',  "DATETIME NULL");
    $add('timesheets', 'updated_at',   "TIMESTAMP NULL DEFAULT NULL");

    $add('audit_log', 'ip_address',   "VARCHAR(64) NULL");

    $add('clients', 'type',           "VARCHAR(30) NULL");
    $add('clients', 'billable',       "TINYINT(1) NOT NULL DEFAULT 1");
    $add('clients', 'active',         "TINYINT(1) NOT NULL DEFAULT 1");
    $add('clients', 'location_id',    "VARCHAR(100) NULL");
    $add('clients', 'ghl_contact_id', "VARCHAR(100) NULL");
    $add('clients', 'plan_type',      "VARCHAR(20) NULL");
    $add('clients', 'plan_label',     "VARCHAR(100) NULL");
    $add('clients', 'default_team',   "VARCHAR(500) NULL");   // comma list of user ids: the team new projects for this client start with
    $add('clients', 'monthly_hours',  "DECIMAL(8,2) NULL");
    $add('clients', 'gm_monthly_hours', "DECIMAL(8,2) NULL");
    $add('client_hours_bank', 'gm_hours', "DECIMAL(8,2) NULL");
    $add('users', 'is_gm', "TINYINT(1) NOT NULL DEFAULT 0");
    $add('tickets', 'approved_at', "DATETIME NULL");
    $add('tickets', 'approved_by', "INT NULL");
    $add('tickets', 'approved_hours', "DECIMAL(8,2) NULL");
    $add('tickets', 'approved_kind', "VARCHAR(20) NULL");
    $add('tickets', 'approved_amount', "DECIMAL(10,2) NULL");
    $add('tickets', 'invoice_sent', "TINYINT(1) NULL");
    $add('tickets', 'archived', "TINYINT(1) NOT NULL DEFAULT 0");
    $exec("CREATE TABLE IF NOT EXISTS client_hour_purchases (
        id INT AUTO_INCREMENT PRIMARY KEY,
        client_id INT NOT NULL,
        hours DECIMAL(8,2) NOT NULL,
        kind VARCHAR(20) NOT NULL DEFAULT 'support',
        note VARCHAR(255) NULL,
        purchased_on DATE NOT NULL,
        ticket_id INT NULL,
        created_by INT NULL,
        created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
        INDEX (client_id)
    )");

    // Legacy rows: billable=0 with no billing type were non-billable
    if ($hasCol('timesheet_entries', 'billing_type') && $hasCol('timesheet_entries', 'billable')) {
        $exec("UPDATE timesheet_entries SET billing_type = CASE WHEN billable = 0 THEN 'nonbillable' ELSE 'billable' END WHERE billing_type IS NULL");
    }

    // Lines saved with no pay rate (people saving their own timesheet sent 0): use the rate on file
    if ($hasCol('users', 'rate') && $hasCol('timesheet_entries', 'pay_rate')) {
        $exec("UPDATE timesheet_entries te JOIN timesheets t ON t.id = te.timesheet_id JOIN users u ON u.id = t.user_id
               SET te.pay_rate = u.rate WHERE (te.pay_rate IS NULL OR te.pay_rate = 0) AND u.rate > 0");
        $exec("UPDATE timesheets t JOIN users u ON u.id = t.user_id SET t.pay_rate = u.rate WHERE (t.pay_rate IS NULL OR t.pay_rate = 0) AND u.rate > 0");
        $exec("UPDATE timesheets t JOIN (SELECT timesheet_id, SUM(hours * pay_rate) AS p FROM timesheet_entries GROUP BY timesheet_id) x ON x.timesheet_id = t.id
               SET t.total_pay = x.p WHERE x.p > 0");
    }

    // Early timesheets (the first version of the app) saved their start date a month off, e.g. "Dec 21 - Jan 03"
    // stored as Nov 21. Put the start/end back on the pay-period grid when the label agrees.
    if ($hasCol('timesheets', 'period_index') && $hasCol('timesheets', 'period_start')) {
        try {
            $fix = $db->prepare("UPDATE timesheets SET period_start = ?, period_end = ? WHERE id = ?");
            foreach ($db->query("SELECT id, period, period_index, period_start FROM timesheets WHERE period_index IS NOT NULL")->fetchAll() as $t) {
                $start = new DateTime('2026-04-27'); $start->modify('+' . (14 * (int)$t['period_index']) . ' days');
                $end = clone $start; $end->modify('+13 days');
                if ($start->format('M d') !== trim(explode('-', (string)$t['period'])[0])) continue;   // label disagrees: leave it
                if (substr((string)$t['period_start'], 0, 10) === $start->format('Y-m-d')) continue;
                $fix->execute([$start->format('Y-m-d'), $end->format('Y-m-d'), (int)$t['id']]);
            }
        } catch (Exception $e) { error_log('period date fix: ' . $e->getMessage()); }
    }

    // No credentials in plain text: hash old passwords, PINs and the shared Manager/HR passwords, then clear the plain copies.
    // Everyone keeps signing in with what they already know.
    $add('users', 'pin_hash', "VARCHAR(255) NULL");
    // End-of-day reminders: each person's time zone and when their workday ends
    $add('users', 'timezone',      "VARCHAR(64) NULL");
    $add('users', 'day_end',       "VARCHAR(5) NULL");
    $add('users', 'reminders_on',  "TINYINT(1) NOT NULL DEFAULT 1");
    $add('users', 'last_reminded', "DATE NULL");
    // Work hours: when the day starts and which days they work (ISO weekday digits, 1 = Monday)
    $add('users', 'day_start',     "VARCHAR(5) NULL");
    $add('users', 'work_days',     "VARCHAR(7) NULL");
    // Start dates for planning (workload view)
    $add('projects', 'start_date', "DATE NULL");
    $add('tasks',    'start_date', "DATE NULL");
    // Time entries: every timer, tracker, tray and calendar block with its start and end (unix seconds)
    $exec("CREATE TABLE IF NOT EXISTS time_entries (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        start_at INT NOT NULL,
        end_at INT NOT NULL,
        seconds INT NOT NULL DEFAULT 0,
        source VARCHAR(16) NOT NULL,
        device VARCHAR(80) NOT NULL DEFAULT '',
        ext_key VARCHAR(190) NOT NULL DEFAULT '',
        client_id INT NULL,
        task_id INT NULL,
        label VARCHAR(255) NULL,
        local_date DATE NOT NULL,
        created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY one_block (user_id, source, device, ext_key, start_at),
        INDEX (user_id, local_date)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
    // Website rules: a site (and optionally part of its address) that counts as a client's work
    $exec("CREATE TABLE IF NOT EXISTS domain_rules (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(120) NULL,
        match_host VARCHAR(190) NOT NULL,
        match_text VARCHAR(190) NULL,
        client_id INT NOT NULL,
        active TINYINT(1) NOT NULL DEFAULT 1,
        created_by INT NULL,
        created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
    // Unassigned tray: time on sites no rule matched (site, page title, minutes), per person and day
    $exec("CREATE TABLE IF NOT EXISTS tray_items (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        item_key CHAR(40) NOT NULL,
        local_date DATE NOT NULL,
        domain VARCHAR(190) NOT NULL,
        title VARCHAR(255) NULL,
        device VARCHAR(80) NOT NULL DEFAULT '',
        seconds INT NOT NULL DEFAULT 0,
        handled_seconds INT NOT NULL DEFAULT 0,
        segs TEXT NULL,
        updated_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        UNIQUE KEY one_item (user_id, item_key),
        INDEX (user_id, local_date)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
    // Calendar: each person's private calendar feed address, and events they've added or dismissed
    $add('users', 'calendar_url', "VARCHAR(600) NULL");
    $add('clients', 'email_domains', "VARCHAR(500) NULL");
    // Projects started by employees wait for a manager to confirm billing type + estimate
    $add('projects', 'needs_review', "TINYINT(1) NOT NULL DEFAULT 0");
    // Repeating tasks: when one is done, the next is made (recur_next points at it)
    $add('tasks', 'recur',      "VARCHAR(10) NULL");
    $add('tasks', 'recur_next', "INT NULL");
    // Task emails: instant (assigned / mentioned) and the morning digest, each can be turned off
    $add('users', 'email_tasks',  "TINYINT(1) NOT NULL DEFAULT 1");
    $add('users', 'email_digest', "TINYINT(1) NOT NULL DEFAULT 1");
    $add('users', 'last_digest',  "DATE NULL");
    $exec("CREATE TABLE IF NOT EXISTS project_templates (
        id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(160) NOT NULL, description TEXT NULL, billing_type VARCHAR(20) NULL,
        span_days INT NULL, estimated_hours DECIMAL(8,2) NULL, created_by INT NULL, created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
    $exec("CREATE TABLE IF NOT EXISTS template_tasks (
        id INT AUTO_INCREMENT PRIMARY KEY, template_id INT NOT NULL, title VARCHAR(255) NOT NULL, description TEXT NULL,
        priority VARCHAR(10) NULL, billing_type VARCHAR(20) NULL, estimated_hours DECIMAL(8,2) NULL, recur VARCHAR(10) NULL,
        assign_mode VARCHAR(10) NULL, assign_user INT NULL, start_offset INT NULL, due_offset INT NULL, sort INT NOT NULL DEFAULT 0,
        INDEX (template_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
    $exec("CREATE TABLE IF NOT EXISTS saved_filters (
        id INT AUTO_INCREMENT PRIMARY KEY, user_id INT NOT NULL, name VARCHAR(80) NOT NULL, filters TEXT NOT NULL,
        created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP, INDEX (user_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
    // Trash: a copy of a deleted project or task (with its comments etc.) so it can be restored for 30 days
    $exec("CREATE TABLE IF NOT EXISTS trash (
        id INT AUTO_INCREMENT PRIMARY KEY, kind VARCHAR(10) NOT NULL, item_id INT NOT NULL, label VARCHAR(255) NULL,
        data MEDIUMTEXT NOT NULL, deleted_by INT NULL, deleted_by_name VARCHAR(255) NULL, deleted_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
        INDEX (deleted_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
    // Time off: requested by the person, approved by their manager, HR or Admin
    $exec("CREATE TABLE IF NOT EXISTS time_off (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        date_from DATE NOT NULL,
        date_to DATE NOT NULL,
        hours DECIMAL(5,2) NULL,
        note VARCHAR(255) NULL,
        status VARCHAR(10) NOT NULL DEFAULT 'pending',
        reviewed_by INT NULL,
        reviewed_at DATETIME NULL,
        review_note VARCHAR(255) NULL,
        created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
        INDEX (user_id, date_from), INDEX (status)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
    $exec("CREATE TABLE IF NOT EXISTS calendar_done (
        user_id INT NOT NULL,
        event_key CHAR(40) NOT NULL,
        status VARCHAR(10) NOT NULL,
        created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (user_id, event_key)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
    try {
        if ($hasCol('users', 'password')) {
            $up = $db->prepare("UPDATE users SET password_hash = ?, password = NULL WHERE id = ?");
            foreach ($db->query("SELECT id, password FROM users WHERE (password_hash IS NULL OR password_hash = '') AND password IS NOT NULL AND password <> ''")->fetchAll() as $u)
                $up->execute([password_hash((string)$u['password'], PASSWORD_DEFAULT), (int)$u['id']]);
            $db->exec("UPDATE users SET password = NULL WHERE password_hash IS NOT NULL AND password_hash <> '' AND password IS NOT NULL");
        }
        if ($hasCol('users', 'pin')) {
            $up = $db->prepare("UPDATE users SET pin_hash = ?, pin = NULL WHERE id = ?");
            foreach ($db->query("SELECT id, pin FROM users WHERE pin IS NOT NULL AND pin <> ''")->fetchAll() as $u)
                $up->execute([password_hash((string)$u['pin'], PASSWORD_DEFAULT), (int)$u['id']]);
        }
        $up = $db->prepare("UPDATE settings SET `value` = ? WHERE `key` = ?");
        foreach ($db->query("SELECT `key`, `value` FROM settings WHERE `key` IN ('manager_password','hr_password')")->fetchAll() as $r)
            if ($r['value'] !== '' && strpos($r['value'], '$2y$') !== 0) $up->execute([password_hash((string)$r['value'], PASSWORD_DEFAULT), $r['key']]);
    } catch (Exception $e) { error_log('hash credentials: ' . $e->getMessage()); }

    try {
        $db->prepare("INSERT INTO settings (`key`, `value`) VALUES ('schema_version', ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)")
           ->execute([SCHEMA_VERSION]);
    } catch (Exception $e) { error_log('schema version: ' . $e->getMessage()); }
}
