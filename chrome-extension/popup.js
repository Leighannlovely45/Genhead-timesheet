// Genhead Time Tracker v2 — popup
const API = 'https://timesheet.genhead.com/api.php';
const $ = id => document.getElementById(id);
const send = msg => chrome.runtime.sendMessage(msg);
const esc = s => String(s == null ? '' : s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const fmtClock = s => { s = Math.max(0, Math.floor(s)); return `${Math.floor(s / 3600)}:${String(Math.floor(s % 3600 / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`; };
const fmtH = h => { h = Number(h) || 0; return h >= 1 ? h.toFixed(2) + ' h' : Math.round(h * 60) + ' min'; };

const REASONS = {
  tracking: 'Tracking',
  signed_out: 'Signed out',
  idle: 'Paused — no activity for 2 minutes',
  locked: 'Paused — computer locked',
  chrome_not_focused: 'Paused — Chrome is in the background',
  not_in_subaccount: 'Not in a client sub-account',
  agency_account: "Paused — Genhead's own account isn't client time",
  timer_running: 'Automatic tracking is paused while your timer runs',
  tray: 'Not matched to a client — going to your Unassigned tray'
};
const esc2 = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
$('ver').textContent = 'Version ' + chrome.runtime.getManifest().version;

let status = null, ctx = null, ticker = null, tmTicker = null, tmOpts = null, tmPick = { client: '', task: '', note: '' }, tmSwitching = false;

async function api(action, { method = 'GET', body, query = '' } = {}) {
  const r = await fetch(`${API}?action=${action}${query}`, {
    method, headers: { 'Content-Type': 'application/json', 'X-TS-Auth': status.auth.token },
    body: body ? JSON.stringify(body) : undefined
  });
  if (r.status === 401) { await send({ type: 'logout' }); location.reload(); return null; }
  return r.json();
}

function localSecondsFor(loc) {
  const today = status.today;
  return Object.values(status.totals || {}).filter(t => t.date === today && t.loc === loc).reduce((a, t) => a + t.seconds, 0);
}

async function render() {
  status = await send({ type: 'status' });
  if (!status || !status.auth || !status.auth.token) {
    $('login').classList.remove('hidden'); $('main').classList.add('hidden'); $('who').textContent = '';
    if (status && status.lastError) $('loginMsg').textContent = status.lastError;
    return;
  }
  $('login').classList.add('hidden'); $('main').classList.remove('hidden');
  $('who').innerHTML = `${esc(status.auth.user.name)}<br><a id="out">Sign out</a>`;
  $('out').onclick = async () => { await send({ type: 'logout' }); render(); };

  const run = status.run || {};
  $('dot').className = 'dot' + (run.active ? ' on' : '');
  $('statusText').textContent = REASONS[run.reason] || (run.active ? 'Tracking' : 'Paused');
  const timerOn = run.reason === 'timer_running';
  ['client', 'timer', 'timerSub'].forEach(id => { $(id).style.display = timerOn ? 'none' : ''; });

  // What's on screen: the sub-account (or website rule) being tracked, or the last one
  const isTray = run.active && run.kind === 'tray';
  const loc = !isTray && (run.active || ['idle', 'locked', 'chrome_not_focused'].includes(run.reason)) ? (run.loc || null) : null;
  const isRule = !!(loc && String(loc).startsWith('rule:'));
  ctx = null;
  if (loc) {
    ctx = await api('ext_context', { query: `&location_id=${encodeURIComponent(loc)}&date=${status.today}` });
  } else {
    ctx = await api('ext_context', { query: `&date=${status.today}` });
  }
  const linked = ctx && ctx.client;
  await renderTimer(linked ? String(ctx.client.id) : '');
  $('client').textContent = isTray ? run.domain : loc ? (linked ? ctx.client.name : (run.label || 'Unlinked sub-account')) : '—';

  // live timer
  clearInterval(ticker);
  const trayToday = Object.values(status.trayTotals || {}).filter(t => t.date === status.today);
  const base = isTray ? trayToday.filter(t => t.domain === run.domain).reduce((a, t) => a + t.seconds, 0) : loc ? localSecondsFor(loc) : 0;
  const started = run.active && run.since ? run.since : null;
  const tick = () => { $('timer').textContent = fmtClock(base + (started ? (Date.now() - started) / 1000 : 0)); };
  tick(); if (started) ticker = setInterval(tick, 1000);
  $('timerSub').textContent = isTray ? 'today on this site · assign it on your timesheet' : isRule ? `today · website rule: ${run.rule || ''}` : loc ? (run.sessionStart ? `today in this account · this session since ${new Date(run.sessionStart).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}` : 'today in this account') : 'open a client sub-account to start';

  // notices
  let n = '';
  if (run.active && run.newSessionAt && loc)
    n += `<div class="warn">Welcome back. You were away for over an hour, so this is a <b>new session</b> on its own timesheet line. Pick what you're working on below. <a id="ackSess" style="color:#fde68a;cursor:pointer;text-decoration:underline">Got it</a></div>`;
  if (status.lastError) n += `<div class="warn err">${esc(status.lastError)}</div>`;
  const traySecs = trayToday.reduce((a, t) => a + t.seconds, 0);
  if (traySecs >= 60) {
    const sites = new Set(trayToday.map(t => t.domain)).size;
    n += `<div class="warn" style="background:rgba(148,163,184,.15);border-color:rgba(148,163,184,.4)">Unassigned today: <b>${fmtH(traySecs / 3600)}</b> on ${sites} site${sites === 1 ? '' : 's'}. Assign it to a client from <b>Today's activity</b> on your timesheet.</div>`;
  }
  if (ctx && ['submitted', 'under_review', 'approved'].includes(ctx.sheet_status))
    n += `<div class="warn err">Your ${esc(ctx.period)} timesheet is already ${ctx.sheet_status === 'approved' ? 'approved' : 'submitted'}, so new time can't be added. Ask your reviewer to return it.</div>`;
  if (loc && ctx && !linked && !isRule) {
    if (ctx.can_link && ctx.linkable && ctx.linkable.length) {
      n += `<div class="warn">This sub-account isn't linked to a client yet. Your time is saved and will move to the client once it's linked.
        <div class="row" style="margin-top:6px"><select id="linkSel"><option value="">Link to client…</option>${ctx.linkable.map(c => `<option value="${c.id}">${esc(c.name)}</option>`).join('')}</select></div>
        <button class="btn btn-p" id="linkBtn" style="margin-top:6px;width:100%">Link sub-account</button></div>`;
    } else {
      n += `<div class="warn">This sub-account isn't linked to a client yet. Your time is still saved — an Admin or HR can link it from this tracker. Sub-account ID: <code>${esc(loc)}</code></div>`;
    }
  }
  if (loc && linked && ctx.client.name_is_id) {
    const pageName = run.label && !/^[A-Za-z0-9]{15,}$/.test(run.label) ? run.label : '';
    if (ctx.can_link) {
      n += `<div class="warn">This client shows up as its account ID <code>${esc(ctx.client.name)}</code> on timesheets and reports. Give it its real name:
        <input id="renameInp" style="margin-top:6px" value="${esc(pageName)}" placeholder="Client name">
        <button class="btn btn-p" id="renameBtn" style="margin-top:6px;width:100%">Rename client</button></div>`;
    } else {
      n += `<div class="warn">This client shows up as its account ID <code>${esc(ctx.client.name)}</code> on timesheets and reports${pageName ? ` (its name here is <b>${esc(pageName)}</b>)` : ''}. Your time is saved — please ask an Admin or HR to rename it from this tracker.</div>`;
    }
  }
  $('notice').innerHTML = n;
  if ($('renameBtn')) $('renameBtn').onclick = async () => {
    const name = $('renameInp').value.trim(); if (!name) return;
    const r = await api('ext_rename_client', { method: 'POST', body: { client_id: ctx.client.id, name } });
    if (r && r.success) render(); else alert((r && r.error) || 'Could not rename.');
  };
  if ($('ackSess')) $('ackSess').onclick = async () => { await send({ type: 'ackSession' }); render(); };
  if ($('linkBtn')) $('linkBtn').onclick = async () => {
    const cid = $('linkSel').value; if (!cid) return;
    const r = await api('ext_link_location', { method: 'POST', body: { location_id: loc, client_id: Number(cid) } });
    if (r && r.success) { await send({ type: 'syncNow' }); render(); } else alert((r && r.error) || 'Could not link.');
  };

  // task picker
  const tasks = (ctx && ctx.tasks) || [];
  const chosen = String((status.taskByLoc || {})[loc] || '');
  if (!loc || !linked) { $('taskSec').classList.add('hidden'); }
  else {
    $('taskSec').classList.remove('hidden');
    const groups = {};
    tasks.forEach(t => { (groups[t.project_name] = groups[t.project_name] || []).push(t); });
    $('task').innerHTML = `<option value="">General ${esc(ctx.client.name)} work (no task)</option>` +
      Object.entries(groups).map(([p, ts]) => `<optgroup label="${esc(p)}">${ts.map(t => {
        const est = Number(t.estimated_hours) || 0, done = Number(t.logged_hours) || 0;
        return `<option value="${t.id}"${String(t.id) === chosen ? ' selected' : ''}>${esc(t.title)}${est ? ` (${done.toFixed(1)}/${est}h)` : ''}</option>`;
      }).join('')}</optgroup>`).join('');
    $('taskSub').textContent = tasks.length ? 'Time goes to the task you pick, on your timesheet and its progress bar.' : 'No open tasks for you on this client.';
  }

  // today's lines on the timesheet
  const lines = (ctx && ctx.today) || [];
  if (!lines.length) $('today').innerHTML = '<div class="muted">Nothing on your timesheet for today yet.</div>';
  else {
    const total = lines.reduce((a, l) => a + Number(l.hours || 0), 0);
    $('today').innerHTML = lines.map(l => `<div class="entry"><div class="n">${esc(l.client_name || '—')}${l.task_title ? `<div class="t">${esc(l.task_title)}</div>` : (l.deliverable ? `<div class="t">${esc(l.deliverable)}</div>` : '')}</div><div class="h">${fmtH(l.hours)}</div></div>`).join('') +
      `<div class="total"><span>Total today</span><span class="h">${fmtH(total)}</span></div>`;
  }
  $('syncInfo').textContent = status.lastSync ? `Last saved ${new Date(status.lastSync).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}` : '';
}

// ── Timer (the same one as on the timesheet page; kept on the server) ──
async function renderTimer(defaultClient) {
  try { tmOpts = await api('timer_options', { query: `&t=${Date.now()}` }); } catch (e) { tmOpts = null; }
  const body = $('tmBody'); clearInterval(tmTicker);
  if (!tmOpts || !tmOpts.success) { body.innerHTML = '<div class="muted">The timer could not load.</div>'; return; }
  const run = tmOpts.running;
  const offset = tmOpts.now * 1000 - Date.now();
  const clients = tmOpts.clients || [], tasks = tmOpts.tasks || [];
  if (!tmPick.client) tmPick.client = run ? String(run.client_id) : defaultClient;
  const pickers = () => {
    const ts = tasks.filter(t => String(t.client_id) === tmPick.client);
    return `<select id="tmClient"><option value="">Pick a client…</option>${clients.map(c => `<option value="${c.id}"${String(c.id) === tmPick.client ? ' selected' : ''}>${esc2(c.name)}</option>`).join('')}</select>
      <select id="tmTask"><option value="">No task (general work)</option>${ts.map(t => `<option value="${t.id}"${String(t.id) === tmPick.task ? ' selected' : ''}>${esc2(t.project_name)} · ${esc2(t.title)}</option>`).join('')}</select>
      <input id="tmNote" maxlength="255" placeholder="Note, e.g. Meta ads review" value="${esc2(tmPick.note)}">`;
  };
  if (run && !tmSwitching) {
    body.innerHTML = `<div class="tmclock" id="tmClock">0:00:00</div>
      <div class="sub">${esc2(run.client_name || '')}${run.task_title ? ' · ' + esc2(run.task_title) : ''}${run.note ? ' · ' + esc2(run.note) : ''}</div>
      <div class="row" style="margin-top:8px"><button class="btn btn-p" id="tmStop">Stop</button><button class="btn btn-o" id="tmSwitch">Switch</button><button class="btn btn-d" id="tmDiscard">Discard</button></div>
      <div class="sub" id="tmMsg" style="margin-top:6px"></div>`;
    const tick = () => { $('tmClock').textContent = fmtClock((Date.now() + offset) / 1000 - run.started_at); };
    tick(); tmTicker = setInterval(tick, 1000);
    $('tmStop').onclick = () => tmAct('timer_stop', {}, 'Stopped');
    $('tmDiscard').onclick = () => { if (confirm('Stop the timer without adding its time to your timesheet?')) tmAct('timer_discard', {}, 'Discarded'); };
    $('tmSwitch').onclick = () => { tmSwitching = true; tmPick.task = ''; tmPick.note = ''; renderTimer(defaultClient); };
  } else {
    body.innerHTML = `${run ? '<div class="sub">Switch to:</div>' : ''}${pickers()}
      <div class="row" style="margin-top:8px"><button class="btn btn-p" id="tmStart">${run ? 'Switch timer' : 'Start timer'}</button>${run ? '<button class="btn btn-o" id="tmCancel">Cancel</button>' : ''}</div>
      <div class="sub" id="tmMsg" style="margin-top:6px">${run ? '' : 'Track anything: calls, Meta, Docs, another computer. Stopping adds it to your timesheet.'}</div>`;
    $('tmClient').onchange = () => { tmPick.client = $('tmClient').value; tmPick.task = ''; renderTimer(defaultClient); };
    $('tmTask').onchange = () => { tmPick.task = $('tmTask').value; };
    $('tmNote').oninput = () => { tmPick.note = $('tmNote').value; };
    $('tmStart').onclick = () => {
      if (!tmPick.client) { $('tmMsg').textContent = 'Pick a client first.'; return; }
      tmAct('timer_start', { client_id: Number(tmPick.client), task_id: Number(tmPick.task) || 0, note: tmPick.note.trim() }, run ? 'Switched' : 'Started');
    };
    if ($('tmCancel')) $('tmCancel').onclick = () => { tmSwitching = false; renderTimer(defaultClient); };
  }
}
async function tmAct(action, body, verb) {
  $('tmMsg').textContent = 'Saving…';
  let r = await api(action, { method: 'POST', body: { ...body, source: 'extension' } });
  if (r && !r.success && r.needs_confirm) {
    if (!confirm(`${r.error} Add all ${r.hours} hours to your timesheet?`)) { $('tmMsg').textContent = 'Nothing changed. Use Discard if it was left on by mistake.'; return; }
    r = await api(action, { method: 'POST', body: { ...body, confirm_long: 1, source: 'extension' } });
  }
  if (!r || !r.success) { $('tmMsg').textContent = (r && r.error) || "That didn't save."; return; }
  tmSwitching = false; tmPick = { client: '', task: '', note: '' };
  await send({ type: 'timerChanged' });
  await render();
  const added = Number(r.recorded_hours) || 0;
  if ($('tmMsg')) $('tmMsg').textContent = added > 0 ? `${verb}. ${fmtH(added)} added to your timesheet.` : `${verb}.`;
}

$('signin').onclick = async () => {
  $('loginMsg').textContent = 'Signing in…';
  const r = await send({ type: 'login', email: $('email').value.trim(), pw: $('pw').value });
  if (r && r.success) { $('pw').value = ''; $('loginMsg').textContent = ''; render(); }
  else $('loginMsg').textContent = (r && r.error) || 'Sign-in failed.';
};
$('pw').addEventListener('keydown', e => { if (e.key === 'Enter') $('signin').click(); });
$('task').onchange = async () => { await send({ type: 'setTask', loc: status.run.loc, taskId: $('task').value || null }); render(); };
$('sync').onclick = async () => { $('syncInfo').textContent = 'Saving…'; await send({ type: 'syncNow' }); render(); };
$('open').onclick = () => chrome.tabs.create({ url: 'https://timesheet.genhead.com/?v=2' });

render();
