// "You were away" window: keep, discard or move the time the timer ran while nobody was at the computer
const API = 'https://timesheet.genhead.com/api.php';
const $ = id => document.getElementById(id);
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const q = new URLSearchParams(location.search);
const from = Number(q.get('from')) || 0, to = Number(q.get('to')) || Date.now();
const clock = ms => new Date(ms).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
const mins = Math.round((to - from) / 60000);
let token = null, opts = null;

$('from').textContent = clock(from); $('to').textContent = clock(to);
$('dur').textContent = mins >= 60 ? `${Math.floor(mins / 60)} h ${mins % 60} min` : `${mins} min`;

async function call(action, body) {
  const r = await fetch(`${API}?action=${action}${body ? '' : '&t=' + Date.now()}`, body
    ? { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-TS-Auth': token }, body: JSON.stringify({ ...body, source: 'extension' }) }
    : { headers: { 'X-TS-Auth': token } });
  if (r.status === 401) throw new Error('Your sign-in expired. Open the tracker and sign in again.');
  return r.json();
}
async function choose(choice, extra = {}) {
  $('err').textContent = '';
  document.querySelectorAll('button').forEach(b => b.disabled = true);
  try {
    const r = await call('timer_idle', { choice, idle_from: Math.floor(from / 1000), ...extra });
    if (!r.success) throw new Error(r.error || "That didn't save.");
    await chrome.runtime.sendMessage({ type: 'timerChanged' });
    window.close();
  } catch (e) {
    $('err').textContent = e.message;
    document.querySelectorAll('button').forEach(b => b.disabled = false);
  }
}
function fillTasks() {
  const cid = $('mClient').value;
  const ts = (opts.tasks || []).filter(t => String(t.client_id) === cid);
  $('mTask').innerHTML = '<option value="">No task (general work)</option>' + ts.map(t => `<option value="${t.id}">${esc(t.project_name)} · ${esc(t.title)}</option>`).join('');
}

(async () => {
  ({ auth: { token } = {} } = await chrome.storage.local.get('auth'));
  if (!token) { $('err').textContent = 'Sign in to the tracker first.'; return; }
  try {
    opts = await call('timer_options');
    const run = opts.running;
    if (!run) { $('what').textContent = 'The timer was already stopped somewhere else. Nothing to do here.'; document.querySelectorAll('.btn').forEach(b => b.classList.add('hidden')); setTimeout(() => window.close(), 4000); return; }
    $('timerFor').textContent = `Timer: ${run.client_name || ''}${run.task_title ? ' · ' + run.task_title : ''}${run.note ? ' · ' + run.note : ''}`;
    $('mClient').innerHTML = '<option value="">Move to which client?</option>' + (opts.clients || []).map(c => `<option value="${c.id}">${esc(c.name)}</option>`).join('');
    $('mClient').onchange = fillTasks; fillTasks();
  } catch (e) { $('err').textContent = e.message; }
})();

$('keep').onclick = () => choose('keep');
$('discard').onclick = () => choose('discard');
$('moveBtn').onclick = () => { $('moveSec').classList.remove('hidden'); $('moveBtn').classList.add('hidden'); };
$('moveGo').onclick = () => {
  if (!$('mClient').value) { $('err').textContent = 'Pick the client to move the time to.'; return; }
  choose('move', { move_client_id: Number($('mClient').value), move_task_id: Number($('mTask').value) || 0, move_note: $('mNote').value.trim() });
};
