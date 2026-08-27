const content = document.querySelector('#content');
const title = document.querySelector('#viewTitle');
const eyebrow = document.querySelector('#viewEyebrow');
const drawer = document.querySelector('#incidentDrawer');
const backdrop = document.querySelector('#drawerBackdrop');
let socUsers = [
  {id:'l1-maya', name:'Maya Chen', role:'L1', title:'SOC L1 Analyst', initials:'MC'},
  {id:'l2-alex', name:'Alex Nguyen', role:'L2', title:'SOC L2 Analyst', initials:'AN'},
  {id:'mgr-sarah', name:'Sarah Mitchell', role:'Manager', title:'SOC Manager', initials:'SM'},
];
let currentUser = socUsers.find(user => user.id === localStorage.getItem('sentinelflow-user')) || socUsers[1];
let notificationCache = [];

const ICONS = {
  grid: '<rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/>',
  shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>',
  activity: '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>',
  workflow: '<rect x="3" y="3" width="6" height="6" rx="1"/><rect x="15" y="15" width="6" height="6" rx="1"/><path d="M9 6h3a3 3 0 0 1 3 3v6M12 18h3"/>',
  target: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1"/>',
  lock: '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
  plug: '<path d="M12 22v-5M9 8V2M15 8V2M18 8v4a6 6 0 0 1-12 0V8z"/>',
  list: '<line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/>',
  bell: '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9"/><path d="M10 21h4"/>',
  alert: '<path d="M10.3 2.9 1.8 17a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 2.9a2 2 0 0 0-3.4 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
  database: '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.7 4 3 9 3s9-1.3 9-3V5"/><path d="M3 12c0 1.7 4 3 9 3s9-1.3 9-3"/>',
  check: '<path d="M20 6 9 17l-5-5"/>',
  server: '<rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><line x1="7" y1="7" x2="7.01" y2="7"/><line x1="7" y1="17" x2="7.01" y2="17"/>',
  x: '<line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>',
  play: '<polygon points="5 3 19 12 5 21 5 3"/>',
};

function svg(name) {
  return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name] || ICONS.activity}</svg>`;
}

function hydrateIcons(root = document) {
  root.querySelectorAll('[data-icon]').forEach(el => { el.innerHTML = svg(el.dataset.icon); });
}

function esc(value) {
  return String(value ?? '').replace(/[&<>'"]/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;',"'":'&#39;','"':'&quot;'}[char]));
}

function human(value) {
  return String(value ?? '').replaceAll('_', ' ').replace(/\b\w/g, c => c.toUpperCase());
}

function when(value) {
  if (!value) return '—';
  const date = new Date(value);
  const seconds = Math.floor((Date.now() - date.getTime()) / 1000);
  if (seconds < 60) return `${Math.max(0, seconds)}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return date.toLocaleDateString();
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    cache: 'no-store',
    headers: {'Content-Type': 'application/json', ...(options.headers || {})},
    ...options,
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.detail || `Request failed (${response.status})`);
  return body;
}

function toast(message, error = false) {
  const node = document.createElement('div');
  node.className = `toast${error ? ' error' : ''}`;
  node.textContent = message;
  document.querySelector('#toastStack').append(node);
  setTimeout(() => node.remove(), 4200);
}

function renderAccountSwitcher() {
  document.querySelector('#accountAvatar').textContent = currentUser.initials;
  document.querySelector('#accountName').textContent = currentUser.name;
  document.querySelector('#accountTitle').textContent = currentUser.title;
  const menu = document.querySelector('#accountMenu');
  menu.innerHTML = socUsers.map(user => `<button class="account-option ${user.id === currentUser.id ? 'active' : ''}" type="button" role="option" data-user="${esc(user.id)}"><span class="avatar">${esc(user.initials)}</span><span><strong>${esc(user.name)}</strong><small>${esc(user.title)}</small></span><span class="role-chip">${esc(user.role)}</span></button>`).join('');
  menu.querySelectorAll('.account-option').forEach(option => option.addEventListener('click', () => {
    currentUser = socUsers.find(user => user.id === option.dataset.user) || currentUser;
    localStorage.setItem('sentinelflow-user', currentUser.id);
    menu.hidden = true;
    document.querySelector('#accountButton').setAttribute('aria-expanded', 'false');
    renderAccountSwitcher();
    closeDrawer();
    toast(`Switched to ${currentUser.name} · ${currentUser.title}`);
    navigate(currentView, false);
    refreshNotificationBadge();
  }));
}

async function loadSocUsers() {
  try {
    socUsers = await api('/api/soc/users');
    currentUser = socUsers.find(user => user.id === localStorage.getItem('sentinelflow-user'))
      || socUsers.find(user => user.role === 'L2') || socUsers[0];
  } catch (_) {
    // The local fallback keeps the role switcher available if the API is restarting.
  }
  renderAccountSwitcher();
}

function notificationReadTime() {
  return Number(localStorage.getItem(`sentinelflow-notifications-${currentUser.id}`) || 0);
}

function notificationIsUnread(item) {
  return new Date(item.created_at).getTime() > notificationReadTime();
}

function incidentVisibleForRole(incident) {
  const status = String(incident.status || '').toLowerCase();
  const severity = String(incident.severity || '').toLowerCase();
  const escalation = String(incident.escalation_level || '').toLowerCase();
  if (currentUser.role === 'Manager') {
    return severity === 'critical' || escalation === 'manager';
  }
  if (currentUser.role === 'L2') {
    return ['high', 'critical'].includes(severity)
      || ['contained', 'escalated'].includes(status)
      || ['l2', 'manager'].includes(escalation);
  }
  return ['new', 'assigned', 'investigating'].includes(status) && escalation !== 'manager';
}

function activeIncidentsForRole(incidents) {
  return incidents.filter(incident => incidentVisibleForRole(incident)
    && !['closed', 'resolved'].includes(String(incident.status || '').toLowerCase()));
}

function activeSocIncidents(incidents) {
  return incidents.filter(incident => !['closed', 'resolved'].includes(String(incident.status || '').toLowerCase()));
}

async function refreshIncidentBadge(incidents = null) {
  try {
    const currentIncidents = incidents || await api('/api/incidents?limit=500');
    const total = activeSocIncidents(currentIncidents).length;
    const roleTotal = activeIncidentsForRole(currentIncidents).length;
    const badge = document.querySelector('#incidentBadge');
    badge.textContent = total;
    badge.title = `${total} active SOC incidents; ${roleTotal} in ${currentUser.role} queue`;
  } catch (_) {
    // Keep the last known count while the API is temporarily unavailable.
  }
}

function notificationVisibleForRole(item) {
  return incidentVisibleForRole({
    status: item.incident_status,
    severity: item.incident_severity || item.severity,
    escalation_level: item.escalation_level,
  });
}

function roleQueueBanner(count, socTotal = null) {
  const copy = currentUser.role === 'Manager'
    ? ['Command queue', 'Critical and manager-escalated incidents requiring a final block or release decision.']
    : currentUser.role === 'L2'
      ? ['Response queue', 'High-risk, escalated and contained incidents requiring investigation or containment.']
      : ['Triage queue', 'New, assigned and investigating alerts that require validation or escalation.'];
  const icon = currentUser.role === 'Manager' ? 'alert' : 'shield';
  const countLabel = socTotal === null ? `${count} in queue` : `${count} in queue · ${socTotal} SOC total`;
  return `<section class="role-queue-banner ${currentUser.role.toLowerCase()}"><span class="role-queue-icon">${svg(icon)}</span><div><strong>${copy[0]} &middot; ${esc(currentUser.role)}</strong><p>${copy[1]}</p></div><b class="role-queue-count">${countLabel}</b></section>`;
}

async function refreshNotificationBadge() {
  try {
    const notifications = await api('/api/notifications?limit=60');
    notificationCache = notifications.filter(notificationVisibleForRole).slice(0, 30);
    const unread = notificationCache.filter(notificationIsUnread).length;
    const badge = document.querySelector('#notificationBadge');
    badge.classList.toggle('hidden', unread === 0);
    document.querySelector('#notificationButton').setAttribute('aria-label', `${unread} unread SOC notifications`);
    document.querySelector('#notificationSummary').textContent = unread ? `${unread} unread · ${notificationCache.length} recent` : `${notificationCache.length} recent · all read`;
    if (!document.querySelector('#notificationPanel').hidden) renderNotifications();
  } catch (_) {
    document.querySelector('#notificationSummary').textContent = 'Notification service unavailable';
  }
}

function renderNotifications() {
  const list = document.querySelector('#notificationList');
  list.innerHTML = notificationCache.length ? notificationCache.map(item => `<button class="notification-item ${notificationIsUnread(item) ? 'unread' : ''}" type="button" data-incident="${item.incident_id}"><span class="notification-severity ${esc(item.severity)}"></span><span class="notification-copy"><strong>${esc(item.title)}</strong><small>${esc(item.message)}</small></span><span class="notification-time">${esc(when(item.created_at))}</span></button>`).join('') : '<div class="empty-state" style="min-height:150px"><p>No recent SOC activity.</p></div>';
  list.querySelectorAll('.notification-item').forEach(item => item.addEventListener('click', async () => {
    document.querySelector('#notificationPanel').hidden = true;
    document.querySelector('#notificationButton').setAttribute('aria-expanded', 'false');
    await navigate('incidents');
    openIncident(item.dataset.incident);
  }));
}

function markNotificationsRead() {
  localStorage.setItem(`sentinelflow-notifications-${currentUser.id}`, String(Date.now()));
  renderNotifications();
  refreshNotificationBadge();
}

function badge(value) {
  const safe = String(value || 'new').toLowerCase().replaceAll(' ', '_');
  return `<span class="badge ${esc(safe)}">${esc(human(value))}</span>`;
}

function loading() {
  content.innerHTML = '<div class="loading"><span></span><p>Loading security telemetry…</p></div>';
}

const views = {
  dashboard: ['COMMAND CENTER', 'Security overview'],
  incidents: ['CASE MANAGEMENT', 'Security incidents'],
  events: ['TELEMETRY', 'Event stream'],
  playbooks: ['SOAR AUTOMATION', 'Response playbooks'],
  mitre: ['THREAT KNOWLEDGE', 'MITRE ATT&CK techniques'],
  response: ['CONTAINMENT', 'Response state'],
  connectors: ['DATA SOURCES', 'API connectors'],
  audit: ['GOVERNANCE', 'Audit history'],
};

let currentView = 'dashboard';

async function navigate(view, addHistory = true) {
  if (!views[view]) view = 'dashboard';
  currentView = view;
  document.querySelectorAll('.nav-item').forEach(item => item.classList.toggle('active', item.dataset.view === view));
  eyebrow.textContent = views[view][0];
  title.textContent = views[view][1];
  document.querySelector('.sidebar').classList.remove('open');
  if (addHistory) history.replaceState(null, '', `#${view}`);
  loading();
  try {
    await renderers[view]();
    hydrateIcons(content);
    await Promise.all([refreshIncidentBadge(), refreshNotificationBadge()]);
  } catch (error) {
    content.innerHTML = `<div class="empty-state">${svg('alert')}<h3>Unable to load this view</h3><p>${esc(error.message)}</p><button class="button" onclick="location.reload()">Try again</button></div>`;
  }
}

function incidentRows(incidents) {
  if (!incidents.length) return '<tr><td colspan="7" class="muted">No incidents match this view.</td></tr>';
  return incidents.map(item => `
    <tr data-id="${item.id}" class="incident-row">
      <td><span class="mono">${esc(item.incident_no)}</span></td>
      <td><span class="event-title">${esc(item.title)}</span><span class="event-sub">${esc(item.source_ip || item.hostname || 'No indicator')}</span></td>
      <td>${badge(item.severity)}</td>
      <td><span class="score ${esc(item.severity)}">${item.score}</span></td>
      <td><span class="mono">${esc(item.mitre_technique_id)}</span></td>
      <td>${badge(item.status)}</td>
      <td class="muted">${esc(when(item.updated_at))}</td>
    </tr>`).join('');
}

function bindIncidentRows() {
  document.querySelectorAll('.incident-row').forEach(row => row.addEventListener('click', () => openIncident(row.dataset.id)));
}

async function renderDashboard() {
  const [data, allIncidents, evaluation] = await Promise.all([
    api('/api/dashboard'),
    api('/api/incidents'),
    api('/api/evaluation').catch(() => null),
  ]);
  const incidents = allIncidents.filter(incidentVisibleForRole);
  const activeIncidents = activeIncidentsForRole(allIncidents);
  const activeSoc = activeSocIncidents(allIncidents);
  const severityMap = activeSoc.reduce((counts, item) => ({...counts, [item.severity]: (counts[item.severity] || 0) + 1}), {});
  const maxSeverity = Math.max(1, ...Object.values(severityMap));
  const maxTimeline = Math.max(1, ...data.event_timeline.map(x => x.count));
  content.innerHTML = `
    ${roleQueueBanner(activeIncidents.length, activeSocIncidents(allIncidents).length)}
    <div class="metrics">
      ${metric('Events processed', data.metrics.events, 'database', 'Telemetry in persistent storage', '#397bc7', '#e8f2ff')}
      ${metric('Active SOC incidents', activeSoc.length, 'shield', '<strong>Across all role queues</strong>', '#df9b2e', '#fff4dc')}
      ${metric('SOC critical threats', activeSoc.filter(item => item.severity === 'critical').length, 'alert', '<strong>Immediate response priority</strong>', '#e2524a', '#ffebe9')}
      ${metric('SOC contained', activeSoc.filter(item => item.status === 'contained').length, 'check', 'Awaiting block or release verdict', '#12a883', '#e1f7f0')}
      ${evaluation ? metric('Benchmark accuracy', `${(evaluation.metrics.accuracy * 100).toFixed(1)}%`, 'target', `FP rate ${(evaluation.metrics.false_positive_rate * 100).toFixed(1)}% · ${evaluation.metrics.total} labeled cases`, '#12a883', '#e1f7f0') : ''}
    </div>
    <div class="dashboard-grid">
      <section class="panel">
        <div class="panel-header"><div><h2>Priority incident queue</h2><p>Risk-ranked cases awaiting SOC action</p></div><button class="link-button" data-go="incidents">View all →</button></div>
        <div class="table-wrap"><table><thead><tr><th>ID</th><th>Detection</th><th>Severity</th><th>Risk</th><th>Technique</th><th>Status</th><th>Updated</th></tr></thead><tbody>${incidentRows(incidents.slice(0, 8))}</tbody></table></div>
      </section>
      <section class="panel">
        <div class="panel-header"><div><h2>SOC incident severity</h2><p>Active cases across all role queues</p></div></div>
        <div class="panel-body severity-chart">
          ${['critical','high','medium','low'].map(level => `<div class="bar-row"><span>${human(level)}</span><div class="bar-track"><div class="bar-fill ${level}" style="width:${((severityMap[level] || 0) / maxSeverity) * 100}%"></div></div><b class="mono">${severityMap[level] || 0}</b></div>`).join('')}
        </div>
      </section>
    </div>
    <div class="dashboard-grid">
      <section class="panel">
        <div class="panel-header"><div><h2>Telemetry volume</h2><p>Events received during the last 24 hours</p></div><span class="live-indicator"><span></span> STREAMING</span></div>
        <div class="panel-body"><div class="timeline">${data.event_timeline.length ? data.event_timeline.map(point => `<div class="timeline-bar" style="--height:${Math.max(8, point.count / maxTimeline * 100)}%"><span>${esc(point.hour.slice(11))}:00 · ${point.count}</span></div>`).join('') : '<p class="muted">Waiting for events</p>'}</div></div>
      </section>
      <section class="panel">
        <div class="panel-header"><div><h2>Log sources</h2><p>Events by integration</p></div></div>
        <div class="panel-body source-list">${data.sources.map(item => `<div class="source-item"><span class="source-icon">${esc(item.source.slice(0,2))}</span><div><strong>${esc(human(item.source))}</strong><small>Connected and reporting</small></div><b>${item.count}</b></div>`).join('')}</div>
      </section>
    </div>`;
  bindIncidentRows();
  content.querySelectorAll('[data-go]').forEach(x => x.addEventListener('click', () => navigate(x.dataset.go)));
}

function metric(label, value, icon, foot, accent, soft) {
  return `<article class="metric-card" style="--accent:${accent};--accent-soft:${soft}"><div class="metric-top"><span>${label}</span><i class="metric-icon" data-icon="${icon}"></i></div><div class="metric-value">${value}</div><div class="metric-foot">${foot}</div></article>`;
}

async function renderIncidents() {
  const allIncidents = await api('/api/incidents');
  const incidents = allIncidents.filter(incidentVisibleForRole);
  content.innerHTML = `
    ${roleQueueBanner(activeIncidentsForRole(allIncidents).length, activeSocIncidents(allIncidents).length)}
    <div class="toolbar"><input class="search" id="incidentSearch" placeholder="Search incidents, users or indicators…"><select id="severityFilter"><option value="all">All severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option></select><select id="statusFilter"><option value="all">All statuses</option><option>new</option><option>investigating</option><option>contained</option><option>escalated</option><option>closed</option></select><span class="spacer"></span><span class="muted mono">${incidents.length} CASES</span></div>
    <section class="panel"><div class="table-wrap"><table><thead><tr><th>Incident</th><th>Detection</th><th>Severity</th><th>Risk</th><th>MITRE</th><th>Status</th><th>Updated</th></tr></thead><tbody id="incidentTable">${incidentRows(incidents)}</tbody></table></div></section>`;
  const applyFilter = () => {
    const q = document.querySelector('#incidentSearch').value.toLowerCase();
    const sev = document.querySelector('#severityFilter').value;
    const status = document.querySelector('#statusFilter').value;
    const filtered = incidents.filter(i => (!q || JSON.stringify(i).toLowerCase().includes(q)) && (sev === 'all' || i.severity === sev) && (status === 'all' || i.status === status));
    document.querySelector('#incidentTable').innerHTML = incidentRows(filtered);
    bindIncidentRows();
  };
  ['incidentSearch','severityFilter','statusFilter'].forEach(id => document.querySelector(`#${id}`).addEventListener('input', applyFilter));
  bindIncidentRows();
}

async function renderEvents() {
  const events = await api('/api/events?limit=200');
  const sources = [...new Set(events.map(e => e.source))];
  content.innerHTML = `
    <section class="event-severity-guide"><div class="severity-guide-intro"><strong>Event severity · 1–10</strong><p>Reported by the log source for one event.</p></div><div class="severity-band low"><b>1–4 · Low</b><small>Routine activity</small></div><div class="severity-band medium"><b>5–7 · Medium</b><small>Needs attention</small></div><div class="severity-band high"><b>8–10 · High</b><small>Urgent source event</small></div><div class="risk-handoff"><b>Incident risk · 0–100</b><small>Calculated later using detection, correlation, intelligence and impact.</small></div></section>
    <div class="toolbar"><input class="search" id="eventSearch" placeholder="Search event telemetry…"><select id="sourceFilter"><option value="all">All sources</option>${sources.map(x => `<option>${esc(x)}</option>`).join('')}</select><span class="spacer"></span><button class="button primary" id="injectEvent">Fetch &amp; analyze 24 logs</button></div>
    <section class="panel"><div class="table-wrap"><table><thead><tr><th>Time</th><th>Source</th><th>Event type</th><th>Source IP</th><th>User / host</th><th>Severity</th><th>Details</th></tr></thead><tbody id="eventTable">${eventRows(events)}</tbody></table></div></section>`;
  const apply = () => {
    const q = document.querySelector('#eventSearch').value.toLowerCase(), source = document.querySelector('#sourceFilter').value;
    document.querySelector('#eventTable').innerHTML = eventRows(events.filter(e => (!q || JSON.stringify(e).toLowerCase().includes(q)) && (source === 'all' || e.source === source)));
  };
  document.querySelector('#eventSearch').addEventListener('input', apply);
  document.querySelector('#sourceFilter').addEventListener('change', apply);
  document.querySelector('#injectEvent').addEventListener('click', injectTestEvent);
}

function eventRowsBase(events) {
  return events.map(event => `<tr><td class="mono">${esc(new Date(event.timestamp).toLocaleTimeString())}</td><td><span class="source-icon">${esc(event.source.slice(0,2))}</span></td><td><strong>${esc(human(event.event_type))}</strong></td><td class="mono">${esc(event.source_ip || '—')}</td><td>${esc(event.username || event.hostname || '—')}<span class="event-sub">${esc(event.hostname || '')}</span></td><td><span class="score ${event.severity >= 8 ? 'high' : event.severity >= 5 ? 'medium' : 'low'}">${event.severity}</span></td><td class="mono muted">${esc(JSON.stringify(event.details).slice(0,70))}</td></tr>`).join('');
}

function eventSeverityReason(event) {
  const type = String(event.event_type || '').toLowerCase();
  const details = event.details || {};
  const command = String(details.command || '').toLowerCase();
  if (['ransomware', 'mass_file_encryption'].includes(type)) return 'Mass encryption impact';
  if (['malware_detected', 'malware_alert'].includes(type)) return `EDR malware alert${details.action ? ` · ${human(details.action)}` : ''}`;
  if (['process_start', 'powershell'].includes(type) && (command.includes('-enc') || command.includes('encodedcommand') || command.includes('frombase64string'))) return 'Encoded command execution';
  if (type === 'login_success' && (details.mfa === 'bypassed' || details.new_device)) return 'MFA bypass or new device';
  if (type === 'login_failure') return 'Authentication failure';
  if (type === 'port_scan' || Number(details.distinct_ports || 0) >= 20) return `${details.distinct_ports || 'Multiple'} ports scanned`;
  if (['network_connection', 'data_transfer'].includes(type) && Number(details.bytes_out || 0) >= 50_000_000) return `${(Number(details.bytes_out) / 1_000_000).toFixed(1)} MB outbound`;
  if (Number(event.severity) >= 8) return 'High priority from source';
  if (Number(event.severity) >= 5) return 'Attention required by source';
  return 'Routine or informational event';
}

function eventRows(events) {
  if (!events.length) return '<tr><td colspan="7" class="muted">No events match this view.</td></tr>';
  return events.map(event => {
    const level = event.severity >= 8 ? 'high' : event.severity >= 5 ? 'medium' : 'low';
    return `<tr><td class="mono">${esc(new Date(event.timestamp).toLocaleTimeString())}</td><td><span class="source-icon">${esc(event.source.slice(0,2))}</span></td><td><strong>${esc(human(event.event_type))}</strong></td><td class="mono">${esc(event.source_ip || '\u2014')}</td><td>${esc(event.username || event.hostname || '\u2014')}<span class="event-sub">${esc(event.hostname || '')}</span></td><td class="event-severity-cell"><span class="score ${level}">${event.severity}</span><small>${esc(eventSeverityReason(event))}</small></td><td class="mono muted">${esc(JSON.stringify(event.details).slice(0,70))}</td></tr>`;
  }).join('');
}

async function injectTestEvent() {
  const button = document.querySelector('#injectEvent');
  button.disabled = true;
  button.textContent = 'Fetching logs…';
  try {
    const result = await api('/api/demo/events?count=24', {method:'POST'});
    const response = result.automatic_response;
    toast(`${result.generated} received · ${response.events_passed} passed · ${response.blocked.length} blocked · ${response.quarantined.length} quarantined`);
    navigate('events', false);
  } catch (error) {
    toast(error.message, true);
    button.disabled = false;
    button.textContent = 'Fetch & analyze 24 logs';
  }
}

async function renderPlaybooks() {
  const [allPlaybooks, allIncidents] = await Promise.all([api('/api/playbooks'), api('/api/incidents')]);
  const incidents = allIncidents.filter(incidentVisibleForRole);
  const visibleIncidentIds = new Set(incidents.map(incident => incident.id));
  const playbooks = allPlaybooks.filter(playbook => !playbook.auto_generated || visibleIncidentIds.has(playbook.incident_id));
  const cards = playbooks.map(pb => {
    const eligible = pb.incident_id
      ? incidents.filter(incident => incident.id === pb.incident_id)
      : incidents.filter(incident => incident.score >= pb.min_score);
    const typeLabel = pb.auto_generated
      ? `<span class="badge contained">Auto-written</span><span class="event-sub">Linked to ${esc(pb.incident_no || `incident ${pb.incident_id}`)} · ${esc(human(pb.incident_status))}</span>`
      : '<span class="badge low">Standard template</span>';
    const executionDenied = currentUser.role === 'L1' || (pb.incident_severity === 'critical' && currentUser.role !== 'Manager');
    return `<article class="panel playbook-card"><div class="card-icon">${svg('workflow')}</div>${typeLabel}<h3>${esc(pb.name)}</h3><p>${esc(pb.description)}</p><span class="badge medium">${esc(pb.trigger_technique)} · MIN ${pb.min_score}</span><div class="step-list">${pb.steps.map((step, i) => `<div class="step"><b>${i+1}</b>${esc(human(step))}</div>`).join('')}</div><div class="card-footer"><span class="approval-note">● ${pb.auto_generated ? 'L2 / manager review' : 'Analyst approval'}</span><span><button class="button small view-playbook" data-pb="${esc(pb.id)}">View diagram</button> <button class="button primary small run-playbook" data-pb="${esc(pb.id)}" ${executionDenied ? 'disabled' : ''}>Review &amp; run</button></span></div><select class="playbook-target" data-target="${esc(pb.id)}" style="width:100%;margin-top:10px"><option value="">Select an incident…</option>${eligible.map(incident => `<option value="${incident.id}" ${pb.incident_id ? 'selected' : ''}>${esc(incident.incident_no)} · ${esc(incident.title.slice(0,38))}</option>`).join('')}</select>${executionDenied ? `<span class="event-sub" style="margin-top:8px">${currentUser.role === 'L1' ? 'L1 may review but cannot execute playbooks.' : 'Critical playbooks require the SOC Manager.'}</span>` : ''}</article>`;
  }).join('');
  content.innerHTML = `${roleQueueBanner(activeIncidentsForRole(allIncidents).length, activeSocIncidents(allIncidents).length)}<div class="toolbar"><p class="muted">Incident-specific playbooks are written automatically and shown only for cases in this role's queue. Execution requires authorized approval.</p></div><div class="page-grid">${cards || '<div class="empty-state"><h3>No playbooks in this queue</h3><p>New incident playbooks appear automatically when a matching case is created.</p></div>'}</div>`;
  document.querySelectorAll('.run-playbook').forEach(button => button.addEventListener('click', async () => {
    const incidentId = document.querySelector(`[data-target="${button.dataset.pb}"]`).value;
    if (!incidentId) return toast('Select an eligible incident first', true);
    button.disabled = true;
    try {
      const result = await api(`/api/playbooks/${button.dataset.pb}/execute`, {method:'POST', body:JSON.stringify({incident_id:Number(incidentId), actor:`${currentUser.name} (${currentUser.role})`, role:currentUser.role, approved:true})});
      toast(`Playbook completed: ${result.steps.length} response steps processed`);
    } catch (error) { toast(error.message, true); }
    finally { button.disabled = false; }
  }));
  document.querySelectorAll('.view-playbook').forEach(button => button.addEventListener('click', () => {
    const playbook = playbooks.find(item => item.id === button.dataset.pb);
    if (playbook) openPlaybookDiagram(playbook);
  }));
  if (new URLSearchParams(location.search).get('diagram') === '1' && playbooks.length) {
    openPlaybookDiagram(playbooks[0]);
  }
}

function svgTextLines(label, x, y) {
  const words = human(label).split(' '), lines = [];
  let line = '';
  words.forEach(word => {
    if (`${line} ${word}`.trim().length > 23 && line) { lines.push(line); line = word; }
    else line = `${line} ${word}`.trim();
  });
  if (line) lines.push(line);
  const firstY = y - ((lines.length - 1) * 7);
  return `<text x="${x}" y="${firstY}" class="flow-text">${lines.map((part, index) => `<tspan x="${x}" dy="${index ? 15 : 0}">${esc(part)}</tspan>`).join('')}</text>`;
}

function playbookFlowSvg(playbook) {
  const hasVerdict = playbook.steps.includes('analyst_verdict');
  const linearSteps = hasVerdict ? playbook.steps.filter(step => !['analyst_verdict', 'generate_report'].includes(step)) : playbook.steps;
  const width = 760, center = 380, boxWidth = 290, boxHeight = 48, gap = 32;
  let y = 22, previousBottom = y + 44;
  const embeddedStyles = `<style>
    .flow-start,.flow-end{fill:#a6e3e6;stroke:#61c4cb;stroke-width:1.5px}
    .flow-action{fill:#119fdd;stroke:#087eaf;stroke-width:1.5px}
    .flow-action.alternate{fill:#13b8ad;stroke:#078e86}
    .flow-decision{fill:#16bdb4;stroke:#078e87;stroke-width:1.5px}
    .flow-action.danger-node{fill:#e85e57;stroke:#c83d37}
    .flow-action.safe-node{fill:#18a980;stroke:#087f60}
    .flow-line{fill:none;stroke:#526560;stroke-width:2.2px;marker-end:url(#flow-arrow)}
    .flow-merge{fill:none;stroke:#526560;stroke-width:2.2px}
    .flow-text{fill:#fff;font:600 12px Arial,sans-serif;text-anchor:middle;dominant-baseline:middle;pointer-events:none}
    .flow-terminal-text .flow-text{fill:#185e65}
    .flow-label{fill:#526560;font:700 9px Arial,sans-serif;letter-spacing:.6px}
  </style>`;
  const parts = [`<defs><marker id="flow-arrow" markerUnits="userSpaceOnUse" markerWidth="9" markerHeight="9" refX="8" refY="4.5" orient="auto" viewBox="0 0 9 9"><path d="M0 0 L9 4.5 L0 9 Z" fill="#526560"/></marker></defs>${embeddedStyles}`, `<rect class="flow-start" x="${center-85}" y="${y}" width="170" height="44" rx="22"/><g class="flow-terminal-text">${svgTextLines('Start', center, y+27)}</g>`];
  linearSteps.forEach((step, index) => {
    y = previousBottom + gap;
    parts.push(`<line class="flow-line" x1="${center}" y1="${previousBottom}" x2="${center}" y2="${y}"/>`);
    parts.push(`<rect class="flow-action ${index % 2 ? 'alternate' : ''}" x="${center-boxWidth/2}" y="${y}" width="${boxWidth}" height="${boxHeight}" rx="8"/>${svgTextLines(step, center, y+29)}`);
    previousBottom = y + boxHeight;
  });
  if (hasVerdict) {
    const diamondY = previousBottom + 72;
    parts.push(`<line class="flow-line" x1="${center}" y1="${previousBottom}" x2="${center}" y2="${diamondY-38}"/>`);
    parts.push(`<polygon class="flow-decision" points="${center},${diamondY-38} ${center+78},${diamondY} ${center},${diamondY+38} ${center-78},${diamondY}"/>${svgTextLines('Analyst verdict', center, diamondY+4)}`);
    const branchY = diamondY + 94, leftX = 65, rightX = 465, branchWidth = 230;
    parts.push(`<path class="flow-line" d="M${center-78} ${diamondY} H${leftX+branchWidth/2} V${branchY}"/><text class="flow-label" x="${center-126}" y="${diamondY-9}">MALICIOUS</text>`);
    parts.push(`<path class="flow-line" d="M${center+78} ${diamondY} H${rightX+branchWidth/2} V${branchY}"/><text class="flow-label" x="${center+91}" y="${diamondY-9}">SAFE</text>`);
    parts.push(`<rect class="flow-action danger-node" x="${leftX}" y="${branchY}" width="${branchWidth}" height="${boxHeight}" rx="8"/>${svgTextLines('Confirm containment', leftX+branchWidth/2, branchY+29)}`);
    parts.push(`<rect class="flow-action safe-node" x="${rightX}" y="${branchY}" width="${branchWidth}" height="${boxHeight}" rx="8"/>${svgTextLines('Pass and release', rightX+branchWidth/2, branchY+29)}`);
    const reportY = branchY + 100;
    parts.push(`<path class="flow-merge" d="M${leftX+branchWidth/2} ${branchY+boxHeight} V${reportY-15} H${center}"/><path class="flow-merge" d="M${rightX+branchWidth/2} ${branchY+boxHeight} V${reportY-15} H${center}"/>`);
    parts.push(`<line class="flow-line" x1="${center}" y1="${reportY-15}" x2="${center}" y2="${reportY}"/>`);
    parts.push(`<rect class="flow-action" x="${center-boxWidth/2}" y="${reportY}" width="${boxWidth}" height="${boxHeight}" rx="8"/>${svgTextLines('Generate report', center, reportY+29)}`);
    previousBottom = reportY + boxHeight;
  }
  y = previousBottom + gap;
  parts.push(`<line class="flow-line" x1="${center}" y1="${previousBottom}" x2="${center}" y2="${y}"/><rect class="flow-end" x="${center-85}" y="${y}" width="170" height="44" rx="22"/><g class="flow-terminal-text">${svgTextLines('End', center, y+27)}</g>`);
  return `<svg class="playbook-flow" viewBox="0 0 ${width} ${y+68}" role="img" aria-label="${esc(playbook.name)} flow diagram">${parts.join('')}</svg>`;
}

function openPlaybookDiagram(playbook) {
  drawer.classList.add('open'); backdrop.classList.add('open'); drawer.setAttribute('aria-hidden', 'false');
  const approval = playbook.incident_severity === 'critical' ? 'SOC Manager' : 'SOC L2 or Manager';
  document.querySelector('#drawerContent').innerHTML = `<div class="drawer-head"><div class="drawer-head-top"><span class="mono">${esc(playbook.id)}</span><button class="icon-button" id="closeDrawer">${svg('x')}</button></div><h2>${esc(playbook.name)}</h2><div class="drawer-meta"><span class="badge ${playbook.auto_generated ? 'contained' : 'low'}">${playbook.auto_generated ? 'Auto-written' : 'Standard'}</span><span class="badge medium">${esc(playbook.trigger_technique)}</span></div></div><div class="drawer-body"><section class="detail-section"><h3>Playbook context</h3><div class="detail-section-content"><p class="detail-description">${esc(playbook.description)}</p><div class="detail-metrics" style="margin-top:13px;margin-bottom:0"><div class="detail-metric"><small>Incident</small><strong>${esc(playbook.incident_no || 'Reusable')}</strong></div><div class="detail-metric"><small>Min risk</small><strong>${playbook.min_score}</strong></div><div class="detail-metric"><small>Approval</small><strong>${esc(approval)}</strong></div><div class="detail-metric"><small>Steps</small><strong>${playbook.steps.length}</strong></div></div></div></section><section class="detail-section"><h3>Response flow diagram</h3><div class="diagram-scroll">${playbookFlowSvg(playbook)}</div></section></div>`;
  document.querySelector('#closeDrawer').addEventListener('click', closeDrawer);
}

async function renderMitre() {
  const techniques = await api('/api/mitre?limit=500');
  content.innerHTML = `<div class="toolbar"><input class="search" id="mitreSearch" placeholder="Search technique, tactic or ID…"><span class="spacer"></span><span class="muted mono">${techniques.length} TECHNIQUES</span><button class="button primary" id="syncMitre">Sync official STIX</button></div><div class="mitre-grid" id="mitreGrid">${techniqueCards(techniques)}</div>`;
  document.querySelector('#mitreSearch').addEventListener('input', event => document.querySelector('#mitreGrid').innerHTML = techniqueCards(techniques.filter(t => JSON.stringify(t).toLowerCase().includes(event.target.value.toLowerCase()))));
  document.querySelector('#syncMitre').addEventListener('click', async event => {
    event.target.disabled = true; event.target.textContent = 'Synchronizing…';
    try {
      const result = await api('/api/mitre/sync', {method:'POST'});
      if (result.status === 'synchronized') toast(`MITRE ATT&CK synchronized: ${result.techniques} techniques`);
      else toast(`Live MITRE unavailable · using ${result.techniques} cached techniques`, true);
      navigate('mitre', false);
    }
    catch (error) { toast(error.message, true); event.target.disabled = false; event.target.textContent = 'Sync official STIX'; }
  });
}

function techniqueCards(items) {
  return items.map(t => `<article class="panel technique-card"><strong>${esc(t.technique_id)}</strong><h3>${esc(t.name)}</h3><p>${esc(t.tactic)}</p></article>`).join('') || '<p class="muted">No techniques found.</p>';
}

async function renderResponse() {
  const state = await api('/api/response-state');
  content.innerHTML = `<div class="response-columns">
    <section class="panel"><div class="panel-header"><div><h2>Blocked indicators</h2><p>Simulated firewall denylist</p></div><span class="badge high">${state.blocked.length} active</span></div><div class="panel-body">${responseItems(state.blocked, 'indicator', 'IP address', 'lock')}</div></section>
    <section class="panel"><div class="panel-header"><div><h2>Quarantined entities</h2><p>Isolated endpoints and disabled users</p></div><span class="badge medium">${state.quarantined.length} active</span></div><div class="panel-body">${responseItems(state.quarantined, 'target', 'Entity', 'shield')}</div></section>
  </div>`;
}

function responseItems(items, key, type, icon) {
  if (!items.length) return '<div class="empty-state" style="min-height:160px"><p>No active controls.</p></div>';
  return items.map(item => `<div class="response-item"><span class="response-symbol">${svg(icon)}</span><div><strong>${esc(item[key])}</strong><small>${esc(item.reason)} · ${when(item.created_at)}</small></div><span class="badge contained">active</span></div>`).join('');
}

async function renderConnectors() {
  const connectors = await api('/api/connectors');
  content.innerHTML = `<div class="dashboard-grid"><section class="panel"><div class="panel-header"><div><h2>Configured log APIs</h2><p>Pull normalized JSON events from external sources</p></div></div><div class="table-wrap"><table><thead><tr><th>Name</th><th>Source</th><th>Status</th><th>Last sync</th><th></th></tr></thead><tbody>${connectors.length ? connectors.map(c => `<tr><td><strong>${esc(c.name)}</strong><span class="event-sub">${esc(c.url)}</span></td><td>${esc(c.source)}</td><td>${badge(c.last_status.startsWith('ok') ? 'contained' : c.last_status.startsWith('failed') ? 'high' : 'low')}<span class="event-sub">${esc(c.last_status)}</span></td><td class="muted">${esc(when(c.last_sync))}</td><td><button class="button small sync-connector" data-id="${c.id}">Sync</button></td></tr>`).join('') : '<tr><td colspan="5" class="muted">No API connectors configured yet.</td></tr>'}</tbody></table></div></section>
    <section class="panel"><div class="panel-header"><div><h2>Add connector</h2><p>Endpoint must return an array or { events: [] }</p></div></div><form class="panel-body form-grid" id="connectorForm"><div class="form-field"><label>Name</label><input class="form-input" name="name" required placeholder="Branch firewall"></div><div class="form-field"><label>Source type</label><input class="form-input" name="source" required placeholder="firewall"></div><div class="form-field full"><label>JSON API URL</label><input class="form-input" name="url" type="url" required placeholder="https://logs.example/api/events"></div><div class="form-field full"><button class="button primary" type="submit">Create connector</button></div></form></section></div>`;
  document.querySelector('#connectorForm').addEventListener('submit', async event => {
    event.preventDefault(); const body = Object.fromEntries(new FormData(event.target));
    try { await api('/api/connectors', {method:'POST', body:JSON.stringify(body)}); toast('Connector created'); navigate('connectors', false); } catch(error) { toast(error.message, true); }
  });
  document.querySelectorAll('.sync-connector').forEach(btn => btn.addEventListener('click', async () => {
    btn.disabled = true; btn.textContent = 'Syncing…';
    try { const result = await api(`/api/connectors/${btn.dataset.id}/sync`, {method:'POST'}); toast(result.status); navigate('connectors', false); } catch(error) { toast(error.message, true); btn.disabled = false; btn.textContent = 'Sync'; }
  }));
}

async function renderAudit() {
  const entries = await api('/api/audit?limit=250');
  content.innerHTML = `<div class="toolbar"><input class="search" id="auditSearch" placeholder="Search actors and actions…"><span class="spacer"></span><span class="muted mono">IMMUTABLE ACTIVITY TRAIL</span></div><section class="panel"><div class="table-wrap"><table><thead><tr><th>Timestamp</th><th>Actor</th><th>Action</th><th>Entity</th><th>Details</th></tr></thead><tbody id="auditTable">${auditRows(entries)}</tbody></table></div></section>`;
  document.querySelector('#auditSearch').addEventListener('input', event => document.querySelector('#auditTable').innerHTML = auditRows(entries.filter(e => JSON.stringify(e).toLowerCase().includes(event.target.value.toLowerCase()))));
}

function auditRows(entries) {
  return entries.map(e => `<tr><td class="mono">${esc(new Date(e.created_at).toLocaleString())}</td><td><strong>${esc(e.actor)}</strong></td><td>${esc(human(e.action))}</td><td><span class="mono">${esc(e.entity_type)}:${esc(e.entity_id)}</span></td><td class="mono muted">${esc(JSON.stringify(e.details || '').slice(0,100))}</td></tr>`).join('');
}

async function openIncident(id) {
  drawer.classList.add('open'); backdrop.classList.add('open'); drawer.setAttribute('aria-hidden', 'false');
  document.querySelector('#drawerContent').innerHTML = '<div class="loading"><span></span><p>Building incident timeline…</p></div>';
  try {
    const data = await api(`/api/incidents/${id}`), i = data.incident, risk = data.risk_explanation;
    const canVerdict = currentUser.role === 'Manager' || (currentUser.role === 'L2' && i.severity !== 'critical');
    let responseButtons = `<button class="button primary incident-action" data-action="escalate_l2">Escalate to L2</button><button class="button incident-action" data-action="escalate_manager">Notify manager</button>${i.status !== 'contained' ? '<button class="button danger incident-action" data-action="mark_false_positive">Close as false positive</button>' : ''}`;
    if (currentUser.role === 'L2') {
      if (i.status === 'contained' && i.severity === 'critical') {
        responseButtons = '<button class="button primary incident-action" data-action="escalate_manager">Send to manager for verdict</button>';
      } else if (i.status === 'contained') {
        responseButtons = '<button class="button primary incident-action" data-action="confirm_block">Confirm permanent block</button><button class="button danger incident-action" data-action="release_as_safe">Pass and release</button><button class="button incident-action" data-action="escalate_manager">Request manager review</button>';
      } else if (i.score >= 70) {
        responseButtons = `<button class="button primary incident-action" data-action="block_ip" ${!i.source_ip ? 'disabled':''}>Block IP</button><button class="button primary incident-action" data-action="quarantine_host" ${!i.hostname ? 'disabled':''}>Quarantine host</button><button class="button primary incident-action" data-action="disable_user" ${!i.username ? 'disabled':''}>Disable user</button><button class="button incident-action" data-action="escalate_manager">Request manager review</button><button class="button danger incident-action" data-action="mark_false_positive">Close as false positive</button>`;
      } else {
        responseButtons = '<button class="button incident-action" data-action="escalate_manager">Request manager review</button><button class="button danger incident-action" data-action="mark_false_positive">Close as false positive</button>';
      }
    } else if (currentUser.role === 'Manager') {
      responseButtons = i.status === 'contained'
        ? '<button class="button primary incident-action" data-action="confirm_block">Approve permanent block</button><button class="button danger incident-action" data-action="release_as_safe">Pass and release</button>'
        : `<button class="button primary incident-action" data-action="block_ip" ${!i.source_ip ? 'disabled':''}>Block IP</button><button class="button primary incident-action" data-action="quarantine_host" ${!i.hostname ? 'disabled':''}>Quarantine host</button><button class="button primary incident-action" data-action="disable_user" ${!i.username ? 'disabled':''}>Disable user</button><button class="button danger incident-action" data-action="mark_false_positive">Close as false positive</button>`;
    }
    document.querySelector('#drawerContent').innerHTML = `
      <div class="drawer-head"><div class="drawer-head-top"><span class="mono">${esc(i.incident_no)}</span><button class="icon-button" id="closeDrawer">${svg('x')}</button></div><h2>${esc(i.title)}</h2><div class="drawer-meta">${badge(i.severity)}${badge(i.status)}<span class="badge low">${esc(i.escalation_level)}</span></div></div>
      <div class="drawer-body">
        <div class="detail-metrics"><div class="detail-metric"><small>Risk score</small><strong>${i.score} / 100</strong></div><div class="detail-metric"><small>Confidence</small><strong>${i.confidence}%</strong></div><div class="detail-metric"><small>Events</small><strong>${i.event_count}</strong></div><div class="detail-metric"><small>Assigned</small><strong>${esc(i.assigned_to || 'Unassigned')}</strong></div></div>
        <section class="detail-section"><h3>Detection summary</h3><div class="detail-section-content"><p class="detail-description">${esc(i.description)}</p><div class="mitre-banner" style="margin-top:13px"><b>${esc(i.mitre_technique_id)}</b><div><strong>${esc(i.mitre_technique_name)}</strong><small>${esc(i.mitre_tactic)}</small></div></div></div></section>
        <section class="detail-section risk-explanation"><h3>Why this risk score?</h3><div class="detail-section-content"><div class="risk-summary"><span class="risk-score ${esc(risk.severity)}">${risk.score}</span><div><strong>${esc(human(risk.severity))} · ${esc(human(risk.classification))}</strong><p>${esc(risk.summary)}</p></div></div><div class="risk-bands">${risk.bands.map(band => `<span class="${band.name === risk.severity ? `active ${esc(band.name)}` : ''}"><b>${esc(human(band.name))}</b><small>${esc(band.range)}</small></span>`).join('')}</div><div class="risk-calculation"><small>Score calculation</small><code>${esc(risk.calculation)}</code></div><div class="risk-factors">${risk.factors.map(factor => `<div><span><b>${esc(factor.label)}</b><small>${esc(factor.effect)}</small></span><strong>${esc(factor.value)}</strong></div>`).join('')}</div></div></section>
        <section class="detail-section"><h3>${i.status === 'contained' ? 'L2 / Manager verdict required' : 'Analyst response'}</h3><div class="detail-section-content">${i.status === 'contained' ? `<p class="detail-description" style="margin-bottom:12px">Temporary containment is active. ${canVerdict ? 'Review the evidence, then confirm the block or pass and release the entity.' : `Signed in as ${esc(currentUser.role)}. ${i.severity === 'critical' ? 'A SOC Manager' : 'SOC L2 or a Manager'} must make this verdict.`}</p>` : ''}<div class="action-grid">${responseButtons}</div><div class="form-field" style="margin-top:12px"><label>Analyst note</label><textarea id="analystNote" placeholder="Record investigation findings or response reason…"></textarea></div><button class="button small" id="addComment" style="margin-top:8px">Add timeline note</button></div></section>
        <section class="detail-section"><h3>Evidence · ${data.events.length} related events</h3><div class="detail-section-content">${data.events.slice(0,12).map(e => `<div class="event-evidence"><div class="event-evidence-top"><strong>${esc(human(e.event_type))} · ${esc(e.source)}</strong><span class="mono muted">${esc(when(e.timestamp))}</span></div><pre>${esc(JSON.stringify(e.details, null, 2))}</pre></div>`).join('')}</div></section>
        <section class="detail-section"><h3>Incident timeline</h3><div class="detail-section-content">${[...data.audit, ...data.actions.map(a => ({action:a.action_type, actor:a.initiated_by, created_at:a.created_at}))].sort((a,b) => new Date(b.created_at)-new Date(a.created_at)).map(a => `<div class="audit-line"><strong>${esc(human(a.action))}</strong><small>${esc(a.actor)} · ${esc(new Date(a.created_at).toLocaleString())}</small></div>`).join('')}</div></section>
      </div>`;
    document.querySelector('#closeDrawer').addEventListener('click', closeDrawer);
    document.querySelectorAll('.incident-action').forEach(button => button.addEventListener('click', () => incidentAction(id, button.dataset.action, document.querySelector('#analystNote').value)));
    document.querySelector('#addComment').addEventListener('click', async () => {
      const comment = document.querySelector('#analystNote').value.trim(); if (!comment) return toast('Enter an analyst note first', true);
      try { await api(`/api/incidents/${id}/comments`, {method:'POST', body:JSON.stringify({actor:`${currentUser.name} (${currentUser.role})`, comment})}); toast('Timeline note recorded'); openIncident(id); } catch(error) { toast(error.message, true); }
    });
  } catch (error) { document.querySelector('#drawerContent').innerHTML = `<div class="empty-state"><p>${esc(error.message)}</p></div>`; }
}

async function incidentAction(id, action, note) {
  try {
    const result = await api(`/api/incidents/${id}/actions`, {method:'POST', body:JSON.stringify({action, actor:`${currentUser.name} (${currentUser.role})`, role:currentUser.role, reason:note || 'Analyst-approved response from case console'})});
    toast(`${human(action)} completed for ${result.target}`);
    await openIncident(id);
    if (currentView === 'dashboard' || currentView === 'incidents') navigate(currentView, false);
  } catch(error) { toast(error.message, true); }
}

function closeDrawer() {
  drawer.classList.remove('open'); backdrop.classList.remove('open'); drawer.setAttribute('aria-hidden', 'true');
}

const renderers = {dashboard: renderDashboard, incidents: renderIncidents, events: renderEvents, playbooks: renderPlaybooks, mitre: renderMitre, response: renderResponse, connectors: renderConnectors, audit: renderAudit};

document.querySelectorAll('.nav-item').forEach(item => item.addEventListener('click', () => navigate(item.dataset.view)));
document.querySelector('#mobileMenu').addEventListener('click', () => document.querySelector('.sidebar').classList.toggle('open'));
document.querySelector('#accountButton').addEventListener('click', event => {
  event.stopPropagation();
  const menu = document.querySelector('#accountMenu');
  menu.hidden = !menu.hidden;
  document.querySelector('#accountButton').setAttribute('aria-expanded', String(!menu.hidden));
});
document.querySelector('#notificationButton').addEventListener('click', async event => {
  event.stopPropagation();
  const panel = document.querySelector('#notificationPanel');
  panel.hidden = !panel.hidden;
  document.querySelector('#notificationButton').setAttribute('aria-expanded', String(!panel.hidden));
  if (!panel.hidden) {
    await refreshNotificationBadge();
    renderNotifications();
  }
});
document.querySelector('#notificationPanel').addEventListener('click', event => event.stopPropagation());
document.querySelector('#markNotificationsRead').addEventListener('click', markNotificationsRead);
document.addEventListener('click', event => {
  if (!event.target.closest('.account-switcher')) {
    document.querySelector('#accountMenu').hidden = true;
    document.querySelector('#accountButton').setAttribute('aria-expanded', 'false');
  }
  if (!event.target.closest('.notification-panel') && !event.target.closest('#notificationButton')) {
    document.querySelector('#notificationPanel').hidden = true;
    document.querySelector('#notificationButton').setAttribute('aria-expanded', 'false');
  }
});
backdrop.addEventListener('click', closeDrawer);
document.addEventListener('keydown', event => { if (event.key === 'Escape') closeDrawer(); });
document.querySelector('#resetDemo').addEventListener('click', async event => {
  event.target.disabled = true;
  try { await api('/api/demo/reset', {method:'POST'}); toast('Demo scenario reset'); closeDrawer(); navigate('dashboard', false); }
  catch(error) { toast(error.message, true); }
  finally { event.target.disabled = false; }
});
setInterval(() => { document.querySelector('#clock').textContent = new Date().toLocaleTimeString([], {hour12:false}); }, 1000);
setInterval(refreshNotificationBadge, 20000);
setInterval(refreshIncidentBadge, 20000);
async function boot() {
  hydrateIcons();
  await loadSocUsers();
  await refreshIncidentBadge();
  await navigate(location.hash.slice(1) || 'dashboard', false);
}
boot();
