
const fmt = (ts) => new Date(ts * 1000).toLocaleTimeString();
const fmtBytes = b => b > 1024*1024 ? (b/1048576).toFixed(1)+'MB' : b > 1024 ? (b/1024).toFixed(1)+'KB' : b+'B';

async function api(path, opts) {
  const r = await fetch(path, opts);
  if (!r.ok) {
    const text = await r.text();
    throw new Error(`API ${path} failed: ${r.status} ${text}`);
  }
  return r.json();
}

async function loadStats() {
  const d = await api('/api/stats');
  document.getElementById('stat-flows').textContent = d.total_flows.toLocaleString();
  document.getElementById('stat-attacks').textContent = d.attacks_detected.toLocaleString();
  document.getElementById('stat-suspicious').textContent = d.suspicious;
  document.getElementById('stat-quarantined').textContent = d.quarantined;
  const h = Math.floor(d.uptime_seconds/3600), m = Math.floor((d.uptime_seconds%3600)/60), s = d.uptime_seconds%60;
  document.getElementById('uptime-display').textContent = `Uptime: ${h}h ${m}m ${s}s`;
  if (d.firewall_dry_run) {
    document.getElementById('dry-run-badge').innerHTML = '<span class="badge badge-yellow">DRY-RUN</span>';
  } else {
    document.getElementById('dry-run-badge').innerHTML = '<span class="badge badge-red">LIVE ENFORCEMENT</span>';
  }
}

async function loadQuarantine() {
  const hosts = await api('/api/quarantined');
  const tbody = document.getElementById('quarantine-table');
  if (!hosts.length) {
    tbody.innerHTML = '<tr><td colspan="6" style="color:var(--muted);text-align:center">No quarantined hosts</td></tr>';
    return;
  }
  tbody.innerHTML = hosts.map(h => {
    const stateColor = h.state === 'QUARANTINE' ? 'dot-red' : 'dot-yellow';
    return `<tr>
      <td><span class="dot ${stateColor}"></span>${h.ip}</td>
      <td><span class="badge ${h.state==='QUARANTINE'?'badge-red':'badge-yellow'}">${h.state}</span></td>
      <td>${h.alert_count}</td>
      <td>${(h.avg_confidence*100).toFixed(1)}%</td>
      <td>${h.attack_types.join(', ')}</td>
      <td>
        <button class="btn btn-success" onclick="adminAction('${h.ip}','release')">Release</button>
        <button class="btn btn-danger" onclick="adminAction('${h.ip}','quarantine')">Re-Q</button>
      </td>
    </tr>`;
  }).join('');
}

async function loadFlows() {
  const attackOnly = document.getElementById('filter-attacks-only').checked;
  let flows = await api('/api/flows?limit=80');
  if (attackOnly) flows = flows.filter(f => f.label === 1);
  const tbody = document.getElementById('flows-table');
  if (!flows.length) {
    tbody.innerHTML = '<tr><td colspan="10" style="color:var(--muted);text-align:center">No flows yet</td></tr>';
    return;
  }
  tbody.innerHTML = flows.map(f => `<tr>
    <td>${fmt(f.ts)}</td>
    <td>${f.src_ip}</td>
    <td>${f.dst_ip}</td>
    <td>${f.dst_port}</td>
    <td>${f.protocol}</td>
    <td>${fmtBytes(f.src_bytes)}</td>
    <td>${fmtBytes(f.dst_bytes)}</td>
    <td>${f.label===1 ? '<span style="color:var(--red)">⚠ Attack</span>' : '<span style="color:var(--green)">✓ Normal</span>'}</td>
    <td>${(f.confidence*100).toFixed(1)}%</td>
    <td class="action-${f.action}">${f.action}</td>
  </tr>`).join('');
}

async function loadEvents() {
  const evts = await api('/api/events?limit=60');
  const tbody = document.getElementById('events-table');
  tbody.innerHTML = evts.map(e => `<tr>
    <td>${fmt(e.timestamp)}</td>
    <td>${e.src_ip}</td>
    <td class="action-${e.action}">${e.action}</td>
    <td>${e.host_state||''}</td>
    <td style="color:var(--muted)">${e.reason}</td>
  </tr>`).join('');
}

async function loadRules() {
  const r = await api('/api/rules');
  const el = document.getElementById('fw-rules');
  el.textContent = r.dry_run
    ? `Mode: DRY-RUN\nBlocked: ${r.blocked.join(', ')||'none'}\nRate-limited: ${r.rate_limited.join(', ')||'none'}`
    : `Blocked: ${r.blocked.join(', ')||'none'}\n${r.raw_rules}`;
}

async function adminAction(ip, action) {
  await api('/api/action', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({ip, action})});
  refreshAll();
}

async function applyAdminAction() {
  const ip = document.getElementById('admin-ip').value.trim();
  const action = document.getElementById('admin-action').value;
  if (!ip) return alert('Enter an IP address');
  await adminAction(ip, action);
  alert(`Action '${action}' applied to ${ip}`);
}

async function simulateAttack() {
  const src = document.getElementById('sim-src').value.trim() || '10.0.0.99';
  const atype = document.getElementById('sim-type').value;
  const btn = document.querySelector('button[onclick="simulateAttack()"]');
  btn.disabled = true;
  btn.textContent = '⏳ Injecting...';
  try {
    const r = await api('/api/simulate', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({attack_type: atype, src_ip: src, dst_ip: '192.168.1.1'})});
    const stateColors = {NORMAL:'var(--green)', SUSPICIOUS:'var(--yellow)', QUARANTINE:'var(--red)', RELEASED:'var(--muted)'};
    const color = stateColors[r.host_state] || 'var(--accent)';
    btn.textContent = `✓ ${r.host_state || 'sent'}`;
    btn.style.color = color;
    btn.style.borderColor = color;
    setTimeout(() => { btn.textContent = 'Inject'; btn.disabled = false; btn.style.color = ''; btn.style.borderColor = ''; }, 1200);
    refreshAll();
  } catch(e) {
    btn.textContent = 'Error'; btn.disabled = false;
  }
}

async function flushRules() {
  if (!confirm('Flush all firewall rules?')) return;
  await api('/api/flush', {method:'POST'});
  refreshAll();
}

async function refreshAll() {
  const btn = document.getElementById('refresh-button');
  btn.disabled = true;
  btn.textContent = '↻ Refreshing...';
  try {
    await Promise.all([
      loadStats(),
      loadQuarantine(),
      loadFlows(),
      loadEvents(),
      loadRules(),
    ]);
  } catch (err) {
    console.error('Dashboard refresh failed:', err);
  } finally {
    btn.disabled = false;
    btn.textContent = '↻ Refresh';
  }
}

document.getElementById('refresh-button').addEventListener('click', refreshAll);

refreshAll();
setInterval(refreshAll, 3000);
