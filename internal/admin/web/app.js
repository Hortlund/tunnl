import { chartSeries, createFlowPlayback, formatBytes, formatCount, formatDuration, formatNumber, formatPercent, formatTime, hasNewOriginResponses, renderChart, summarizeWindow } from './telemetry.js';

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];
const text = (id, value) => { document.getElementById(id).textContent = value; };
const csrf = $('meta[name="csrf-token"]').content;
const relayFlow = $('#relay-flow');
const flowPlayback = createFlowPlayback(relayFlow);
const pages = { overview: 'Overview', traffic: 'Traffic', tunnels: 'Tunnels', access: 'Access', dns: 'DNS & TLS' };

let page = 'overview';
let range = 30;
let overviewSeries = 'requests';
let runtimeSeries = 'cpu';
let metrics;
let statusUnavailable = false;
let telemetryUnavailable = false;
let chartFrame = 0;
let savedDNS;
let dnsBusy = false;
let dnsConflict = false;
let dnsPlanRevision = '';
let tokenRequest = 0;
let tokenSnapshot;
let reservationPrefix = '';
let reservationRequest = 0;
let reservationSnapshot;
let toastTimer;
const pendingReleases = new Set();
const offlineReleaseButtons = new Map();
const pendingRevocations = new Set();

async function api(path, options = {}) {
  const headers = { Accept: 'application/json' };
  if (options.body) headers['Content-Type'] = 'application/json';
  if (options.method && options.method !== 'GET') headers['X-CSRF-Token'] = csrf;
  const response = await fetch(path, { ...options, headers, signal: AbortSignal.timeout(30_000) });
  if (response.status === 401) {
    location.replace('/login');
    throw new Error('Session expired');
  }
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw Object.assign(new Error(body.error || response.statusText), { status: response.status });
  }
  return response.status === 204 ? null : response.json();
}

function showToast(message) {
  const toast = $('#toast');
  toast.textContent = message;
  toast.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { toast.hidden = true; }, 5000);
}

function sharePending(load) {
  const pending = new Map();
  return (key) => {
    if (!pending.has(key)) {
      pending.set(key, load(key).finally(() => pending.delete(key)));
    }
    return pending.get(key);
  };
}

const pollTokens = sharePending(loadTokens);
const pollReservations = sharePending(loadReservations);

function focusPageHeading() {
  window.scrollTo(0, 0);
  $(`[data-view="${page}"] h1`).focus({ preventScroll: true });
}

function showPage(moveFocus = false) {
  const route = location.hash.slice(1);
  page = Object.hasOwn(pages, route) ? route : 'overview';
  if (page !== 'overview') flowPlayback.stop();
  for (const section of $$('[data-view]')) section.hidden = section.dataset.view !== page;
  for (const link of $$('[data-page]')) {
    if (link.dataset.page === page) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  text('page-label', pages[page]);
  document.title = `${pages[page]} · tunnl control`;
  if (moveFocus) focusPageHeading();
  if (page === 'access') pollTokens().catch(() => {});
  if (page === 'tunnels') pollReservations(reservationPrefix).catch((error) => showToast(error.message));
  if (page === 'dns' && !savedDNS && !dnsBusy) refreshDNS().catch((error) => {
    text('dns-credential', error.message);
    showToast(error.message);
  });
  scheduleCharts();
}

function cell(row, value, className = '') {
  const element = document.createElement('td');
  element.className = className;
  if (value instanceof Node) element.append(value);
  else element.textContent = value;
  row.append(element);
  return element;
}

function chip(label, state) {
  const element = document.createElement('span');
  element.className = 'state-chip';
  element.dataset.state = state;
  element.textContent = label;
  return element;
}

function actionButton(label, action, disabled = false) {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'row-action';
  button.textContent = label;
  button.disabled = disabled;
  button.addEventListener('click', () => action(button));
  return button;
}

function confirmAction(title, detail, action) {
  const dialog = $('#confirm-dialog');
  text('confirm-title', title);
  text('confirm-detail', detail);
  text('confirm-action', action);
  dialog.returnValue = '';
  dialog.showModal();
  return new Promise((resolve) => {
    dialog.addEventListener('close', () => resolve(dialog.returnValue === 'confirm'), { once: true });
  });
}

function updateConnection(online, activeTunnels) {
  for (const indicator of $$('[data-connection-dot]')) indicator.dataset.state = online ? 'online' : 'offline';
  text('sidebar-status', online ? 'Relay online' : 'Relay unreachable');
  text('live-label', online ? 'Live' : 'Offline');
  text('relay-status', online ? 'Online' : 'Unreachable');
  $('#relay-status').dataset.state = online ? 'online' : 'offline';
  relayFlow.dataset.state = !online ? 'offline' : activeTunnels > 0 ? 'connected' : 'idle';
  text('flow-status', !online ? 'Tunnel status unavailable' : activeTunnels > 0 ? 'QUIC connected' : 'No tunnel clients connected');
}

function renderRefreshNotice() {
  let error = '';
  if (statusUnavailable) error = 'Could not refresh relay status. Status values are from the last successful update.';
  else if (telemetryUnavailable) error = 'Could not refresh traffic telemetry. The charts show the last available samples.';
  const notice = $('#connection-error');
  if (notice.textContent !== error) notice.textContent = error;
  notice.hidden = !error;
}

function renderTunnels(tunnels, baseDomain, bodyId, emptyId) {
  const rows = document.createDocumentFragment();
  for (const tunnel of tunnels) {
    const row = document.createElement('tr');
    const domain = `${tunnel.domain}.${baseDomain}`;
    cell(row, domain, 'mono domain');
    cell(row, tunnel.remote, 'mono');
    cell(row, formatTime(tunnel.connected_at));
    rows.append(row);
  }
  document.getElementById(bodyId).replaceChildren(rows);
  const empty = document.getElementById(emptyId);
  empty.textContent = 'No clients are connected to the relay.';
  empty.hidden = tunnels.length > 0;
}

function renderStatus(data) {
  const system = data.system;
  const domain = `*.${data.base_domain}`;
  text('base-domain', domain);
  text('sidebar-domain', domain);
  text('relay-version', data.version ? `Relay ${data.version}` : '');
  $('#relay-version').hidden = !data.version;
  text('dns-wildcard-name', domain);
  text('dns-relay-name', `relay.${data.base_domain}`);
  text('metric-active', formatNumber(data.active_tunnels));
  text('metric-reservations', `${formatNumber(data.reservations)} reserved ${data.reservations === 1 ? 'domain' : 'domains'}`);
  text('relay-uptime', formatDuration(data.uptime_seconds));
  text('tunnel-count', `${formatNumber(data.active_tunnels)} connected`);
  text('access-bootstrap', formatNumber(data.bootstrap_tokens));
  text('go-version', system.go_version);
  text('resource-cpus', formatNumber(system.num_cpu));
  text('resource-heap', formatBytes(system.heap_bytes));
  text('resource-runtime', formatBytes(system.runtime_bytes));
  text('resource-goroutines', formatNumber(system.goroutines));
  text('resource-gc', formatNumber(system.gc_cycles));
  text('resource-database', system.database_bytes < 0 ? 'Unavailable' : formatBytes(system.database_bytes));
  text('resource-disk', system.disk_total_bytes ? `${formatBytes(system.disk_free_bytes)} / ${formatBytes(system.disk_total_bytes)}` : 'Unavailable');
  text('resource-connections', formatNumber(data.total_connections));
  renderCertificate(data.certificate);
  renderTunnels(data.tunnels.slice(0, 5), data.base_domain, 'overview-tunnels', 'overview-tunnels-empty');
  renderTunnels(data.tunnels, data.base_domain, 'tunnel-rows', 'tunnels-empty');
}

function renderCertificate(cert) {
  const names = [...new Set(cert.names || [])];
  const states = {
    valid: 'Valid', renewal_due: 'Renewal due', renewing: 'Renewing',
    expired: 'Expired', revoked: 'Revoked', error: 'Certificate error', unavailable: 'Unavailable',
  };
  const certState = cert.state || 'unavailable';
  const stateLabel = states[certState] || certState;
  const statusTone = certState === 'valid' ? 'valid' : ['renewing', 'renewal_due'].includes(certState) ? 'warning' : 'error';
  const modeLabel = { development: 'Development', manual: 'Manual', acme: 'ACME' }[cert.mode];
  const overviewWarning = cert.staging || cert.mode === 'development';
  const overviewCert = $('#relay-certificate');
  overviewCert.textContent = statusTone === 'valid' && overviewWarning ? (cert.staging ? 'Staging' : 'Development') : stateLabel;
  overviewCert.dataset.state = statusTone === 'valid' && overviewWarning ? 'warning' : statusTone;
  $('#certificate-banner').dataset.state = statusTone;
  text('certificate-badge', stateLabel);
  text('certificate-expires', cert.not_after ? `Expires ${formatTime(cert.not_after)}` : '');
  text('certificate-mode', cert.staging ? 'ACME staging' : modeLabel || '');
  $('#certificate-mode').dataset.state = overviewWarning ? 'warning' : 'ready';
  $('#certificate-mode').hidden = !modeLabel;
  text('certificate-name', names.join(', ') || '—');
  text('certificate-issuer', cert.issuer || cert.provider || '—');
  text('certificate-start', formatTime(cert.not_before));
  const renewal = { acme: formatTime(cert.renewal_window_start), development: 'On server restart', manual: 'Manual replacement' };
  text('certificate-renewal', renewal[cert.mode] || '—');
  text('certificate-event', cert.last_event ? `${cert.last_event.replaceAll('_', ' ')} · ${formatTime(cert.last_event_at)}` : 'No ACME event recorded');
  text('certificate-serial', cert.serial || '—');
  text('certificate-error', cert.last_error || '');
  $('#certificate-error').hidden = !cert.last_error;
}

function scheduleCharts() {
  cancelAnimationFrame(chartFrame);
  chartFrame = requestAnimationFrame(renderTelemetry);
}

function renderTelemetry() {
  if (!['overview', 'traffic'].includes(page)) return;
  const summary = summarizeWindow(metrics, range);
  const ready = Boolean(summary?.seconds);
  let failureRate;
  if (summary?.failureRate != null) {
    const estimate = summary.estimated.completed || summary.estimated.failures ? '≈' : '';
    failureRate = estimate + formatPercent(summary.failureRate);
  }
  if (page === 'overview') {
    text('metric-requests', ready ? formatCount(summary.completed, summary.estimated.completed) : '—');
    text('metric-request-detail', ready ? `${formatNumber(summary.average)} completed/s over window` : 'Collecting samples');
    text('metric-failures', ready ? formatCount(summary.failures, summary.estimated.failures) : '—');
    text('metric-failure-detail', failureRate ? `${failureRate} of completed requests` : ready ? 'No completed requests' : 'Collecting samples');
    text('metric-data', ready ? `${summary.estimated.bytes ? '≈' : ''}${formatBytes(summary.bytes)}` : '—');
    text('overview-traffic-title', overviewSeries === 'requests' ? 'Request traffic' : 'Response bandwidth');
    renderChart($('#overview-chart'), $('#overview-legend'), summary, chartSeries[overviewSeries]);
    return;
  }
  const last = summary?.samples.at(-1);
  text('sample-count', summary ? `${summary.samples.length} samples · ${metrics.sample_interval_seconds}s interval · ${formatDuration(Math.round(summary.seconds))} of data` : 'Waiting for telemetry');
  text('traffic-average', ready ? formatNumber(summary.average) : '—');
  text('traffic-peak', ready ? formatNumber(summary.peakRequests) : '—');
  text('traffic-failures', failureRate || '—');
  text('traffic-bandwidth', ready ? `${formatBytes(summary.peakBandwidth)}/s` : '—');
  text('requests-latest', last ? `${formatNumber(last.completed_per_second)} req/s now` : '—');
  text('bandwidth-latest', last ? `${formatBytes(last.bytes_per_second)}/s now` : '—');
  text('tunnels-latest', last ? `${formatNumber(last.active_tunnels)} now` : '—');
  for (const [chart, series] of [['requests', 'requests'], ['bandwidth', 'bandwidth'], ['tunnels', 'tunnels'], ['runtime', runtimeSeries]]) {
    renderChart($(`#${chart}-chart`), $(`#${chart}-legend`), summary, chartSeries[series]);
  }
}

const refreshStatus = sharePending(async () => {
  let activeTunnels;
  try {
    const data = await api('/api/v1/status');
    renderStatus(data);
    activeTunnels = data.active_tunnels;
    statusUnavailable = false;
  } catch (error) {
    statusUnavailable = true;
    throw error;
  } finally {
    updateConnection(!statusUnavailable, activeTunnels);
    renderRefreshNotice();
  }
});

const refreshTelemetry = sharePending(async () => {
  try {
    const previousSamples = metrics?.samples;
    metrics = await api('/api/v1/metrics');
    telemetryUnavailable = false;
    if (page === 'overview' && !document.hidden && hasNewOriginResponses(previousSamples, metrics)) flowPlayback.play();
    scheduleCharts();
  } catch (error) {
    telemetryUnavailable = true;
    throw error;
  } finally {
    renderRefreshNotice();
  }
});

async function refreshVisibleView(view, manual) {
  if (view === 'tunnels') await pollReservations(reservationPrefix);
  if (view === 'access') await pollTokens();
  if (view === 'dns' && manual) return refreshDNS();
  return true;
}

async function refreshLive(manual = false) {
  const [status, telemetry, view] = await Promise.allSettled([
    refreshStatus(), refreshTelemetry(), refreshVisibleView(page, manual),
  ]);
  if (!manual) return;
  if (view.status === 'rejected') showToast(view.reason.message);
  else if (!view.value) showToast('DNS settings changed while you were editing.');
  else if (status.status === 'fulfilled' && telemetry.status === 'fulfilled') showToast('Refreshed');
}

async function loadTokens() {
  const request = ++tokenRequest;
  const notice = $('#tokens-error');
  let tokens;
  try {
    tokens = await api('/api/v1/tokens');
  } catch (error) {
    if (request !== tokenRequest) return;
    text('tokens-error', tokenSnapshot ? 'Could not refresh client tokens. Showing the last loaded list.' : 'Could not load client tokens.');
    notice.hidden = false;
    if (!tokenSnapshot) $('#tokens-empty').hidden = true;
    throw error;
  }
  if (request !== tokenRequest) return;
  notice.hidden = true;
  const fingerprint = JSON.stringify(tokens);
  if (fingerprint === tokenSnapshot) return;
  tokenSnapshot = fingerprint;
  const rows = document.createDocumentFragment();
  for (const token of tokens) {
    const row = document.createElement('tr');
    cell(row, token.label);
    cell(row, `${token.prefix}…`, 'mono');
    cell(row, formatTime(token.created_at));
    cell(row, formatTime(token.last_used_at, 'Never'));
    const revokeId = `revoke-token-${token.id}`;
    const revoke = actionButton('Revoke', async () => {
      if (pendingRevocations.has(token.id)) return;
      if (!await confirmAction(`Revoke ${token.label}?`, 'Clients using this token will disconnect and cannot reconnect with it.', 'Revoke token')) return;
      pendingRevocations.add(token.id);
      document.getElementById(revokeId)?.setAttribute('disabled', '');
      try {
        await api(`/api/v1/tokens/${encodeURIComponent(token.id)}`, { method: 'DELETE' });
        refreshStatus().catch(() => {});
        await loadTokens();
        showToast('Token revoked');
      } catch (error) {
        showToast(error.message);
      } finally {
        pendingRevocations.delete(token.id);
        document.getElementById(revokeId)?.removeAttribute('disabled');
      }
    }, pendingRevocations.has(token.id));
    revoke.id = revokeId;
    revoke.setAttribute('aria-label', `Revoke ${token.label}`);
    cell(row, revoke);
    rows.append(row);
  }
  $('#token-rows').replaceChildren(rows);
  text('access-managed', formatNumber(tokens.length));
  text('tokens-empty', 'No managed client tokens.');
  $('#tokens-empty').hidden = tokens.length > 0;
}

async function loadReservations(prefix = reservationPrefix) {
  const request = ++reservationRequest;
  const isCurrent = () => request === reservationRequest && prefix === reservationPrefix;
  const empty = $('#reservations-empty');
  const tableBody = $('#reservation-rows');
  let reservations;
  try {
    reservations = await api(`/api/v1/reservations?prefix=${encodeURIComponent(prefix)}`);
  } catch (error) {
    if (!isCurrent()) return;
    if (tableBody.childElementCount === 0) {
      empty.textContent = `Could not load reservations. ${error.message}`;
      empty.hidden = false;
    }
    throw error;
  }
  if (!isCurrent()) return;
  const emptyMessage = 'No matching reservations.';
  if (empty.textContent !== emptyMessage) empty.textContent = emptyMessage;
  empty.hidden = reservations.length > 0;
  const fingerprint = JSON.stringify(reservations);
  if (fingerprint === reservationSnapshot) return;
  reservationSnapshot = fingerprint;
  const rows = document.createDocumentFragment();
  offlineReleaseButtons.clear();
  for (const reservation of reservations) {
    const row = document.createElement('tr');
    cell(row, reservation.domain, 'mono domain');
    cell(row, chip(reservation.connected ? 'Connected' : 'Offline', reservation.connected ? 'online' : 'offline'));
    cell(row, formatTime(reservation.last_seen_at));
    const release = actionButton('Release', async () => {
      if (pendingReleases.has(reservation.domain)) return;
      if (!await confirmAction(`Release ${reservation.domain}?`, 'Another client can claim this name after its reservation is released.', 'Release domain')) return;
      pendingReleases.add(reservation.domain);
      offlineReleaseButtons.get(reservation.domain)?.setAttribute('disabled', '');
      try {
        await api(`/api/v1/reservations/${encodeURIComponent(reservation.domain)}`, { method: 'DELETE' });
        refreshStatus().catch(() => {});
        await loadReservations();
        showToast('Reservation released');
      } catch (error) {
        showToast(error.message);
      } finally {
        pendingReleases.delete(reservation.domain);
        offlineReleaseButtons.get(reservation.domain)?.removeAttribute('disabled');
      }
    }, reservation.connected || pendingReleases.has(reservation.domain));
    release.setAttribute('aria-label', `Release ${reservation.domain}`);
    if (!reservation.connected) offlineReleaseButtons.set(reservation.domain, release);
    cell(row, release);
    rows.append(row);
  }
  tableBody.replaceChildren(rows);
}

function dnsValues() {
  return { provider: $('#dns-provider').value, zone: $('#dns-zone').value.trim(), target: $('#dns-target').value.trim() };
}

function dnsMatches(values, config) {
  return values.provider === config.provider && values.zone === (config.zone || '') && values.target === (config.target || '');
}

function updateDNSControls() {
  const selected = dnsValues();
  const cloudflare = selected.provider === 'cloudflare';
  const current = savedDNS && dnsMatches(selected, savedDNS);
  $('#dns-provider').disabled = dnsBusy || !savedDNS;
  $('#dns-zone').disabled = !cloudflare || dnsBusy || !savedDNS;
  $('#dns-target').disabled = !cloudflare || dnsBusy || !savedDNS;
  $('#dns-form [type="submit"]').disabled = dnsBusy || !savedDNS || current || dnsConflict;
  $('#dns-preview').disabled = dnsBusy || dnsConflict || !cloudflare || !current || !savedDNS.credential_available;
  $('#dns-reconcile').disabled = $('#dns-preview').disabled || !dnsPlanRevision;
  $('#dns-reload').hidden = !dnsConflict;
  $('#dns-reload').disabled = dnsBusy;

  if (!savedDNS) return;
  $('#dns-manual-help').hidden = cloudflare;
  const notice = $('#dns-credential');
  notice.classList.toggle('notice-error', dnsConflict);
  notice.hidden = !cloudflare && !dnsConflict;
  let message = '';
  if (dnsConflict) {
    message = 'DNS settings changed on the relay. Copy any edits you want to keep, then discard your draft and reload.';
  } else if (cloudflare) {
    if (!current) message = 'Save your settings before previewing records.';
    else if (!savedDNS.credential_available) message = 'Set TUNNL_CLOUDFLARE_API_TOKEN on the server to preview and apply records.';
    else message = 'Cloudflare API token available. Preview both names before applying.';
  }
  text('dns-credential', message);
}

function displayDNS(config) {
  if (config.revision !== savedDNS?.revision) clearDNSPlan();
  savedDNS = config;
  dnsConflict = false;
  $('#dns-provider').value = config.provider;
  $('#dns-zone').value = config.zone || '';
  $('#dns-target').value = config.target || '';
  updateDNSControls();
}

async function loadDNS(preserveEdits = false) {
  const config = await api('/api/v1/dns');
  const selected = dnsValues();
  if (preserveEdits && savedDNS && !dnsMatches(selected, savedDNS) && !dnsMatches(selected, config)) {
    dnsConflict = config.revision !== savedDNS.revision;
    return;
  }
  displayDNS(config);
}

async function refreshDNS(discardEdits = false) {
  if (dnsBusy) throw new Error('Wait for the current DNS operation to finish.');
  dnsBusy = true;
  updateDNSControls();
  try {
    await loadDNS(!discardEdits);
    return !dnsConflict;
  } finally {
    dnsBusy = false;
    updateDNSControls();
  }
}

function clearDNSPlan() {
  dnsPlanRevision = '';
  $('#dns-plan-rows').replaceChildren();
  $('#dns-plan').hidden = true;
}

function renderDNSPlan(plan) {
  const rows = document.createDocumentFragment();
  for (const change of plan.changes) {
    const row = document.createElement('tr');
    cell(row, chip(change.action, change.action === 'unchanged' ? 'offline' : 'ready'));
    cell(row, change.name, 'mono');
    cell(row, change.type, 'mono');
    cell(row, change.target, 'mono');
    cell(row, change.proxied ? 'Proxied' : 'DNS only');
    rows.append(row);
  }
  $('#dns-plan-rows').replaceChildren(rows);
  text('dns-plan-zone', savedDNS.zone);
  $('#dns-plan').hidden = false;
}

$('#token-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const label = $('#token-label');
  const button = event.submitter || $('#token-form button');
  button.disabled = true;
  try {
    const token = await api('/api/v1/tokens', { method: 'POST', body: JSON.stringify({ label: label.value }) });
    label.value = '';
    text('created-secret', token.secret);
    $('#secret-dialog').showModal();
    await loadTokens();
  } catch (error) {
    showToast(error.message);
  } finally {
    button.disabled = false;
  }
});

$('#copy-secret').addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText($('#created-secret').textContent);
    showToast('Token copied');
  } catch {
    showToast('Select the token and copy it manually');
  }
});
$('#secret-dialog').addEventListener('close', () => text('created-secret', ''));

$('#reservation-form').addEventListener('submit', (event) => {
  event.preventDefault();
  reservationPrefix = $('#reservation-prefix').value.trim();
  loadReservations().catch((error) => showToast(error.message));
});

$('#dns-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const selected = dnsValues();
  if (dnsBusy || dnsConflict || !savedDNS || dnsMatches(selected, savedDNS)) return;
  dnsBusy = true;
  clearDNSPlan();
  updateDNSControls();
  try {
    const body = JSON.stringify({ ...selected, revision: savedDNS.revision });
    displayDNS(await api('/api/v1/dns', { method: 'PUT', body }));
    showToast('DNS settings saved');
  } catch (error) {
    if (error.status === 409) dnsConflict = true;
    showToast(error.message);
  } finally {
    dnsBusy = false;
    updateDNSControls();
  }
});

$('#dns-preview').addEventListener('click', async () => {
  dnsBusy = true;
  clearDNSPlan();
  updateDNSControls();
  try {
    const plan = await api('/api/v1/dns/plan');
    if (plan.config_revision !== savedDNS.revision) {
      await loadDNS();
      showToast('DNS settings changed. Preview the updated settings.');
      return;
    }
    dnsPlanRevision = plan.revision;
    renderDNSPlan(plan);
  } catch (error) {
    await loadDNS().catch(() => {});
    showToast(error.message);
  } finally {
    dnsBusy = false;
    updateDNSControls();
  }
});

$('#dns-reconcile').addEventListener('click', async () => {
  dnsBusy = true;
  updateDNSControls();
  try {
    const result = await api('/api/v1/dns/reconcile', { method: 'POST', body: JSON.stringify({ revision: dnsPlanRevision }) });
    clearDNSPlan();
    showToast(result.message);
  } catch (error) {
    clearDNSPlan();
    if (error.status === 409) await loadDNS().catch(() => {});
    showToast(error.message);
  } finally {
    dnsBusy = false;
    updateDNSControls();
  }
});

$('#dns-form').addEventListener('input', () => {
  clearDNSPlan();
  updateDNSControls();
});

$('#dns-reload').addEventListener('click', () => refreshDNS(true).catch((error) => showToast(error.message)));

$('#logout').addEventListener('click', async () => {
  try {
    await api('/logout', { method: 'POST', body: '{}' });
    location.href = '/login';
  } catch (error) {
    showToast(error.message);
  }
});

for (const button of $$('[data-range]')) {
  button.addEventListener('click', () => {
    range = Number(button.dataset.range);
    for (const control of $$('[data-range]')) control.setAttribute('aria-pressed', Number(control.dataset.range) === range);
    scheduleCharts();
  });
}

function bindSeries(id, select) {
  const buttons = $$(`#${id} button`);
  for (const button of buttons) {
    button.addEventListener('click', () => {
      select(button.dataset.series);
      for (const control of buttons) control.setAttribute('aria-pressed', control === button);
      scheduleCharts();
    });
  }
}

bindSeries('overview-series', (series) => { overviewSeries = series; });
bindSeries('runtime-series', (series) => { runtimeSeries = series; });
$('#refresh').addEventListener('click', () => refreshLive(true));
$('.skip-link').addEventListener('click', (event) => {
  event.preventDefault();
  focusPageHeading();
});
window.addEventListener('hashchange', () => showPage(true));
document.addEventListener('visibilitychange', () => {
  if (document.hidden) flowPlayback.stop();
});
const chartSizes = new ResizeObserver(scheduleCharts);
for (const chart of $$('.chart')) chartSizes.observe(chart);

showPage();
refreshLive();
setInterval(refreshLive, 5000);
