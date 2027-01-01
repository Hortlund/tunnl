import { chartSeries, createFlowPlayback, formatBytes, formatCount, formatDuration, formatNumber, formatPercent, formatTime, hasNewOriginResponses, renderChart, summarizeWindow } from './telemetry.js';

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];
const text = (id, value) => { document.getElementById(id).textContent = value; };
const role = document.body.dataset.role;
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
let confirming = false;
let accountAfter = '';
let accountRequest = 0;
let accountSnapshot;
let auditRequest = 0;
let auditSnapshot;
let tokenRequest = 0;
let tokenCopyRequest = 0;
let tokenSnapshot;
let tunnelSnapshot;
let historyRequest = 0;
let suggestedRelay;
let reservationPrefix = '';
let reservationRequest = 0;
let reservationSnapshot;
let toastTimer;
const pendingReleases = new Set();
const offlineReleaseButtons = new Map();
let credentialBusy = false;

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
const pollAccounts = sharePending(loadAccounts);
const pollAudit = sharePending(loadAudit);
const pollReservations = sharePending(loadReservations);

function focusPageHeading() {
  window.scrollTo(0, 0);
  $(`[data-view="${page}"] h1`).focus({ preventScroll: true });
}

function showPage(moveFocus = false) {
  historyRequest++;
  $('#requests-dialog').close();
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
  if (page === 'access') {
    refreshVisibleView(page, false).catch(error => showToast(error.message));
  }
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

// Keep the narrow layout's field names in sync with the table headings.
function setTableRows(body, rows) {
  const headers = body.closest('table').tHead.rows[0].cells;
  for (const row of rows.children) {
    for (const field of row.cells) {
      if (field.cellIndex === 0 || field.querySelector('.row-action')) continue;
      const label = document.createElement('span');
      label.className = 'field-label';
      label.setAttribute('aria-hidden', 'true');
      label.textContent = headers[field.cellIndex].textContent;
      field.prepend(label);
    }
  }
  body.replaceChildren(rows);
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

// Claim the shared dialog before any asynchronous impact lookup. Keep the
// guard until the close event fires, even if the dialog is already hidden.
async function confirmAction(title, detail, action) {
  if (confirming) {
    showToast('Finish the pending confirmation first.');
    return false;
  }
  confirming = true;
  try {
    const message = typeof detail === 'function' ? await detail() : detail;
    const dialog = $('#confirm-dialog');
    text('confirm-title', title);
    text('confirm-detail', message);
    text('confirm-action', action);
    dialog.returnValue = '';
    dialog.showModal();
    return await new Promise(resolve => {
      dialog.addEventListener('close', () => resolve(dialog.returnValue === 'confirm'), { once: true });
    });
  } finally {
    confirming = false;
  }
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

function renderTunnels(tunnels, bodyId, emptyId, needsToken) {
  const rows = document.createDocumentFragment();
  for (const tunnel of tunnels) {
    const row = document.createElement('tr');
    const address = document.createElement('div');
    address.className = 'tunnel-url';
    const url = document.createElement('code');
    url.textContent = tunnel.url;
    const copy = document.createElement('button');
    copy.type = 'button';
    copy.className = 'button button-icon';
    copy.title = 'Copy URL';
    copy.setAttribute('aria-label', `Copy URL for ${tunnel.domain}`);
    copy.innerHTML = '<svg class="icon" aria-hidden="true"><use href="#i-copy"/></svg>';
    copy.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(tunnel.url);
        showToast('Tunnel URL copied');
      } catch {
        window.getSelection()?.selectAllChildren(url);
        showToast('Copy the selected URL manually');
      }
    });
    address.append(url, copy);
    if (bodyId === 'tunnel-rows') {
      const details = actionButton('Requests', () => showRequests(tunnel).catch(error => showToast(error.message)));
      details.className = 'button button-outline';
      address.append(details);
    }
    cell(row, address, 'domain');
    cell(row, tunnel.remote, 'mono');
    cell(row, formatTime(tunnel.connected_at));
    rows.append(row);
  }
  setTableRows(document.getElementById(bodyId), rows);
  const empty = document.getElementById(emptyId);
  empty.textContent = 'No clients connected. ';
  const link = document.createElement('a');
  link.href = '#access';
  link.textContent = needsToken ? 'Create a client token' : 'Set up a client';
  const version = document.createElement('code');
  version.textContent = 'tunnl --version';
  empty.append('Check ', version, ' first. Diagnostics require v0.3.0 or newer. ', link, '.');
  empty.hidden = tunnels.length > 0;
}

function updateCommand() {
  const address = $('#setup-relay').value.trim();
  const port = $('#setup-port').value.trim();
  // Only allow plain hostnames and decimal ports in the shell command.
  const [host, udp, ...extra] = address.split(':');
  const validPort = value => /^[1-9]\d{0,4}$/.test(value) && Number(value) <= 65535;
  const validAddress = !extra.length && validPort(udp) && host.length <= 253 &&
    host.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
  const valid = validAddress && validPort(port);
  $('#copy-command').disabled = !valid;
  text('configure-command', valid ? `tunnl configure --server ${address} --port ${port}` :
    validAddress ? 'Use an app port from 1 to 65535.' : 'Enter a hostname or IPv4 address and UDP port, e.g. relay.example.com:443.');
}

$('#setup-relay').addEventListener('input', updateCommand);
$('#setup-port').addEventListener('input', updateCommand);
$('#copy-command').addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText($('#configure-command').textContent);
    showToast('Configuration command copied');
  } catch {
    showToast('Select the command and copy it manually');
    $('#configure-command').focus();
  }
});

function renderSetup(data) {
  $('#setup-banner').hidden = data.active_tunnels > 0 || data.total_connections > 0;
  text('setup-active', data.active_tunnels ? `View active tunnels (${formatNumber(data.active_tunnels)})` : 'View tunnels');
  $('#setup-trust').hidden = data.certificate.mode !== 'development' && !data.certificate.staging;
  const address = data.public_quic || `relay.${data.base_domain}:${data.public_port || 443}`;
  const input = $('#setup-relay');
  if (address !== suggestedRelay && input.value === (suggestedRelay ?? '')) {
    input.value = address;
    updateCommand();
  }
  suggestedRelay = address;
}

function renderStatus(data) {
  const system = data.system;
  const domain = `*.${data.base_domain}`;
  text('base-domain', domain);
  text('sidebar-domain', domain);
  text('relay-version', data.version ? `Relay ${data.version}` : '');
  $('#relay-version').hidden = !data.version;
  $('#update-link').hidden = !data.latest;
  if (data.latest) text('update-link', 'Update ' + data.latest);
  text('dns-wildcard-name', domain);
  text('dns-relay-name', data.dns_only_hosts.join(', '));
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
  text('resource-abuse', data.abuse_mode || 'off');
  text('resource-signals', formatNumber(data.abuse_signals));
  text('resource-blocked', formatNumber(data.abuse_blocked));
  text('resource-overflow', formatNumber(data.abuse_overflow));
  text('resource-connections', formatNumber(data.total_connections));
  renderCertificate(data.certificate);
  renderSetup(data);
  // Preserve focus and text selections across status polls.
  const needsToken = !data.managed_tokens && !data.bootstrap_tokens;
  const fingerprint = JSON.stringify([needsToken, data.tunnels]);
  if (fingerprint !== tunnelSnapshot) {
    renderTunnels(data.tunnels.slice(0, 5), 'overview-tunnels', 'overview-tunnels-empty', needsToken);
    renderTunnels(data.tunnels, 'tunnel-rows', 'tunnels-empty', needsToken);
    tunnelSnapshot = fingerprint;
  }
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
  text('sample-count', ready ? `${summary.samples.length} samples · ${metrics.sample_interval_seconds}s interval · ${formatDuration(Math.round(summary.seconds))} of data` : 'Waiting for the first sampling interval');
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
  if (view === 'access') {
    await Promise.all([pollTokens(), pollAccounts(accountAfter), pollAudit()]);
  }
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
    const actions = document.createElement('div');
    if (role === 'admin') actions.append(actionButton('Limits', () => editPolicy('token', token).catch(error => showToast(error.message))));
    if (role === 'admin') for (const verb of ['Rotate', 'Revoke']) {
      const button = actionButton(verb, () => changeToken(token, verb).catch(error => showToast(error.message)));
      button.setAttribute('aria-label', verb + ' ' + token.label);
      actions.append(button);
    }
    cell(row, actions);
    rows.append(row);
  }
  setTableRows($('#token-rows'), rows);
  text('access-managed', formatNumber(tokens.length));
  text('tokens-empty', 'No managed tokens yet. Enter a device or project name above to create one.');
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
  const emptyMessage = prefix ? 'No matching reservations.' :
    'No reserved domains yet. On a configured client, run tunnl --port 3001 --domain demo to reserve a name. Replace 3001 with your app’s port.';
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
        if (!reservation.revision) throw new Error('Refresh the reservation list before releasing this name.');
        const query = '?revision=' + encodeURIComponent(reservation.revision);
        await api(`/api/v1/reservations/${encodeURIComponent(reservation.domain)}` + query, { method: 'DELETE' });
        refreshStatus().catch(() => {});
        await loadReservations();
        showToast('Reservation released');
      } catch (error) {
        if (error.status === 409) await Promise.allSettled([loadReservations(), refreshStatus()]);
        showToast(error.message);
      } finally {
        pendingReleases.delete(reservation.domain);
        offlineReleaseButtons.get(reservation.domain)?.removeAttribute('disabled');
      }
    }, reservation.connected || pendingReleases.has(reservation.domain));
    release.setAttribute('aria-label', `Release ${reservation.domain}`);
    if (!reservation.connected) offlineReleaseButtons.set(reservation.domain, release);
    const actions = document.createElement('div');
    if (role !== 'viewer') actions.append(actionButton('Access', () => editPolicy('name', reservation).catch(error => showToast(error.message))), release);
    cell(row, actions);
    rows.append(row);
  }
  setTableRows(tableBody, rows);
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
    else message = 'Cloudflare API token available. Preview records before applying.';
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
    cell(row, change.action === 'manual' ? chip('Set manually', 'offline') :
      chip(change.action, change.action === 'unchanged' ? 'offline' : 'ready'));
    cell(row, change.name, 'mono');
    cell(row, change.type, 'mono');
    cell(row, change.target, 'mono');
    cell(row, change.proxied ? 'Proxied' : 'DNS only');
    rows.append(row);
  }
  setTableRows($('#dns-plan-rows'), rows);
  text('dns-plan-zone', savedDNS.zone);
  $('#dns-plan').hidden = false;
}

// Both creation and rotation return a one-time credential. Keep ownership
// of its dialog from the start of the operation through acknowledgement.
function beginCredentialChange() {
  if (credentialBusy || confirming) {
    showToast('Finish the pending action first.');
    return false;
  }
  credentialBusy = true;
  return true;
}

async function showSecret(token) {
  const dialog = $('#secret-dialog');
  tokenCopyRequest++;
  text('secret-title', 'Save token for ' + token.label);
  text('created-secret', token.secret);
  text('copy-feedback', '');
  dialog.showModal();
  loadTokens().catch(error => showToast(error.message));
  await new Promise(resolve => dialog.addEventListener('close', resolve, { once: true }));
  text('created-secret', '');
}

$('#token-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!beginCredentialChange()) return;
  const label = $('#token-label');
  const button = event.submitter || $('#token-form button');
  button.disabled = true;
  try {
    const token = await api('/api/v1/tokens', { method: 'POST', body: JSON.stringify({ label: label.value }) });
    label.value = '';
    await showSecret(token);
  } catch (error) {
    showToast(error.message);
  } finally {
    credentialBusy = false;
    button.disabled = false;
  }
});

$('#copy-secret').addEventListener('click', async () => {
  const request = ++tokenCopyRequest;
  text('copy-feedback', '');
  let message;
  try {
    await navigator.clipboard.writeText($('#created-secret').textContent);
    message = 'Token copied';
  } catch {
    message = 'Select the token and copy it manually';
  }
  if (request === tokenCopyRequest && $('#secret-dialog').open) text('copy-feedback', message);
});

function filterReservations(prefix) {
  if (prefix !== reservationPrefix) {
    reservationPrefix = prefix;
    reservationSnapshot = undefined;
    offlineReleaseButtons.clear();
    $('#reservation-rows').replaceChildren();
    text('reservations-empty', 'Loading reservations…');
    $('#reservations-empty').hidden = false;
    $('#reservation-filter').hidden = !prefix;
    text('reservation-query', prefix ? `Domains starting with “${prefix}”` : '');
  }
  loadReservations().catch((error) => showToast(error.message));
}

$('#reservation-form').addEventListener('submit', (event) => {
  event.preventDefault();
  filterReservations($('#reservation-prefix').value.trim());
});

$('#clear-reservations').addEventListener('click', () => {
  $('#reservation-prefix').value = '';
  $('#reservation-prefix').focus();
  filterReservations('');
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

async function changeToken(token, verb) {
  if (!beginCredentialChange()) return;
  const url = '/api/v1/tokens/' + encodeURIComponent(token.id);
  try {
    const detail = async () => {
      const impact = await api(url + '/impact');
      if (!token.revision || token.revision !== impact.revision) {
        await loadTokens();
        throw new Error('This token changed. Review the updated list and try again.');
      }
      const { active, reserved } = impact;
      const names = values => values?.join(', ') || 'none';
      return 'Clients will disconnect. Active tunnels include ' + names(active) +
        '. Reserved names include ' + names(reserved) + '. ' +
        (verb === 'Rotate' ? 'The replacement keeps these names.' : 'Release offline names manually to reuse them.');
    };
    if (!await confirmAction(verb + ' ' + token.label + '?', detail, verb + ' token')) return;
    const query = '?revision=' + encodeURIComponent(token.revision);
    if (verb === 'Rotate') {
      const result = await api(url + '/rotate' + query, { method: 'POST' });
      refreshStatus().catch(() => {});
      await showSecret(result);
    } else {
      await api(url + query, { method: 'DELETE' });
      showToast('Token revoked');
      refreshStatus().catch(() => {});
      await loadTokens();
    }
  } catch (error) {
    if (error.status === 404 || error.status === 409) {
      // Another operator may have removed or rotated the credential.
      await Promise.allSettled([loadTokens(), refreshStatus()]);
    }
    throw error;
  } finally {
    credentialBusy = false;
  }
}

async function showRequests(tunnel) {
  const request = ++historyRequest;
  let values;
  try {
    values = await api('/api/v1/tunnels/' + encodeURIComponent(tunnel.domain) + '/requests?connected_at=' + encodeURIComponent(tunnel.connected_at));
  } catch (error) {
    if (request === historyRequest) throw error;
    return;
  }
  if (request !== historyRequest) return;
  text('requests-title', tunnel.domain + ' · Recent requests');
  text('request-owner', tunnel.account_id ? 'Account ' + tunnel.account_id : '');
  const list = $('#requests-list');
  list.replaceChildren();
  for (const value of values) {
    const line = document.createElement('p');
    line.textContent = [formatTime(value.at), value.method, value.status ?? '—', value.outcome, value.route || '/', value.media || '—',
      value.duration_ms + ' ms', formatBytes(value.response_bytes)].join(' · ');
    list.append(line);
  }
  if (!values.length) list.textContent = 'No completed requests on this connection.';
  $('#requests-dialog').showModal();
}

let accountQuery = '';
const accountSearch = $('#account-search');
accountSearch.onsubmit = event => {
  event.preventDefault();
  accountQuery = accountSearch.querySelector('input').value.trim();
  loadAccounts().catch(error => showToast(error.message));
};
accountSearch.oninput = event => {
  if (!event.target.value && accountQuery) accountSearch.requestSubmit();
};

async function loadAccounts(after = '') {
  const request = ++accountRequest;
  accountAfter = after;
  const accounts = await api('/api/v1/accounts?' + new URLSearchParams(accountQuery ? {q: accountQuery} : {after}));
  if (request !== accountRequest) return;
  const fingerprint = JSON.stringify([after, accountQuery, accounts]);
  if (fingerprint === accountSnapshot) return;
  accountSnapshot = fingerprint;
  const rows = document.createDocumentFragment();
  for (const account of accounts) {
    const row = document.createElement('tr');
    cell(row, account.email || 'Identity revoked');
    cell(row, account.id, 'mono');
    cell(row, account.suspended ? (account.customer ? 'Suspended · ' + account.status : 'Suspended') : account.status);
    const verb = account.suspended ? 'Resume' : 'Suspend';
    const controls = document.createElement('div');
    if (role === 'admin') controls.append(actionButton('Limits', () => editPolicy('account', account).catch(error => showToast(error.message))));
    if (role === 'admin') controls.append(actionButton('Notes', () => editService(account).catch(error => showToast(error.message))));
    if (role === 'admin' && account.suspended) controls.append(actionButton('Delete', async () => {
      if (!await confirmAction('Delete ' + (account.email || account.id) + '?', 'This retires all names for seven days and permanently deletes credentials, devices and usage.', 'Delete account')) return;
      try {
        await api('/api/v1/accounts/' + account.id + '?confirm=' + account.id, {method: 'DELETE'});
        await Promise.all([loadAccounts(accountAfter), loadAudit()]);
      } catch (error) { showToast(error.message); }
    }));
    if (role !== 'viewer') controls.append(actionButton(verb, async () => {
      if (!await confirmAction(verb + ' ' + (account.email || account.id) + '?', 'Billing remains unchanged. Suspension closes active tunnels.', verb)) return;
      try {
        await api('/api/v1/accounts/' + account.id + '/' + verb.toLowerCase(), { method: 'POST' });
        await Promise.all([loadAccounts(accountAfter), loadAudit()]);
      } catch (error) {
        showToast(error.message);
      }
    }));
    cell(row, controls);
    rows.append(row);
  }
  const next = $('#more-accounts');
  next.hidden = !!accountQuery || (!after && accounts.length < 100);
  $('#account-results').hidden = !accountQuery;
  text('account-results', accounts.length === 100 ? 'First 100 matches. Refine your search.' : accounts.length + ' matching accounts');
  next.textContent = accounts.length === 100 ? 'Next 100' : 'First page';
  next.onclick = () => loadAccounts(accounts.length === 100 ? accounts.at(-1).id : '').catch(error => showToast(error.message));
  $('#account-panel').hidden = !accountQuery && !after && !accounts.length;
  setTableRows($('#account-rows'), rows);
}

async function loadAudit() {
  const request = ++auditRequest;
  const events = await api('/api/v1/audit');
  if (request !== auditRequest) return;
  const fingerprint = JSON.stringify(events);
  if (fingerprint === auditSnapshot) return;
  auditSnapshot = fingerprint;
  const rows = document.createDocumentFragment();
  for (const event of events) {
    const row = document.createElement('tr');
    cell(row, formatTime(event.at * 1000));
    cell(row, event.actor, 'mono');
    cell(row, event.action);
    cell(row, event.target, 'mono');
    rows.append(row);
  }
  setTableRows($('#audit-rows'), rows);
}

$('#load-audit').addEventListener('click', () => loadAudit().catch(error => showToast(error.message)));

const policyDialog = $('#policy-dialog');
const policyForm = $('#policy-form');
let policySequence = 0;
$('#policy-cancel').onclick = () => policyDialog.close();
policyDialog.addEventListener('close', () => {
  policySequence++;
  policyForm.onsubmit = null;
  $('#policy-fields').replaceChildren();
});

async function editPolicy(kind, item) {
  const request = ++policySequence;
  const visitor = kind === 'name';
  const base = visitor ? 'access/' : 'control/' + kind + '/';
  const endpoint = '/api/v1/' + base + encodeURIComponent(visitor ? item.domain : item.id) +
    (item.revision ? '?revision=' + encodeURIComponent(item.revision) : '');
  const current = await api(endpoint);
  if (request !== policySequence || policyDialog.open) return;
  const fields = $('#policy-fields');
  fields.replaceChildren();
  text('policy-title', (visitor ? 'Visitor access · ' : 'Limits · ') + (item.domain || item.label || item.email || item.id));
  text('policy-help', visitor
    ? 'HTTPS username is tunnl. IP lists accept comma-separated addresses or CIDRs. Deny rules take priority. Changes disconnect this tunnel.'
    : formatBytes(current.traffic.bytes) + ' outbound this UTC month. Zero uses account defaults or leaves a managed token unrestricted. Saving disconnects affected clients.');
  const add = (name, title, type = 'text', max) => {
    const label = document.createElement('label');
    label.textContent = title;
    const input = document.createElement('input');
    input.type = type;
    input.name = name;
    if (type === 'datetime-local') {
      if (current[name]) input.value = new Date(current[name] * 1000).toISOString().slice(0, 16);
    } else if (type === 'number') {
      input.value = current[name];
      input.min = 0;
      input.max = max;
      input.required = true;
    } else if (type === 'password') {
      input.minLength = 12;
      input.maxLength = 72;
      input.autocomplete = 'new-password';
      input.placeholder = current.protected ? 'Keep existing' : 'Optional';
    } else if (type !== 'checkbox') {
      input.value = current[name] || '';
    }
    label.append(input);
    fields.append(label);
  };
  if (visitor) {
    add('allow', 'Allow IPs');
    add('deny', 'Deny IPs');
    add('password', 'New password', 'password');
    if (current.protected) add('clear', 'Remove password', 'checkbox');
  } else {
    add('tunnels', 'Tunnels and names', 'number', 100);
    add('rps', 'Requests per second', 'number', 10000);
    add('mib', 'Outbound MiB/s', 'number', 1024);
    add('monthly', 'Monthly outbound bytes', 'number', 1e15);
    if (kind === 'token') add('scope', 'Restrict to one name');
  }
  if (kind !== 'account') add('expires', 'Expires (UTC)', 'datetime-local');
  const error = $('#policy-error');
  error.hidden = true;
  const save = policyForm.querySelector('button[type=submit]');
  save.disabled = false;
  policyForm.onsubmit = async event => {
    event.preventDefault();
    if (save.disabled) return;
    const changes = visitor ? {version: current.version} : {};
    for (const input of fields.querySelectorAll('input')) {
      let value = input.value;
      if (input.type === 'checkbox') value = input.checked;
      if (input.type === 'number') value = input.valueAsNumber;
      if (input.type === 'datetime-local') value = value ? Date.parse(value + 'Z') / 1000 : 0;
      changes[input.name] = value;
    }
    save.disabled = true;
    try {
      await api(endpoint, {method: 'PUT', body: JSON.stringify(changes)});
      if (request !== policySequence) return;
      policyDialog.close();
      showToast('Access settings saved');
      refreshStatus().catch(() => {});
    } catch (reason) {
      if (request !== policySequence) return;
      error.hidden = false;
      error.textContent = reason.message;
      save.disabled = false;
    }
  };
  policyDialog.showModal();
}

$('#service-controls')?.addEventListener('click', () => editService().catch(error => showToast(error.message)));

async function editService(account) {
  const request = ++policySequence;
  const endpoint = account ? '/api/v1/accounts/' + encodeURIComponent(account.id) + '/note' : '/api/v1/service';
  const data = await api(endpoint);
  if (request !== policySequence || policyDialog.open) return;
  const fields = $('#policy-fields');
  text('policy-title', account ? 'Notes · ' + (account.email || account.id) : 'Service controls');
  text('policy-help', account ? 'Visible to admins only. Never include passwords, tokens or payment details.' : 'Pauses apply to new activity. Existing sessions stay connected.');
  const label = document.createElement('label');
  label.textContent = account ? 'Operator notes' : 'Public maintenance announcement';
  const message = document.createElement('textarea');
  message.rows = 4;
  message.maxLength = account ? 4096 : 1000;
  message.value = account ? data : data.Announcement;
  label.append(message);
  fields.replaceChildren(label);
  if (!account) {
    for (const [key, title] of [['PauseTunnels', 'Pause new tunnel connections'], ['PauseSignups', 'Pause new registrations'], ['PausePurchases', 'Pause new purchases']]) {
      if (key === 'PausePurchases' && !document.querySelector('a[href="/business"]')) continue;
      const row = document.createElement('label');
      const box = document.createElement('input');
      box.type = 'checkbox';
      box.checked = data[key];
      box.onchange = () => { data[key] = box.checked; };
      row.append(box, title);
      fields.append(row);
    }
  }
  const alert = $('#policy-error');
  alert.hidden = true;
  const save = policyForm.querySelector('button[type=submit]');
  save.disabled = false;
  policyForm.onsubmit = async event => {
    event.preventDefault();
    save.disabled = true;
    try {
      const body = JSON.stringify(account ? message.value : {...data, Announcement: message.value});
      await api(endpoint, {method: 'PUT', body});
      if (request !== policySequence) return;
      policyDialog.close();
      showToast(account ? 'Notes saved' : 'Service controls updated');
    } catch (error) {
      if (request !== policySequence) return;
      alert.textContent = error.message;
      alert.hidden = false;
    } finally {
      if (request === policySequence) save.disabled = false;
    }
  };
  policyDialog.showModal();
}
