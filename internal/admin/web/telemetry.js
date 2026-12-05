const numberFormat = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 });
const smallNumberFormat = new Intl.NumberFormat(undefined, { maximumSignificantDigits: 2 });
const shortTime = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit' });
const preciseTime = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit', second: '2-digit' });
const svgNamespace = 'http://www.w3.org/2000/svg';
const inspectedSamples = new WeakMap();

export function formatNumber(value) {
  return numberFormat.format(value);
}

export function formatCount(value, estimated) {
  if (!estimated) return formatNumber(value);
  const formatter = value < 0.01 ? smallNumberFormat : numberFormat;
  return `≈${formatter.format(value)}`;
}

export function formatBytes(value) {
  if (value <= 0) return '0 B';
  if (value < 1) return `${smallNumberFormat.format(value)} B`;
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const index = Math.min(Math.floor(Math.log(value) / Math.log(1024)), units.length - 1);
  return `${(value / 1024 ** index).toFixed(index ? 1 : 0)} ${units[index]}`;
}

export function formatDuration(seconds) {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor(seconds % 86400 / 3600);
  const minutes = Math.floor(seconds % 3600 / 60);
  if (days) return `${days}d ${hours}h`;
  if (hours) return `${hours}h ${minutes}m`;
  if (minutes) return `${minutes}m`;
  return `${Math.max(0, Math.floor(seconds))}s`;
}

export function formatTime(value, empty = '—') {
  return value ? new Date(value).toLocaleString() : empty;
}

export function formatPercent(value) {
  if (value > 0 && value < 0.1) return '<0.1%';
  return `${value.toFixed(1)}%`;
}

export function hasNewOriginResponses(previousSamples, { samples, sample_interval_seconds: sampleInterval }) {
  const lastSeen = previousSamples?.at(-1)?.timestamp;
  if (!lastSeen || !samples?.length) return false;
  const previousIndex = samples.findLastIndex((sample) => sample.timestamp === lastSeen);
  if (previousIndex < 0) return false;
  const recentSeconds = 2 * sampleInterval;
  let age = 0;
  for (let index = samples.length - 1; index > previousIndex && age < recentSeconds; index--) {
    const sample = samples[index];
    if (sample.interval_seconds <= recentSeconds && sample.origin_responses > 0) return true;
    age += sample.interval_seconds;
  }
  return false;
}

export function createFlowPlayback(element, scheduler = window) {
  let timer;
  let frame;
  let queued = false;

  function play() {
    if (timer !== undefined || frame !== undefined) {
      queued = true;
      return;
    }
    element.classList.add('flow-moving');
    timer = scheduler.setTimeout(() => {
      timer = undefined;
      element.classList.remove('flow-moving');
      if (!queued) return;
      queued = false;
      // Leave one rendered frame without the class so the next CSS animation starts from the beginning.
      frame = scheduler.requestAnimationFrame(() => {
        frame = scheduler.requestAnimationFrame(() => {
          frame = undefined;
          play();
        });
      });
    }, 2500);
  }

  function stop() {
    scheduler.clearTimeout(timer);
    scheduler.cancelAnimationFrame(frame);
    timer = undefined;
    frame = undefined;
    queued = false;
    element.classList.remove('flow-moving');
  }

  return { play, stop };
}

export function summarizeWindow(metrics, minutes) {
  const history = metrics?.samples || [];
  if (!history.length) return null;
  const end = Date.parse(history.at(-1).timestamp);
  const samples = [];
  const totals = { completed: 0, failures: 0, bytes: 0, seconds: 0, peakRequests: 0, peakBandwidth: 0 };
  const estimated = { completed: false, failures: false, bytes: false };
  let remaining = minutes * 60;
  // Place each interval on an elapsed-time axis anchored to the latest wall-clock reading.
  for (let index = history.length - 1; index >= 0 && remaining > 0; index -= 1) {
    const sample = history[index];
    const interval = sample.interval_seconds;
    const completedRate = interval > 0 ? sample.completed_requests / interval : 0;
    samples.push({ ...sample, at: end - totals.seconds * 1000, completed_per_second: completedRate });
    if (interval <= 0) continue;
    const elapsed = Math.min(remaining, interval);
    const share = elapsed / interval;
    totals.completed += sample.completed_requests * share;
    totals.failures += sample.failed_requests * share;
    totals.bytes += sample.response_bytes * share;
    totals.seconds += elapsed;
    totals.peakRequests = Math.max(totals.peakRequests, completedRate);
    totals.peakBandwidth = Math.max(totals.peakBandwidth, sample.bytes_per_second);
    remaining -= elapsed;
    if (share < 1) {
      estimated.completed = sample.completed_requests > 0;
      estimated.failures = sample.failed_requests > 0;
      estimated.bytes = sample.response_bytes > 0;
    }
  }
  samples.reverse();
  return {
    ...totals, estimated, samples, start: end - totals.seconds * 1000, end,
    average: totals.seconds ? totals.completed / totals.seconds : 0,
    failureRate: totals.completed ? totals.failures / totals.completed * 100 : null,
  };
}

const request = { key: 'completed_per_second', label: 'Completed requests', tone: 'request', format: (value) => `${formatNumber(value)} req/s` };
const failure = { key: 'failures_per_second', label: 'Proxy failures', tone: 'failure', format: (value) => `${formatNumber(value)} failures/s` };
export const chartSeries = {
  requests: { items: [request, failure], axis: formatNumber, unit: 'req/s', floor: 1 },
  bandwidth: {
    items: [{ key: 'bytes_per_second', label: 'Response bandwidth', tone: 'bandwidth', format: (value) => `${formatBytes(value)}/s` }],
    axis: formatBytes, unit: 'per second', floor: 400,
  },
  tunnels: {
    items: [{ key: 'active_tunnels', label: 'Connected tunnels', tone: 'tunnels', format: formatNumber }],
    axis: formatNumber, unit: 'tunnels', floor: 4, integer: true,
  },
  cpu: {
    items: [{ key: 'cpu_percent', label: 'Process CPU', tone: 'cpu', format: formatPercent }],
    axis: (value) => `${formatNumber(value)}%`, unit: 'CPU', floor: 4,
  },
  memory: {
    items: [{ key: 'heap_bytes', label: 'Go heap', tone: 'memory', format: formatBytes }],
    axis: formatBytes, unit: 'heap', floor: 1024,
  },
  goroutines: {
    items: [{ key: 'goroutines', label: 'Goroutines', tone: 'goroutines', format: formatNumber }],
    axis: formatNumber, unit: 'goroutines', floor: 4, integer: true,
  },
};

function svg(name, attributes = {}, text) {
  const element = document.createElementNS(svgNamespace, name);
  for (const [key, value] of Object.entries(attributes)) element.setAttribute(key, value);
  if (text !== undefined) element.textContent = text;
  return element;
}

function niceStep(maximum, divisions, integer) {
  const approximate = maximum / divisions;
  const magnitude = 10 ** Math.floor(Math.log10(approximate));
  const leading = approximate / magnitude;
  const rounded = [1, 2, 2.5, 5, 10].find((candidate) => candidate >= leading) * magnitude;
  return integer ? Math.max(1, Math.ceil(rounded)) : rounded;
}

function formatElapsedTick(seconds) {
  if (!seconds) return 'Latest';
  const minutes = Math.floor(seconds / 60);
  const remainder = seconds % 60;
  if (!minutes) return `−${remainder}s`;
  return remainder ? `−${minutes}m ${remainder}s` : `−${minutes}m`;
}

function renderLegend(legend, definition) {
  const fragment = document.createDocumentFragment();
  for (const item of definition.items) {
    const entry = document.createElement('span');
    const line = document.createElement('i');
    entry.className = 'legend-item';
    line.className = 'legend-stroke';
    line.dataset.tone = item.tone;
    entry.append(line, item.label);
    fragment.append(entry);
  }
  legend.replaceChildren(fragment);
}

export function renderChart(host, legend, summary, definition) {
  host.replaceChildren();
  host.onkeydown = null;
  renderLegend(legend, definition);
  const samples = summary?.samples || [];
  if (!samples.length) {
    inspectedSamples.delete(host);
    host.removeAttribute('tabindex');
    host.removeAttribute('aria-label');
    host.onblur = null;
    const empty = document.createElement('p');
    empty.className = 'chart-empty';
    empty.textContent = 'Waiting for telemetry samples.';
    host.append(empty);
    return;
  }
  const width = Math.max(235, host.clientWidth);
  const height = host.clientHeight || 240;
  const left = definition.axis === formatBytes ? 66 : 42;
  const right = width - 18;
  const top = 23;
  const bottom = height - 27;
  const columns = Math.min(6, Math.max(2, Math.floor((right - left) / 86)));
  const maximum = Math.max(definition.floor, ...samples.flatMap((sample) => definition.items.map((item) => sample[item.key])));
  const step = niceStep(maximum, 5, definition.integer);
  const rows = Math.ceil(maximum / step);
  const x = (time) => summary.end === summary.start ? right : left + (time - summary.start) / (summary.end - summary.start) * (right - left);
  const y = (value) => bottom - value / (rows * step) * (bottom - top);
  const picture = svg('svg', { viewBox: `0 0 ${width} ${height}`, role: 'img', 'aria-label': `${definition.items.map((item) => item.label).join(' and ')} over time` });
  picture.append(svg('text', { x: 1, y: 12, class: 'chart-text chart-unit' }, definition.unit));
  for (let index = 0; index <= rows; index += 1) {
    const lineY = y(index * step);
    picture.append(svg('line', { x1: left, y1: lineY, x2: right, y2: lineY, class: index === 0 ? 'chart-gridline chart-gridline-strong' : 'chart-gridline' }));
    picture.append(svg('text', { x: left - 7, y: lineY + 4, class: 'chart-text', 'text-anchor': 'end' }, definition.axis(index * step)));
  }
  const distinctMinuteLabels = summary.end - summary.start >= columns * 60_000;
  const timeFormatter = distinctMinuteLabels ? shortTime : preciseTime;
  const adjustedClock = samples.some((sample) => Math.abs(sample.at - Date.parse(sample.timestamp)) >= 1000);
  const divisions = Math.min(columns, Math.max(0, Math.floor((summary.end - summary.start) / 1000)));
  for (let index = 0; index <= divisions; index += 1) {
    const time = divisions ? summary.start + (summary.end - summary.start) * index / divisions : summary.end;
    const lineX = x(time);
    picture.append(svg('line', { x1: lineX, y1: top, x2: lineX, y2: bottom, class: 'chart-gridline' }));
    if (width < 410 && !distinctMinuteLabels && index > 0 && index < divisions) continue;
    const label = adjustedClock ? formatElapsedTick(Math.round((summary.end - time) / 1000)) : timeFormatter.format(time);
    picture.append(svg('text', { x: lineX, y: height - 8, class: 'chart-text', 'text-anchor': index === 0 && divisions ? 'start' : index === divisions ? 'end' : 'middle' }, label));
  }

  for (const [index, item] of definition.items.entries()) {
    const points = samples.map((sample) => `${x(sample.at).toFixed(2)},${y(sample[item.key]).toFixed(2)}`).join(' ');
    if (samples.length === 1) {
      picture.append(svg('circle', { cx: x(samples[0].at), cy: y(samples[0][item.key]), r: 4, class: 'chart-point', 'data-tone': item.tone }));
    } else {
      if (index === 0) picture.append(svg('polygon', { points: `${x(samples[0].at)},${bottom} ${points} ${x(samples.at(-1).at)},${bottom}`, class: 'chart-fill' }));
      picture.append(svg('polyline', { points, class: 'chart-line', 'data-tone': item.tone }));
    }
  }

  const cursor = svg('line', { y1: top, y2: bottom, class: 'chart-cursor', hidden: '' });
  picture.append(cursor);
  const tooltip = document.createElement('div');
  tooltip.className = 'chart-tooltip';
  tooltip.setAttribute('role', 'status');
  tooltip.hidden = true;
  host.append(picture, tooltip);
  host.tabIndex = 0;
  host.setAttribute('aria-label', 'Chart. Use the arrow keys to read samples.');
  let selected = -1;
  const inspect = (index) => {
    selected = index;
    const sample = samples[index];
    inspectedSamples.set(host, sample.timestamp);
    cursor.setAttribute('x1', x(sample.at));
    cursor.setAttribute('x2', x(sample.at));
    cursor.removeAttribute('hidden');
    const time = document.createElement('time');
    time.dateTime = sample.timestamp;
    time.title = sample.timestamp;
    time.textContent = preciseTime.format(Date.parse(sample.timestamp));
    tooltip.replaceChildren(time);
    for (const item of definition.items) {
      const reading = document.createElement('span');
      reading.textContent = `${item.label}: ${item.format(sample[item.key])}`;
      tooltip.append(reading);
    }
    tooltip.hidden = false;
  };
  const clear = () => {
    inspectedSamples.delete(host);
    cursor.setAttribute('hidden', '');
    tooltip.hidden = true;
    selected = -1;
  };
  picture.addEventListener('pointermove', (event) => {
    const bounds = picture.getBoundingClientRect();
    const position = (event.clientX - bounds.left) * width / bounds.width;
    const closest = samples.reduce((best, sample, index) => Math.abs(x(sample.at) - position) < Math.abs(x(samples[best].at) - position) ? index : best, 0);
    if (closest !== selected) inspect(closest);
  });
  picture.addEventListener('pointerleave', clear);
  host.onblur = clear;
  host.onkeydown = (event) => {
    if (event.key === 'Escape') clear();
    if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
    event.preventDefault();
    const next = selected < 0 ? samples.length - 1 : selected + (event.key === 'ArrowLeft' ? -1 : 1);
    inspect(Math.max(0, Math.min(samples.length - 1, next)));
  };
  const inspectedTimestamp = inspectedSamples.get(host);
  const previous = samples.findIndex((sample) => sample.timestamp === inspectedTimestamp);
  if (previous >= 0) inspect(previous);
  else inspectedSamples.delete(host);
}
