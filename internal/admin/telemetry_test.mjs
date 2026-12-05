import assert from 'node:assert/strict';
import test from 'node:test';
import { createFlowPlayback, formatBytes, formatCount, hasNewOriginResponses, summarizeWindow } from './web/telemetry.js';

function sample(seconds, interval, completed = 0, failures = 0, bytes = 0) {
  return {
    timestamp: new Date(Date.UTC(2026, 0, 1) + seconds * 1000).toISOString(),
    interval_seconds: interval,
    completed_requests: completed,
    failed_requests: failures,
    response_bytes: bytes,
    failures_per_second: interval ? failures / interval : 0,
    bytes_per_second: interval ? bytes / interval : 0,
  };
}

test('marks counts estimated at partial sample boundaries', () => {
  const samples = [sample(0, 0), sample(5, 5, 1, 1), sample(10, 5, 1), sample(303, 293)];
  const summary = summarizeWindow({ samples }, 5);
  assert.equal(summary.seconds, 300);
  assert.equal(summary.completed, 1.4);
  assert.equal(summary.failures, 0.4);
  assert.ok(Math.abs(summary.failureRate - 28.5714) < 0.001);
  assert.equal(formatCount(summary.failures, summary.estimated.failures), `≈${new Intl.NumberFormat().format(0.4)}`);
});

test('includes the oldest retained interval in the 30-minute summary', () => {
  const samples = Array.from({ length: 360 }, (_, index) => sample((index + 1) * 5, 5));
  samples[0] = sample(5, 5, 50, 2, 500);
  const summary = summarizeWindow({ samples }, 30);
  assert.equal(summary.seconds, 1800);
  assert.equal(summary.completed, 50);
  assert.equal(summary.failures, 2);
  assert.equal(summary.bytes, 500);
  assert.equal(summary.peakRequests, 10);
  assert.equal(summary.samples[0].completed_per_second, 10);
});

test('uses elapsed intervals when the wall clock goes backwards', () => {
  const samples = [sample(295, 0), sample(300, 5, 1), sample(295, 5, 2, 1), sample(300, 5, 3)];
  const summary = summarizeWindow({ samples }, 5);
  assert.equal(summary.seconds, 15);
  assert.equal(summary.completed, 6);
  assert.equal(summary.failures, 1);
  assert.deepEqual(summary.samples.map(({ at }) => summary.end - at), [15000, 10000, 5000, 0]);
});

test('preserves bandwidth readings below one byte per second', () => {
  const summary = summarizeWindow({ samples: [sample(5, 5, 1, 0, 2)] }, 5);
  const number = new Intl.NumberFormat(undefined, { maximumSignificantDigits: 2 });
  assert.equal(formatBytes(summary.peakBandwidth), `${number.format(0.4)} B`);
  assert.equal(formatBytes(0), '0 B');
});

test('finds origin responses before the newest sample in a refresh', () => {
  const baseline = [sample(0, 0)];
  const response = { ...sample(5, 5, 1), origin_responses: 1 };
  const idle = sample(10, 5);
  const next = [...baseline, response, idle];
  const metrics = { samples: next, sample_interval_seconds: 5 };
  assert.equal(hasNewOriginResponses(baseline, metrics), true);
  assert.equal(hasNewOriginResponses(next, metrics), false);
});

test('skips client-generated responses and samples without origin metadata', () => {
  const baseline = [sample(0, 0)];
  const gatewayResponse = { ...sample(5, 5, 1), origin_responses: 0 };
  const unknownResponse = sample(10, 5, 1);
  const metrics = { samples: [...baseline, gatewayResponse, unknownResponse], sample_interval_seconds: 5 };
  assert.equal(hasNewOriginResponses(baseline, metrics), false);
});

test('does not replay history when establishing a sampling baseline', () => {
  const samples = [{ ...sample(5, 5, 1), origin_responses: 1 }];
  const metrics = { samples, sample_interval_seconds: 5 };
  assert.equal(hasNewOriginResponses(undefined, metrics), false);
  assert.equal(hasNewOriginResponses([sample(0, 0)], metrics), false);
});

test('skips old traffic after a long gap and preserves the chart totals', () => {
  const baseline = [sample(0, 0)];
  const oldTraffic = { ...sample(5, 5, 1), origin_responses: 1 };
  const idleSamples = Array.from({ length: 179 }, (_, index) => sample(10 + index * 5, 5));
  const samples = [...baseline, oldTraffic, ...idleSamples];
  const metrics = { samples, sample_interval_seconds: 5 };
  assert.equal(hasNewOriginResponses(baseline, metrics), false);
  assert.equal(summarizeWindow(metrics, 30).completed, 1);
});

test('does not animate a single interval that spans a long sampling gap', () => {
  const baseline = [sample(0, 0)];
  const delayedTraffic = { ...sample(900, 900, 1), origin_responses: 1 };
  const metrics = { samples: [...baseline, delayedTraffic], sample_interval_seconds: 5 };
  assert.equal(hasNewOriginResponses(baseline, metrics), false);
});

function playbackFixture() {
  const scheduled = new Map();
  let nextID = 0;
  const add = (callback) => {
    scheduled.set(++nextID, callback);
    return nextID;
  };
  const clear = (id) => scheduled.delete(id);
  const advance = () => {
    const callbacks = [...scheduled.values()];
    scheduled.clear();
    for (const callback of callbacks) callback();
  };
  const classList = new Set();
  classList.remove = classList.delete.bind(classList);
  const playback = createFlowPlayback({ classList }, {
    setTimeout: add, clearTimeout: clear,
    requestAnimationFrame: add, cancelAnimationFrame: clear,
  });
  return { playback, playing: () => classList.has('flow-moving'), advance };
}

test('plays one pending pulse after the current pulse ends', () => {
  const { playback, playing, advance } = playbackFixture();
  playback.play();
  playback.play();
  playback.play();
  assert.equal(playing(), true);
  advance();
  assert.equal(playing(), false);
  advance();
  assert.equal(playing(), false);
  advance();
  assert.equal(playing(), true);
  advance();
  advance();
  assert.equal(playing(), false);
});

test('clears a pending pulse when the overview is hidden', () => {
  const { playback, playing, advance } = playbackFixture();
  playback.play();
  playback.play();
  advance();
  playback.stop();
  advance();
  advance();
  assert.equal(playing(), false);
});
