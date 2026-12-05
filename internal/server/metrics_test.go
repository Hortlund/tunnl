package server

import (
	"math"
	"testing"
	"time"
)

func TestMetricsRatesAndBoundedHistory(t *testing.T) {
	t.Parallel()
	values := newMetrics()
	start := time.Date(2026, 8, 29, 12, 0, 0, 0, time.UTC)
	values.record(start, 1, runtimeSnapshot{totalCPU: 10, idleCPU: 8, heapBytes: 1024, goroutines: 3})
	values.totalRequests.Store(20)
	values.originResponses.Store(14)
	values.otherResponses.Store(1)
	values.failedRequests.Store(2)
	values.responseBytes.Store(10_000)
	sample := values.record(start.Add(5*time.Second), 2, runtimeSnapshot{totalCPU: 20, idleCPU: 16, heapBytes: 2048, goroutines: 4})
	if sample.RequestsPerSecond != 4 || sample.FailuresPerSecond != 0.4 || sample.BytesPerSecond != 2000 {
		t.Fatalf("unexpected rates: %#v", sample)
	}
	if sample.IntervalSeconds != 5 || sample.CompletedRequests != 17 || sample.FailedRequests != 2 || sample.OriginResponses != 14 || sample.ResponseBytes != 10_000 {
		t.Fatalf("unexpected interval counts: %#v", sample)
	}
	if math.Abs(sample.CPUPercent-20) > 0.001 {
		t.Fatalf("CPU percent = %f, want 20", sample.CPUPercent)
	}
	if sample.ActiveTunnels != 2 || sample.HeapBytes != 2048 || sample.Goroutines != 4 {
		t.Fatalf("unexpected gauges: %#v", sample)
	}
	for index := 2; index <= metricHistoryLimit; index++ {
		values.record(start.Add(time.Duration(index)*metricSampleInterval), 0, runtimeSnapshot{})
	}
	history := values.snapshots()
	if len(history) != metricHistoryLimit {
		t.Fatalf("history length = %d, want %d", len(history), metricHistoryLimit)
	}
	if history[0] != sample {
		t.Fatalf("first retained sample lost its original interval: %#v", history[0])
	}
}

func TestMetricsKeepsCountersWhenTimeDoesNotAdvance(t *testing.T) {
	t.Parallel()
	values := newMetrics()
	start := time.Date(2026, 8, 29, 12, 0, 0, 0, time.UTC)
	values.record(start, 0, runtimeSnapshot{})
	values.failedRequests.Store(1)
	values.record(start.Add(-10*time.Second), 0, runtimeSnapshot{})
	values.originResponses.Store(2)
	next := values.record(start.Add(metricSampleInterval), 0, runtimeSnapshot{})
	if next.IntervalSeconds != 5 || next.CompletedRequests != 3 || next.FailedRequests != 1 || next.OriginResponses != 2 {
		t.Fatalf("next sample did not keep pending counts: %#v", next)
	}
	if history := values.snapshots(); len(history) != 2 {
		t.Fatalf("history length = %d, want 2", len(history))
	}
}
