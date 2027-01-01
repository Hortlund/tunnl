package dns

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestCloudflareReconcileCreatesManagedRecords(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var created []map[string]any
	api := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer secret" {
			t.Fatalf("authorization = %q", request.Header.Get("Authorization"))
		}
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/zones":
			writeCloudflareJSON(writer, map[string]any{"success": true, "result": []map[string]string{{"id": "zone-id", "name": "tunnl.at"}}})
		case request.Method == http.MethodGet && request.URL.Path == "/zones/zone-id/dns_records":
			switch name := request.URL.Query().Get("name.exact"); name {
			case "*.tunnl.at", "edge.tunnl.at", "www.tunnl.at":
			default:
				t.Errorf("unexpected lookup for %q", name)
			}
			writeCloudflareJSON(writer, map[string]any{"success": true, "result": []any{}})
		case request.Method == http.MethodPost && request.URL.Path == "/zones/zone-id/dns_records":
			var body map[string]any
			if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			created = append(created, body)
			mu.Unlock()
			body["id"] = "record-id"
			writeCloudflareJSON(writer, map[string]any{"success": true, "result": body})
		default:
			http.Error(writer, "unexpected request", http.StatusNotFound)
		}
	}))
	defer api.Close()
	provider := NewCloudflare("secret", []string{"edge.tunnl.at", "www.tunnl.at"})
	provider.baseURL = api.URL
	provider.client = api.Client()
	ctx := context.Background()
	plan, err := provider.Plan(ctx, "tunnl.at", "tunnl.at", "203.0.113.10")
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Changes) != 3 || !plan.Changes[0].Proxied || plan.Changes[1].Proxied || plan.Changes[2].Proxied {
		t.Fatal("only the wildcard should be proxied", plan.Changes)
	}
	provider.directHosts = []string{"edge.othertunnl.at", "www.tunnl.at"}
	if err := provider.Reconcile(ctx, "tunnl.at", "tunnl.at", "203.0.113.10", plan.Revision); !errors.Is(err, ErrStalePlan) {
		t.Fatal("changed relay host must invalidate the plan", err)
	}
	external, err := provider.Plan(ctx, "tunnl.at", "tunnl.at", "203.0.113.10")
	if err != nil || len(external.Changes) != 3 || external.Changes[1].Name != "edge.othertunnl.at" || external.Changes[1].Action != "manual" {
		t.Fatal("missing manual DNS instruction", external.Changes, err)
	}
	if err := provider.Reconcile(ctx, "tunnl.at", "tunnl.at", "203.0.113.10", external.Revision); err != nil {
		t.Fatal(err)
	}
	provider.directHosts = []string{"edge.tunnl.at", "www.tunnl.at"}
	if err := provider.Reconcile(ctx, "tunnl.at", "tunnl.at", "203.0.113.10", plan.Revision); err != nil {
		t.Fatal(err)
	}
	want := []string{"*.tunnl.at", "www.tunnl.at", "*.tunnl.at", "edge.tunnl.at", "www.tunnl.at"}
	if len(created) != len(want) {
		t.Fatalf("created %d records, want %d", len(created), len(want))
	}
	for i, record := range created {
		if record["name"] != want[i] || record["proxied"] != (want[i] == "*.tunnl.at") {
			t.Fatalf("wrong host or proxy setting for %s: %v", want[i], record)
		}
		if record["content"] != "203.0.113.10" || record["type"] != "A" || record["comment"] != managedComment {
			t.Fatalf("record = %#v", record)
		}
	}
}

func TestCloudflareReconcileRefusesUnmanagedRecord(t *testing.T) {
	t.Parallel()
	api := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/zones":
			writeCloudflareJSON(writer, map[string]any{"success": true, "result": []map[string]string{{"id": "zone-id", "name": "tunnl.at"}}})
		case "/zones/zone-id/dns_records":
			writeCloudflareJSON(writer, map[string]any{"success": true, "result": []map[string]string{{"id": "existing", "name": "*.tunnl.at", "type": "A", "comment": "managed elsewhere"}}})
		default:
			http.Error(writer, "unexpected request", http.StatusNotFound)
		}
	}))
	defer api.Close()
	provider := NewCloudflare("secret", []string{"relay.tunnl.at"})
	provider.baseURL = api.URL
	provider.client = api.Client()
	err := provider.Reconcile(context.Background(), "tunnl.at", "tunnl.at", "203.0.113.10", "stale")
	if err == nil || !strings.Contains(err.Error(), "refusing to overwrite unmanaged") {
		t.Fatalf("Reconcile() error = %v", err)
	}
}

func TestCloudflareChecksAllNamesBeforeWriting(t *testing.T) {
	t.Parallel()
	api := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			t.Errorf("unexpected write to %s", request.URL.Path)
			http.Error(writer, "unexpected write", http.StatusBadRequest)
			return
		}
		var result any = []any{}
		if request.URL.Path == "/zones" {
			result = []map[string]string{{"id": "zone-id", "name": "tunnl.at"}}
		} else if request.URL.Query().Get("name.exact") == "www.tunnl.at" {
			result = []map[string]string{{"id": "portal", "name": "www.tunnl.at", "type": "CNAME"}}
		}
		writeCloudflareJSON(writer, map[string]any{"success": true, "result": result})
	}))
	defer api.Close()
	provider := NewCloudflare("test", []string{"relay.tunnl.at", "www.tunnl.at"})
	provider.baseURL = api.URL
	provider.client = api.Client()
	for _, operation := range []func() error{
		func() error {
			_, err := provider.Plan(context.Background(), "tunnl.at", "tunnl.at", "203.0.113.10")
			return err
		},
		func() error {
			return provider.Reconcile(context.Background(), "tunnl.at", "tunnl.at", "203.0.113.10", "stale")
		},
	} {
		if err := operation(); err == nil || !strings.Contains(err.Error(), "CNAME record for www.tunnl.at") {
			t.Fatalf("expected the portal conflict, got %v", err)
		}
	}
}

func TestCloudflareDetectsProxiedRelayInOtherAddressFamily(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, target, recordType, otherTarget, otherType string
	}{
		{"IPv4 plan", "203.0.113.10", "A", "2001:db8::10", "AAAA"},
		{"IPv6 plan", "2001:db8::10", "AAAA", "203.0.113.10", "A"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			api := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.Method != http.MethodGet {
					t.Errorf("unexpected write to %s", request.URL.Path)
					http.Error(writer, "unexpected write", http.StatusBadRequest)
					return
				}
				var result any = []any{}
				if request.URL.Path == "/zones" {
					result = []map[string]string{{"id": "zone-id", "name": "tunnl.at"}}
				} else if request.URL.Query().Get("name.exact") == "relay.tunnl.at" {
					result = []dnsRecord{
						{Name: "relay.tunnl.at", Type: test.recordType, Content: test.target},
						{Name: "relay.tunnl.at", Type: test.otherType, Content: test.otherTarget, Proxied: true},
					}
				}
				writeCloudflareJSON(writer, map[string]any{"success": true, "result": result})
			}))
			defer api.Close()
			provider := NewCloudflare("test", []string{"relay.tunnl.at"})
			provider.baseURL = api.URL
			provider.client = api.Client()
			ctx := context.Background()
			want := "proxied " + test.otherType + " record for relay.tunnl.at prevents direct access"
			if _, err := provider.Plan(ctx, "tunnl.at", "tunnl.at", test.target); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("plan returned %v, want %s", err, want)
			}
			if err := provider.Reconcile(ctx, "tunnl.at", "tunnl.at", test.target, "stale"); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("reconcile returned %v, want %s", err, want)
			}
		})
	}
}

func TestCloudflareReconcileRequiresReviewedRecords(t *testing.T) {
	t.Parallel()
	const target = "203.0.113.10"
	var relayAddress atomic.Value
	relayAddress.Store(target)
	var reads, writes atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var result any
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/zones":
			result = []map[string]string{{"id": "zone-id", "name": "tunnl.at"}}
		case request.Method == http.MethodGet && request.URL.Query().Get("name.exact") == "relay.tunnl.at":
			ipv4 := dnsRecord{ID: "relay-v4", Name: "relay.tunnl.at", Type: "A", Content: relayAddress.Load().(string), Comment: managedComment}
			ipv6 := dnsRecord{ID: "relay-v6", Name: "relay.tunnl.at", Type: "AAAA", Content: "2001:db8::10"}
			if reads.Add(1)%2 == 0 {
				result = []dnsRecord{ipv6, ipv4}
			} else {
				result = []dnsRecord{ipv4, ipv6}
			}
		case request.Method == http.MethodGet && request.URL.Query().Get("name.exact") == "*.tunnl.at":
			result = []dnsRecord{{ID: "wildcard", Name: "*.tunnl.at", Type: "A", Content: target, Proxied: true}}
		case request.Method == http.MethodPatch && request.URL.Path == "/zones/zone-id/dns_records/relay-v4":
			writes.Add(1)
			result = dnsRecord{ID: "relay-v4"}
		default:
			t.Errorf("unexpected request: %s %s", request.Method, request.URL)
			http.NotFound(writer, request)
			return
		}
		writeCloudflareJSON(writer, map[string]any{"success": true, "result": result})
	}))
	defer api.Close()
	provider := NewCloudflare("test", []string{"relay.tunnl.at"})
	provider.baseURL = api.URL
	provider.client = api.Client()
	ctx := context.Background()
	for _, nextAddress := range []string{"203.0.113.11", "203.0.113.12"} {
		plan, err := provider.Plan(ctx, "tunnl.at", "tunnl.at", target)
		if err != nil {
			t.Fatal(err)
		}
		repeated, err := provider.Plan(ctx, "tunnl.at", "tunnl.at", target)
		if err != nil || repeated.Revision != plan.Revision {
			t.Fatalf("record order changed the revision: %v", err)
		}
		relayAddress.Store(nextAddress)
		if err := provider.Reconcile(ctx, "tunnl.at", "tunnl.at", target, plan.Revision); !errors.Is(err, ErrStalePlan) {
			t.Fatalf("reconcile after relay changed to %s returned %v", nextAddress, err)
		}
	}
	if count := writes.Load(); count != 0 {
		t.Fatalf("stale plans made %d writes", count)
	}
	plan, err := provider.Plan(ctx, "tunnl.at", "tunnl.at", target)
	if err != nil {
		t.Fatal(err)
	}
	if err := provider.Reconcile(ctx, "tunnl.at", "tunnl.at", target, plan.Revision); err != nil {
		t.Fatal(err)
	}
	if count := writes.Load(); count != 1 {
		t.Fatalf("fresh plan made %d writes, want 1", count)
	}
}

func writeCloudflareJSON(writer http.ResponseWriter, value any) {
	writer.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(writer).Encode(value)
}
