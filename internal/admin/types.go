package admin

import (
	"errors"
	"time"
)

var ErrTokenNotFound = errors.New("managed token was not found")
var ErrStaleToken = errors.New("credential changed, review the impact and try again")
var ErrBootstrapConflict = errors.New("remove this token from the relay's bootstrap credentials (TUNNL_AUTH_TOKENS or TUNNL_AUTH_TOKEN) and restart the relay before rotating it")
var ErrStaleTunnel = errors.New("tunnel connection changed, refresh and try again")
var ErrStaleDNSPlan = errors.New("DNS settings or Cloudflare records changed. Preview again before applying records")
var ErrStaleDNSConfig = errors.New("DNS settings changed on the relay")

type Counters struct {
	AbuseSignals     uint64 `json:"abuse_signals"`
	AbuseBlocked     uint64 `json:"abuse_blocked"`
	AbuseOverflow    uint64 `json:"abuse_overflow"`
	ActiveTunnels    int    `json:"active_tunnels"`
	TotalConnections uint64 `json:"total_connections"`
	TotalRequests    uint64 `json:"total_requests"`
	FailedRequests   uint64 `json:"failed_requests"`
	ResponseBytes    uint64 `json:"response_bytes"`
	BillingFailures  uint64 `json:"billing_failures"`
	LimitedRequests  uint64 `json:"limited_requests"`
}

type Status struct {
	AbuseMode string `json:"abuse_mode"`
	Latest    string `json:"latest,omitempty"`
	Counters
	Version         string            `json:"version"`
	StartedAt       time.Time         `json:"started_at"`
	UptimeSeconds   int64             `json:"uptime_seconds"`
	BaseDomain      string            `json:"base_domain"`
	PublicPort      int               `json:"public_port"`
	PublicQUIC      string            `json:"public_quic"`
	DNSOnlyHosts    []string          `json:"dns_only_hosts"`
	Reservations    int               `json:"reservations"`
	ManagedTokens   int               `json:"managed_tokens"`
	BootstrapTokens int               `json:"bootstrap_tokens"`
	System          SystemStatus      `json:"system"`
	Certificate     CertificateStatus `json:"certificate"`
	Tunnels         []Tunnel          `json:"tunnels"`
}

type SystemStatus struct {
	CPUPercent     float64 `json:"cpu_percent"`
	HeapBytes      uint64  `json:"heap_bytes"`
	RuntimeBytes   uint64  `json:"runtime_bytes"`
	Goroutines     int     `json:"goroutines"`
	GCCycles       uint32  `json:"gc_cycles"`
	DatabaseBytes  int64   `json:"database_bytes"`
	DiskTotalBytes uint64  `json:"disk_total_bytes,omitempty"`
	DiskFreeBytes  uint64  `json:"disk_free_bytes,omitempty"`
	NumCPU         int     `json:"num_cpu"`
	GoVersion      string  `json:"go_version"`
}

type CertificateStatus struct {
	Mode               string     `json:"mode"`
	State              string     `json:"state"`
	Provider           string     `json:"provider,omitempty"`
	Staging            bool       `json:"staging"`
	Names              []string   `json:"names,omitempty"`
	Issuer             string     `json:"issuer,omitempty"`
	Serial             string     `json:"serial,omitempty"`
	NotBefore          *time.Time `json:"not_before,omitempty"`
	NotAfter           *time.Time `json:"not_after,omitempty"`
	RenewalWindowStart *time.Time `json:"renewal_window_start,omitempty"`
	LastEvent          string     `json:"last_event,omitempty"`
	LastEventAt        *time.Time `json:"last_event_at,omitempty"`
	LastError          string     `json:"last_error,omitempty"`
}

type Metrics struct {
	WindowSeconds         int64          `json:"window_seconds"`
	SampleIntervalSeconds int64          `json:"sample_interval_seconds"`
	Samples               []MetricSample `json:"samples"`
}

type MetricSample struct {
	Timestamp         time.Time `json:"timestamp"`
	IntervalSeconds   float64   `json:"interval_seconds"`
	CompletedRequests uint64    `json:"completed_requests"`
	FailedRequests    uint64    `json:"failed_requests"`
	OriginResponses   uint64    `json:"origin_responses"`
	ResponseBytes     uint64    `json:"response_bytes"`
	ActiveTunnels     int       `json:"active_tunnels"`
	RequestsPerSecond float64   `json:"requests_per_second"`
	FailuresPerSecond float64   `json:"failures_per_second"`
	BytesPerSecond    float64   `json:"bytes_per_second"`
	CPUPercent        float64   `json:"cpu_percent"`
	HeapBytes         uint64    `json:"heap_bytes"`
	Goroutines        int       `json:"goroutines"`
}

type Tunnel struct {
	AccountID   string    `json:"account_id,omitempty"`
	Domain      string    `json:"domain"`
	URL         string    `json:"url"`
	Remote      string    `json:"remote"`
	ConnectedAt time.Time `json:"connected_at"`
}

type Token struct {
	Revision   string     `json:"revision"`
	ID         string     `json:"id"`
	Label      string     `json:"label"`
	Prefix     string     `json:"prefix"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

type CreateTokenRequest struct {
	Label string `json:"label"`
}

type CreatedToken struct {
	Token
	Secret string `json:"secret"`
}

type DNSConfig struct {
	Provider            string    `json:"provider"`
	Zone                string    `json:"zone"`
	Target              string    `json:"target"`
	CredentialAvailable bool      `json:"credential_available"`
	UpdatedAt           time.Time `json:"updated_at,omitempty"`
	Revision            string    `json:"revision,omitempty"`
}

type DNSChange struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Target  string `json:"target"`
	Proxied bool   `json:"proxied"`
	Action  string `json:"action"`
}

type DNSPlan struct {
	Revision       string      `json:"revision"`
	ConfigRevision string      `json:"config_revision"`
	Changes        []DNSChange `json:"changes"`
}

type DNSReconcileRequest struct {
	Revision string `json:"revision"`
}

type Reservation struct {
	Domain    string    `json:"domain"`
	Revision  string    `json:"revision"`
	LastSeen  time.Time `json:"last_seen_at"`
	Connected bool      `json:"connected"`
}

type OperationResult struct {
	Message string `json:"message"`
}

type Request struct {
	Route      string    `json:"route,omitempty"`
	Media      string    `json:"media,omitempty"`
	At         time.Time `json:"at"`
	Method     string    `json:"method"`
	Status     int       `json:"status,omitempty"`
	Outcome    string    `json:"outcome"`
	DurationMS int64     `json:"duration_ms"`
	Bytes      int64     `json:"response_bytes"`
}

type Impact struct {
	Revision string   `json:"revision"`
	Active   []string `json:"active"`
	Reserved []string `json:"reserved"`
}
