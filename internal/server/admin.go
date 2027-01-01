package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"time"
	"unicode"

	"github.com/Hortlund/tunnl/internal/admin"
	dnsprovider "github.com/Hortlund/tunnl/internal/dns"
	"github.com/Hortlund/tunnl/internal/names"
	"github.com/Hortlund/tunnl/internal/store"
	"github.com/Hortlund/tunnl/internal/version"
)

func (s *Server) Counters() admin.Counters {
	return s.metrics.counters(s.registry.count())
}

func (m *metrics) counters(active int) admin.Counters {
	return admin.Counters{
		AbuseSignals:     m.abuseSignals.Load(),
		AbuseBlocked:     m.abuseBlocked.Load(),
		AbuseOverflow:    m.abuseOverflow.Load(),
		ActiveTunnels:    active,
		TotalConnections: m.totalConnections.Load(),
		TotalRequests:    m.totalRequests.Load(),
		FailedRequests:   m.failedRequests.Load(),
		ResponseBytes:    m.responseBytes.Load(),
		BillingFailures:  m.billingFailures.Load(),
		LimitedRequests:  m.limitedRequests.Load(),
	}
}

func (s *Server) Status(ctx context.Context) (admin.Status, error) {
	releaseTag, _ := s.latest.Load().(string)
	reservations, err := s.store.CountReservations(ctx)
	if err != nil {
		return admin.Status{}, err
	}
	managedTokens, err := s.store.CountClientTokens(ctx)
	if err != nil {
		return admin.Status{}, err
	}
	sessions := s.registry.snapshot()
	latest, runtimeValue := s.metrics.latest()
	diskTotal, diskFree := diskSpace(s.config.Database)
	certificate := admin.CertificateStatus{Mode: "unavailable", State: "unavailable"}
	if s.certificateSource != nil {
		value := s.certificateSource.Status()
		certificate = admin.CertificateStatus{
			Mode: value.Mode, State: value.State, Provider: value.Provider, Staging: value.Staging,
			Names: value.Names, Issuer: value.Issuer, Serial: value.Serial,
			NotBefore: optionalTime(value.NotBefore), NotAfter: optionalTime(value.NotAfter), RenewalWindowStart: optionalTime(value.RenewalWindowStart),
			LastEvent: value.LastEvent, LastEventAt: optionalTime(value.LastEventAt), LastError: value.LastError,
		}
	}
	tunnels := make([]admin.Tunnel, 0, len(sessions))
	for _, value := range sessions {
		tunnels = append(tunnels, admin.Tunnel{
			Domain: value.domain, URL: s.publicURL(value.domain),
			Remote: value.remote, ConnectedAt: value.connectedAt,
			AccountID: accountID(value.owner),
		})
	}
	return admin.Status{
		AbuseMode: s.config.Abuse.Mode,
		Latest:    releaseTag, Version: version.Version,
		StartedAt:       s.metrics.startedAt,
		UptimeSeconds:   int64(time.Since(s.metrics.startedAt).Seconds()),
		BaseDomain:      s.config.BaseDomain,
		PublicPort:      s.config.PublicPort,
		PublicQUIC:      s.publicQUIC(),
		DNSOnlyHosts:    s.directDNSHosts(),
		Counters:        s.metrics.counters(len(sessions)),
		Reservations:    reservations,
		ManagedTokens:   managedTokens,
		BootstrapTokens: len(s.config.AuthTokens),
		System: admin.SystemStatus{
			CPUPercent: latest.CPUPercent, HeapBytes: runtimeValue.heapBytes, RuntimeBytes: runtimeValue.systemBytes,
			Goroutines: runtimeValue.goroutines, GCCycles: runtimeValue.gcCycles,
			DatabaseBytes: databaseBytes(s.config.Database), DiskTotalBytes: diskTotal, DiskFreeBytes: diskFree,
			NumCPU: runtime.NumCPU(), GoVersion: runtime.Version(),
		},
		Certificate: certificate,
		Tunnels:     tunnels,
	}, nil
}

func optionalTime(value time.Time) *time.Time {
	if value.IsZero() {
		return nil
	}
	return &value
}

func (s *Server) Metrics(context.Context) (admin.Metrics, error) {
	return admin.Metrics{
		WindowSeconds:         int64(metricSampleInterval.Seconds()) * metricHistoryLimit,
		SampleIntervalSeconds: int64(metricSampleInterval.Seconds()),
		Samples:               s.metrics.snapshots(),
	}, nil
}

func (s *Server) Tokens(ctx context.Context) ([]admin.Token, error) {
	values, err := s.store.ListClientTokens(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]admin.Token, 0, len(values))
	for _, value := range values {
		result = append(result, admin.Token{ID: value.ID, Revision: credentialRevision(value.Hash), Label: value.Label, Prefix: value.Prefix, CreatedAt: value.CreatedAt, LastUsedAt: value.LastUsedAt})
	}
	return result, nil
}

func (s *Server) CreateToken(ctx context.Context, label string) (admin.CreatedToken, error) {
	label = strings.TrimSpace(label)
	if label == "" || len(label) > 80 || strings.IndexFunc(label, unicode.IsControl) >= 0 {
		return admin.CreatedToken{}, errors.New("token label must contain 1 to 80 printable characters")
	}
	secret := "tnl_" + base64.RawURLEncoding.EncodeToString(randBytes())
	idBytes := make([]byte, 12)
	if _, err := rand.Read(idBytes); err != nil {
		return admin.CreatedToken{}, err
	}
	id := hex.EncodeToString(idBytes)
	prefix := secret[:12]
	hash := hashToken(secret)
	if err := s.store.CreateClientToken(ctx, id, label, hash, prefix); err != nil {
		return admin.CreatedToken{}, err
	}
	now := time.Now().UTC()
	return admin.CreatedToken{Token: admin.Token{ID: id, Revision: credentialRevision(hash), Label: label, Prefix: prefix, CreatedAt: now}, Secret: secret}, nil
}

func managedTokenError(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return admin.ErrTokenNotFound
	}
	return err
}

func (s *Server) RevokeToken(ctx context.Context, id, revision string) error {
	if id == "" {
		return errors.New("token ID is required")
	}
	s.tokenMu.Lock()
	defer s.tokenMu.Unlock()
	tokenHash, err := s.store.ClientTokenHash(ctx, id)
	if err != nil {
		return managedTokenError(err)
	}
	if revision != credentialRevision(tokenHash) {
		return admin.ErrStaleToken
	}
	deleted, err := s.store.DeleteClientToken(ctx, id)
	if err != nil {
		return err
	}
	if !deleted {
		return admin.ErrTokenNotFound
	}
	disconnected := s.registry.disconnectToken(tokenHash)
	s.logger.Info("client token revoked", "token_id", id, "disconnected_tunnels", disconnected)
	return nil
}

func (s *Server) Reservations(ctx context.Context, prefix string) ([]admin.Reservation, error) {
	prefix = strings.ToLower(strings.TrimSpace(prefix))
	values, err := s.store.Reservations(ctx, prefix)
	if err != nil {
		return nil, err
	}
	result := make([]admin.Reservation, 0, len(values))
	for _, value := range values {
		result = append(result, admin.Reservation{Domain: value.Domain, Revision: value.Revision, LastSeen: value.LastSeen, Connected: s.registry.connected(value.Domain)})
	}
	return result, nil
}

func (s *Server) ReleaseReservation(ctx context.Context, domain, revision string) error {
	domain, err := names.Normalize(domain)
	if err != nil {
		return err
	}
	s.tokenMu.Lock()
	defer s.tokenMu.Unlock()
	if s.registry.connected(domain) {
		return errors.New("disconnect the tunnel before releasing its reservation")
	}
	released, err := s.store.ReleaseReservation(ctx, domain, revision)
	if err != nil {
		s.logger.Error("release domain reservation", "error", err)
		return errors.New("could not release the reservation")
	}
	if !released {
		return errors.New("reservation changed or was released, refresh the list and review it again")
	}
	s.logger.Info("domain reservation released", "domain", domain)
	return nil
}

func (s *Server) directDNSHosts() []string {
	hosts := []string{s.config.quicHost()}
	portal := "www." + s.config.BaseDomain
	if s.config.Portal.Mode != "" && hosts[0] != portal {
		hosts = append(hosts, portal)
	}
	return hosts
}

func (s *Server) DNS(ctx context.Context) (admin.DNSConfig, error) {
	value, err := s.store.DNSConfig(ctx)
	if err != nil {
		return admin.DNSConfig{}, err
	}
	// This revision identifies the saved settings and the server's base domain.
	revision := sha256.Sum256(fmt.Appendf(nil, "%q %q %q %q", s.config.BaseDomain, value.Provider, value.Zone, value.Target))
	return admin.DNSConfig{
		Provider: value.Provider, Zone: value.Zone, Target: value.Target, UpdatedAt: value.UpdatedAt,
		CredentialAvailable: s.config.CloudflareAPIToken != "", Revision: hex.EncodeToString(revision[:]),
	}, nil
}

func (s *Server) SetDNS(ctx context.Context, config admin.DNSConfig) (admin.DNSConfig, error) {
	config.Provider = strings.ToLower(strings.TrimSpace(config.Provider))
	config.Zone = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(config.Zone)), ".")
	config.Target = strings.TrimSpace(config.Target)
	switch config.Provider {
	case "manual":
	case "cloudflare":
		baseDomain := strings.TrimSuffix(strings.ToLower(s.config.BaseDomain), ".")
		if !dnsprovider.InZone(baseDomain, config.Zone) {
			return admin.DNSConfig{}, errors.New("DNS zone must contain the configured base domain")
		}
		if net.ParseIP(config.Target) == nil {
			return admin.DNSConfig{}, errors.New("Cloudflare requires a valid server IPv4 or IPv6 target")
		}
	default:
		return admin.DNSConfig{}, errors.New("DNS provider must be manual or cloudflare")
	}
	s.dnsMu.Lock()
	defer s.dnsMu.Unlock()
	if config.Revision != "" {
		current, err := s.DNS(ctx)
		if err != nil {
			return admin.DNSConfig{}, err
		}
		if config.Revision != current.Revision {
			return admin.DNSConfig{}, admin.ErrStaleDNSConfig
		}
	}
	if err := s.store.SetDNSConfig(ctx, store.DNSConfig{Provider: config.Provider, Zone: config.Zone, Target: config.Target}); err != nil {
		return admin.DNSConfig{}, err
	}
	return s.DNS(ctx)
}

func (s *Server) ReconcileDNS(ctx context.Context, revision string) (admin.OperationResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	s.dnsMu.Lock()
	defer s.dnsMu.Unlock()
	config, err := s.DNS(ctx)
	if err != nil {
		return admin.OperationResult{}, err
	}
	configRevision, recordsRevision, found := strings.Cut(revision, ".")
	if !found || recordsRevision == "" || configRevision != config.Revision {
		return admin.OperationResult{}, admin.ErrStaleDNSPlan
	}
	if config.Provider != "cloudflare" {
		return admin.OperationResult{}, errors.New("Cloudflare must be selected before reconciling DNS")
	}
	cloudflare := dnsprovider.NewCloudflare(s.config.CloudflareAPIToken, s.directDNSHosts())
	if err := cloudflare.Reconcile(ctx, config.Zone, s.config.BaseDomain, config.Target, recordsRevision); errors.Is(err, dnsprovider.ErrStalePlan) {
		return admin.OperationResult{}, admin.ErrStaleDNSPlan
	} else if err != nil {
		return admin.OperationResult{}, fmt.Errorf("reconcile Cloudflare DNS: %w", err)
	}
	s.logger.Info("Cloudflare DNS reconciled", "zone", config.Zone, "target", config.Target)
	message := "Cloudflare DNS records reconciled"
	if host := s.config.quicHost(); !dnsprovider.InZone(host, config.Zone) {
		message += ". Set " + host + " to " + config.Target + " manually in its own zone (DNS only)."
	}
	return admin.OperationResult{Message: message}, nil
}

func (s *Server) PlanDNS(ctx context.Context) (admin.DNSPlan, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	config, err := s.DNS(ctx)
	if err != nil {
		return admin.DNSPlan{}, err
	}
	if config.Provider != "cloudflare" {
		return admin.DNSPlan{}, errors.New("select and save Cloudflare before previewing DNS changes")
	}
	plan, err := dnsprovider.NewCloudflare(s.config.CloudflareAPIToken, s.directDNSHosts()).Plan(ctx, config.Zone, s.config.BaseDomain, config.Target)
	if err != nil {
		return admin.DNSPlan{}, err
	}
	result := make([]admin.DNSChange, 0, len(plan.Changes))
	for _, change := range plan.Changes {
		result = append(result, admin.DNSChange{Name: change.Name, Type: change.Type, Target: change.Target, Proxied: change.Proxied, Action: change.Action})
	}
	return admin.DNSPlan{Revision: config.Revision + "." + plan.Revision, ConfigRevision: config.Revision, Changes: result}, nil
}

// Never expose the stored authentication hash in a preview.
func credentialRevision(hash string) string { return hashToken("managed-revision:" + hash) }

func (s *Server) Impact(ctx context.Context, id string) (admin.Impact, error) {
	s.tokenMu.Lock()
	defer s.tokenMu.Unlock()
	var impact admin.Impact
	hash, err := s.store.ClientTokenHash(ctx, id)
	if err != nil {
		return impact, managedTokenError(err)
	}
	impact.Revision = credentialRevision(hash)
	for _, session := range s.registry.snapshot() {
		if session.tokenHash == hash {
			impact.Active = append(impact.Active, session.domain)
		}
	}
	impact.Reserved, err = s.store.OwnedDomains(ctx, hash)
	return impact, err
}

func (s *Server) RotateToken(ctx context.Context, id, revision string) (admin.CreatedToken, error) {
	s.tokenMu.Lock()
	defer s.tokenMu.Unlock()
	hash, err := s.store.ClientTokenHash(ctx, id)
	if err != nil {
		return admin.CreatedToken{}, managedTokenError(err)
	}
	if revision != credentialRevision(hash) {
		return admin.CreatedToken{}, admin.ErrStaleToken
	}
	for _, bootstrap := range s.config.AuthTokens {
		if hashToken(bootstrap) == hash {
			return admin.CreatedToken{}, admin.ErrBootstrapConflict
		}
	}
	secret := "tnl_" + base64.RawURLEncoding.EncodeToString(randBytes())
	newHash := hashToken(secret)
	rotated, err := s.store.Rotate(ctx, id, hash, newHash, secret[:12])
	if err != nil {
		return admin.CreatedToken{}, managedTokenError(err)
	}
	s.registry.disconnectToken(hash)
	return admin.CreatedToken{Token: admin.Token{ID: rotated.ID, Revision: credentialRevision(newHash), Label: rotated.Label, Prefix: rotated.Prefix, CreatedAt: rotated.CreatedAt}, Secret: secret}, nil
}

func randBytes() []byte {
	data := make([]byte, 32)
	rand.Read(data)
	return data
}

func accountID(owner string) string {
	id, ok := strings.CutPrefix(owner, "account:")
	if !ok {
		return ""
	}
	return id
}
