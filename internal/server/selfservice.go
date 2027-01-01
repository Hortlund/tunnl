package server

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/Hortlund/tunnl/internal/names"
	"github.com/Hortlund/tunnl/internal/store"
)

func signupPeer(remote string) string {
	addr, err := netip.ParseAddrPort(remote)
	if err != nil {
		return "unknown"
	}
	ip := addr.Addr().Unmap()
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().String()
	}
	return ip.String()
}
func (p *portal) device(ctx context.Context, a store.Account, label, scope, until string) (string, error) {
	label = strings.TrimSpace(label)
	if !p.cfg.active(a) || label == "" || len(label) > 64 || strings.ContainsAny(label, "\r\n\t") {
		return "", errAuthentication
	}
	if scope != "" {
		n, err := names.Normalize(scope)
		if err != nil || names.IsTemporary(n) || p.s.isRelayDomain(n) {
			return "", errAuthentication
		}
		scope = n
	}
	expiry, err := parseExpiry(until)
	if err != nil || expiry != 0 && expiry <= time.Now().Unix() {
		return "", errExpired
	}
	secret := "tna_" + rand.Text() + rand.Text()
	if err = p.s.store.AddDevice(ctx, a.ID, label, hashToken(secret), secret[:12], scope, expiry); err != nil {
		return "", err
	}
	return secret, nil
}
func parseExpiry(raw string) (int64, error) {
	if raw == "" {
		return 0, nil
	}
	dt, err := time.Parse("2006-01-02T15:04", raw)
	if err != nil || dt.Unix() <= 0 {
		return 0, errExpired
	}
	return dt.Unix(), nil
}
func dateInput(epoch int64) string {
	if epoch == 0 {
		return ""
	}
	return time.Unix(epoch, 0).UTC().Format("2006-01-02T15:04")
}
func (p *portal) changeAccess(r *http.Request, a store.Account) error {
	f := r.PostForm
	expires, err := parseExpiry(f.Get("expires"))
	if err != nil || !p.cfg.active(a) {
		return errAuthentication
	}
	return p.s.updateRule(r.Context(), a.ID, a.Owner(), f.Get("domain"), f.Get("revision"), f.Get("password"), f.Get("clear") == "yes", store.VisitorRule{
		Version: f.Get("version"), Allow: f.Get("allow"), Deny: f.Get("deny"), Expires: expires,
	})
}

func (s *Server) deleteAccount(ctx context.Context, actor, id string) error {
	p := s.portal
	if p != nil && p.billing.Lock != nil {
		unlock, err := p.billing.Lock(ctx, id)
		if err != nil {
			return err
		}
		defer unlock()
	}
	a, err := s.store.Account(ctx, id)
	if err != nil {
		return err
	}
	if (actor == "admin" && !a.Suspended) || (actor != "admin" && (a.Suspended || actor != a.ID)) {
		return errAuthentication
	}
	if a.Customer != "" || a.CustomerPending {
		if p == nil || p.billing.Delete == nil {
			return errors.New("billing review required")
		}
		if err = p.billing.Delete(ctx, a); err != nil {
			return err
		}
	}
	s.tokenMu.Lock()
	defer s.tokenMu.Unlock()
	if err = s.store.DeleteAccount(ctx, actor, a); err != nil {
		return err
	}
	s.registry.disconnectAccount(a.Owner())
	if p != nil {
		delete(p.usage, a.Owner())
		p.mu.Lock()
		defer p.mu.Unlock()
		for k, v := range p.sessions {
			if v.id == id {
				delete(p.sessions, k)
			}
		}
	}
	return nil
}

type usageBar struct {
	Label, Amount string
	Height        int64
}
type accountStats struct {
	Daily, Months               []usageBar
	Used, Remaining, Cap, Reset string
	Percent, Requests           int64
	Warning                     string
	Devices                     []store.Device
}

func byteLabel(n int64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.2f GB", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1f MB", float64(n)/1e6)
	case n >= 1e3:
		return fmt.Sprintf("%.1f kB", float64(n)/1e3)
	default:
		return fmt.Sprintf("%d B", n)
	}
}
func makeBars(points []store.UsageDay) []usageBar {
	var bars []usageBar
	var peak int64 = 1
	for _, d := range points {
		peak = max(peak, d.Bytes)
	}
	for _, d := range points {
		bars = append(bars, usageBar{Label: d.Day, Amount: byteLabel(d.Bytes), Height: max(2, 100*d.Bytes/peak)})
	}
	return bars
}
func (p *portal) stats(ctx context.Context, a store.Account, cap int64) (stats accountStats, err error) {
	now := time.Now().UTC()
	first := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	current, err := p.s.store.Usage(ctx, a.Owner(), now)
	if err != nil {
		return stats, err
	}
	stats.Used = byteLabel(current.Bytes)
	stats.Requests = current.Requests
	stats.Reset = first.AddDate(0, 1, 0).Format("2 Jan")
	if cap > 0 {
		stats.Cap = byteLabel(cap)
		stats.Remaining = byteLabel(max(0, cap-current.Bytes))
		stats.Percent = min(100, int64(100*float64(current.Bytes)/float64(cap)))
		switch {
		case stats.Percent >= 100:
			stats.Warning = "Outbound quota reached. Traffic resumes at the next UTC month or when your limit increases."
		case stats.Percent >= 90:
			stats.Warning = "You’ve used at least 90% of this month’s outbound quota."
		case stats.Percent >= 80:
			stats.Warning = "You’ve used at least 80% of this month’s outbound quota."
		}
	}
	daily := make([]store.UsageDay, first.AddDate(0, 1, -1).Day())
	for i := range daily {
		daily[i].Day = first.AddDate(0, 0, i).Format(time.DateOnly)
	}
	for _, d := range current.Days {
		t, err := time.Parse(time.DateOnly, d.Day)
		if err != nil {
			return stats, err
		}
		daily[t.Day()-1] = d
	}
	stats.Daily = makeBars(daily)
	var months []store.UsageDay
	for i := -5; i <= 0; i++ {
		at := first.AddDate(0, i, 0)
		usage := current
		if i != 0 {
			usage, err = p.s.store.Usage(ctx, a.Owner(), at)
			if err != nil {
				return stats, err
			}
		}
		months = append(months, store.UsageDay{Day: at.Format("Jan"), Bytes: usage.Bytes})
	}
	stats.Months = makeBars(months)
	stats.Devices, err = p.s.store.Devices(ctx, a.ID)
	return stats, err
}
