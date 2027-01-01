package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Hortlund/tunnl/internal/admin"
	"github.com/Hortlund/tunnl/internal/names"
	"github.com/Hortlund/tunnl/internal/store"
	"github.com/Hortlund/tunnl/internal/version"
	"golang.org/x/mod/semver"
)

func (s *Server) Control(ctx context.Context, kind, id, revision string, update *store.Allowance) (result admin.Control, err error) {
	s.tokenMu.Lock()
	defer s.tokenMu.Unlock()
	key := kind + ":" + id
	var hash string
	switch kind {
	case "account":
		if _, err = s.store.Account(ctx, id); err != nil {
			return result, err
		}
	case "token":
		hash, err = s.store.ClientTokenHash(ctx, id)
		if err != nil || !constantTimeEqual(credentialRevision(hash), revision) {
			return result, errAuthentication
		}
	default:
		return result, errAuthentication
	}
	if update != nil {
		v := *update
		if v.Tunnels < 0 || v.Tunnels > 100 || v.RPS < 0 || v.RPS > 10000 || v.MiB < 0 || v.MiB > 1024 || v.Monthly < 0 || v.Monthly > 1e15 || v.Expires < 0 || v.Expires > 253402300799 {
			return result, errLimit
		}
		if kind == "account" && (v.Scope != "" || v.Expires != 0) {
			return result, errLimit
		}
		if v.Scope != "" {
			name, err := names.Normalize(v.Scope)
			if err != nil || names.IsTemporary(name) || s.isRelayDomain(name) {
				return result, errAuthentication
			}
			v.Scope = name
		}
		if err = s.store.SetAllowance(ctx, key, v); err != nil {
			return result, err
		}
		if kind == "account" {
			s.registry.disconnectAccount(key)
			if s.portal != nil {
				delete(s.portal.usage, key)
			}
		} else {
			s.registry.disconnectToken(hash)
			delete(s.managed, key)
		}
	}
	result.Allowance, err = s.store.Allowance(ctx, key)
	if err == nil {
		result.Traffic, err = s.store.Usage(ctx, key, time.Now())
	}
	return result, err
}

func (s *Server) VisitorAccess(ctx context.Context, domain, revision string, update *admin.Access) (admin.Access, error) {
	if update != nil {
		v := store.VisitorRule{Allow: update.Allow, Deny: update.Deny, Expires: update.Expires, Version: update.Version}
		if err := s.updateRule(ctx, "admin", "", domain, revision, update.Password, update.Clear, v); err != nil {
			return admin.Access{}, err
		}
	}
	v, err := s.store.ReservationRule(ctx, domain, revision)
	return admin.Access{Allow: v.Allow, Deny: v.Deny, Version: v.Version, Expires: v.Expires, Protected: v.Password != ""}, err
}
func (s *Server) Offboard(ctx context.Context, id string) error {
	a, err := s.store.Account(ctx, id)
	if err != nil || !a.Suspended {
		return errAuthentication
	}
	return s.deleteAccount(ctx, "admin", id)
}
func (s *Server) ExportAudit(ctx context.Context) ([]store.Event, error) {
	return s.store.ExportAudit(ctx)
}

func (s *Server) checkForRelease(ctx context.Context) {
	current := "v" + strings.TrimPrefix(version.Version, "v")
	if !s.config.CheckUpdates || !semver.IsValid(current) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.github.com/repos/Hortlund/tunnl/releases/latest", nil)
	if err != nil {
		return
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	var release struct {
		Tag string `json:"tag_name"`
	}
	if resp.StatusCode == 200 && json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&release) == nil && semver.Compare(release.Tag, current) > 0 {
		s.latest.Store(release.Tag)
	}
}

func (s *Server) ServiceSettings(ctx context.Context, update *store.ServiceSettings) (store.ServiceSettings, error) {
	if update != nil {
		s.tokenMu.Lock()
		defer s.tokenMu.Unlock()
		if err := s.store.SaveSettings(ctx, *update); err != nil {
			return store.ServiceSettings{}, err
		}
	}
	return s.store.Settings(ctx)
}

func (s *Server) OperatorNote(ctx context.Context, id string, update *string) (string, error) {
	if update != nil {
		if err := s.store.SetNote(ctx, id, *update); err != nil {
			return "", err
		}
	}
	return s.store.Record(ctx, id, "operator_note")
}

func (s *Server) SearchAccounts(ctx context.Context, q string) ([]store.Account, error) {
	q = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(q)), "."+s.config.BaseDomain)
	accounts, err := s.store.SearchAccounts(ctx, q)
	return s.describeAccounts(accounts), err
}
