package server

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Hortlund/tunnl/internal/names"
	"github.com/Hortlund/tunnl/internal/store"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/net/publicsuffix"
)

func (s *Server) externalHost(host string) bool {
	base := s.config.BaseDomain
	if host == base || strings.HasSuffix(host, "."+base) || strings.HasSuffix(base, "."+host) || host == s.config.quicHost() {
		return false
	}
	n, err := names.BaseDomain(host)
	if err != nil || n != host {
		return false
	}
	_, err = publicsuffix.EffectiveTLDPlusOne(host)
	return err == nil
}

func (s *Server) checkAlias(ctx context.Context, host string) (store.Alias, error) {
	if !s.config.CustomDomains || s.portal == nil || !s.externalHost(host) {
		return store.Alias{}, errAuthentication
	}
	v, err := s.store.Alias(ctx, host)
	if err != nil {
		return store.Alias{}, err
	}
	a, err := s.store.Account(ctx, accountID(v.Owner))
	if err != nil || !s.portal.cfg.active(a) || !s.portal.cfg.tier(a).CustomDomains {
		return store.Alias{}, errAuthentication
	}
	return v, nil
}

func (s *Server) enableAliases(config *tls.Config) {
	// Keep wildcard and tunnel transport certificates entirely separate from
	// customer names. The latter must prove ownership before ACME sees them.
	manager := &autocert.Manager{Prompt: autocert.AcceptTOS, Email: s.config.ACMEEmail,
		Cache:      autocert.DirCache(filepath.Join(s.config.ACMEStorage, "aliases")),
		HostPolicy: func(ctx context.Context, host string) error { _, err := s.checkAlias(ctx, host); return err }}
	if s.config.ACMEStaging {
		manager.Client = &acme.Client{DirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory"}
	}
	previous := config.GetCertificate
	config.NextProtos = append(config.NextProtos, acme.ALPNProto)
	config.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		host := strings.ToLower(hello.ServerName)
		if !s.externalHost(host) {
			return previous(hello)
		}
		if _, err := s.checkAlias(hello.Context(), host); err != nil {
			return nil, errors.New("domain not verified")
		}
		return manager.GetCertificate(hello)
	}
}

func verifyTXT(ctx context.Context, host, revision string) bool {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	records, err := net.DefaultResolver.LookupTXT(ctx, "_tunnl."+host+".")
	return err == nil && slices.Contains(records, "tunnl="+revision)
}

func (p *portal) changeAlias(r *http.Request, a store.Account) error {
	ctx := r.Context()
	host := strings.ToLower(strings.TrimSpace(r.PostForm.Get("host")))
	domain, rev := r.PostForm.Get("domain"), r.PostForm.Get("revision")
	if !p.cfg.active(a) || len(rev) != 32 {
		return errAuthentication
	}
	if host != "" {
		if !p.s.config.CustomDomains || !p.cfg.tier(a).CustomDomains || !p.s.externalHost(host) || !verifyTXT(ctx, host, rev) {
			return errAuthentication
		}
	}
	return p.s.store.SetAlias(ctx, a, domain, rev, host)
}

func (s *Server) renewAliases(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		after := ""
		for ctx.Err() == nil {
			batch, err := s.store.AliasBatch(ctx, after)
			if err != nil || len(batch) == 0 {
				break
			}
			for _, v := range batch {
				if verifyTXT(ctx, v.Host, v.Proof) {
					if err := s.store.RenewAlias(ctx, v); err != nil {
						s.logger.Warn("custom domain renewal failed")
					}
				}
				after = v.Host
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
