package server

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"html/template"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Hortlund/tunnl/internal/admin"
	"github.com/Hortlund/tunnl/internal/names"
	"github.com/Hortlund/tunnl/internal/store"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/time/rate"
)

//go:embed portal/index.html
var portalHTML string

//go:embed portal/style.css
var portalCSS string

//go:embed portal/app.js
var portalJS string

const sessionName = "__Host-tunnl-account"
const loginName = "__Host-tunnl-login"
const maxAccountSessions = 8

type portalSession struct {
	id    string
	until time.Time
}
type portal struct {
	s          *Server
	cfg        PortalConfig
	origin     string
	usage      map[string]*usage
	billing    Billing
	dashboard  *template.Template
	providerMu sync.Mutex
	provider   *oidc.Provider
	mu         sync.Mutex
	sessions   map[string]portalSession
	visitors   map[string]*rate.Limiter
}

func newPortal(s *Server) *portal {
	p := &portal{s: s, cfg: s.config.Portal, origin: s.publicURL("www"), usage: make(map[string]*usage), sessions: make(map[string]portalSession), visitors: make(map[string]*rate.Limiter)}
	if p.cfg.Plans != nil {
		p.billing = p.cfg.Plans.Connect(BillingHost{
			Maximum: p.cfg.limits(), Relay: s.publicQUIC(), CustomDomains: s.config.CustomDomains,
			Store: s.store, Origin: p.origin, ApplyPlan: p.applyPlan, SetGrant: p.setGrant,
			Failure: func(message string) { s.metrics.billingFailures.Add(1); s.logger.Warn(message) },
		})
	}
	p.dashboard = p.billing.Dashboard()
	return p
}

// Dashboard compiles the account page and any embedded welcome and plan blocks.
func (b Billing) Dashboard() *template.Template {
	page := template.Must(template.New("account").Funcs(template.FuncMap{"dateInput": dateInput}).Funcs(b.TemplateFuncs).Parse(portalHTML))
	if b.Templates != "" {
		template.Must(page.Parse(b.Templates))
	}
	return page
}

func (p *portal) permit(remote string) bool {
	ip, _, _ := net.SplitHostPort(remote)
	p.mu.Lock()
	defer p.mu.Unlock()
	l := p.visitors[ip]
	if l == nil {
		if len(p.visitors) >= 4096 {
			for key, v := range p.visitors {
				if v.Tokens() >= float64(v.Burst()) {
					delete(p.visitors, key)
				}
			}
			if len(p.visitors) >= 4096 {
				return false
			}
		}
		l = rate.NewLimiter(2, 30)
		p.visitors[ip] = l
	}
	return l.Allow()
}

func (p *portal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' "+p.billing.FormOrigins)
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
	if r.Method == http.MethodPost && p.billing.Webhook != nil && r.URL.Path == p.billing.WebhookPath {
		p.billing.Webhook(w, r)
		return
	}
	if !p.permit(r.RemoteAddr) {
		http.Error(w, "Too many requests. Try again shortly.", 429)
		return
	}
	if r.Method == http.MethodGet {
		switch r.URL.Path {
		case "/style.css":
			w.Header().Set("Content-Type", "text/css")
			_, _ = w.Write([]byte(portalCSS))
			return
		case "/app.js":
			w.Header().Set("Content-Type", "text/javascript")
			_, _ = w.Write([]byte(portalJS))
			return
		case "/login", "/callback":
			p.login(w, r)
			return
		case "/":
		default:
			if page := p.billing.Public[r.URL.Path]; page != nil {
				page(w, r)
				return
			}
			http.NotFound(w, r)
			return
		}
	} else if r.Method == http.MethodPost {
		// A sibling tunnel is same-site but never same-origin.
		if r.Header.Get("Origin") != p.origin {
			http.Error(w, "Invalid origin", 403)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if r.ParseForm() != nil {
			http.Error(w, "Invalid form", 400)
			return
		}
	} else {
		http.Error(w, "Method not allowed", 405)
		return
	}

	cookie, _ := r.Cookie(sessionName)
	var session portalSession
	var key string
	if cookie != nil {
		key = hashToken(cookie.Value)
		p.mu.Lock()
		session = p.sessions[key]
		p.mu.Unlock()
	}
	if session.id == "" || time.Now().After(session.until) {
		if r.Method == "POST" {
			http.Redirect(w, r, "/", 303)
			return
		}
		p.render(w, r, AccountPage{})
		return
	}
	if r.Method == http.MethodPost {
		// Tabs share cookies. A form from a previous login must never act on
		// the new account, even for logout or a first token with no prefix.
		if r.PostForm.Get("account") != session.id {
			http.Error(w, "Account changed. Reload the portal and try again.", http.StatusConflict)
			return
		}
		if r.URL.Path == "/logout" {
			p.mu.Lock()
			delete(p.sessions, key)
			p.mu.Unlock()
			setCookie(w, sessionName, "", -1)
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
	}
	a, err := p.s.store.Account(r.Context(), session.id)
	if err != nil {
		http.Error(w, "Account unavailable", 503)
		return
	}
	if r.Method == "GET" {
		p.render(w, r, AccountPage{Account: a})
		return
	}
	switch r.URL.Path {
	case "/export":
		report, err := p.s.store.ExportAccount(r.Context(), a.ID)
		if err != nil {
			http.Error(w, "Export unavailable", 503)
			return
		}
		report.Tier = p.cfg.tier(a).Name
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="tunnl-account.json"`)
		_ = json.NewEncoder(w).Encode(report)
	case "/feedback":
		if p.billing.Submit == nil {
			http.NotFound(w, r)
			return
		}
		if err := p.billing.Submit(r.Context(), a, r.PostForm.Get("message")); err != nil {
			http.Error(w, "Unable to save feedback. Enter a message of up to 1000 characters and try again.", 400)
			return
		}
		http.Redirect(w, r, "/support?submitted=1", http.StatusSeeOther)
	case "/manage", "/checkout", "/checkout-annual", "/refresh":
		if p.billing.Action == nil {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/checkout" || r.URL.Path == "/checkout-annual" {
			settings, err := p.s.store.Settings(r.Context())
			if err != nil || settings.PausePurchases {
				http.Error(w, "New purchases are temporarily unavailable.", 503)
				return
			}
		}
		destination, err := p.billing.Action(r.Context(), a.ID, strings.TrimPrefix(r.URL.Path, "/"))
		if errors.Is(err, ErrBillingEmail) {
			p.render(w, r, AccountPage{Account: a, EmailRejected: true})
			return
		}
		if err != nil || destination == "" {
			if r.URL.Path == "/refresh" && a.Customer != "" {
				p.s.metrics.billingFailures.Add(1)
			}
			http.Error(w, "Billing unavailable. Return to your account and try again.", 503)
			return
		}
		http.Redirect(w, r, destination, 303)
	case "/delete":
		if r.PostForm.Get("confirm") != a.Email || a.Email == "" || p.s.deleteAccount(r.Context(), a.ID, a.ID) != nil {
			http.Error(w, "Unable to delete. Confirm your email, cancel any subscription and wait until the billing period ends. Contact support if this persists.", 409)
			return
		}
		setCookie(w, sessionName, "", -1)
		http.Redirect(w, r, "/", 303)
	case "/alias":
		if p.changeAlias(r, a) != nil {
			http.Error(w, "Unable to verify this domain. Check your DNS TXT record, account limits and reservation.", 409)
			return
		}
		http.Redirect(w, r, "/", 303)
	case "/access":
		if p.changeAccess(r, a) != nil {
			http.Error(w, "Check the name, networks, password and expiry. Reload before trying again.", 409)
			return
		}
		http.Redirect(w, r, "/", 303)
	case "/token", "/revoke", "/release", "/reserve", "/device", "/remove-device":
		secret, err := p.change(r, a.ID)
		if err != nil {
			http.Error(w, "Action unavailable. Refresh your account and try again.", 409)
			return
		}
		if secret != "" {
			if r.URL.Path == "/token" {
				a.Prefix = secret[:12]
			}
			p.render(w, r, AccountPage{Account: a, Secret: secret})
			return
		}
		http.Redirect(w, r, "/", 303)
	default:
		http.NotFound(w, r)
	}
}

func setCookie(w http.ResponseWriter, name, value string, seconds int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: seconds})
}

func (p *portal) discover(ctx context.Context) (*oidc.Provider, error) {
	p.providerMu.Lock()
	defer p.providerMu.Unlock()
	if p.provider == nil {
		provider, err := oidc.NewProvider(ctx, p.cfg.Issuer)
		if err != nil {
			return nil, err
		}
		p.provider = provider
	}
	return p.provider, nil
}

func (p *portal) login(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	provider, err := p.discover(ctx)
	if err != nil {
		http.Error(w, "Sign-in provider unavailable", 503)
		return
	}
	cfg := oauth2.Config{ClientID: p.cfg.ClientID, ClientSecret: p.cfg.Secret, Endpoint: provider.Endpoint(), RedirectURL: p.origin + "/callback", Scopes: []string{oidc.ScopeOpenID, "email"}}
	if r.URL.Path == "/login" {
		verifier := oauth2.GenerateVerifier()
		setCookie(w, loginName, verifier, 600)
		http.Redirect(w, r, cfg.AuthCodeURL(hashToken("state:"+verifier), oauth2.S256ChallengeOption(verifier), oidc.Nonce(hashToken("nonce:"+verifier))), 302)
		return
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	cookie, err := r.Cookie(loginName)
	setCookie(w, loginName, "", -1)
	q := r.URL.Query()
	if err != nil || cookie.Value == "" || q.Get("code") == "" || !constantTimeEqual(q.Get("state"), hashToken("state:"+cookie.Value)) {
		http.Error(w, "Restart sign-in", 403)
		return
	}
	tokens, err := cfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(cookie.Value))
	if err != nil {
		http.Error(w, "Could not sign in", 403)
		return
	}
	raw, _ := tokens.Extra("id_token").(string)
	token, err := provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}).Verify(ctx, raw)
	if err != nil || token.Subject == "" || !constantTimeEqual(token.Nonce, hashToken("nonce:"+cookie.Value)) {
		http.Error(w, "Invalid identity", 403)
		return
	}
	var claims struct {
		Email    string `json:"email"`
		Verified bool   `json:"email_verified"`
	}
	identity := hashToken(p.cfg.Issuer + "\x00" + token.Subject)
	if token.Claims(&claims) != nil || !claims.Verified || !validEmail(claims.Email) || !p.cfg.allowed(claims.Email) {
		// Complete revocation even if the caller disconnects during the callback.
		revokeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if err := p.revokeIdentity(revokeCtx, identity); err != nil {
			http.Error(w, "Could not update account", 503)
			return
		}
		http.Error(w, "An approved, verified email address is required", 403)
		return
	}
	var previous string
	if old, err := r.Cookie(sessionName); err == nil {
		previous = hashToken(old.Value)
	}
	key, err := p.startSession(ctx, identity, claims.Email, previous, signupPeer(r.RemoteAddr))
	if errors.Is(err, store.ErrSignup) {
		http.Error(w, "Registration unavailable. Try your existing sign-in or contact the operator.", 403)
		return
	}
	if err != nil {
		http.Error(w, "Could not start account session", 503)
		return
	}
	setCookie(w, sessionName, key, 12*3600)
	http.Redirect(w, r, "/", 303)
}

func (p *portal) startSession(ctx context.Context, identity, email, previous string, peers ...string) (string, error) {
	// Serialize sign-in and session creation with identity revocation.
	p.s.tokenMu.Lock()
	defer p.s.tokenMu.Unlock()
	peer := "unknown"
	if len(peers) > 0 {
		peer = peers[0]
	}
	a, err := p.s.store.SignInLimited(ctx, p.cfg.Issuer, identity, email, peer, p.cfg.UniqueEmail, p.cfg.SignupsPerDay)
	if errors.Is(err, store.ErrSignup) {
		// A returning subject may now present an email already assigned to
		// another subject. Retire only the rejected subject's old credentials.
		// For a new signup there is no account to revoke.
		revokeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if revokeErr := p.revokeIdentityLocked(revokeCtx, identity); revokeErr != nil {
			return "", revokeErr
		}
	}
	if err != nil {
		return "", err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	delete(p.sessions, previous)
	var oldest string
	count := 0
	for k, v := range p.sessions {
		if !v.until.After(now) {
			delete(p.sessions, k)
		} else if v.id == a.ID {
			count++
			if oldest == "" || v.until.Before(p.sessions[oldest].until) {
				oldest = k
			}
		}
	}
	if count >= maxAccountSessions {
		delete(p.sessions, oldest)
	}
	if len(p.sessions) >= 10000 {
		return "", errors.New("too many sessions")
	}
	key := rand.Text()
	p.sessions[hashToken(key)] = portalSession{id: a.ID, until: now.Add(12 * time.Hour)}
	return key, nil
}

func (p *portal) revokeIdentity(ctx context.Context, identity string) error {
	p.s.tokenMu.Lock()
	defer p.s.tokenMu.Unlock()
	return p.revokeIdentityLocked(ctx, identity)
}

func (p *portal) revokeIdentityLocked(ctx context.Context, identity string) error {
	id, err := p.s.store.RevokeIdentity(ctx, identity)
	if err != nil || id == "" {
		return err
	}
	p.s.registry.disconnectAccount((store.Account{ID: id}).Owner())
	p.mu.Lock()
	defer p.mu.Unlock()
	for key, session := range p.sessions {
		if session.id == id {
			delete(p.sessions, key)
		}
	}
	return nil
}

func (p *portal) change(r *http.Request, id string) (string, error) {
	p.s.tokenMu.Lock()
	defer p.s.tokenMu.Unlock()
	ctx := r.Context()
	a, err := p.s.store.Account(ctx, id)
	if err != nil {
		return "", err
	}
	if r.URL.Path == "/device" {
		return p.device(ctx, a, r.PostForm.Get("label"), r.PostForm.Get("scope"), r.PostForm.Get("expires"))
	}
	if r.URL.Path == "/remove-device" {
		hash, err := p.s.store.RemoveDevice(ctx, id, r.PostForm.Get("device"))
		if err == nil {
			p.s.registry.disconnectToken(hash)
		}
		return "", err
	}
	if r.URL.Path == "/reserve" {
		domain, err := names.Normalize(r.PostForm.Get("domain"))
		if err != nil || names.IsTemporary(domain) || p.s.isRelayDomain(domain) || !p.cfg.active(a) {
			return "", errAuthentication
		}
		owned, err := p.s.store.OwnedDomains(ctx, a.Owner())
		if err != nil {
			return "", err
		}
		tier, err := p.resolveTier(ctx, a)
		if err != nil {
			return "", err
		}
		if len(owned) >= tier.Limit {
			return "", errLimit
		}
		return "", p.s.store.Reserve(ctx, domain, a.Owner())
	}
	if r.URL.Path == "/release" {
		domain := r.PostForm.Get("domain")
		if p.s.registry.connected(domain) {
			return "", errLimit
		}
		return "", p.s.store.ReleaseOwned(ctx, a, domain, r.PostForm.Get("revision"))
	}
	if a.Prefix != r.PostForm.Get("prefix") {
		return "", errAuthentication
	}
	var secret, prefix, hash string
	if r.URL.Path == "/token" {
		if !p.cfg.active(a) {
			return "", errAuthentication
		}
		secret = "tna_" + rand.Text() + rand.Text()
		prefix = secret[:12]
		hash = hashToken(secret)
	}
	previous, err := p.s.store.PrimaryHash(ctx, id)
	if err != nil {
		return "", err
	}
	if err := p.s.store.SetAccountToken(ctx, id, hash, prefix); err != nil {
		return "", err
	}
	if previous != "" {
		p.s.registry.disconnectToken(previous)
	}
	return secret, nil
}

type accountDomain struct {
	Requests            []admin.Request
	Alias               string
	Rule                store.VisitorRule
	Name, URL, Revision string
	Online              bool
}

// AccountPage is the data available to the portal and optional plan templates.
type AccountPage struct {
	Steps                                    firstSteps
	Service                                  store.ServiceSettings
	Aliases                                  bool
	Stats                                    accountStats
	Account                                  store.Account
	Private, Active, Returned, EmailRejected bool
	Tier                                     string
	Maximum                                  Limits
	Relay, Secret                            string
	Domains                                  []accountDomain
	Limit, RPS, Connected, Reserved, Egress  int
}

func (p *portal) render(w http.ResponseWriter, r *http.Request, data AccountPage) {
	settings, err := p.s.store.Settings(r.Context())
	if err != nil {
		http.Error(w, "Account service unavailable", 503)
		return
	}
	data.Service = settings
	a := data.Account
	data.Private, data.Active = p.cfg.Mode == "private", p.cfg.active(a)
	data.Returned = r.URL.Query().Get("checkout") == "return"
	data.Relay = p.s.publicQUIC()
	tier := p.cfg.tier(a)
	if a.ID != "" {
		var err error
		tier, err = p.resolveTier(r.Context(), a)
		if err == nil {
			data.Stats, err = p.stats(r.Context(), a, tier.MonthlyBytes)
		}
		if err != nil {
			http.Error(w, "Usage unavailable", 503)
			return
		}
	}
	data.Aliases = p.s.config.CustomDomains && tier.CustomDomains
	data.Tier, data.Maximum = tier.Name, p.cfg.limits()
	data.Limit, data.RPS, data.Egress = tier.Limit, tier.RPS, tier.EgressMiB
	if a.ID != "" {
		reservations, err := p.s.store.OwnedReservations(r.Context(), a.Owner())
		if err != nil {
			http.Error(w, "Names unavailable", 503)
			return
		}
		data.Reserved = len(reservations)
		connected := p.s.registry.connectedDomains(a.Owner())
		data.Connected = len(connected)
		for _, claim := range reservations {
			_, online := slices.BinarySearch(connected, claim.Domain)
			alias, err := p.s.store.AliasHost(r.Context(), claim.Domain, claim.Revision)
			if err != nil {
				http.Error(w, "Custom domains unavailable", 503)
				return
			}
			rule, err := p.s.store.OwnedRule(r.Context(), claim.Domain, claim.Revision, a.Owner())
			if err != nil {
				http.Error(w, "Access settings unavailable", 503)
				return
			}
			data.Domains = append(data.Domains, accountDomain{
				Alias: alias, Rule: rule, Name: claim.Domain, URL: p.s.publicURL(claim.Domain), Revision: claim.Revision, Online: online,
			})
		}
		for _, domain := range connected {
			_, reserved := slices.BinarySearchFunc(reservations, domain, func(claim store.Reservation, name string) int {
				return strings.Compare(claim.Domain, name)
			})
			if !reserved {
				data.Domains = append(data.Domains, accountDomain{Name: domain, URL: p.s.publicURL(domain), Online: true})
			}
		}
		for i, d := range data.Domains {
			if !d.Online {
				continue
			}
			v := p.s.registry.lookup(d.Name)
			if v == nil || v.owner != a.Owner() {
				continue
			}
			data.Domains[i].Requests, _ = p.s.Requests(r.Context(), d.Name, v.connectedAt)
		}
		if data.Active {
			data.Steps, err = p.firstSteps(r.Context(), data)
			if err != nil {
				http.Error(w, "Setup progress unavailable", 503)
				return
			}
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if data.EmailRejected {
		w.WriteHeader(http.StatusUnprocessableEntity)
	}
	if err := p.dashboard.Execute(w, data); err != nil {
		p.s.logger.Warn("account page could not render")
	}
}
