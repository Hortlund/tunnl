package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Hortlund/tunnl/internal/store"
)

//go:embed web/*
var webFiles embed.FS

type Backend interface {
	Counters() Counters
	Accounts(context.Context, string) ([]store.Account, error)
	Suspend(context.Context, string, bool) error
	Audit(context.Context) ([]store.Event, error)
	Requests(context.Context, string, time.Time) ([]Request, error)
	Impact(context.Context, string) (Impact, error)
	RotateToken(context.Context, string, string) (CreatedToken, error)
	Status(context.Context) (Status, error)
	Metrics(context.Context) (Metrics, error)
	Tokens(context.Context) ([]Token, error)
	CreateToken(context.Context, string) (CreatedToken, error)
	RevokeToken(context.Context, string, string) error
	Reservations(context.Context, string) ([]Reservation, error)
	ReleaseReservation(context.Context, string, string) error
	DNS(context.Context) (DNSConfig, error)
	SetDNS(context.Context, DNSConfig) (DNSConfig, error)
	ReconcileDNS(context.Context, string) (OperationResult, error)
	PlanDNS(context.Context) (DNSPlan, error)
}

type session struct {
	op        operator
	csrf      string
	expiresAt time.Time
}

type loginPageData struct {
	Error      bool
	RetryAfter int
}

type Handler struct {
	operators  []operator
	business   http.Handler
	adminToken string
	backend    Backend
	logger     *slog.Logger
	index      *template.Template
	login      *template.Template
	authLimit  *authLimiter
	proxyCIDRs []netip.Prefix
	mu         sync.Mutex
	sessions   map[string]session
}

func NewHandler(adminToken string, backend Backend, logger *slog.Logger, trustedProxies ...netip.Prefix) (*Handler, error) {
	if len(adminToken) < 32 {
		return nil, errors.New("admin token must contain at least 32 characters")
	}
	if backend == nil {
		return nil, errors.New("admin backend is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	index, err := template.ParseFS(webFiles, "web/index.html")
	if err != nil {
		return nil, err
	}
	login, err := template.ParseFS(webFiles, "web/login.html")
	if err != nil {
		return nil, err
	}
	return &Handler{
		adminToken: adminToken, backend: backend, logger: logger, index: index, login: login,
		authLimit: newAuthLimiter(), proxyCIDRs: slices.Clone(trustedProxies), sessions: make(map[string]session),
	}, nil
}

func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", h.loginPage)
	// Prevent another site from triggering a cooldown through the visitor's browser.
	mux.Handle("POST /login", http.NewCrossOriginProtection().Handler(http.HandlerFunc(h.loginSubmit)))
	mux.HandleFunc("POST /logout", h.requireAuth(h.logout))
	mux.HandleFunc("GET /assets/app.css", h.asset("web/app.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /assets/app.js", h.asset("web/app.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /assets/telemetry.js", h.asset("web/telemetry.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /assets/mark.svg", h.asset("web/mark.svg", "image/svg+xml"))
	mux.HandleFunc("GET /favicon.ico", func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /{$}", h.requireAuth(h.indexPage))
	mux.HandleFunc("GET /metrics", h.requireAuth(h.prometheus))
	mux.HandleFunc("GET /api/v1/status", h.requireAuth(h.status))
	mux.HandleFunc("GET /api/v1/metrics", h.requireAuth(h.metrics))
	mux.HandleFunc("GET /api/v1/tokens", h.requireAuth(h.tokens))
	mux.HandleFunc("POST /api/v1/tokens", h.requireAuth(h.createToken))
	mux.HandleFunc("DELETE /api/v1/tokens/{id}", h.requireAuth(h.revokeToken))
	mux.HandleFunc("GET /api/v1/reservations", h.requireAuth(h.reservations))
	mux.HandleFunc("DELETE /api/v1/reservations/{domain}", h.requireAuth(h.releaseReservation))
	mux.HandleFunc("GET /api/v1/dns", h.requireAuth(h.dns))
	mux.HandleFunc("PUT /api/v1/dns", h.requireAuth(h.setDNS))
	mux.HandleFunc("POST /api/v1/dns/reconcile", h.requireAuth(h.reconcileDNS))
	mux.HandleFunc("GET /api/v1/dns/plan", h.requireAuth(h.planDNS))
	mux.HandleFunc("GET /api/v1/accounts", h.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if q := strings.TrimSpace(r.URL.Query().Get("q")); q != "" {
			if b, ok := h.backend.(controls); ok {
				accounts, err := b.SearchAccounts(r.Context(), q)
				writeResult(w, accounts, err)
				return
			}
		}
		accounts, err := h.backend.Accounts(r.Context(), r.URL.Query().Get("after"))
		writeResult(w, accounts, err)
	}))
	for _, action := range []string{"suspend", "resume"} {
		mux.HandleFunc("POST /api/v1/accounts/{id}/"+action, h.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			if err := h.backend.Suspend(r.Context(), r.PathValue("id"), action == "suspend"); err != nil {
				writeError(w, 400, "account update failed")
				return
			}
			w.WriteHeader(204)
		}))
	}
	mux.HandleFunc("GET /api/v1/audit", h.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		events, err := h.backend.Audit(r.Context())
		writeResult(w, events, err)
	}))
	mux.HandleFunc("GET /api/v1/tunnels/{domain}/requests", h.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		var connected time.Time
		if raw := r.URL.Query().Get("connected_at"); raw != "" {
			ts, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil || ts.IsZero() {
				writeError(w, http.StatusBadRequest, "invalid connection timestamp")
				return
			}
			connected = ts
		}
		events, err := h.backend.Requests(r.Context(), r.PathValue("domain"), connected)
		if errors.Is(err, ErrStaleTunnel) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeResult(w, events, err)
	}))
	mux.HandleFunc("GET /api/v1/tokens/{id}/impact", h.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		impact, err := h.backend.Impact(r.Context(), r.PathValue("id"))
		if err != nil {
			writeTokenError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, impact)
	}))
	mux.HandleFunc("POST /api/v1/tokens/{id}/rotate", h.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		token, err := h.backend.RotateToken(r.Context(), r.PathValue("id"), r.URL.Query().Get("revision"))
		if err != nil {
			writeTokenError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, token)
	}))
	h.operatorRoutes(mux)
	return h.securityHeaders(mux)
}

func (h *Handler) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'")
		writer.Header().Set("Referrer-Policy", "no-referrer")
		writer.Header().Set("X-Content-Type-Options", "nosniff")
		writer.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(writer, request)
	})
}

func (h *Handler) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		identity, ok, retryAfter := h.authorize(request)
		csrf := identity.csrf
		if retryAfter > 0 {
			h.rateLimited(writer, request, retryAfter)
			return
		}
		if !ok {
			if request.URL.Path == "/metrics" || strings.HasPrefix(request.URL.Path, "/api/") {
				writeError(writer, http.StatusUnauthorized, "authentication required")
				return
			}
			http.Redirect(writer, request, "/login", http.StatusSeeOther)
			return
		}
		supplied := request.Header.Get("X-CSRF-Token")
		if request.Method == "POST" && strings.HasPrefix(request.Pattern, "POST /business") {
			request.Body = http.MaxBytesReader(writer, request.Body, 32768)
			if err := request.ParseForm(); err != nil {
				writeError(writer, 400, "invalid form")
				return
			}
			if supplied == "" {
				supplied = request.PostForm.Get("_csrf")
			}
		}
		if csrf != "" && request.Method != http.MethodGet && request.Method != http.MethodHead && !constantTimeEqual(supplied, csrf) {
			writeError(writer, http.StatusForbidden, "invalid CSRF token")
			return
		}
		if !identity.op.permits(request) {
			writeError(writer, 403, "insufficient operator permissions")
			return
		}
		next(writer, request.WithContext(store.WithOperator(context.WithValue(request.Context(), csrfKey{}, csrf), identity.op.Name)))
	}
}

func (h *Handler) authorize(request *http.Request) (identity session, ok bool, retryAfter time.Duration) {
	if token, bearer := strings.CutPrefix(request.Header.Get("Authorization"), "Bearer "); bearer {
		ok, retryAfter = h.authLimit.attempt(authClientIP(request, h.proxyCIDRs), func() bool {
			identity.op = h.identify(token)
			return identity.op.Role != ""
		})
		return identity, ok, retryAfter
	}
	identity = h.sessionFor(request)
	return identity, identity.csrf != "", 0
}

func (h *Handler) sessionFor(request *http.Request) session {
	cookie, err := request.Cookie(sessionCookie(request).Name)
	if err != nil {
		return session{}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	value, exists := h.sessions[cookie.Value]
	if !exists || time.Now().After(value.expiresAt) {
		delete(h.sessions, cookie.Value)
		return session{}
	}
	return value
}

func (h *Handler) loginPage(writer http.ResponseWriter, request *http.Request) {
	_, ok, retryAfter := h.authorize(request)
	if retryAfter > 0 {
		h.rateLimited(writer, request, retryAfter)
		return
	}
	if ok {
		http.Redirect(writer, request, "/", http.StatusSeeOther)
		return
	}
	h.renderLogin(writer, http.StatusOK, loginPageData{Error: request.URL.Query().Get("error") != ""})
}

func (h *Handler) renderLogin(writer http.ResponseWriter, status int, data loginPageData) {
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Preserve Origin on same-origin form posts when browsers omit Sec-Fetch-Site on private HTTP.
	writer.Header().Set("Referrer-Policy", "same-origin")
	writer.WriteHeader(status)
	_ = h.login.Execute(writer, data)
}

func (h *Handler) rateLimited(writer http.ResponseWriter, request *http.Request, retryAfter time.Duration) {
	seconds := int((retryAfter + time.Second - 1) / time.Second)
	writer.Header().Set("Retry-After", strconv.Itoa(seconds))
	if request.URL.Path == "/metrics" || strings.HasPrefix(request.URL.Path, "/api/") {
		writeError(writer, http.StatusTooManyRequests, "too many failed authentication attempts")
		return
	}
	h.renderLogin(writer, http.StatusTooManyRequests, loginPageData{RetryAfter: seconds})
}

func (h *Handler) loginSubmit(writer http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(writer, request.Body, 8<<10)
	formErr := request.ParseForm()
	token := request.Form.Get("token")
	var op operator
	ok, retryAfter := h.authLimit.attempt(authClientIP(request, h.proxyCIDRs), func() bool {
		op = h.identify(token)
		return formErr == nil && op.Role != "" && op.Role != "metrics"
	})
	if retryAfter > 0 {
		h.rateLimited(writer, request, retryAfter)
		return
	}
	if !ok {
		http.Redirect(writer, request, "/login?error=1", http.StatusSeeOther)
		return
	}
	id, err := randomValue(32)
	if err != nil {
		writeError(writer, http.StatusInternalServerError, "could not create session")
		return
	}
	csrf, err := randomValue(24)
	if err != nil {
		writeError(writer, http.StatusInternalServerError, "could not create session")
		return
	}
	h.mu.Lock()
	now := time.Now()
	for key, value := range h.sessions {
		if !value.expiresAt.After(now) {
			delete(h.sessions, key)
		}
	}
	if len(h.sessions) >= 256 {
		h.mu.Unlock()
		writeError(writer, http.StatusServiceUnavailable, "too many active admin sessions")
		return
	}
	h.sessions[id] = session{op: op, csrf: csrf, expiresAt: now.Add(12 * time.Hour)}
	h.mu.Unlock()
	cookie := sessionCookie(request)
	cookie.Value = id
	cookie.MaxAge = 12 * 60 * 60
	http.SetCookie(writer, &cookie)
	http.Redirect(writer, request, "/", http.StatusSeeOther)
}

func (h *Handler) logout(writer http.ResponseWriter, request *http.Request) {
	cookie := sessionCookie(request)
	if active, err := request.Cookie(cookie.Name); err == nil {
		h.mu.Lock()
		delete(h.sessions, active.Value)
		h.mu.Unlock()
	}
	cookie.MaxAge = -1
	http.SetCookie(writer, &cookie)
	writer.WriteHeader(http.StatusNoContent)
}

func sessionCookie(request *http.Request) http.Cookie {
	secure := request.TLS != nil || strings.EqualFold(request.Header.Get("X-Forwarded-Proto"), "https")
	name := "tunnl_admin_session"
	if secure {
		name = "__Host-" + name
	}
	return http.Cookie{Name: name, Path: "/", Secure: secure, HttpOnly: true, SameSite: http.SameSiteStrictMode}
}

func (h *Handler) indexPage(writer http.ResponseWriter, request *http.Request) {
	identity := h.sessionFor(request)
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.index.Execute(writer, struct {
		CSRF, Role string
		Business   bool
	}{identity.csrf, identity.op.Role, h.business != nil && identity.op.Role == "admin"}); err != nil {
		h.logger.Error("render admin page", "error", err)
	}
}

func (h *Handler) asset(name, contentType string) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		data, err := webFiles.ReadFile(name)
		if err != nil {
			http.NotFound(writer, request)
			return
		}
		writer.Header().Set("Content-Type", contentType)
		writer.Write(data)
	}
}

func (h *Handler) status(writer http.ResponseWriter, request *http.Request) {
	result, err := h.backend.Status(request.Context())
	writeResult(writer, result, err)
}

func (h *Handler) metrics(writer http.ResponseWriter, request *http.Request) {
	result, err := h.backend.Metrics(request.Context())
	writeResult(writer, result, err)
}

func (h *Handler) tokens(writer http.ResponseWriter, request *http.Request) {
	result, err := h.backend.Tokens(request.Context())
	writeResult(writer, result, err)
}

func (h *Handler) createToken(writer http.ResponseWriter, request *http.Request) {
	var body CreateTokenRequest
	if err := decodeJSON(writer, request, &body); err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	result, err := h.backend.CreateToken(request.Context(), body.Label)
	if err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(writer, http.StatusCreated, result)
}

func (h *Handler) revokeToken(writer http.ResponseWriter, request *http.Request) {
	if err := h.backend.RevokeToken(request.Context(), request.PathValue("id"), request.URL.Query().Get("revision")); err != nil {
		writeTokenError(writer, err)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func writeTokenError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrTokenNotFound):
		writeError(w, http.StatusNotFound, ErrTokenNotFound.Error())
	case errors.Is(err, ErrStaleToken):
		writeError(w, http.StatusConflict, ErrStaleToken.Error())
	case errors.Is(err, ErrBootstrapConflict):
		writeError(w, http.StatusConflict, ErrBootstrapConflict.Error())
	default:
		writeError(w, http.StatusInternalServerError, "operation failed")
	}
}

func (h *Handler) dns(writer http.ResponseWriter, request *http.Request) {
	result, err := h.backend.DNS(request.Context())
	writeResult(writer, result, err)
}

func (h *Handler) reservations(writer http.ResponseWriter, request *http.Request) {
	result, err := h.backend.Reservations(request.Context(), request.URL.Query().Get("prefix"))
	writeResult(writer, result, err)
}

func (h *Handler) releaseReservation(writer http.ResponseWriter, request *http.Request) {
	if err := h.backend.ReleaseReservation(request.Context(), request.PathValue("domain"), request.URL.Query().Get("revision")); err != nil {
		writeError(writer, http.StatusConflict, err.Error())
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (h *Handler) setDNS(writer http.ResponseWriter, request *http.Request) {
	var body DNSConfig
	if err := decodeJSON(writer, request, &body); err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	result, err := h.backend.SetDNS(request.Context(), body)
	if errors.Is(err, ErrStaleDNSConfig) {
		writeError(writer, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(writer, http.StatusOK, result)
}

func (h *Handler) reconcileDNS(writer http.ResponseWriter, request *http.Request) {
	var body DNSReconcileRequest
	if err := decodeJSON(writer, request, &body); err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	if body.Revision == "" {
		writeError(writer, http.StatusBadRequest, "DNS plan revision is required")
		return
	}
	result, err := h.backend.ReconcileDNS(request.Context(), body.Revision)
	if errors.Is(err, ErrStaleDNSPlan) {
		writeError(writer, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(writer, http.StatusOK, result)
}

func (h *Handler) planDNS(writer http.ResponseWriter, request *http.Request) {
	result, err := h.backend.PlanDNS(request.Context())
	if err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(writer, http.StatusOK, result)
}

func decodeJSON(writer http.ResponseWriter, request *http.Request, destination any) error {
	request.Body = http.MaxBytesReader(writer, request.Body, 64<<10)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return errors.New("invalid JSON body")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain one JSON value")
	}
	return nil
}

func writeResult(writer http.ResponseWriter, value any, err error) {
	if err != nil {
		writeError(writer, http.StatusInternalServerError, "operation failed")
		return
	}
	writeJSON(writer, http.StatusOK, value)
}

func writeError(writer http.ResponseWriter, status int, message string) {
	writeJSON(writer, status, map[string]string{"error": message})
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func constantTimeEqual(left, right string) bool {
	leftHash := sha256.Sum256([]byte(left))
	rightHash := sha256.Sum256([]byte(right))
	return subtle.ConstantTimeCompare(leftHash[:], rightHash[:]) == 1
}

func randomValue(size int) (string, error) {
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func GenerateAdminToken() (string, error) {
	value, err := randomValue(32)
	if err != nil {
		return "", err
	}
	return "tna_" + value, nil
}

// Keep the scrape free of tenant, request and credential labels.
func (h *Handler) prometheus(w http.ResponseWriter, _ *http.Request) {
	status := h.backend.Counters()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, `# TYPE tunnl_active_tunnels gauge
tunnl_active_tunnels %d
# TYPE tunnl_connections_total counter
tunnl_connections_total %d
# TYPE tunnl_requests_total counter
tunnl_requests_total %d
# TYPE tunnl_relay_failures_total counter
tunnl_relay_failures_total %d
# TYPE tunnl_limited_requests_total counter
tunnl_limited_requests_total %d
# TYPE tunnl_response_bytes_total counter
tunnl_response_bytes_total %d
# TYPE tunnl_billing_refresh_failures_total counter
tunnl_billing_refresh_failures_total %d
# TYPE tunnl_abuse_signals_total counter
tunnl_abuse_signals_total %d
# TYPE tunnl_abuse_blocked_total counter
tunnl_abuse_blocked_total %d
# TYPE tunnl_abuse_overflow_total counter
tunnl_abuse_overflow_total %d
`, status.ActiveTunnels, status.TotalConnections, status.TotalRequests, status.FailedRequests, status.LimitedRequests, status.ResponseBytes, status.BillingFailures, status.AbuseSignals, status.AbuseBlocked, status.AbuseOverflow)
}
