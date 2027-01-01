package admin

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Hortlund/tunnl/internal/store"
)

type csrfKey struct{}

func CSRFToken(r *http.Request) string {
	v, _ := r.Context().Value(csrfKey{}).(string)
	return v
}

type operator struct{ Name, Role, token string }

var operatorName = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,48}$`)

func (h *Handler) ConfigureOperators(raw string, business http.Handler) error {
	h.business = business
	if raw == "" {
		return nil
	}
	seen := map[string]bool{"admin": true}
	for item := range strings.SplitSeq(raw, ",") {
		fields := strings.SplitN(item, ":", 3)
		if len(fields) != 3 || !operatorName.MatchString(fields[0]) || seen[fields[0]] || len(fields[2]) < 32 || strings.ContainsAny(fields[2], " \r\n\t") || h.identify(fields[2]).Role != "" || len(h.operators) >= 64 {
			return errors.New("invalid or duplicate TUNNL_ADMIN_USERS entry")
		}
		switch fields[1] {
		case "admin", "operator", "viewer", "metrics":
		default:
			return errors.New("invalid operator role")
		}
		seen[fields[0]] = true
		h.operators = append(h.operators, operator{fields[0], fields[1], fields[2]})
	}
	return nil
}

func (h *Handler) identify(token string) operator {
	var op operator
	if constantTimeEqual(token, h.adminToken) {
		op = operator{Name: "admin", Role: "admin"}
	}
	for _, candidate := range h.operators {
		if constantTimeEqual(token, candidate.token) {
			op = operator{Name: candidate.Name, Role: candidate.Role}
		}
	}
	return op
}

func (op operator) permits(r *http.Request) bool {
	if op.Role == "admin" {
		return true
	}
	if op.Role == "metrics" {
		return r.Pattern == "GET /metrics"
	}
	if op.Role != "operator" && op.Role != "viewer" {
		return false
	}
	if strings.HasPrefix(r.Pattern, "GET /business") || r.Pattern == "GET /api/v1/service" || r.Pattern == "GET /api/v1/accounts/{id}/note" {
		return false
	}
	if r.Method == "GET" || r.Method == "HEAD" || r.Pattern == "POST /logout" {
		return true
	}
	if op.Role == "viewer" {
		return false
	}
	switch r.Pattern {
	case "POST /api/v1/accounts/{id}/suspend", "POST /api/v1/accounts/{id}/resume", "DELETE /api/v1/reservations/{domain}", "PUT /api/v1/access/{domain}":
		return true
	}
	return false
}

type Control struct {
	store.Allowance
	Traffic store.UsageReport `json:"traffic"`
}
type Access struct {
	Allow     string `json:"allow"`
	Deny      string `json:"deny"`
	Expires   int64  `json:"expires"`
	Version   string `json:"version"`
	Protected bool   `json:"protected"`
	Password  string `json:"password,omitempty"`
	Clear     bool   `json:"clear,omitempty"`
}

type controls interface {
	ServiceSettings(context.Context, *store.ServiceSettings) (store.ServiceSettings, error)
	OperatorNote(context.Context, string, *string) (string, error)
	SearchAccounts(context.Context, string) ([]store.Account, error)
	Control(context.Context, string, string, string, *store.Allowance) (Control, error)
	VisitorAccess(context.Context, string, string, *Access) (Access, error)
	Offboard(context.Context, string) error
	ExportAudit(context.Context) ([]store.Event, error)
}

func (h *Handler) operatorRoutes(mux *http.ServeMux) {
	if h.business != nil {
		mux.HandleFunc("POST /business", h.requireAuth(h.business.ServeHTTP))
		mux.HandleFunc("POST /business/", h.requireAuth(h.business.ServeHTTP))
		mux.HandleFunc("GET /business", h.requireAuth(h.business.ServeHTTP))
		mux.HandleFunc("GET /business/", h.requireAuth(h.business.ServeHTTP))
	}
	b, ok := h.backend.(controls)
	if !ok {
		return
	}
	mux.HandleFunc("GET /api/v1/audit/export", h.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		events, err := b.ExportAudit(r.Context())
		if err == nil {
			w.Header().Set("Content-Disposition", `attachment; filename="tunnl-audit-`+time.Now().UTC().Format(time.DateOnly)+`.json"`)
		}
		writeResult(w, events, err)
	}))
	for _, method := range []string{"GET", "PUT"} {
		mux.HandleFunc(method+" /api/v1/service", h.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			var v *store.ServiceSettings
			if method == "PUT" && (decodeJSON(w, r, &v) != nil || v == nil) {
				writeError(w, 400, "Invalid settings")
				return
			}
			result, err := b.ServiceSettings(r.Context(), v)
			if err != nil {
				writeError(w, 409, "Settings could not be saved. Reopen to review the latest values.")
				return
			}
			writeJSON(w, 200, result)
		}))
		mux.HandleFunc(method+" /api/v1/accounts/{id}/note", h.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			var v *string
			if method == "PUT" && (decodeJSON(w, r, &v) != nil || v == nil) {
				writeError(w, 400, "Invalid note")
				return
			}
			result, err := b.OperatorNote(r.Context(), r.PathValue("id"), v)
			writeResult(w, result, err)
		}))
	}
	for _, method := range []string{"GET", "PUT"} {
		mux.HandleFunc(method+" /api/v1/control/{kind}/{id}", h.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			var update *store.Allowance
			if method == "PUT" {
				update = new(store.Allowance)
				if decodeJSON(w, r, update) != nil {
					writeError(w, 400, "invalid limits")
					return
				}
			}
			value, err := b.Control(r.Context(), r.PathValue("kind"), r.PathValue("id"), r.URL.Query().Get("revision"), update)
			if err != nil {
				writeError(w, 409, "Check the limits or reload the account or token.")
				return
			}
			writeJSON(w, 200, value)
		}))
		mux.HandleFunc(method+" /api/v1/access/{domain}", h.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			var update *Access
			if method == "PUT" {
				update = new(Access)
				if decodeJSON(w, r, update) != nil {
					writeError(w, 400, "invalid access settings")
					return
				}
			}
			v, err := b.VisitorAccess(r.Context(), r.PathValue("domain"), r.URL.Query().Get("revision"), update)
			if err != nil {
				writeError(w, 409, "Check the networks, password and expiry or reload the name.")
				return
			}
			writeJSON(w, 200, v)
		}))
	}
	mux.HandleFunc("DELETE /api/v1/accounts/{id}", h.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("confirm") != r.PathValue("id") || b.Offboard(r.Context(), r.PathValue("id")) != nil {
			writeError(w, 409, "Suspend the account and resolve billing before deletion.")
			return
		}
		w.WriteHeader(204)
	}))
}
