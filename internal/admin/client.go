package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Hortlund/tunnl/internal/store"
)

type Client struct {
	baseURL string
	token   string
	http    *http.Client
}

func NewClient(baseURL, token string) (*Client, error) {
	parsed, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, errors.New("admin URL must be a complete HTTP or HTTPS URL")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, errors.New("admin URL must use HTTP or HTTPS")
	}
	if token == "" {
		return nil, errors.New("admin token is required")
	}
	return &Client{baseURL: parsed.String(), token: token, http: &http.Client{Timeout: 30 * time.Second}}, nil
}

func (c *Client) Status(ctx context.Context) (Status, error) {
	var result Status
	err := c.do(ctx, http.MethodGet, "/api/v1/status", nil, &result)
	return result, err
}

func (c *Client) Metrics(ctx context.Context) (Metrics, error) {
	var result Metrics
	err := c.do(ctx, http.MethodGet, "/api/v1/metrics", nil, &result)
	return result, err
}

func (c *Client) Tokens(ctx context.Context) ([]Token, error) {
	var result []Token
	err := c.do(ctx, http.MethodGet, "/api/v1/tokens", nil, &result)
	return result, err
}

func (c *Client) CreateToken(ctx context.Context, label string) (CreatedToken, error) {
	var result CreatedToken
	err := c.do(ctx, http.MethodPost, "/api/v1/tokens", CreateTokenRequest{Label: label}, &result)
	return result, err
}

func (c *Client) RevokeToken(ctx context.Context, id, revision string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/tokens/"+url.PathEscape(id)+"?revision="+url.QueryEscape(revision), nil, nil)
}

func (c *Client) Reservations(ctx context.Context, prefix string) ([]Reservation, error) {
	var result []Reservation
	err := c.do(ctx, http.MethodGet, "/api/v1/reservations?prefix="+url.QueryEscape(prefix), nil, &result)
	return result, err
}

func (c *Client) ReleaseReservation(ctx context.Context, domain, revision string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/reservations/"+url.PathEscape(domain)+"?revision="+url.QueryEscape(revision), nil, nil)
}

func (c *Client) DNS(ctx context.Context) (DNSConfig, error) {
	var result DNSConfig
	err := c.do(ctx, http.MethodGet, "/api/v1/dns", nil, &result)
	return result, err
}

func (c *Client) SetDNS(ctx context.Context, config DNSConfig) (DNSConfig, error) {
	var result DNSConfig
	err := c.do(ctx, http.MethodPut, "/api/v1/dns", config, &result)
	return result, err
}

func (c *Client) ReconcileDNS(ctx context.Context, revision string) (OperationResult, error) {
	var result OperationResult
	err := c.do(ctx, http.MethodPost, "/api/v1/dns/reconcile", DNSReconcileRequest{Revision: revision}, &result)
	return result, err
}

func (c *Client) PlanDNS(ctx context.Context) (DNSPlan, error) {
	var result DNSPlan
	err := c.do(ctx, http.MethodGet, "/api/v1/dns/plan", nil, &result)
	return result, err
}

func (c *Client) do(ctx context.Context, method, path string, body, result any) error {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		message, _ := io.ReadAll(io.LimitReader(response.Body, 8<<10))
		var result struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(message, &result) == nil && result.Error != "" {
			return fmt.Errorf("admin API returned %s: %s", response.Status, result.Error)
		}
		return fmt.Errorf("admin API returned %s: %s", response.Status, strings.TrimSpace(string(message)))
	}
	if result == nil || response.StatusCode == http.StatusNoContent {
		return nil
	}
	if err := json.NewDecoder(response.Body).Decode(result); err != nil {
		return fmt.Errorf("decode admin response: %w", err)
	}
	return nil
}

func (c *Client) Requests(ctx context.Context, domain string) ([]Request, error) {
	var result []Request
	err := c.do(ctx, http.MethodGet, "/api/v1/tunnels/"+url.PathEscape(domain)+"/requests", nil, &result)
	return result, err
}

func (c *Client) Impact(ctx context.Context, id string) (Impact, error) {
	var result Impact
	err := c.do(ctx, http.MethodGet, "/api/v1/tokens/"+url.PathEscape(id)+"/impact", nil, &result)
	return result, err
}

func (c *Client) RotateToken(ctx context.Context, id, revision string) (CreatedToken, error) {
	var result CreatedToken
	err := c.do(ctx, http.MethodPost, "/api/v1/tokens/"+url.PathEscape(id)+"/rotate?revision="+url.QueryEscape(revision), nil, &result)
	return result, err
}

func (c *Client) Accounts(ctx context.Context, after string) ([]store.Account, error) {
	var result []store.Account
	err := c.do(ctx, http.MethodGet, "/api/v1/accounts?after="+url.QueryEscape(after), nil, &result)
	return result, err
}

func (c *Client) Suspend(ctx context.Context, id string, suspend bool) error {
	action := "resume"
	if suspend {
		action = "suspend"
	}
	return c.do(ctx, http.MethodPost, "/api/v1/accounts/"+url.PathEscape(id)+"/"+action, nil, nil)
}

func (c *Client) Audit(ctx context.Context) ([]store.Event, error) {
	var result []store.Event
	err := c.do(ctx, http.MethodGet, "/api/v1/audit", nil, &result)
	return result, err
}
