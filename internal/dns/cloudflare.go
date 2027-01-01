package dns

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const managedComment = "Managed by tunnl"

var ErrStalePlan = errors.New("Cloudflare records changed after the DNS preview")

type Cloudflare struct {
	directHosts []string
	token       string
	baseURL     string
	client      *http.Client
}

func NewCloudflare(token string, directHosts []string) *Cloudflare {
	return &Cloudflare{token: token, directHosts: directHosts, baseURL: "https://api.cloudflare.com/client/v4", client: &http.Client{Timeout: 20 * time.Second}}
}

func InZone(host, zone string) bool {
	return zone != "" && (host == zone || strings.HasSuffix(host, "."+zone))
}

func (c *Cloudflare) Reconcile(ctx context.Context, zone, baseDomain, target, revision string) error {
	plan, err := c.Plan(ctx, zone, baseDomain, target)
	if err != nil {
		return err
	}
	if revision != plan.Revision {
		return ErrStalePlan
	}
	path := "/zones/" + url.PathEscape(plan.zoneID) + "/dns_records"
	for _, change := range plan.Changes {
		if change.Action == "unchanged" || change.Action == "manual" {
			continue
		}
		method, recordPath := http.MethodPost, path
		if change.id != "" {
			method, recordPath = http.MethodPatch, path+"/"+url.PathEscape(change.id)
		}
		body := map[string]any{"type": change.Type, "name": change.Name, "content": change.Target, "ttl": 1, "proxied": change.Proxied, "comment": managedComment}
		var result envelope[dnsRecord]
		if err := c.do(ctx, method, recordPath, body, &result); err != nil {
			return fmt.Errorf("reconcile %s: %w", change.Name, err)
		}
	}
	return nil
}

type Change struct {
	Name    string
	Type    string
	Target  string
	Proxied bool
	Action  string
	id      string
}

type Plan struct {
	Revision string
	Changes  []Change
	zoneID   string
}

func (c *Cloudflare) Plan(ctx context.Context, zone, baseDomain, target string) (Plan, error) {
	if c.token == "" {
		return Plan{}, errors.New("TUNNL_CLOUDFLARE_API_TOKEN is not configured")
	}
	zone = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zone)), ".")
	baseDomain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(baseDomain)), ".")
	if !InZone(baseDomain, zone) {
		return Plan{}, errors.New("DNS zone must contain the configured base domain")
	}
	ip := net.ParseIP(strings.TrimSpace(target))
	if ip == nil {
		return Plan{}, errors.New("DNS target must be a valid IPv4 or IPv6 address")
	}
	recordType := "AAAA"
	if ip.To4() != nil {
		recordType = "A"
		target = ip.To4().String()
	} else {
		target = ip.String()
	}
	zoneID, err := c.zoneID(ctx, zone)
	if err != nil {
		return Plan{}, err
	}
	changes := []Change{
		{Name: "*." + baseDomain, Type: recordType, Target: target, Proxied: true, Action: "create"},
	}
	for _, host := range c.directHosts {
		changes = append(changes, Change{Name: host, Type: recordType, Target: target, Action: "create"})
	}
	var records []dnsRecord
	for index := range changes {
		if !InZone(changes[index].Name, zone) {
			changes[index].Action = "manual"
			continue
		}
		current, err := c.planRecord(ctx, zoneID, &changes[index])
		if err != nil {
			return Plan{}, err
		}
		records = append(records, current...)
	}
	// Cloudflare can return the same records in a different order between requests.
	slices.SortFunc(records, func(a, b dnsRecord) int { return cmp.Compare(a.ID, b.ID) })
	snapshot, err := json.Marshal(struct {
		ZoneID  string
		Changes []Change
		Records []dnsRecord
	}{zoneID, changes, records})
	if err != nil {
		return Plan{}, fmt.Errorf("encode DNS plan: %w", err)
	}
	revision := sha256.Sum256(snapshot)
	return Plan{Revision: hex.EncodeToString(revision[:]), Changes: changes, zoneID: zoneID}, nil
}

type envelope[T any] struct {
	Success bool `json:"success"`
	Result  T    `json:"result"`
	Errors  []struct {
		Message string `json:"message"`
	} `json:"errors"`
	ResultInfo struct {
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
}

func (c *Cloudflare) zoneID(ctx context.Context, zone string) (string, error) {
	var response envelope[[]struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}]
	if err := c.do(ctx, http.MethodGet, "/zones?name="+url.QueryEscape(zone), nil, &response); err != nil {
		return "", err
	}
	if len(response.Result) != 1 || !strings.EqualFold(response.Result[0].Name, zone) {
		return "", fmt.Errorf("Cloudflare zone %q was not found uniquely", zone)
	}
	return response.Result[0].ID, nil
}

type dnsRecord struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Name       string `json:"name"`
	Content    string `json:"content"`
	Comment    string `json:"comment"`
	Proxied    bool   `json:"proxied"`
	TTL        int    `json:"ttl"`
	ModifiedOn string `json:"modified_on"`
}

func (c *Cloudflare) planRecord(ctx context.Context, zoneID string, change *Change) ([]dnsRecord, error) {
	query := fmt.Sprintf("/zones/%s/dns_records?name.exact=%s&per_page=100", url.PathEscape(zoneID), url.QueryEscape(change.Name))
	var listed envelope[[]dnsRecord]
	if err := c.do(ctx, http.MethodGet, query, nil, &listed); err != nil {
		return nil, err
	}
	if listed.ResultInfo.TotalPages > 1 {
		return nil, fmt.Errorf("too many existing DNS records for %s to reconcile safely", change.Name)
	}
	records := slices.DeleteFunc(listed.Result, func(record dnsRecord) bool {
		return !strings.EqualFold(record.Name, change.Name)
	})
	for _, existing := range records {
		if existing.Type == "CNAME" || existing.Type == "NS" {
			return nil, fmt.Errorf("existing %s record for %s conflicts with the requested address record", existing.Type, change.Name)
		}
		if existing.Type != change.Type {
			if !change.Proxied && existing.Proxied && (existing.Type == "A" || existing.Type == "AAAA") {
				return nil, fmt.Errorf("proxied %s record for %s prevents direct access. Set that record to DNS only before reconciling", existing.Type, change.Name)
			}
			continue
		}
		if change.Action != "create" {
			return nil, fmt.Errorf("multiple %s records already exist for %s", change.Type, change.Name)
		}
		if net.ParseIP(existing.Content).Equal(net.ParseIP(change.Target)) && existing.Proxied == change.Proxied {
			change.Action = "unchanged"
			continue
		}
		if existing.Comment != managedComment || existing.ID == "" {
			return nil, fmt.Errorf("refusing to overwrite unmanaged DNS record %s", change.Name)
		}
		change.id, change.Action = existing.ID, "update"
	}
	return records, nil
}

func (c *Cloudflare) do(ctx context.Context, method, path string, body, destination any) error {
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
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return err
	}
	var status envelope[json.RawMessage]
	if err := json.Unmarshal(data, &status); response.StatusCode < 200 || response.StatusCode >= 300 || (err == nil && !status.Success) {
		if len(status.Errors) > 0 && status.Errors[0].Message != "" {
			return fmt.Errorf("Cloudflare API: %s", status.Errors[0].Message)
		}
		return fmt.Errorf("Cloudflare API operation failed (%s)", response.Status)
	}
	if err := json.Unmarshal(data, destination); err != nil {
		return fmt.Errorf("decode Cloudflare response: %w", err)
	}
	return nil
}
