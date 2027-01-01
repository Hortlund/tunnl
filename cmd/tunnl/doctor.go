package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/Hortlund/tunnl/internal/client"
	"github.com/Hortlund/tunnl/internal/names"
)

const doctorHelp = `Usage: tunnl doctor [--port PORT | --to URL] [options]
       tunnl doctor --profile NAME [--tunnel NAME] [options]

Check your app with HTTP HEAD and test DNS, relay transport and certificate trust.
No token is sent to the relay. No public URL is created.

  --server HOST:PORT   Override the configured relay
  --transport MODE     auto (default), quic or tcp
  --tcp-port PORT      TCP port on the same relay host
  --token TOKEN        Check token presence only (prefer TUNNL_TOKEN)
  --ca-cert FILE       Trust this PEM bundle for the relay
  --domain NAME        Validate a requested name without claiming it
  --host-header HOST   Override the local HTTP Host header
  --response-header-timeout DURATION
                       Limit the wait for local response headers (0 disables)
  --timeout DURATION   Total network check budget (default 5s)
  --json               Print a versioned report for scripts`

type doctorCheck struct {
	Code    string `json:"code"`
	Status  string `json:"status"`
	Tunnel  string `json:"tunnel,omitempty"`
	Message string `json:"message"`
	Action  string `json:"action,omitempty"`
}

type doctorReport struct {
	Version int           `json:"version"`
	OK      bool          `json:"ok"`
	Checks  []doctorCheck `json:"checks"`
	Next    string        `json:"next"`
}

func passed(code, message string) doctorCheck {
	return doctorCheck{Code: code, Status: "pass", Message: message}
}

func failed(code, message, action string) doctorCheck {
	return doctorCheck{Code: code, Status: "fail", Message: message, Action: action}
}

func (r doctorReport) write(out io.Writer, asJSON bool) error {
	if asJSON {
		return json.NewEncoder(out).Encode(r)
	}
	var b strings.Builder
	fmt.Fprintln(&b, "tunnl doctor")
	for _, c := range r.Checks {
		label := ""
		if c.Tunnel != "" {
			label = "[" + c.Tunnel + "] "
		}
		fmt.Fprintf(&b, "  %-12s  %s%s\n", strings.ToUpper(c.Status), label, c.Message)
		if c.Action != "" {
			fmt.Fprintf(&b, "                %s\n", c.Action)
		}
	}
	fmt.Fprintf(&b, "\n%s\n", r.Next)
	_, err := io.WriteString(out, b.String())
	return err
}

type doctorOptions struct {
	relay                                 relayFlags
	port                                  int
	target, host, domain, profile, tunnel string
	timeout                               time.Duration
	json                                  bool
}

// Parsing stops at the first invalid option. Honor later JSON switches using
// the same boolean spellings and last-value precedence as flag.BoolVar.
func doctorErrorJSON(args []string) bool {
	var enabled bool
	for _, arg := range args {
		if arg == "--" {
			break
		}
		name, value, assigned := strings.Cut(arg, "=")
		if name != "--json" && name != "-json" {
			continue
		}
		if !assigned {
			enabled = true
		} else if v, err := strconv.ParseBool(value); err == nil {
			enabled = v
		}
	}
	return enabled
}

func runDoctor(ctx context.Context, args []string, out io.Writer) error {
	var o doctorOptions
	flags := flag.NewFlagSet("tunnl doctor", flag.ContinueOnError)
	// Flag parser errors and defaults may include credentials or private paths.
	flags.SetOutput(io.Discard)
	o.relay.bindConnection(flags)
	flags.IntVar(&o.port, "port", 0, "")
	flags.StringVar(&o.target, "to", "", "")
	flags.StringVar(&o.host, "host-header", "", "")
	flags.StringVar(&o.domain, "domain", "", "")
	flags.StringVar(&o.profile, "profile", "", "")
	flags.StringVar(&o.tunnel, "tunnel", "", "")
	flags.BoolVar(&o.json, "json", false, "")
	flags.DurationVar(&o.timeout, "timeout", 5*time.Second, "")
	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		_, err = fmt.Fprintln(out, doctorHelp)
		return err
	}
	explicit := explicitFlags(flags)
	single := explicit["port"] || explicit["to"] || explicit["domain"] || explicit["host-header"]
	invalid := client.ValidateTransport(o.relay.transport, o.relay.tcpPort) != nil || err != nil || flags.NArg() != 0 || o.timeout <= 0 ||
		(explicit["port"] && explicit["to"]) || (explicit["profile"] && (single || o.profile == "")) ||
		(explicit["tunnel"] && (o.profile == "" || o.tunnel == ""))
	report := doctorReport{Version: 1, OK: true}
	if invalid {
		if err != nil || flags.NArg() != 0 {
			o.json = doctorErrorJSON(args)
		}
		report.Checks = []doctorCheck{failed("options_invalid", "Invalid diagnostic options.", "Run tunnl doctor --help for supported combinations.")}
	} else {
		report.Checks = o.check(ctx, explicit)
	}
	for _, check := range report.Checks {
		if check.Status != "pass" {
			report.OK = false
		}
	}
	if report.OK {
		report.Next = o.shareInstructions(explicit)
	} else {
		report.Next = "Resolve the items above and run tunnl doctor again."
	}
	if err := report.write(out, o.json); err != nil {
		return err
	}
	if !report.OK {
		return reportedError{errors.New("diagnostics incomplete")}
	}
	return nil
}

// Never echo private flag values. Omitting an override entirely could cause
// the suggested command to share a different saved app or use another relay.
func (o doctorOptions) shareInstructions(explicit map[string]bool) string {
	command := "tunnl http"
	placeholders := false
	override := func(name, value, placeholder string) {
		if !explicit[name] {
			return
		}
		command += " --" + name
		if value == "" {
			command += "="
		} else {
			command += " " + placeholder
			placeholders = true
		}
	}
	if o.profile != "" {
		command = "tunnl profile run " + o.profile
		if o.tunnel != "" {
			command += " " + o.tunnel
		}
	} else {
		if explicit["port"] {
			command += fmt.Sprintf(" --port %d", o.port)
		}
		override("to", o.target, "URL")
		override("domain", o.domain, "DOMAIN_NAME")
		override("host-header", o.host, "HOST")
	}
	override("server", o.relay.server, "HOST:PORT")
	if explicit["transport"] {
		command += " --transport " + o.relay.transport
	}
	if explicit["tcp-port"] {
		command += " --tcp-port " + strconv.Itoa(o.relay.tcpPort)
	}
	override("ca-cert", o.relay.caFile, "FILE")
	if explicit["response-header-timeout"] {
		command += " --response-header-timeout " + o.relay.responseHeaderTimeout.String()
	}
	var guidance string
	if explicit["token"] {
		guidance += "Set TUNNL_TOKEN to the same token you supplied with --token. "
	}
	if placeholders {
		guidance += "Replace the uppercase placeholders with the values you checked. "
	}
	return guidance + "When ready to share, run\n  " + command + "\nOpen each public URL to verify the connection."
}

type doctorTarget struct {
	name, host string
	url        *url.URL
}

func (o doctorOptions) targets(saved settings, explicit map[string]bool) ([]doctorTarget, doctorCheck) {
	if o.profile != "" {
		tunnels, err := loadProfile(o.profile, o.tunnel)
		if err != nil {
			return nil, failed("profile_invalid", "Could not load the selected profile.", "Run tunnl profile list and check the saved targets with tunnl profile show.")
		}
		if validateProfileDomains(o.profile, tunnels) != nil {
			return nil, failed("domain_conflict", "Two profile entries request the same name.", "Assign different subdomains with tunnl profile set.")
		}
		var targets []doctorTarget
		for _, t := range tunnels {
			u, _ := targetURL(0, t.Target) // Already checked by loadProfile.
			targets = append(targets, doctorTarget{t.name, t.HostHeader, u})
		}
		return targets, passed("profile_valid", "Profile and requested names are valid.")
	}
	if !explicit["domain"] {
		o.domain = saved.Domain
	}
	if o.domain != "" {
		if domain, err := names.Normalize(o.domain); err != nil || names.IsTemporary(domain) {
			return nil, failed("domain_invalid", "The requested name is invalid or reserved.", "Choose another --domain or use --domain= for a temporary URL.")
		}
	}
	u, err := effectiveTarget(saved, explicit, o.port, o.target)
	if err != nil {
		return nil, failed("target_invalid", "A valid local target is required.", "Use --port 3001 with your app's port or --to with an HTTP or HTTPS URL.")
	}
	return []doctorTarget{{host: o.host, url: u}}, passed("target_valid", "Local target is configured.")
}

// Keep report order deterministic even when a profile has slow targets. Never
// print raw errors, URLs, credentials or response data on either output path.
func (o doctorOptions) check(ctx context.Context, explicit map[string]bool) []doctorCheck {
	saved, err := loadSettings()
	if err != nil {
		return []doctorCheck{failed("settings_invalid", "Could not read the client settings.", "Check permissions and JSON syntax in tunnl/config.json.")}
	}
	relay := o.relay.effective(saved, explicit)
	token := passed("token_present", "Client token configured. Authentication is not tested.")
	if strings.TrimSpace(relay.token) == "" {
		token = failed("token_missing", "No client token for this relay.", "Create a client token in your account or Admin → Access, then run tunnl setup --server HOST:PORT.")
	}
	targets, config := o.targets(saved, explicit)
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	local := make([]doctorCheck, len(targets))
	var wg sync.WaitGroup
	jobs := make(chan int, len(targets))
	for i := range targets {
		jobs <- i
	}
	close(jobs)
	for range min(len(targets), 4) {
		wg.Go(func() {
			for i := range jobs {
				local[i] = checkApp(ctx, targets[i], relay.responseHeaderTimeout)
				local[i].Tunnel = targets[i].name
			}
		})
	}
	network := checkRelay(ctx, relay)
	wg.Wait()
	return append(append([]doctorCheck{token, config}, local...), network...)
}

func checkApp(ctx context.Context, target doctorTarget, responseHeaderTimeout time.Duration) doctorCheck {
	if ctx.Err() != nil {
		return doctorCheck{Code: "app_skipped", Status: "inconclusive", Message: "Local check ran out of time.", Action: "Retry with a longer --timeout or select one --tunnel."}
	}
	err := client.ProbeTarget(ctx, target.url, target.host, responseHeaderTimeout)
	var cert *tls.CertificateVerificationError
	var timeout net.Error
	switch {
	case err == nil:
		return passed("app_reachable", "Local app responded to HTTP HEAD.")
	case errors.As(err, &cert):
		return failed("app_tls_invalid", "Local HTTPS certificate verification failed.", "Check the target hostname and trust the local app's CA on this machine.")
	case errors.As(err, &timeout) && timeout.Timeout():
		if responseHeaderTimeout > 0 && ctx.Err() == nil {
			return failed("app_timeout", "Local app did not return headers in time.", "Check the app and its --response-header-timeout or TUNNL_RESPONSE_HEADER_TIMEOUT setting.")
		}
		return failed("app_timeout", "Local app did not return headers in time.", "Check the app and port, or retry with a longer --timeout.")
	default:
		return failed("app_unreachable", "No HTTP response from the local app.", "Start the app and check its port, URL scheme and host header.")
	}
}

func checkRelay(ctx context.Context, relay relayFlags) []doctorCheck {
	if client.ValidateRelayAddress(relay.server) != nil {
		return []doctorCheck{failed("relay_invalid", "Invalid relay address.", "Use --server HOST:PORT with the relay's public UDP port.")}
	}
	roots, err := relay.roots()
	if err != nil {
		return []doctorCheck{failed("ca_invalid", "Cannot load the relay CA bundle.", "Check --ca-cert or TUNNL_CA_CERT for a readable PEM file.")}
	}
	host, port, _ := net.SplitHostPort(relay.server)
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return []doctorCheck{failed("dns_failed", "Could not resolve the relay.", "Check the --server hostname, DNS records and network connection.")}
	}
	// Match net.ResolveUDPAddr's IPv4 preference for hostnames. Dial the
	// numeric address so a second DNS lookup cannot outlive the deadline.
	ip := ips[0]
	for _, candidate := range ips {
		if candidate.Unmap().Is4() {
			ip = candidate.Unmap()
			break
		}
	}
	checks := []doctorCheck{passed("dns_ok", "Relay address resolved.")}
	address := net.JoinHostPort(ip.String(), port)
	var cert *tls.CertificateVerificationError
	if relay.transport != "tcp" {
		probeCtx := ctx
		if relay.transport != "quic" {
			var stop context.CancelFunc
			probeCtx, stop = context.WithTimeout(ctx, client.FallbackDelay)
			defer stop()
		}
		err = client.ProbeRelay(probeCtx, address, host, roots)
	}
	if relay.transport == "tcp" || (relay.transport != "quic" && err != nil && !errors.As(err, &cert) && ctx.Err() == nil) {
		tcpErr := client.ProbeTCP(ctx, address, host, relay.tcpPort, roots)
		switch {
		case tcpErr == nil:
			message := "TCP handshake completed."
			if relay.transport != "tcp" {
				message = "QUIC unavailable. TCP fallback succeeded."
			}
			return append(checks, passed("tcp_ok", message), passed("tls_ok", "Relay certificate is trusted for this host."))
		case errors.As(tcpErr, &cert):
			return append(checks, failed("tls_untrusted", "TCP certificate verification failed.", "Verify the relay certificate, hostname and --ca-cert."))
		case relay.transport == "tcp":
			return append(checks, failed("tcp_unavailable", "The relay did not negotiate tunnl over TCP.", "Check the relay HTTPS listener, TLS passthrough and --tcp-port."))
		}
	}

	var transport *quic.TransportError
	var version *quic.VersionNegotiationError
	switch {
	case err == nil:
		return append(checks, passed("quic_ok", "QUIC handshake completed over UDP."), passed("tls_ok", "Relay certificate is trusted for this host."))
	case errors.As(err, &cert):
		return append(checks, passed("quic_response", "Received a QUIC response over UDP."),
			failed("tls_untrusted", "Relay certificate verification failed.", "Check the relay hostname, certificate expiry and system clock. Use --ca-cert for a private CA."))
	case errors.As(err, &version) || (errors.As(err, &transport) && transport.Remote):
		return append(checks, failed("quic_rejected", "The QUIC endpoint rejected the handshake.", "Verify the UDP port serves tunnld and check client and relay versions."),
			doctorCheck{Code: "tls_unchecked", Status: "skipped", Message: "Could not verify the relay certificate."})
	default:
		return append(checks, doctorCheck{Code: "quic_inconclusive", Status: "inconclusive",
			Message: "QUIC handshake did not complete. The relay may be offline or UDP may be blocked.",
			Action:  "Check the relay listener, outbound UDP and firewall port mapping. Try another network."},
			doctorCheck{Code: "tls_unchecked", Status: "skipped", Message: "Could not verify the relay certificate."})
	}
}
