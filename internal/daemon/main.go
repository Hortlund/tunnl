package daemon

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Hortlund/tunnl/internal/admin"
	"github.com/Hortlund/tunnl/internal/server"
	"github.com/Hortlund/tunnl/internal/version"
)

func Main(configure func(*server.PortalConfig) error) {
	if err := run(configure); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "tunnld:", err)
		os.Exit(1)
	}
}

// Keep environment credentials out of flag.PrintDefaults on help and parse errors.
func secretFlag(flags *flag.FlagSet, name, env, usage string) *string {
	value := flags.String(name, "", usage+" (or "+env+")")
	*value = os.Getenv(env)
	return value
}

func run(configure func(*server.PortalConfig) error) error {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		return healthcheck()
	}
	if len(os.Args) > 1 && os.Args[1] == "admin" {
		return runAdmin(os.Args[2:])
	}
	if len(os.Args) > 1 && os.Args[1] == "generate-admin-token" {
		token, err := admin.GenerateAdminToken()
		if err != nil {
			return err
		}
		fmt.Println(token)
		return nil
	}
	flags := flag.NewFlagSet("tunnld", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: tunnld [flags] | tunnld admin --help | tunnld generate-admin-token | tunnld healthcheck")
		flags.PrintDefaults()
	}
	httpAddr := flags.String("http-addr", envOr("TUNNL_HTTP_ADDR", ":8080"), "public HTTP listen address")
	httpsAddr := flags.String("https-addr", envOr("TUNNL_HTTPS_ADDR", ":8443"), "public HTTPS listen address")
	quicAddr := flags.String("quic-addr", envOr("TUNNL_QUIC_ADDR", ":8443"), "QUIC relay listen address")
	baseDomain := flags.String("base-domain", envOr("TUNNL_BASE_DOMAIN", "tunnl.at"), "base domain for public tunnels")
	database := flags.String("database", envOr("TUNNL_DATABASE", ".data/tunnl.db"), "SQLite database path")
	authToken := secretFlag(flags, "auth-token", "TUNNL_AUTH_TOKEN", "shared authentication token")
	authTokens := secretFlag(flags, "auth-tokens", "TUNNL_AUTH_TOKENS", "comma-separated client tokens")
	tlsCert := flags.String("tls-cert", os.Getenv("TUNNL_TLS_CERT"), "TLS certificate path")
	tlsKey := flags.String("tls-key", os.Getenv("TUNNL_TLS_KEY"), "TLS private key path")
	requireTLS := flags.Bool("require-tls", false, "require ACME or a supplied TLS certificate and key")
	acmeEnabled := flags.Bool("acme", false, "automatically manage a Let's Encrypt wildcard certificate with Cloudflare DNS-01")
	acmeEmail := flags.String("acme-email", os.Getenv("TUNNL_ACME_EMAIL"), "email for the Let's Encrypt ACME account")
	acmeStorage := flags.String("acme-storage", envOr("TUNNL_ACME_STORAGE", ".data/acme"), "persistent directory for ACME account and certificate state")
	acmeStaging := flags.Bool("acme-staging", false, "use the untrusted Let's Encrypt staging environment")
	adminAddr := flags.String("admin-addr", os.Getenv("TUNNL_ADMIN_ADDR"), "optional admin UI/API listen address")
	adminPublic := flags.Bool("admin-public", false, "serve the admin UI/API at admin.<base-domain> over HTTPS")
	adminToken := secretFlag(flags, "admin-token", "TUNNL_ADMIN_TOKEN", "admin UI/API authentication token")
	adminAllowRemote := flags.Bool("admin-allow-remote", false, "allow the admin listener to bind beyond loopback")
	adminTrustedProxies := flags.String("admin-trusted-proxies", os.Getenv("TUNNL_ADMIN_TRUSTED_PROXIES"), "comma-separated IP addresses or CIDRs trusted to forward admin client IPs")
	cloudflareAPIToken := secretFlag(flags, "cloudflare-api-token", "TUNNL_CLOUDFLARE_API_TOKEN", "Cloudflare DNS API token")
	monthly := flags.Int64("account-monthly-bytes", 0, "outbound account bytes per UTC month (0 for unlimited)")
	var abuse server.AbusePolicy
	flags.StringVar(&abuse.Mode, "abuse-mode", "observe", "visitor abuse response: off, observe or block")
	flags.IntVar(&abuse.Failures, "abuse-failures", 20, "repeated visitor access and rate denials per minute")
	flags.IntVar(&abuse.Requests, "abuse-requests", 0, "visitor requests per minute per tunnel (0 disables volume checks)")
	flags.DurationVar(&abuse.Cooldown, "abuse-cooldown", 5*time.Minute, "temporary visitor block duration")
	auditDays := flags.Int("audit-days", 90, "days to retain audit entries")
	custom := flags.Bool("custom-domains", false, "allow verified custom hostnames on ACME relays")
	updates := flags.Bool("check-updates", false, "check GitHub for newer public server releases")
	limit := flags.Int("account-limit", 5, "active tunnels and reserved names per portal account")
	egress := flags.Int("account-egress-mib", 8, "response payload MiB per second per portal account")
	rps := flags.Int("account-rps", 25, "requests per second per portal account")
	publicPort := flags.Int("public-port", 8443, "HTTPS port included in generated URLs")
	publicQUICHost := flags.String("public-quic-host", envOr("TUNNL_PUBLIC_QUIC_HOST", ""), "public relay DNS hostname for client setup (default relay.<base-domain>)")
	var publicQUICPort int
	flags.Func("public-quic-port", "public UDP port for client setup (defaults to the public HTTPS port)", func(value string) error {
		// Only an omitted port inherits HTTPS. Compose publishes an explicit zero on a random port.
		port, err := strconv.ParseUint(value, 10, 16)
		if err != nil || port == 0 {
			return errors.New("public QUIC port must be between 1 and 65535")
		}
		publicQUICPort = int(port)
		return nil
	})
	trustProxyHeaders := flags.Bool("trust-proxy-headers", false, "trust forwarding headers from the ingress proxy")
	heartbeatTimeout := flags.Duration("heartbeat-timeout", 40*time.Second, "maximum time between client heartbeats")
	checkConfig := flags.Bool("check-config", false, "validate configuration and storage without committing migrations, starting listeners, or contacting ACME")
	showVersion := flags.Bool("version", false, "print version information")
	if err := flags.Parse(os.Args[1:]); err != nil {
		return err
	}
	if *showVersion {
		fmt.Printf("tunnld %s (%s, %s)\n", version.Version, version.Commit, version.Date)
		return nil
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if err := setEnvironmentFlags(flags); err != nil {
		return err
	}
	trustedProxies, err := parseAdminTrustedProxies(*adminTrustedProxies)
	if err != nil {
		return err
	}
	tokens := splitTokens(*authTokens)
	if *authToken != "" {
		tokens = append(tokens, *authToken)
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	config := server.Config{
		Abuse:         abuse,
		CustomDomains: *custom, AuditDays: *auditDays, AdminUsers: os.Getenv("TUNNL_ADMIN_USERS"), CheckUpdates: *updates,
		Portal: server.PortalConfig{
			MonthlyBytes: *monthly,
			Mode:         os.Getenv("TUNNL_ACCOUNTS"), Limit: *limit, RPS: *rps, EgressMiB: *egress,
			Issuer: os.Getenv("TUNNL_OIDC_ISSUER"), ClientID: os.Getenv("TUNNL_OIDC_CLIENT_ID"), Secret: os.Getenv("TUNNL_OIDC_CLIENT_SECRET"),
			Emails: splitTokens(os.Getenv("TUNNL_ALLOWED_EMAILS")),
		},
		HTTPAddr:           *httpAddr,
		HTTPSAddr:          *httpsAddr,
		QUICAddr:           *quicAddr,
		BaseDomain:         *baseDomain,
		PublicPort:         *publicPort,
		PublicQUICHost:     *publicQUICHost,
		PublicQUICPort:     publicQUICPort,
		Database:           *database,
		AuthTokens:         tokens,
		TrustProxyHeaders:  *trustProxyHeaders,
		HeartbeatTimeout:   *heartbeatTimeout,
		TLSCert:            *tlsCert,
		TLSKey:             *tlsKey,
		RequireTLS:         *requireTLS,
		ACMEEnabled:        *acmeEnabled,
		ACMEEmail:          *acmeEmail,
		ACMEStorage:        *acmeStorage,
		ACMEStaging:        *acmeStaging,
		AdminAddr:          *adminAddr,
		AdminPublic:        *adminPublic,
		AdminToken:         *adminToken,
		AdminAllowRemote:   *adminAllowRemote,
		AdminProxyCIDRs:    trustedProxies,
		CloudflareAPIToken: *cloudflareAPIToken,
		Logger:             logger,
	}
	if configure != nil {
		if err := configure(&config.Portal); err != nil {
			return err
		}
	}
	if *checkConfig {
		if err := server.CheckConfig(config); err != nil {
			return err
		}
		fmt.Println("tunnld configuration and database are ready")
		return nil
	}
	service, err := server.New(config)
	if err != nil {
		return err
	}
	defer service.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return service.Run(ctx)
}

func parseAdminTrustedProxies(value string) ([]netip.Prefix, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	var prefixes []netip.Prefix
	for item := range strings.SplitSeq(value, ",") {
		item = strings.TrimSpace(item)
		if ip, err := netip.ParseAddr(item); err == nil && ip.Zone() == "" {
			ip = ip.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(ip, ip.BitLen()))
			continue
		}
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			return nil, fmt.Errorf("invalid admin trusted proxy %q: expected an IP address or CIDR", item)
		}
		if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, nil
}

func splitTokens(value string) []string {
	var tokens []string
	for _, token := range strings.Split(value, ",") {
		if token = strings.TrimSpace(token); token != "" {
			tokens = append(tokens, token)
		}
	}
	return tokens
}

func healthcheck() error {
	url := envOr("TUNNL_HEALTH_URL", "http://127.0.0.1:8080/_tunnl/ready")
	client := &http.Client{Timeout: 3 * time.Second}
	response, err := client.Get(url)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("health endpoint returned %s", response.Status)
	}
	return nil
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func setEnvironmentFlags(flags *flag.FlagSet) error {
	explicit := make(map[string]bool)
	flags.Visit(func(option *flag.Flag) { explicit[option.Name] = true })
	for _, name := range []string{"require-tls", "acme", "acme-staging", "admin-public", "admin-allow-remote", "public-port", "public-quic-port", "trust-proxy-headers", "heartbeat-timeout", "account-limit", "account-rps", "account-egress-mib", "account-monthly-bytes", "custom-domains", "check-updates", "audit-days", "abuse-mode", "abuse-failures", "abuse-requests", "abuse-cooldown"} {
		key := "TUNNL_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
		if value := os.Getenv(key); value != "" && !explicit[name] {
			if err := flags.Set(name, value); err != nil {
				return fmt.Errorf("invalid %s: %w", key, err)
			}
		}
	}
	return nil
}
