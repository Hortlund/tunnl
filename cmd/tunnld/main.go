package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Hortlund/tunnl/internal/admin"
	"github.com/Hortlund/tunnl/internal/server"
	"github.com/Hortlund/tunnl/internal/tlsutil"
	"github.com/Hortlund/tunnl/internal/version"
)

func main() {
	if err := run(); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "tunnld:", err)
		os.Exit(1)
	}
}

func run() error {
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
	authToken := flags.String("auth-token", os.Getenv("TUNNL_AUTH_TOKEN"), "shared authentication token (or TUNNL_AUTH_TOKEN)")
	authTokens := flags.String("auth-tokens", os.Getenv("TUNNL_AUTH_TOKENS"), "comma-separated client tokens (or TUNNL_AUTH_TOKENS)")
	tlsCert := flags.String("tls-cert", os.Getenv("TUNNL_TLS_CERT"), "TLS certificate path")
	tlsKey := flags.String("tls-key", os.Getenv("TUNNL_TLS_KEY"), "TLS private key path")
	requireTLS := flags.Bool("require-tls", false, "require ACME or a supplied TLS certificate and key")
	acmeEnabled := flags.Bool("acme", false, "automatically manage a Let's Encrypt wildcard certificate with Cloudflare DNS-01")
	acmeEmail := flags.String("acme-email", os.Getenv("TUNNL_ACME_EMAIL"), "email for the Let's Encrypt ACME account")
	acmeStorage := flags.String("acme-storage", envOr("TUNNL_ACME_STORAGE", ".data/acme"), "persistent directory for ACME account and certificate state")
	acmeStaging := flags.Bool("acme-staging", false, "use the untrusted Let's Encrypt staging environment")
	adminAddr := flags.String("admin-addr", os.Getenv("TUNNL_ADMIN_ADDR"), "optional admin UI/API listen address")
	adminPublic := flags.Bool("admin-public", false, "serve the admin UI/API at admin.<base-domain> over HTTPS")
	adminToken := flags.String("admin-token", os.Getenv("TUNNL_ADMIN_TOKEN"), "admin UI/API authentication token")
	adminAllowRemote := flags.Bool("admin-allow-remote", false, "allow the admin listener to bind beyond loopback")
	cloudflareAPIToken := flags.String("cloudflare-api-token", os.Getenv("TUNNL_CLOUDFLARE_API_TOKEN"), "Cloudflare DNS API token")
	publicPort := flags.Int("public-port", 8443, "HTTPS port included in generated URLs")
	trustProxyHeaders := flags.Bool("trust-proxy-headers", false, "trust forwarding headers from the ingress proxy")
	heartbeatTimeout := flags.Duration("heartbeat-timeout", 40*time.Second, "maximum time between client heartbeats")
	checkConfig := flags.Bool("check-config", false, "validate configuration and local storage without starting listeners or contacting ACME")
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
	tokens := splitTokens(*authTokens)
	if *authToken != "" {
		tokens = append(tokens, *authToken)
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	service, err := server.New(server.Config{
		HTTPAddr:           *httpAddr,
		HTTPSAddr:          *httpsAddr,
		QUICAddr:           *quicAddr,
		BaseDomain:         *baseDomain,
		PublicPort:         *publicPort,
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
		CloudflareAPIToken: *cloudflareAPIToken,
		Logger:             logger,
	})
	if err != nil {
		return err
	}
	defer service.Close()
	if *checkConfig {
		if *acmeEnabled {
			if err := tlsutil.CheckACMEStorage(*acmeStorage); err != nil {
				return err
			}
		}
		fmt.Println("tunnld configuration and database are ready")
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return service.Run(ctx)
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
	for _, name := range []string{"require-tls", "acme", "acme-staging", "admin-public", "admin-allow-remote", "public-port", "trust-proxy-headers", "heartbeat-timeout"} {
		key := "TUNNL_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
		if value := os.Getenv(key); value != "" && !explicit[name] {
			if err := flags.Set(name, value); err != nil {
				return fmt.Errorf("invalid %s: %w", key, err)
			}
		}
	}
	return nil
}
