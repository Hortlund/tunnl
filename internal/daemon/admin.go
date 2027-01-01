package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Hortlund/tunnl/internal/admin"
	"github.com/Hortlund/tunnl/internal/names"
)

func runAdmin(args []string) error {
	flags := flag.NewFlagSet("tunnld admin", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: tunnld admin [flags] <status|metrics|tokens|requests|accounts|audit|reservations|dns>")
		flags.PrintDefaults()
	}
	adminURL := flags.String("url", envOr("TUNNL_ADMIN_URL", "http://127.0.0.1:9090"), "admin API URL")
	adminToken := secretFlag(flags, "token", "TUNNL_ADMIN_TOKEN", "admin API token")
	jsonOutput := flags.Bool("json", false, "print JSON output")
	if err := flags.Parse(args); err != nil {
		return err
	}
	command := flags.Args()
	if len(command) == 0 {
		return errors.New("admin command required: status, metrics, tokens, reservations, or dns")
	}
	if (command[0] == "status" || command[0] == "metrics") && len(command) != 1 {
		return errors.New("pass admin flags before the command")
	}
	client, err := admin.NewClient(*adminURL, *adminToken)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	switch command[0] {
	case "status":
		status, err := client.Status(ctx)
		if err != nil {
			return err
		}
		if *jsonOutput {
			return printJSON(status)
		}
		fmt.Printf("tunnld %s\nstatus: operational\nuptime: %s\nactive tunnels: %d\nreservations: %d\nrequests: %d (%d failed)\n", status.Version, time.Duration(status.UptimeSeconds)*time.Second, status.ActiveTunnels, status.Reservations, status.TotalRequests, status.FailedRequests)
		fmt.Printf("process: %.1f%% CPU, %s heap, %d goroutines\nstorage: %s database, %s free\n", status.System.CPUPercent, formatAdminBytes(status.System.HeapBytes), status.System.Goroutines, formatAdminBytes(uint64(status.System.DatabaseBytes)), formatAdminBytes(status.System.DiskFreeBytes))
		fmt.Printf("certificate: %s (%s), expires %s, renewal window %s\n", status.Certificate.State, status.Certificate.Mode, formatAdminTime(status.Certificate.NotAfter), formatAdminTime(status.Certificate.RenewalWindowStart))
		for _, tunnel := range status.Tunnels {
			address := tunnel.URL
			if address == "" { // Relays before v0.2.0 report only the domain label.
				address = tunnel.Domain + "." + status.BaseDomain
			}
			fmt.Printf("  %s  %s  connected %s\n", address, tunnel.Remote, tunnel.ConnectedAt.Local().Format(time.RFC3339))
		}
		return nil
	case "requests":
		if len(command) != 2 {
			return errors.New("usage: tunnld admin requests DOMAIN")
		}
		rows, err := client.Requests(ctx, command[1])
		if err != nil {
			return err
		}
		if *jsonOutput {
			return printJSON(rows)
		}
		fmt.Println("Latest 50 completed requests · 2048 across the relay · current connection only")
		for _, row := range rows {
			status := "—"
			if row.Status != 0 {
				status = strconv.Itoa(row.Status)
			}
			fmt.Printf("%s  %s  %s  %s  %dms  %d bytes\n", row.At.Local().Format(time.RFC3339), row.Method, status, row.Outcome, row.DurationMS, row.Bytes)
		}
		return nil
	case "accounts":
		if len(command) == 3 && (command[1] == "suspend" || command[1] == "resume") {
			return client.Suspend(ctx, command[2], command[1] == "suspend")
		}
		if len(command) < 2 || len(command) > 3 || command[1] != "list" {
			return errors.New("usage: tunnld admin accounts list [AFTER_ID] | suspend ID | resume ID")
		}
		after := ""
		if len(command) == 3 {
			after = command[2]
		}
		rows, err := client.Accounts(ctx, after)
		if err != nil {
			return err
		}
		return printJSON(rows)
	case "audit":
		rows, err := client.Audit(ctx)
		if err != nil {
			return err
		}
		return printJSON(rows)
	case "metrics":
		metrics, err := client.Metrics(ctx)
		if err != nil {
			return err
		}
		if *jsonOutput {
			return printJSON(metrics)
		}
		if len(metrics.Samples) == 0 {
			fmt.Println("no metric samples collected yet")
			return nil
		}
		latest := metrics.Samples[len(metrics.Samples)-1]
		fmt.Printf("window: %s (%d samples)\nrequests: %.2f/s\nfailures: %.2f/s\nresponse traffic: %s/s\nactive tunnels: %d\nprocess CPU: %.1f%%\nheap: %s\ngoroutines: %d\n", time.Duration(metrics.WindowSeconds)*time.Second, len(metrics.Samples), latest.RequestsPerSecond, latest.FailuresPerSecond, formatAdminBytes(uint64(latest.BytesPerSecond)), latest.ActiveTunnels, latest.CPUPercent, formatAdminBytes(latest.HeapBytes), latest.Goroutines)
		return nil
	case "tokens":
		return runAdminTokens(ctx, client, command[1:], *jsonOutput)
	case "reservations":
		return runAdminReservations(ctx, client, command[1:], *jsonOutput)
	case "dns":
		return runAdminDNS(ctx, client, command[1:], *jsonOutput)
	default:
		return fmt.Errorf("unknown admin command %q", command[0])
	}
}

func revisionFlag(flags *flag.FlagSet, source string, revision *string) {
	flags.Func("revision", "expected revision from "+source, func(value string) error {
		if strings.TrimSpace(value) == "" {
			return errors.New("revision cannot be empty")
		}
		*revision = value
		return nil
	})
}

func runAdminReservations(ctx context.Context, client *admin.Client, args []string, jsonOutput bool) error {
	if len(args) == 0 {
		return errors.New("reservation command required: list or release")
	}
	switch args[0] {
	case "list":
		flags := flag.NewFlagSet("tunnld admin reservations list", flag.ContinueOnError)
		prefix := flags.String("prefix", "", "filter the first 100 matches by domain prefix")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return errors.New("usage: tunnld admin reservations list [--prefix NAME]")
		}
		reservations, err := client.Reservations(ctx, *prefix)
		if err != nil {
			return err
		}
		if jsonOutput {
			return printJSON(reservations)
		}
		if len(reservations) == 0 {
			fmt.Println("No matching reservations")
			return nil
		}
		writer := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(writer, "DOMAIN\tCONNECTED\tLAST CONNECTED\tREVISION")
		for _, value := range reservations {
			fmt.Fprintf(writer, "%s\t%t\t%s\t%s\n", value.Domain, value.Connected, formatAdminTime(&value.LastSeen), value.Revision)
		}
		return writer.Flush()
	case "release":
		flags := flag.NewFlagSet("tunnld admin reservations release", flag.ContinueOnError)
		var revision string
		revisionFlag(flags, "reservations list", &revision)
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 1 {
			return errors.New("usage: tunnld admin reservations release [--revision REVISION] DOMAIN")
		}
		domain, err := names.Normalize(flags.Arg(0))
		if err != nil {
			return err
		}
		// Check support even with an explicit revision. Older relays ignore
		// the query parameter and would release the name unconditionally.
		rows, err := client.Reservations(ctx, domain)
		if err != nil {
			return err
		}
		if len(rows) == 0 || rows[0].Domain != domain {
			return errors.New("reservation was not found")
		}
		if rows[0].Revision == "" {
			return errors.New("relay did not return a reservation revision")
		}
		if revision != "" && revision != rows[0].Revision {
			return errors.New("reservation changed, review the list again")
		}
		if err := client.ReleaseReservation(ctx, domain, rows[0].Revision); err != nil {
			return err
		}
		fmt.Println("Domain reservation released")
		return nil
	default:
		return fmt.Errorf("unknown reservation command %q", args[0])
	}
}

func formatAdminBytes(value uint64) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}
	amount := float64(value)
	unit := 0
	for amount >= 1024 && unit < len(units)-1 {
		amount /= 1024
		unit++
	}
	if unit == 0 {
		return fmt.Sprintf("%d %s", value, units[unit])
	}
	return fmt.Sprintf("%.1f %s", amount, units[unit])
}

func formatAdminTime(value *time.Time) string {
	if value == nil || value.IsZero() {
		return "unavailable"
	}
	return value.Local().Format(time.RFC3339)
}

func runAdminTokens(ctx context.Context, client *admin.Client, args []string, jsonOutput bool) error {
	if len(args) == 0 {
		return errors.New("token command required: list, create, impact, rotate, or revoke")
	}
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return errors.New("usage: tunnld admin tokens list")
		}
		values, err := client.Tokens(ctx)
		if err != nil {
			return err
		}
		if jsonOutput {
			return printJSON(values)
		}
		writer := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(writer, "ID\tLABEL\tPREFIX\tCREATED\tLAST USED")
		for _, value := range values {
			lastUsed := "never"
			if value.LastUsedAt != nil {
				lastUsed = value.LastUsedAt.Local().Format(time.RFC3339)
			}
			fmt.Fprintf(writer, "%s\t%s\t%s…\t%s\t%s\n", value.ID, value.Label, value.Prefix, value.CreatedAt.Local().Format(time.RFC3339), lastUsed)
		}
		return writer.Flush()
	case "create":
		flags := flag.NewFlagSet("tunnld admin tokens create", flag.ContinueOnError)
		label := flags.String("label", "", "human-readable token label")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 || *label == "" {
			return errors.New("usage: tunnld admin tokens create --label NAME")
		}
		created, err := client.CreateToken(ctx, *label)
		if err != nil {
			return err
		}
		if jsonOutput {
			return printJSON(created)
		}
		fmt.Printf("created token %s (%s)\n%s\n\nStore this secret now; it cannot be retrieved again.\n", created.Label, created.ID, created.Secret)
		return nil
	case "impact", "rotate", "revoke":
		flags := flag.NewFlagSet("tunnld admin tokens "+args[0], flag.ContinueOnError)
		id := flags.String("id", "", "token ID")
		var revision string
		revisionFlag(flags, "tokens impact", &revision)
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 || *id == "" {
			return fmt.Errorf("usage: tunnld admin tokens %s --id TOKEN_ID [--revision REVISION]", args[0])
		}
		// Older relays accept DELETE without checking the revision. Require
		// an impact preview before revocation even for a reviewed revision.
		if args[0] != "rotate" || revision == "" {
			impact, err := client.Impact(ctx, *id)
			if err != nil {
				return err
			}
			if args[0] == "impact" {
				return printJSON(impact)
			}
			if impact.Revision == "" {
				return errors.New("relay returned an empty credential revision")
			}
			if revision != "" && revision != impact.Revision {
				return admin.ErrStaleToken
			}
			revision = impact.Revision
		}
		if args[0] == "revoke" {
			if err := client.RevokeToken(ctx, *id, revision); err != nil {
				return err
			}
			fmt.Println("token revoked")
			return nil
		}
		result, err := client.RotateToken(ctx, *id, revision)
		if err != nil {
			return err
		}
		if jsonOutput {
			return printJSON(result)
		}
		fmt.Println(result.Secret)
		return nil
	default:
		return fmt.Errorf("unknown token command %q", args[0])
	}
}

func runAdminDNS(ctx context.Context, client *admin.Client, args []string, jsonOutput bool) error {
	if len(args) == 0 {
		return errors.New("DNS command required: show, set, plan, or reconcile")
	}
	if (args[0] == "show" || args[0] == "plan") && len(args) != 1 {
		return errors.New("pass admin flags before the command")
	}
	switch args[0] {
	case "show":
		config, err := client.DNS(ctx)
		if err != nil {
			return err
		}
		if jsonOutput {
			return printJSON(config)
		}
		fmt.Printf("provider: %s\nzone: %s\ntarget: %s\nCloudflare credential available: %t\n", config.Provider, config.Zone, config.Target, config.CredentialAvailable)
		return nil
	case "set":
		flags := flag.NewFlagSet("tunnld admin dns set", flag.ContinueOnError)
		provider := flags.String("provider", "manual", "DNS provider: manual or cloudflare")
		zone := flags.String("zone", "", "authoritative DNS zone")
		target := flags.String("target", "", "server IPv4 or IPv6 address")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return errors.New("usage: tunnld admin dns set --provider manual|cloudflare [--zone DOMAIN --target IP]")
		}
		config, err := client.SetDNS(ctx, admin.DNSConfig{Provider: *provider, Zone: *zone, Target: *target})
		if err != nil {
			return err
		}
		if jsonOutput {
			return printJSON(config)
		}
		fmt.Println("DNS settings saved")
		return nil
	case "plan":
		plan, err := client.PlanDNS(ctx)
		if err != nil {
			return err
		}
		if jsonOutput {
			return printJSON(plan)
		}
		writer := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(writer, "ACTION\tNAME\tTYPE\tTARGET\tPROXY")
		for _, change := range plan.Changes {
			proxy := "DNS only"
			if change.Proxied {
				proxy = "Proxied"
			}
			fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\n", change.Action, change.Name, change.Type, change.Target, proxy)
		}
		if err := writer.Flush(); err != nil {
			return err
		}
		fmt.Printf("\nRun tunnld admin with the same URL and credentials, followed by:\n  dns reconcile --revision %s\n", plan.Revision)
		return nil
	case "reconcile":
		flags := flag.NewFlagSet("tunnld admin dns reconcile", flag.ContinueOnError)
		revision := flags.String("revision", "", "revision printed by tunnld admin dns plan")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 || *revision == "" {
			return errors.New("run tunnld admin dns plan and pass its revision with --revision")
		}
		result, err := client.ReconcileDNS(ctx, *revision)
		if err != nil {
			return err
		}
		if jsonOutput {
			return printJSON(result)
		}
		fmt.Println(result.Message)
		return nil
	default:
		return fmt.Errorf("unknown DNS command %q", args[0])
	}
}

func printJSON(value any) error {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}
