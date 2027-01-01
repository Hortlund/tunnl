package main

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"text/template"
)

const serviceUsage = `Usage: tunnl service render PROFILE

Print a user service definition for a saved profile.
Review the definition and register it with the platform service manager.
The service starts the entire profile using the saved relay and token.`

func serviceCommand(args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Println(serviceUsage)
		return nil
	}
	if len(args) != 2 || (args[0] != "render" && args[0] != "run") {
		return errors.New(serviceUsage)
	}
	profile := args[1]
	tunnels, err := loadProfile(profile, "")
	if err != nil {
		return err
	}
	if err = validateProfileDomains(profile, tunnels); err != nil {
		return err
	}
	settings, err := loadSettings()
	if err != nil {
		return err
	}
	if settings.Token == "" || settings.Server == "" {
		return errors.New("run tunnl configure to save a relay and token before setting up the service")
	}
	if args[0] == "run" {
		ctx, cancel := contextForTunnel()
		defer cancel()
		return serveProfile(ctx, settings, profile, tunnels)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	unit, err := serviceDefinition(runtime.GOOS, exe, profile)
	if err != nil {
		return err
	}
	_, err = fmt.Print(unit)
	return err
}

// Use the saved relay and credential together even if the user's service
// manager inherited a different TUNNL_SERVER or TUNNL_TOKEN.
func serveProfile(ctx context.Context, saved settings, name string, tunnels []profileTunnel) error {
	relay := relayFlags{server: saved.Server, token: saved.Token}
	cfg, stop, err := relay.config(saved, map[string]bool{"server": true, "token": true}, len(tunnels))
	if err != nil {
		return err
	}
	defer stop()
	return startProfile(ctx, cfg, name, tunnels)
}

func serviceDefinition(platform, exe, profile string) (string, error) {
	if !profileNamePattern.MatchString(profile) || strings.ContainsAny(exe, "\r\n\x00") || !filepath.IsAbs(exe) {
		return "", errors.New("invalid service profile or executable path")
	}
	format, ok := serviceFormats[platform]
	if !ok {
		return "", errors.New("unsupported service manager")
	}
	var path strings.Builder
	if platform == "linux" {
		// systemd expands specifiers and shell-style variables. ':' disables
		// variable expansion in ExecStart. Percent signs still need escaping.
		path.WriteString(strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%").Replace(exe))
	} else if err := xml.EscapeText(&path, []byte(exe)); err != nil {
		return "", err
	}
	var sid strings.Builder
	if platform == "windows" {
		current, err := user.Current()
		if err != nil {
			return "", err
		}
		if err = xml.EscapeText(&sid, []byte(current.Uid)); err != nil {
			return "", err
		}
	}
	data := struct{ Exe, Profile, UserID string }{path.String(), profile, sid.String()}
	var out strings.Builder
	err := template.Must(template.New("service").Parse(format)).Execute(&out, data)
	return out.String(), err
}

var serviceFormats = map[string]string{
	"linux": `[Unit]
Description=tunnl profile {{.Profile}}
After=network-online.target

[Service]
Type=simple
ExecStart=:"{{.Exe}}" service run {{.Profile}}
Restart=on-abnormal
RestartSec=10
NoNewPrivileges=true

[Install]
WantedBy=default.target
`,
	"darwin": `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.tunnl.{{.Profile}}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{{.Exe}}</string>
    <string>service</string><string>run</string><string>{{.Profile}}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>Crashed</key><true/></dict>
</dict>
</plist>
`,
	"windows": `<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{{.UserID}}</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="User"><UserId>{{.UserID}}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
  </Settings>
  <Actions Context="User">
    <Exec><Command>{{.Exe}}</Command><Arguments>service run {{.Profile}}</Arguments></Exec>
  </Actions>
</Task>
`,
}
