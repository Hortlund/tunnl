package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadProject(t *testing.T) {
	path := filepath.Join(t.TempDir(), "project.json")
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"version":1,"tunnels":[{"name":"web","port":3001,"domain":"web-test"},{"name":"api","target":"https://localhost:9000/private?q=SECRET","host_header":"internal.test"}]}`)
	tunnels, err := loadProject(path)
	if err != nil || len(tunnels) != 2 || tunnels[0].Target != "http://127.0.0.1:3001" || tunnels[1].HostHeader != "internal.test" {
		t.Fatal(tunnels, err)
	}
	if err := projectCommand(t.Context(), []string{"check", path}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{"version":1,"tunnels":[]}`,
		`{"version":2,"tunnels":[{"name":"web","port":80}]}`,
		`{"version":1,"tunnels":[{"name":"web","port":80}],"server":"another.relay"}`,
		`{"version":1,"tunnels":[{"name":"web","port":80,"token":"SECRET"}]}`,
		`{"version":1,"tunnels":[{"name":"web","port":80},{"name":"web","port":81}]}`,
		`{"version":1,"tunnels":[{"name":"web","port":80,"domain":"test"},{"name":"api","port":81,"domain":"test"}]}`,
		`{"version":1,"tunnels":[{"name":"web","target":"http://user:SECRET@localhost:80"}]}`,
		`{"version":1,"tunnels":[{"name":"web","port":80,"host_header":"evil\r\nheader: x"}]}`,
		`{"version":1,"tunnels":[{"name":"web","port":80}]} {}`,
		strings.Repeat(" ", 1<<20+1),
	} {
		write(bad)
		if _, err := loadProject(path); err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("validation error = %v", err)
		}
	}
}
