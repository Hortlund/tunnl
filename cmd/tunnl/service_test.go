package main

import (
	"encoding/xml"
	"path/filepath"
	"strings"
	"testing"
)

func TestServiceDefinition(t *testing.T) {
	path := filepath.Join(t.TempDir(), "example & 20% \"tunnl\"")
	for _, platform := range []string{"linux", "darwin", "windows"} {
		unit, err := serviceDefinition(platform, path, "demo-1")
		if err != nil || !strings.Contains(unit, "demo-1") || strings.Contains(unit, "TUNNL_TOKEN") {
			t.Fatal(platform, err, unit)
		}
		if platform == "linux" {
			if !strings.Contains(unit, `20%% \"tunnl\"`) {
				t.Fatal(unit)
			}
		} else if !strings.Contains(unit, "&amp;") || xml.Unmarshal([]byte(unit), new(any)) != nil {
			t.Fatal(unit)
		}
		if _, err := serviceDefinition(platform, path, "foo\nbar"); err == nil {
			t.Fatal("unsafe name accepted")
		}
	}
}
