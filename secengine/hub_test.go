package secengine

import (
	"context"
	"testing"
)

func TestBuildCentralToolRegistry(t *testing.T) {
	reg := BuildCentralToolRegistry(context.Background(), nil)
	if len(reg) < 20 {
		t.Fatalf("expected >= 20 registered tools in central registry, got %d", len(reg))
	}
	keys := map[string]CentralToolEntry{}
	for _, entry := range reg {
		keys[entry.Key] = entry
		if entry.Name == "" || entry.Category == "" || entry.RequiredPermissions == "" {
			t.Errorf("tool %q missing mandatory registry metadata", entry.Key)
		}
	}
	for _, expected := range []string{"nmap", "nuclei", "sherlock", "ngrok_sdk", "kismet", "wireshark", "zeek", "suricata", "tls_native"} {
		if _, ok := keys[expected]; !ok {
			t.Errorf("expected tool %q in central registry", expected)
		}
	}
}

func TestExtractHostAndNormalizeURL(t *testing.T) {
	if got := extractHostOnly("https://app.example.local:8443/api"); got != "app.example.local" {
		t.Fatalf("unexpected host: %q", got)
	}
	if got := normalizeHTTPURL("127.0.0.1:8787"); got != "https://127.0.0.1:8787" {
		t.Fatalf("unexpected normalized url: %q", got)
	}
}
