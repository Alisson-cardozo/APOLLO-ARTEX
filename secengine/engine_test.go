package secengine

import (
	"context"
	"testing"
)

func TestValidateSafeTarget(t *testing.T) {
	valid := []string{
		"127.0.0.1",
		"192.168.1.0/24",
		"example.com",
		"https://app.example.com/health",
	}
	for _, v := range valid {
		if _, err := ValidateSafeTarget(v); err != nil {
			t.Errorf("expected valid target %q, got error: %v", v, err)
		}
	}

	invalid := []string{
		"",
		"-sS 127.0.0.1",
		"127.0.0.1; id",
		"example.com && cat /etc/passwd",
		"$(whoami).example.com",
		"host|nc",
	}
	for _, v := range invalid {
		if _, err := ValidateSafeTarget(v); err == nil {
			t.Errorf("expected invalid target %q to be rejected", v)
		}
	}
}

func TestTargetMatchesAuthorized(t *testing.T) {
	atDomain := AuthorizedTarget{TargetType: "domain", TargetValue: "example.com"}
	if !TargetMatchesAuthorized(atDomain, "https://api.example.com/v1") {
		t.Fatal("subdomain URL should match authorized domain")
	}
	if TargetMatchesAuthorized(atDomain, "https://evil-example.com") {
		t.Fatal("unrelated domain must not match")
	}

	atCIDR := AuthorizedTarget{TargetType: "cidr", TargetValue: "10.0.0.0/24"}
	if !TargetMatchesAuthorized(atCIDR, "10.0.0.42") {
		t.Fatal("IP inside CIDR should match")
	}
	if TargetMatchesAuthorized(atCIDR, "10.0.1.42") {
		t.Fatal("IP outside CIDR must not match")
	}
}

func TestParseNmapXML(t *testing.T) {
	sample := []byte(`<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sT -oX - 127.0.0.1">
  <host>
    <status state="up"/>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <hostnames><hostname name="localhost"/></hostnames>
    <ports>
      <port protocol="tcp" portid="8787">
        <state state="open"/>
        <service name="http" product="Apollo ARTEX" version="0.7.2"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="closed"/>
        <service name="ssh"/>
      </port>
    </ports>
  </host>
</nmaprun>`)
	ports, err := ParseNmapXML(sample)
	if err != nil {
		t.Fatalf("ParseNmapXML failed: %v", err)
	}
	if len(ports) != 1 {
		t.Fatalf("want 1 open port, got %d", len(ports))
	}
	if ports[0].Port != 8787 || ports[0].Service != "http" || ports[0].Host != "127.0.0.1" {
		t.Fatalf("unexpected port parsed: %+v", ports[0])
	}
}

func TestProbeToolNativeGo(t *testing.T) {
	var spec ToolSpec
	for _, s := range DefaultToolCatalog {
		if s.Key == "android_native" {
			spec = s
			break
		}
	}
	st := ProbeTool(context.Background(), spec)
	if st.Status != "available" {
		t.Fatalf("expected android_native available, got %+v", st)
	}
}
