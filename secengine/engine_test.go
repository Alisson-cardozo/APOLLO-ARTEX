package secengine

import (
	"context"
	"encoding/json"
	"strings"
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

func TestMandatoryToolCatalogCoverage(t *testing.T) {
	required := []string{
		"artex", "zap", "nuclei", "nikto", "wapiti", "openvas", "trivy",
		"gitleaks", "semgrep", "opengrep", "testssl", "osv_scanner", "grype",
		"defectdojo", "wazuh", "securecodebox",
	}
	found := map[string]bool{}
	for _, spec := range DefaultToolCatalog {
		found[spec.Key] = true
	}
	for _, key := range required {
		if !found[key] {
			t.Errorf("mandatory tool %q missing from DefaultToolCatalog", key)
		}
	}
}

func TestMaskSecretsAndMultiFormatReports(t *testing.T) {
	masked := MaskSecrets("leaked key sk-proj-1234567890abcdef1234567890 and token=supersecretvalue123")
	if strings.Contains(masked, "1234567890abcdef") || strings.Contains(masked, "supersecretvalue123") {
		t.Fatalf("secrets were not properly masked: %s", masked)
	}

	payload := ReportPayload{
		Title:        "Auditoria Lab Olho de Zeus",
		ClientName:   "Cliente Demo Lab",
		ScopeSummary: "http://127.0.0.1:8787",
		Tools:        []ReportToolRow{{Name: "Nmap", Version: "7.94", Status: "available", License: "NPSL"}},
		Findings: []ReportFindingRow{{
			ID: 1, Module: "web", Title: "Cabeçalho CSP ausente", Severity: "medium",
			Status: "confirmed", Confidence: "confirmed", ToolName: "Olho de Zeus HTTP Audit",
			ToolVersion: "0.7.2", CWE: "CWE-693", Description: "Sem CSP e token=secret123456789",
			Recommendation: "Configurar Content-Security-Policy", EvidenceRef: "http://127.0.0.1:8787",
		}},
	}

	for _, format := range []string{"markdown", "html", "json", "csv", "sarif"} {
		out, ct, ext, err := RenderReport(format, payload)
		if err != nil {
			t.Fatalf("RenderReport(%s) failed: %v", format, err)
		}
		if out == "" || ct == "" || ext == "" {
			t.Fatalf("RenderReport(%s) returned empty fields", format)
		}
		if strings.Contains(out, "secret123456789") {
			t.Fatalf("RenderReport(%s) leaked unmasked secret", format)
		}
		if format == "sarif" {
			var doc map[string]any
			if err := json.Unmarshal([]byte(out), &doc); err != nil {
				t.Fatalf("SARIF invalid JSON: %v", err)
			}
			if doc["version"] != "2.1.0" {
				t.Fatalf("expected SARIF 2.1.0, got %v", doc["version"])
			}
		}
	}
}

func TestCollectInfraSnapshot(t *testing.T) {
	snap := CollectInfraSnapshot(context.Background(), nil, nil)
	if snap.NumCPU <= 0 || snap.OS == "" || snap.GoGoroutines <= 0 {
		t.Fatalf("unexpected infra snapshot: %+v", snap)
	}
}
