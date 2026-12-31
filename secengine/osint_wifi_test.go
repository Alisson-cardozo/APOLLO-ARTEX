package secengine

import (
	"encoding/binary"
	"testing"
)

func TestValidateOSINTUsernameAndSherlockParser(t *testing.T) {
	if _, err := ValidateOSINTUsername("empresa_oficial"); err != nil {
		t.Fatalf("expected valid username: %v", err)
	}
	for _, bad := range []string{"", "-h", "user;id", "../etc", "has space"} {
		if _, err := ValidateOSINTUsername(bad); err == nil {
			t.Errorf("expected bad username %q to be rejected", bad)
		}
	}
	raw := "[*] Checking username acme\n[+] GitHub: https://github.com/acme\n[+] Reddit: https://www.reddit.com/user/acme\n"
	found := ParseSherlockOutput(raw)
	if len(found) != 2 || found[0].Platform != "GitHub" {
		t.Fatalf("unexpected sherlock parse result: %+v", found)
	}
}

func TestValidateApprovedLocalApp(t *testing.T) {
	if _, err := ValidateApprovedLocalApp("Meu App Homologacao", "http://127.0.0.1:3000"); err != nil {
		t.Fatalf("expected valid local app: %v", err)
	}
	if _, err := ValidateApprovedLocalApp("Fake Phishing Page", "http://127.0.0.1:8080"); err == nil {
		t.Fatal("phishing app name must be rejected")
	}
	if _, err := ValidateApprovedLocalApp("External Site", "https://example.com"); err == nil {
		t.Fatal("external non-local URL must be rejected")
	}
}

func TestEvaluateWifiEvilTwinAndDowngrade(t *testing.T) {
	baselines := []WifiBaseline{{
		ID:                 1,
		SSID:               "Corp-WiFi",
		ExpectedBSSID:      "AA:BB:CC:DD:EE:01",
		ExpectedEncryption: "WPA3-SAE",
		ExpectedChannel:    36,
	}}

	// Legitimate AP
	cls, alerts := EvaluateWifiObservation(WifiObservation{
		SSID: "Corp-WiFi", BSSID: "aa:bb:cc:dd:ee:01", Encryption: "WPA3-SAE", Channel: 36, SignalDBM: -48,
	}, baselines)
	if cls != "known" || len(alerts) != 0 {
		t.Fatalf("expected known AP with 0 alerts, got cls=%s alerts=%+v", cls, alerts)
	}

	// Duplicate SSID with unknown BSSID -> Evil Twin alert
	cls, alerts = EvaluateWifiObservation(WifiObservation{
		SSID: "Corp-WiFi", BSSID: "DE:AD:BE:EF:00:99", Encryption: "OPEN", Channel: 6, SignalDBM: -32, IsLabData: true,
	}, baselines)
	if cls != "evil_twin_suspected" || len(alerts) == 0 || alerts[0].AlertType != "evil_twin_suspected" {
		t.Fatalf("expected evil_twin_suspected alert, got cls=%s alerts=%+v", cls, alerts)
	}

	// Same BSSID but encryption downgraded to OPEN
	cls, alerts = EvaluateWifiObservation(WifiObservation{
		SSID: "Corp-WiFi", BSSID: "AA:BB:CC:DD:EE:01", Encryption: "OPEN", Channel: 36,
	}, baselines)
	if cls != "suspicious" || len(alerts) == 0 || alerts[0].AlertType != "encryption_downgrade" {
		t.Fatalf("expected encryption_downgrade alert, got cls=%s alerts=%+v", cls, alerts)
	}
}

func TestParseForensicsArtifacts(t *testing.T) {
	// 1. Minimal valid PCAP (24-byte global header + 1 16-byte pkt header + 4 bytes payload)
	pcap := make([]byte, 24+16+4)
	binary.LittleEndian.PutUint32(pcap[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint32(pcap[24+8:24+12], 4)
	res, err := ParseForensicsArtifact("wireshark_pcap", pcap)
	if err != nil || res.FormatDetected != "pcap" || res.EventsParsed != 1 {
		t.Fatalf("PCAP parse failed: res=%+v err=%v", res, err)
	}

	// 2. Suricata eve.json
	eve := []byte(`{"event_type":"alert","alert":{"signature":"ET SCAN Potential SSH Scan"}}` + "\n" + `{"event_type":"dns"}` + "\n")
	res, err = ParseForensicsArtifact("suricata_eve", eve)
	if err != nil || res.EventsParsed != 2 || res.AnomaliesFound != 1 {
		t.Fatalf("Suricata parse failed: res=%+v err=%v", res, err)
	}

	// 3. Zeek conn.log
	zeek := []byte("#fields\tts\tuid\tid.orig_h\tconn_state\n1700000000\tC1\t10.0.0.5\tS0\n1700000001\tC2\t10.0.0.6\tSF\n")
	res, err = ParseForensicsArtifact("zeek_log", zeek)
	if err != nil || res.EventsParsed != 2 || res.AnomaliesFound != 1 {
		t.Fatalf("Zeek parse failed: res=%+v err=%v", res, err)
	}
}
