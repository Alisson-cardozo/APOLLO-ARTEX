package secengine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/android"
)

// Engine manages bounded concurrent execution, cancellation, and persistence of real security tools.
type Engine struct {
	db      *sql.DB
	sem     chan struct{}
	mu      sync.Mutex
	cancels map[int64]context.CancelFunc
}

// New creates an ARTEX ENGINE instance with bounded concurrency.
func New(db *sql.DB, maxConcurrent int) *Engine {
	if maxConcurrent <= 0 {
		maxConcurrent = 3
	}
	return &Engine{
		db:      db,
		sem:     make(chan struct{}, maxConcurrent),
		cancels: make(map[int64]context.CancelFunc),
	}
}

// CancelScan stops an active scan execution if running.
func (e *Engine) CancelScan(scanID int64) bool {
	e.mu.Lock()
	cancel, ok := e.cancels[scanID]
	e.mu.Unlock()
	if ok && cancel != nil {
		cancel()
		return true
	}
	return false
}

func (e *Engine) registerCancel(scanID int64, cancel context.CancelFunc) {
	e.mu.Lock()
	e.cancels[scanID] = cancel
	e.mu.Unlock()
}

func (e *Engine) clearCancel(scanID int64) {
	e.mu.Lock()
	delete(e.cancels, scanID)
	e.mu.Unlock()
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func truncateTail(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[len(s)-max:]
}

func (e *Engine) recordEvidence(ctx context.Context, scanID int64, module, evType, title, content string) {
	if e.db == nil || content == "" {
		return
	}
	if len(content) > 256*1024 {
		content = content[:256*1024]
	}
	_, _ = e.db.ExecContext(ctx, `
		INSERT INTO security_evidence (scan_id, module, evidence_type, title, content, sha256)
		VALUES ($1, $2, $3, $4, $5, $6)
	`, scanID, module, evType, title, content, sha256Hex(content))
}

func (e *Engine) recordResult(ctx context.Context, scanID int64, resType, title string, data any) {
	if e.db == nil {
		return
	}
	b, _ := json.Marshal(data)
	_, _ = e.db.ExecContext(ctx, `
		INSERT INTO scan_results (scan_id, result_type, title, data_json)
		VALUES ($1, $2, $3, $4)
	`, scanID, resType, title, string(b))
}

func (e *Engine) recordVulnerability(ctx context.Context, scanID int64, targetID, deviceID *int64, module, title, severity, cve, desc, rec, evRef string) {
	if e.db == nil {
		return
	}
	_, _ = e.db.ExecContext(ctx, `
		INSERT INTO sec_vulnerabilities (
			scan_id, device_id, target_id, module, title, severity, cve, description, recommendation, evidence_ref
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`, scanID, deviceID, targetID, module, title, severity, cve, desc, rec, evRef)
}

func (e *Engine) recordToolExec(ctx context.Context, scanID *int64, toolKey string, params map[string]any, status string, exitCode int, dur time.Duration, stdout, stderr, errDetail string) {
	if e.db == nil {
		return
	}
	pBytes, _ := json.Marshal(params)
	now := time.Now().UTC()
	_, _ = e.db.ExecContext(ctx, `
		INSERT INTO tool_executions (
			scan_id, tool_key, params_json, status, exit_code, duration_ms, stdout_tail, stderr_tail, error_detail, finished_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`, scanID, toolKey, string(pBytes), status, exitCode, dur.Milliseconds(), truncateTail(stdout, 4096), truncateTail(stderr, 4096), errDetail, now)
	_, _ = e.db.ExecContext(ctx, `UPDATE tool_integrations SET last_run_at = $1 WHERE tool_key = $2`, now, toolKey)
}

// --- NMAP XML MODELS ---

type NmapRun struct {
	XMLName xml.Name   `xml:"nmaprun"`
	Scanner string     `xml:"scanner,attr"`
	Args    string     `xml:"args,attr"`
	Hosts   []NmapHost `xml:"host"`
}

type NmapHost struct {
	Status    NmapStatus    `xml:"status"`
	Addresses []NmapAddress `xml:"address"`
	Hostnames []NmapHostname `xml:"hostnames>hostname"`
	Ports     []NmapPort    `xml:"ports>port"`
}

type NmapStatus struct {
	State string `xml:"state,attr"`
}

type NmapAddress struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type NmapHostname struct {
	Name string `xml:"name,attr"`
}

type NmapPort struct {
	Protocol string      `xml:"protocol,attr"`
	PortID   int         `xml:"portid,attr"`
	State    NmapState   `xml:"state"`
	Service  NmapService `xml:"service"`
}

type NmapState struct {
	State string `xml:"state,attr"`
}

type NmapService struct {
	Name    string `xml:"name,attr"`
	Product string `xml:"product,attr"`
	Version string `xml:"version,attr"`
}

// ParsedPort summarizes one open port discovered by Nmap.
type ParsedPort struct {
	Host     string `json:"host"`
	Hostname string `json:"hostname,omitempty"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	State    string `json:"state"`
	Service  string `json:"service"`
	Product  string `json:"product,omitempty"`
	Version  string `json:"version,omitempty"`
}

// ParseNmapXML parses Nmap XML output into structured port findings.
func ParseNmapXML(raw []byte) ([]ParsedPort, error) {
	var run NmapRun
	if err := xml.Unmarshal(raw, &run); err != nil {
		return nil, fmt.Errorf("parse nmap xml: %w", err)
	}
	var ports []ParsedPort
	for _, h := range run.Hosts {
		addr := ""
		for _, a := range h.Addresses {
			if a.AddrType == "ipv4" || a.AddrType == "ipv6" || addr == "" {
				addr = a.Addr
			}
		}
		hname := ""
		if len(h.Hostnames) > 0 {
			hname = h.Hostnames[0].Name
		}
		for _, p := range h.Ports {
			if p.State.State != "open" {
				continue
			}
			ports = append(ports, ParsedPort{
				Host:     addr,
				Hostname: hname,
				Protocol: p.Protocol,
				Port:     p.PortID,
				State:    p.State.State,
				Service:  p.Service.Name,
				Product:  p.Service.Product,
				Version:  p.Service.Version,
			})
		}
	}
	return ports, nil
}

// RunNmapScan executes a bounded, parameterized, non-destructive Nmap scan against an authorized target.
func (e *Engine) RunNmapScan(ctx context.Context, scanID int64, target *AuthorizedTarget, hostTarget, profile string) error {
	select {
	case e.sem <- struct{}{}:
		defer func() { <-e.sem }()
	case <-ctx.Done():
		return ctx.Err()
	}

	host := ExtractHost(hostTarget)
	if _, err := ValidateSafeTarget(host); err != nil {
		return err
	}

	binPath, err := exec.LookPath("nmap")
	if err != nil {
		return errors.New("nmap não encontrado no ambiente")
	}

	// Strictly allowlisted non-destructive profiles — zero arbitrary flags from frontend.
	var args []string
	switch profile {
	case "service_detection":
		args = []string{"-sT", "-sV", "--version-light", "-Pn", "--top-ports", "100", "-T3", "--max-retries", "2", "--host-timeout", "90s", "-oX", "-", host}
	case "web_ports":
		args = []string{"-sT", "-sV", "--version-light", "-Pn", "-p", "80,443,3000,5000,8000,8080,8443,8787,8888", "-T3", "--max-retries", "2", "--host-timeout", "60s", "-oX", "-", host}
	default:
		profile = "quick_top100"
		args = []string{"-sT", "-Pn", "--top-ports", "100", "-T3", "--max-retries", "2", "--host-timeout", "60s", "-oX", "-", host}
	}

	runCtx, cancel := context.WithTimeout(ctx, 110*time.Second)
	e.registerCancel(scanID, cancel)
	defer func() {
		cancel()
		e.clearCancel(scanID)
	}()

	now := time.Now().UTC()
	_, _ = e.db.ExecContext(ctx, `UPDATE security_scans SET status = 'running', started_at = $1 WHERE id = $2`, now, scanID)

	start := time.Now()
	cmd := exec.CommandContext(runCtx, binPath, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	dur := time.Since(start)

	exitCode := 0
	status := "completed"
	errMsg := ""
	if runErr != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			status = "timeout"
			errMsg = "tempo limite da varredura Nmap excedido"
		} else if errors.Is(runCtx.Err(), context.Canceled) {
			status = "cancelled"
			errMsg = "varredura cancelada pelo operador"
		} else {
			status = "failed"
			errMsg = runErr.Error()
		}
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			exitCode = ee.ExitCode()
		}
	}

	e.recordToolExec(ctx, &scanID, "nmap", map[string]any{"host": host, "profile": profile}, status, exitCode, dur, stdout.String(), stderr.String(), errMsg)

	if runErr != nil {
		_, _ = e.db.ExecContext(ctx, `UPDATE security_scans SET status = $1, error_message = $2, finished_at = now() WHERE id = $3`, status, errMsg, scanID)
		return fmt.Errorf("nmap: %s", errMsg)
	}

	e.recordEvidence(ctx, scanID, "network_scanner", "nmap_xml", fmt.Sprintf("Saída XML Nmap (%s)", host), stdout.String())

	ports, parseErr := ParseNmapXML(stdout.Bytes())
	if parseErr != nil {
		_, _ = e.db.ExecContext(ctx, `UPDATE security_scans SET status = 'failed', error_message = $1, finished_at = now() WHERE id = $2`, parseErr.Error(), scanID)
		return parseErr
	}

	// Register discovered hosts into sec_devices as 'discovered' (never auto-authorized for control).
	seenHosts := map[string]bool{}
	exposedSensitive := map[int]string{
		21: "FTP sem criptografia", 23: "Telnet em texto claro", 445: "SMB exposto",
		3306: "MySQL exposto", 5432: "PostgreSQL exposto", 6379: "Redis exposto", 27017: "MongoDB exposto",
	}
	for _, p := range ports {
		e.recordResult(ctx, scanID, "open_port", fmt.Sprintf("%s:%d/%s (%s)", p.Host, p.Port, p.Protocol, p.Service), p)
		if p.Host != "" && !seenHosts[p.Host] {
			seenHosts[p.Host] = true
			uid := "net-" + strings.ReplaceAll(p.Host, ":", "-")
			name := p.Hostname
			if name == "" {
				name = p.Host
			}
			_, _ = e.db.ExecContext(ctx, `
				INSERT INTO sec_devices (project_id, target_id, device_uid, name, platform, ip_address, connection_state, auth_state, last_audit_at)
				VALUES ($1, $2, $3, $4, 'network', $5, 'online', 'discovered', now())
				ON CONFLICT (device_uid) DO UPDATE SET
					connection_state = 'online',
					last_audit_at = now(),
					updated_at = now()
			`, target.ProjectID, target.ID, uid, name, p.Host)
		}
		if label, risky := exposedSensitive[p.Port]; risky {
			e.recordVulnerability(ctx, scanID, &target.ID, nil, "network_scanner",
				fmt.Sprintf("Serviço sensível exposto: %s (porta %d)", label, p.Port),
				"high", "",
				fmt.Sprintf("A porta %d/%s (%s %s) respondeu aberta no host %s.", p.Port, p.Protocol, p.Service, p.Version, p.Host),
				"Restringir acesso por firewall/VPN, desabilitar protocolos legados sem criptografia e limitar bind para loopback/rede interna.",
				fmt.Sprintf("nmap:%s:%d", p.Host, p.Port))
		}
	}

	summary := fmt.Sprintf("Nmap (%s) concluído em %s: %d porta(s) aberta(s) em %d host(s).", profile, dur.Round(time.Millisecond), len(ports), max(1, len(seenHosts)))
	_, _ = e.db.ExecContext(ctx, `UPDATE security_scans SET status = 'completed', summary = $1, finished_at = now() WHERE id = $2`, summary, scanID)
	return nil
}

// RunWebAudit executes real non-destructive HTTP security headers + TLS checks and optional Nuclei passive templates.
func (e *Engine) RunWebAudit(ctx context.Context, scanID int64, target *AuthorizedTarget, rawURL string, runNuclei bool) error {
	select {
	case e.sem <- struct{}{}:
		defer func() { <-e.sem }()
	case <-ctx.Done():
		return ctx.Err()
	}

	targetURL := strings.TrimSpace(rawURL)
	if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
		targetURL = "https://" + targetURL
	}
	if _, err := ValidateSafeTarget(targetURL); err != nil {
		return err
	}

	runCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	e.registerCancel(scanID, cancel)
	defer func() {
		cancel()
		e.clearCancel(scanID)
	}()

	_, _ = e.db.ExecContext(ctx, `UPDATE security_scans SET status = 'running', started_at = now() WHERE id = $1`, scanID)

	// 1. Real HTTP + TLS posture inspection in Go
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS10},
		},
	}
	req, err := http.NewRequestWithContext(runCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		_, _ = e.db.ExecContext(ctx, `UPDATE security_scans SET status = 'failed', error_message = $1, finished_at = now() WHERE id = $2`, err.Error(), scanID)
		return err
	}
	req.Header.Set("User-Agent", "Apollo-ARTEX-SecurityAudit/1.0")

	start := time.Now()
	resp, err := client.Do(req)
	httpDur := time.Since(start)
	if err != nil {
		e.recordToolExec(ctx, &scanID, "httpx", map[string]any{"url": targetURL}, "failed", 1, httpDur, "", "", err.Error())
		_, _ = e.db.ExecContext(ctx, `UPDATE security_scans SET status = 'failed', error_message = $1, finished_at = now() WHERE id = $2`, err.Error(), scanID)
		return err
	}
	defer resp.Body.Close()
	_, _ = io.CopyN(io.Discard, resp.Body, 64*1024)

	headersMap := map[string]string{}
	for k, vals := range resp.Header {
		headersMap[k] = strings.Join(vals, "; ")
	}
	tlsInfo := map[string]any{"https": resp.TLS != nil}
	findingsCount := 0
	if resp.TLS != nil {
		tlsInfo["version"] = tlsVersionName(resp.TLS.Version)
		if len(resp.TLS.PeerCertificates) > 0 {
			cert := resp.TLS.PeerCertificates[0]
			tlsInfo["subject"] = cert.Subject.CommonName
			tlsInfo["not_after"] = cert.NotAfter.Format(time.RFC3339)
			if time.Now().After(cert.NotAfter) {
				findingsCount++
				e.recordVulnerability(ctx, scanID, &target.ID, nil, "web_security",
					"Certificado TLS expirado", "high", "",
					fmt.Sprintf("O certificado de %s expirou em %s.", targetURL, cert.NotAfter.Format(time.RFC3339)),
					"Renovar o certificado TLS imediatamente e automatizar renovação via ACME/Let's Encrypt.", "tls:expired")
			}
		}
		if resp.TLS.Version < tls.VersionTLS12 {
			findingsCount++
			e.recordVulnerability(ctx, scanID, &target.ID, nil, "web_security",
				"Protocolo TLS obsoleto negociado", "medium", "",
				fmt.Sprintf("O servidor negociou %s em %s.", tlsVersionName(resp.TLS.Version), targetURL),
				"Desabilitar TLS 1.0/1.1 e exigir TLS 1.2 ou TLS 1.3.", "tls:version")
		}
	} else {
		findingsCount++
		e.recordVulnerability(ctx, scanID, &target.ID, nil, "web_security",
			"Aplicação acessível sem HTTPS", "medium", "",
			fmt.Sprintf("A URL %s respondeu sem criptografia TLS.", targetURL),
			"Habilitar HTTPS com redirecionamento automático 301 e cabeçalho Strict-Transport-Security.", "http:no-tls")
	}

	requiredHeaders := []struct {
		key  string
		sev  string
		rec  string
	}{
		{"Strict-Transport-Security", "medium", "Adicionar 'Strict-Transport-Security: max-age=31536000; includeSubDomains' em respostas HTTPS."},
		{"Content-Security-Policy", "medium", "Definir política CSP restritiva para mitigar XSS e injeção de scripts."},
		{"X-Content-Type-Options", "low", "Adicionar 'X-Content-Type-Options: nosniff'."},
		{"X-Frame-Options", "low", "Adicionar 'X-Frame-Options: DENY' ou 'SAMEORIGIN' (ou frame-ancestors na CSP)."},
	}
	for _, rh := range requiredHeaders {
		if resp.Header.Get(rh.key) == "" {
			if rh.key == "Strict-Transport-Security" && resp.TLS == nil {
				continue
			}
			findingsCount++
			e.recordVulnerability(ctx, scanID, &target.ID, nil, "web_security",
				fmt.Sprintf("Cabeçalho de segurança ausente: %s", rh.key), rh.sev, "",
				fmt.Sprintf("A resposta HTTP %d de %s não incluiu o cabeçalho %s.", resp.StatusCode, targetURL, rh.key),
				rh.rec, "header:"+rh.key)
		}
	}
	if resp.Header.Get("Access-Control-Allow-Origin") == "*" && strings.EqualFold(resp.Header.Get("Access-Control-Allow-Credentials"), "true") {
		findingsCount++
		e.recordVulnerability(ctx, scanID, &target.ID, nil, "api_security",
			"CORS permissivo com credenciais", "high", "",
			"Access-Control-Allow-Origin: * combinado com Access-Control-Allow-Credentials: true.",
			"Restringir Access-Control-Allow-Origin a uma lista explícita de origens confiáveis.", "header:cors")
	}

	snapshot := map[string]any{
		"url":         targetURL,
		"status_code": resp.StatusCode,
		"tls":         tlsInfo,
		"headers":     headersMap,
	}
	e.recordResult(ctx, scanID, "http_tls_audit", fmt.Sprintf("Auditoria HTTP/TLS (%d)", resp.StatusCode), snapshot)
	snapJSON, _ := json.MarshalIndent(snapshot, "", "  ")
	e.recordEvidence(ctx, scanID, "web_security", "http_headers", fmt.Sprintf("Cabeçalhos & TLS — %s", targetURL), string(snapJSON))
	e.recordToolExec(ctx, &scanID, "httpx", map[string]any{"url": targetURL}, "completed", 0, httpDur, string(snapJSON), "", "")

	// 2. Optional real Nuclei non-destructive scan (headers/misconfig/ssl/tech)
	nucleiHits := 0
	if runNuclei {
		if bin, err := exec.LookPath("nuclei"); err == nil {
			nArgs := []string{"-u", targetURL, "-tags", "headers,ssl,misconfig,exposure", "-severity", "low,medium,high,critical", "-jsonl", "-silent", "-duc", "-rl", "15", "-timeout", "8", "-mhe", "5"}
			nStart := time.Now()
			cmd := exec.CommandContext(runCtx, bin, nArgs...)
			var nOut, nErr bytes.Buffer
			cmd.Stdout = &nOut
			cmd.Stderr = &nErr
			err := cmd.Run()
			nDur := time.Since(nStart)
			st := "completed"
			code := 0
			errText := ""
			if err != nil {
				st = "failed"
				errText = err.Error()
				var ee *exec.ExitError
				if errors.As(err, &ee) {
					code = ee.ExitCode()
				}
			}
			e.recordToolExec(ctx, &scanID, "nuclei", map[string]any{"url": targetURL, "tags": "headers,ssl,misconfig,exposure"}, st, code, nDur, nOut.String(), nErr.String(), errText)
			if nOut.Len() > 0 {
				e.recordEvidence(ctx, scanID, "web_security", "nuclei_jsonl", fmt.Sprintf("Nuclei JSONL — %s", targetURL), nOut.String())
				sc := bufio.NewScanner(bytes.NewReader(nOut.Bytes()))
				for sc.Scan() {
					var item struct {
						TemplateID string `json:"template-id"`
						MatchedAt  string `json:"matched-at"`
						Info       struct {
							Name        string `json:"name"`
							Severity    string `json:"severity"`
							Description string `json:"description"`
							Remediation string `json:"remediation"`
						} `json:"info"`
					}
					if json.Unmarshal(sc.Bytes(), &item) == nil && item.Info.Name != "" {
						nucleiHits++
						findingsCount++
						sev := normalizeSeverity(item.Info.Severity)
						e.recordResult(ctx, scanID, "nuclei_finding", item.Info.Name, item)
						e.recordVulnerability(ctx, scanID, &target.ID, nil, "web_security",
							item.Info.Name, sev, "", item.Info.Description, item.Info.Remediation, "nuclei:"+item.TemplateID)
					}
				}
			}
		}
	}

	summary := fmt.Sprintf("Auditoria Web/API concluída em %s (HTTP %d): %d achado(s) registrados (%d via Nuclei).", targetURL, resp.StatusCode, findingsCount, nucleiHits)
	_, _ = e.db.ExecContext(ctx, `UPDATE security_scans SET status = 'completed', summary = $1, finished_at = now() WHERE id = $2`, summary, scanID)
	return nil
}

// RunAPKStaticAnalysis runs ARTEX's real deterministic Go Android static analyzer on uploaded APK bytes.
func (e *Engine) RunAPKStaticAnalysis(ctx context.Context, scanID int64, target *AuthorizedTarget, filename string, apkBytes []byte) (map[string]any, error) {
	tmp, err := os.CreateTemp("", "apollo-apk-*.apk")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(apkBytes); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	_ = tmp.Close()

	_, _ = e.db.ExecContext(ctx, `UPDATE security_scans SET status = 'running', started_at = now() WHERE id = $1`, scanID)
	start := time.Now()
	surface, err := android.ParseAPK(tmpPath)
	dur := time.Since(start)
	if err != nil {
		e.recordToolExec(ctx, &scanID, "android_native", map[string]any{"file": filename}, "failed", 1, dur, "", "", err.Error())
		_, _ = e.db.ExecContext(ctx, `UPDATE security_scans SET status = 'failed', error_message = $1, finished_at = now() WHERE id = $2`, err.Error(), scanID)
		return nil, err
	}

	rawJSON, _ := json.MarshalIndent(surface, "", "  ")
	e.recordEvidence(ctx, scanID, "android_security", "apk_surface_json", fmt.Sprintf("Análise Estática APK — %s", filename), string(rawJSON))
	e.recordResult(ctx, scanID, "apk_surface", fmt.Sprintf("APK %s (%s)", surface.App.Package, surface.App.VersionName), surface)
	e.recordToolExec(ctx, &scanID, "android_native", map[string]any{"file": filename, "package": surface.App.Package}, "completed", 0, dur, string(rawJSON), "", "")

	var targetID *int64
	if target != nil {
		targetID = &target.ID
	}

	findings := 0
	if surface.App.Debuggable != nil && *surface.App.Debuggable {
		findings++
		e.recordVulnerability(ctx, scanID, targetID, nil, "android_security",
			"APK com android:debuggable=true", "high", "",
			fmt.Sprintf("O pacote %s permite depuração em tempo de execução.", surface.App.Package),
			"Definir android:debuggable=\"false\" em builds de produção.", "apk:debuggable")
	}
	if surface.App.AllowBackup != nil && *surface.App.AllowBackup {
		findings++
		e.recordVulnerability(ctx, scanID, targetID, nil, "android_security",
			"APK com android:allowBackup=true", "medium", "",
			fmt.Sprintf("O pacote %s permite extração de dados via backup ADB.", surface.App.Package),
			"Definir android:allowBackup=\"false\" ou configurar dataExtractionRules restritivas.", "apk:allowBackup")
	}
	if surface.App.UsesCleartext != nil && *surface.App.UsesCleartext {
		findings++
		e.recordVulnerability(ctx, scanID, targetID, nil, "android_security",
			"APK permite tráfego HTTP em texto claro (usesCleartextTraffic)", "medium", "",
			fmt.Sprintf("O pacote %s permite conexões HTTP sem TLS.", surface.App.Package),
			"Definir usesCleartextTraffic=\"false\" e aplicar network_security_config com HTTPS obrigatório.", "apk:cleartext")
	}

	exportedUnprotected := 0
	for _, c := range surface.Components {
		if c.ExportedEffective && c.Permission == "" && c.Type != "activity" {
			exportedUnprotected++
		}
	}
	if exportedUnprotected > 0 {
		findings++
		e.recordVulnerability(ctx, scanID, targetID, nil, "android_security",
			fmt.Sprintf("%d componente(s) Android exportado(s) sem permissão explícita", exportedUnprotected), "medium", "",
			fmt.Sprintf("Foram encontrados %d services/receivers/providers exportados sem permissão em %s.", exportedUnprotected, surface.App.Package),
			"Definir android:exported=\"false\" para componentes internos ou exigir permissão signature.", "apk:exported")
	}

	summary := fmt.Sprintf("Análise estática concluída para %s (%s): %d componentes, %d permissões, %d achados.",
		surface.App.Package, filename, len(surface.Components), len(surface.Permissions), findings)
	_, _ = e.db.ExecContext(ctx, `UPDATE security_scans SET status = 'completed', summary = $1, finished_at = now() WHERE id = $2`, summary, scanID)

	return map[string]any{
		"package":          surface.App.Package,
		"version_name":     surface.App.VersionName,
		"min_sdk":          surface.App.MinSDK,
		"target_sdk":       surface.App.TargetSDK,
		"debuggable":       surface.App.Debuggable,
		"allow_backup":     surface.App.AllowBackup,
		"uses_cleartext":   surface.App.UsesCleartext,
		"permissions":      len(surface.Permissions),
		"components":       len(surface.Components),
		"findings_created": findings,
		"sha256":           surface.APK.SHA256,
	}, nil
}

// RunLocalLinuxPosture executes a real read-only posture check on the local Linux runtime.
func (e *Engine) RunLocalLinuxPosture(ctx context.Context, scanID int64) (map[string]any, error) {
	_, _ = e.db.ExecContext(ctx, `UPDATE security_scans SET status = 'running', started_at = now() WHERE id = $1`, scanID)
	osRelease, _ := os.ReadFile("/etc/os-release")
	kernel, _ := os.ReadFile("/proc/version")
	hostname, _ := os.Hostname()
	ifaces, hasWifi := DetectNetworkInterfaces()

	osqueryAvailable := false
	osqueryVer := ""
	if p, err := exec.LookPath("osqueryi"); err == nil {
		osqueryAvailable = true
		osqueryVer, _ = runVersionProbe(ctx, p, []string{"--version"})
	}

	// Count listening TCP sockets from /proc/net/tcp (read-only)
	listeningPorts := []int{}
	if rawTCP, err := os.ReadFile("/proc/net/tcp"); err == nil {
		lines := strings.Split(string(rawTCP), "\n")
		seen := map[int]bool{}
		for i, line := range lines {
			if i == 0 || strings.TrimSpace(line) == "" {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 4 && fields[3] == "0A" { // TCP_LISTEN
				parts := strings.Split(fields[1], ":")
				if len(parts) == 2 {
					var port int
					_, _ = fmt.Sscanf(parts[1], "%X", &port)
					if port > 0 && !seen[port] {
						seen[port] = true
						listeningPorts = append(listeningPorts, port)
					}
				}
			}
		}
	}

	data := map[string]any{
		"hostname":           hostname,
		"kernel":             strings.TrimSpace(string(kernel)),
		"os_release":         strings.TrimSpace(string(osRelease)),
		"listening_tcp":      listeningPorts,
		"interfaces_count":   len(ifaces),
		"wireless_detected":  hasWifi,
		"osquery_available":  osqueryAvailable,
		"osquery_version":    osqueryVer,
		"isolation_uid":      os.Getuid(),
		"checked_at":         time.Now().UTC().Format(time.RFC3339),
	}

	raw, _ := json.MarshalIndent(data, "", "  ")
	e.recordResult(ctx, scanID, "linux_posture", fmt.Sprintf("Postura Linux — %s", hostname), data)
	e.recordEvidence(ctx, scanID, "linux_security", "linux_posture_json", fmt.Sprintf("Inventário Read-Only — %s", hostname), string(raw))
	summary := fmt.Sprintf("Auditoria read-only em %s concluída: %d porta(s) TCP em escuta, %d interface(s) de rede.", hostname, len(listeningPorts), len(ifaces))
	_, _ = e.db.ExecContext(ctx, `UPDATE security_scans SET status = 'completed', summary = $1, finished_at = now() WHERE id = $2`, summary, scanID)
	return data, nil
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high", "medium", "low", "info":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return "info"
	}
}

// CheckTCPHost checks whether a host:port responds (used by Remote Support Lab RustDesk server probe).
func CheckTCPHost(ctx context.Context, addr string) (bool, string) {
	a := strings.TrimSpace(addr)
	if a == "" {
		return false, "não configurado"
	}
	if !strings.Contains(a, ":") {
		a += ":21116"
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", a)
	if err != nil {
		return false, err.Error()
	}
	_ = conn.Close()
	return true, "conectado"
}
