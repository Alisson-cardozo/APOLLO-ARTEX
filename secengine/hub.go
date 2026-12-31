package secengine

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

// CentralToolEntry describes a tool in the unified Central Tool Registry consumed by UI and AI.
type CentralToolEntry struct {
	Key                 string   `json:"key"`
	Name                string   `json:"name"`
	Version             string   `json:"version"`
	Category            string   `json:"category"`
	RepoURL             string   `json:"repo_url"`
	License             string   `json:"license"`
	Status              string   `json:"status"`
	Available           bool     `json:"available"`
	AutoRunnable        bool     `json:"auto_runnable"`
	AssetTypes          []string `json:"asset_types"`
	SupportedParams     []string `json:"supported_params"`
	Dependencies        string   `json:"dependencies"`
	Compatibility       string   `json:"compatibility"`
	RequiredPermissions string   `json:"required_permissions"`
	LastError           string   `json:"last_error,omitempty"`
}

type toolCapabilityMeta struct {
	AssetTypes   []string
	Params       []string
	Perms        string
	AutoRunnable bool
}

var capabilityRegistry = map[string]toolCapabilityMeta{
	"nmap": {
		AssetTypes:   []string{"ip", "domain", "lab_env", "device"},
		Params:       []string{"profile: quick_top100 | service_versions | host_discovery"},
		Perms:        "network_scan (não destrutivo)",
		AutoRunnable: true,
	},
	"nuclei": {
		AssetTypes:   []string{"url", "domain", "lab_env"},
		Params:       []string{"templates: safe_http_tls_misconfig", "rate_limit: <= 25 req/s"},
		Perms:        "web_audit (templates não destrutivos)",
		AutoRunnable: true,
	},
	"httpx": {
		AssetTypes:   []string{"url", "domain", "lab_env"},
		Params:       []string{"headers_audit: true", "tls_check: true"},
		Perms:        "web_audit (somente leitura HTTP/TLS)",
		AutoRunnable: true,
	},
	"tls_native": {
		AssetTypes:   []string{"domain", "url", "ip", "lab_env"},
		Params:       []string{"port: 443 (padrão)"},
		Perms:        "web_audit (handshake TLS somente leitura)",
		AutoRunnable: true,
	},
	"android_native": {
		AssetTypes:   []string{"app", "file"},
		Params:       []string{"upload_apk: arquivo .apk via aba Android Lab"},
		Perms:        "android_audit (análise estática offline)",
		AutoRunnable: false,
	},
	"sherlock": {
		AssetTypes:   []string{"domain", "repository", "app"},
		Params:       []string{"username: identificador público da marca/empresa"},
		Perms:        "osint_public (perfis públicos autorizados)",
		AutoRunnable: true,
	},
	"maigret": {
		AssetTypes:   []string{"domain", "repository"},
		Params:       []string{"username: identificador público"},
		Perms:        "osint_public (requer CLI maigret instalado)",
		AutoRunnable: true,
	},
	"osquery": {
		AssetTypes:   []string{"machine_id", "device", "ip"},
		Params:       []string{"linux_posture: local read-only | windows_agent"},
		Perms:        "host_audit (somente leitura de postura)",
		AutoRunnable: true,
	},
	"kismet": {
		AssetTypes:   []string{"ssid", "bssid", "mac"},
		Params:       []string{"kismet_url: ARTEX_KISMET_URL", "baseline_check: true"},
		Perms:        "wifi_monitor (passivo/defensivo — exige adaptador nl80211 em Linux)",
		AutoRunnable: false,
	},
	"wireshark": {
		AssetTypes:   []string{"file"},
		Params:       []string{"upload_pcap: .pcap / .pcapng em Wi-Fi & Forense"},
		Perms:        "forensics_read (cadeia de custódia SHA-256)",
		AutoRunnable: false,
	},
	"suricata": {
		AssetTypes:   []string{"file", "ip"},
		Params:       []string{"upload_eve: eve.json em Wi-Fi & Forense"},
		Perms:        "forensics_ids (detecção passiva)",
		AutoRunnable: false,
	},
	"zeek": {
		AssetTypes:   []string{"file", "ip"},
		Params:       []string{"upload_zeek: conn.log / notice.log em Wi-Fi & Forense"},
		Perms:        "forensics_nsm (análise passiva de logs)",
		AutoRunnable: false,
	},
	"ngrok_sdk": {
		AssetTypes:   []string{"url", "lab_env"},
		Params:       []string{"approved_app_id", "ttl_minutes: 5..1440"},
		Perms:        "link_management (somente apps locais pré-aprovados)",
		AutoRunnable: false,
	},
}

// BuildCentralToolRegistry returns the live unified catalog of every registered tool in Olho de Zeus.
func BuildCentralToolRegistry(ctx context.Context, db *sql.DB) []CentralToolEntry {
	probed := make([]ToolStatus, 0, len(DefaultToolCatalog))
	for _, spec := range DefaultToolCatalog {
		probed = append(probed, ProbeTool(ctx, spec))
	}
	if db != nil {
		for _, st := range probed {
			_, _ = db.ExecContext(ctx, `
				INSERT INTO tool_integrations (tool_key, name, category, repo_url, license, integration_mode, status, version, executable_path, endpoint_url, dependencies, hardware_notes, last_checked_at, last_error)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,NOW(),$13)
				ON CONFLICT (tool_key) DO UPDATE SET
					name=EXCLUDED.name, category=EXCLUDED.category, status=EXCLUDED.status,
					version=EXCLUDED.version, executable_path=EXCLUDED.executable_path,
					endpoint_url=EXCLUDED.endpoint_url, dependencies=EXCLUDED.dependencies,
					hardware_notes=EXCLUDED.hardware_notes, last_checked_at=NOW(), last_error=EXCLUDED.last_error`,
				st.ToolKey, st.Name, st.Category, st.RepoURL, st.License, st.IntegrationMode,
				st.Status, st.Version, st.ExecutablePath, st.EndpointURL, st.Dependencies, st.HardwareNotes, st.LastError)
		}
	}

	out := make([]CentralToolEntry, 0, len(probed))
	for _, st := range probed {
		meta, ok := capabilityRegistry[st.ToolKey]
		if !ok {
			meta = toolCapabilityMeta{
				AssetTypes:   []string{"url", "domain", "ip", "repository", "lab_env"},
				Params:       []string{"adapter: controlado via serviço/CLI oficial"},
				Perms:        "authorized_scope_required",
				AutoRunnable: false,
			}
		}
		out = append(out, CentralToolEntry{
			Key:                 st.ToolKey,
			Name:                st.Name,
			Version:             st.Version,
			Category:            st.Category,
			RepoURL:             st.RepoURL,
			License:             st.License,
			Status:              st.Status,
			Available:           st.Status == "available",
			AutoRunnable:        meta.AutoRunnable && st.Status == "available",
			AssetTypes:          meta.AssetTypes,
			SupportedParams:     meta.Params,
			Dependencies:        st.Dependencies,
			Compatibility:       st.HardwareNotes,
			RequiredPermissions: meta.Perms,
			LastError:           st.LastError,
		})
	}
	return out
}

// HubLogLine is one timestamped real execution log line stored in oz_hub_tasks.logs_json.
type HubLogLine struct {
	Time    string `json:"time"`
	Tool    string `json:"tool"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

// HubToolResult captures the real structured output of one controlled tool adapter run.
type HubToolResult struct {
	Tool       string `json:"tool"`
	Status     string `json:"status"`
	DurationMs int64  `json:"duration_ms"`
	Summary    string `json:"summary"`
	Data       any    `json:"data,omitempty"`
	Error      string `json:"error,omitempty"`
}

// HubRunner orchestrates bounded, cancellable execution of allowlisted tool adapters for oz_hub_tasks.
type HubRunner struct {
	mu      sync.Mutex
	cancels map[int64]context.CancelFunc
}

func NewHubRunner() *HubRunner {
	return &HubRunner{cancels: make(map[int64]context.CancelFunc)}
}

func (r *HubRunner) Cancel(taskID int64) bool {
	r.mu.Lock()
	cancel, ok := r.cancels[taskID]
	r.mu.Unlock()
	if ok && cancel != nil {
		cancel()
		return true
	}
	return false
}

// StartHubTask runs selected allowlisted tools sequentially via controlled backend adapters (NEVER arbitrary shell).
func (r *HubRunner) StartHubTask(
	db *sql.DB,
	secEng *Engine,
	taskID int64,
	authTarget *AuthorizedTarget,
	assetType string,
	assetValue string,
	tools []string,
	params map[string]string,
) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	r.mu.Lock()
	r.cancels[taskID] = cancel
	r.mu.Unlock()

	go func() {
		defer func() {
			cancel()
			r.mu.Lock()
			delete(r.cancels, taskID)
			r.mu.Unlock()
		}()

		started := time.Now().UTC()
		logs := []HubLogLine{{
			Time:    started.Format(time.RFC3339),
			Tool:    "hub",
			Level:   "info",
			Message: fmt.Sprintf("Tarefa #%d iniciada sobre ativo autorizado %s (%s) com %d ferramenta(s).", taskID, assetValue, assetType, len(tools)),
		}}
		results := make([]HubToolResult, 0, len(tools))
		totalFindings := 0

		persist := func(status string, pct int, curTool string, errMsg string, done bool) {
			lBytes, _ := json.Marshal(logs)
			rBytes, _ := json.Marshal(results)
			dur := time.Since(started).Milliseconds()
			if done {
				_, _ = db.Exec(`
					UPDATE oz_hub_tasks
					SET status=$2, progress_pct=$3, current_tool=$4, logs_json=$5::jsonb, results_json=$6::jsonb,
					    findings_count=$7, error_message=$8, completed_at=NOW(), duration_ms=$9
					WHERE id=$1`,
					taskID, status, pct, curTool, string(lBytes), string(rBytes), totalFindings, errMsg, dur)
			} else {
				_, _ = db.Exec(`
					UPDATE oz_hub_tasks
					SET status=$2, progress_pct=$3, current_tool=$4, logs_json=$5::jsonb, results_json=$6::jsonb,
					    findings_count=$7, started_at=COALESCE(started_at, NOW()), duration_ms=$8
					WHERE id=$1`,
					taskID, status, pct, curTool, string(lBytes), string(rBytes), totalFindings, dur)
			}
		}

		persist("running", 5, "", "", false)

		if len(tools) == 0 {
			logs = append(logs, HubLogLine{Time: time.Now().UTC().Format(time.RFC3339), Tool: "hub", Level: "warn", Message: "Nenhuma ferramenta selecionada para execução automática."})
			persist("completed", 100, "", "", true)
			return
		}

		for idx, toolKey := range tools {
			if ctx.Err() != nil {
				logs = append(logs, HubLogLine{Time: time.Now().UTC().Format(time.RFC3339), Tool: "hub", Level: "warn", Message: "Execução cancelada pelo operador ou timeout atingido."})
				persist("cancelled", (idx*100)/len(tools), "", "cancelada", true)
				return
			}
			pct := 10 + (idx*85)/len(tools)
			logs = append(logs, HubLogLine{Time: time.Now().UTC().Format(time.RFC3339), Tool: toolKey, Level: "info", Message: "Iniciando adaptador controlado para " + toolKey + "..."})
			persist("running", pct, toolKey, "", false)

			tStart := time.Now()
			tr := executeSingleAdapter(ctx, db, secEng, authTarget, toolKey, assetType, assetValue, params)
			tr.DurationMs = time.Since(tStart).Milliseconds()
			results = append(results, tr)

			lvl := "info"
			if tr.Status != "completed" {
				lvl = "warn"
			}
			msg := tr.Summary
			if tr.Error != "" {
				msg = tr.Error
			}
			logs = append(logs, HubLogLine{Time: time.Now().UTC().Format(time.RFC3339), Tool: toolKey, Level: lvl, Message: msg})
			persist("running", 10+((idx+1)*85)/len(tools), toolKey, "", false)
		}

		// Count findings created since start
		_ = db.QueryRow(`SELECT COUNT(*) FROM sec_vulnerabilities WHERE created_at >= $1`, started).Scan(&totalFindings)
		logs = append(logs, HubLogLine{Time: time.Now().UTC().Format(time.RFC3339), Tool: "hub", Level: "info", Message: fmt.Sprintf("Execução finalizada em %d ms (%d ferramenta(s) processada(s)).", time.Since(started).Milliseconds(), len(results))})
		persist("completed", 100, "", "", true)
	}()
}

func executeSingleAdapter(
	ctx context.Context,
	db *sql.DB,
	secEng *Engine,
	authTarget *AuthorizedTarget,
	toolKey string,
	assetType string,
	assetValue string,
	params map[string]string,
) HubToolResult {
	var authTargetID int64
	if authTarget != nil {
		authTargetID = authTarget.ID
	}
	switch strings.ToLower(strings.TrimSpace(toolKey)) {
	case "nmap":
		profile := params["nmap_profile"]
		if profile == "" {
			profile = "quick_top100"
		}
		targetHost := extractHostOnly(assetValue)
		if secEng == nil {
			return HubToolResult{Tool: "nmap", Status: "error", Error: "motor Nmap indisponível"}
		}
		var scanID int64
		_ = db.QueryRowContext(ctx, `
			INSERT INTO security_scans (authorized_target_id, module, profile, target_value, status)
			VALUES ($1, 'network', $2, $3, 'queued') RETURNING id`, authTargetID, profile, targetHost).Scan(&scanID)
		if err := secEng.RunNmapScan(ctx, scanID, authTarget, targetHost, profile); err != nil {
			return HubToolResult{Tool: "nmap", Status: "error", Error: err.Error()}
		}
		var summary string
		_ = db.QueryRowContext(ctx, `SELECT summary FROM security_scans WHERE id=$1`, scanID).Scan(&summary)
		return HubToolResult{Tool: "nmap", Status: "completed", Summary: summary, Data: map[string]any{"scan_id": scanID, "target": targetHost, "profile": profile}}

	case "httpx", "nuclei":
		targetURL := normalizeHTTPURL(assetValue)
		runNuclei := toolKey == "nuclei"
		if secEng == nil {
			return HubToolResult{Tool: toolKey, Status: "error", Error: "motor Web indisponível"}
		}
		var scanID int64
		_ = db.QueryRowContext(ctx, `
			INSERT INTO security_scans (authorized_target_id, module, profile, target_value, status)
			VALUES ($1, 'web', $2, $3, 'queued') RETURNING id`, authTargetID, toolKey, targetURL).Scan(&scanID)
		if err := secEng.RunWebAudit(ctx, scanID, authTarget, targetURL, runNuclei); err != nil {
			return HubToolResult{Tool: toolKey, Status: "error", Error: err.Error()}
		}
		var summary string
		_ = db.QueryRowContext(ctx, `SELECT summary FROM security_scans WHERE id=$1`, scanID).Scan(&summary)
		return HubToolResult{Tool: toolKey, Status: "completed", Summary: summary, Data: map[string]any{"scan_id": scanID, "url": targetURL}}

	case "tls_native":
		host := extractHostOnly(assetValue)
		port := params["tls_port"]
		if port == "" {
			port = "443"
		}
		res, err := InspectTLS(ctx, host, port)
		if err != nil {
			return HubToolResult{Tool: "tls_native", Status: "error", Error: err.Error()}
		}
		return HubToolResult{
			Tool:    "tls_native",
			Status:  "completed",
			Summary: fmt.Sprintf("TLS %s · %s · validade restante: %d dias", res.TLSVersion, res.CipherSuite, res.DaysRemaining),
			Data:    res,
		}

	case "sherlock", "maigret":
		username := params["username"]
		if username == "" {
			username = assetValue
		}
		profiles, _, err := RunOSINTSearch(ctx, toolKey, username)
		if err != nil {
			return HubToolResult{Tool: toolKey, Status: "error", Error: err.Error()}
		}
		return HubToolResult{
			Tool:    toolKey,
			Status:  "completed",
			Summary: fmt.Sprintf("%d perfil(is) público(s) localizado(s) para @%s", len(profiles), username),
			Data:    profiles,
		}

	case "osquery":
		if secEng == nil {
			return HubToolResult{Tool: "osquery", Status: "error", Error: "motor Linux/Host indisponível"}
		}
		var scanID int64
		_ = db.QueryRowContext(ctx, `
			INSERT INTO security_scans (authorized_target_id, module, profile, target_value, status)
			VALUES ($1, 'linux', 'local_posture', $2, 'queued') RETURNING id`, authTargetID, assetValue).Scan(&scanID)
		res, err := secEng.RunLocalLinuxPosture(ctx, scanID)
		if err != nil {
			return HubToolResult{Tool: "osquery", Status: "error", Error: err.Error()}
		}
		return HubToolResult{Tool: "osquery", Status: "completed", Summary: "Auditoria de postura local (somente leitura) concluída.", Data: res}

	default:
		// Honestly report tools that require upload, external sidecar, or dedicated Linux hardware
		return HubToolResult{
			Tool:   toolKey,
			Status: "skipped",
			Summary: fmt.Sprintf("A ferramenta %q requer serviço externo, upload de artefato ou hardware dedicado — consulte o status em Ferramentas.", toolKey),
		}
	}
}

func extractHostOnly(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if idx := strings.Index(s, "/"); idx > 0 {
		s = s[:idx]
	}
	if idx := strings.Index(s, ":"); idx > 0 {
		s = s[:idx]
	}
	return s
}

func normalizeHTTPURL(raw string) string {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
		return "https://" + s
	}
	return s
}
