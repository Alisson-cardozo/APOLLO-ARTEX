package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/secengine"
	"github.com/Autumn-27/artex/server/perm"
	"github.com/google/uuid"
)

func (s *Server) registerSecurityCenterRoutes(mux *apiMux) {
	s.handle(mux, "GET /api/security-center/overview", perm.Authenticated, s.scOverview)
	s.handle(mux, "GET /api/security-center/tools", perm.Authenticated, s.scListTools)
	s.handle(mux, "POST /api/security-center/tools/probe", perm.Authenticated, s.scProbeTools)

	s.handle(mux, "GET /api/security-center/targets", perm.Authenticated, s.scListTargets)
	s.handle(mux, "POST /api/security-center/targets", perm.Authenticated, s.scCreateTarget)
	s.handle(mux, "POST /api/security-center/targets/{id}/revoke", perm.Authenticated, s.scRevokeTarget)

	s.handle(mux, "GET /api/security-center/scans", perm.Authenticated, s.scListScans)
	s.handle(mux, "GET /api/security-center/scans/{id}", perm.Authenticated, s.scGetScanDetail)
	s.handle(mux, "POST /api/security-center/scans/{id}/cancel", perm.Authenticated, s.scCancelScan)
	s.handle(mux, "POST /api/security-center/scans/network", perm.Authenticated, s.scRunNetworkScan)
	s.handle(mux, "POST /api/security-center/scans/web", perm.Authenticated, s.scRunWebAudit)
	s.handle(mux, "POST /api/security-center/scans/android", perm.Authenticated, s.scRunAndroidAPK)
	s.handle(mux, "POST /api/security-center/scans/linux", perm.Authenticated, s.scRunLinuxAudit)

	s.handle(mux, "GET /api/security-center/wifi/status", perm.Authenticated, s.scWifiStatus)

	s.handle(mux, "GET /api/security-center/devices", perm.Authenticated, s.scListDevices)
	s.handle(mux, "POST /api/security-center/devices", perm.Authenticated, s.scCreateDevice)
	s.handle(mux, "POST /api/security-center/devices/{id}/authorize", perm.Authenticated, s.scAuthorizeDevice)
	s.handle(mux, "POST /api/security-center/devices/{id}/revoke", perm.Authenticated, s.scRevokeDevice)
	s.handle(mux, "POST /api/security-center/hosts/telemetry", perm.Authenticated, s.scIngestHostTelemetry)

	s.handle(mux, "GET /api/security-center/remote-sessions", perm.Authenticated, s.scListRemoteSessions)
	s.handle(mux, "POST /api/security-center/remote-sessions", perm.Authenticated, s.scCreateRemoteSession)
	s.handle(mux, "POST /api/security-center/remote-sessions/{id}/action", perm.Authenticated, s.scRemoteSessionAction)

	s.handle(mux, "GET /api/security-center/vulnerabilities", perm.Authenticated, s.scListVulnerabilities)
	s.handle(mux, "PATCH /api/security-center/vulnerabilities/{id}", perm.Authenticated, s.scUpdateVulnerability)
	s.handle(mux, "GET /api/security-center/evidence", perm.Authenticated, s.scListEvidence)
	s.handle(mux, "GET /api/security-center/audit-logs", perm.Authenticated, s.scListAuditLogs)

	s.handle(mux, "GET /api/security-center/reports", perm.Authenticated, s.scListReports)
	s.handle(mux, "POST /api/security-center/reports/generate", perm.Authenticated, s.scGenerateReport)
}

func (s *Server) getSecEngine(w http.ResponseWriter) (*secengine.Engine, *sql.DB) {
	pg := s.pg(w)
	if pg == nil {
		return nil, nil
	}
	if s.secEngine == nil {
		s.secEngine = secengine.New(pg.DB, 3)
	}
	return s.secEngine, pg.DB
}

func (s *Server) scOverview(w http.ResponseWriter, r *http.Request) {
	_, db := s.getSecEngine(w)
	if db == nil {
		return
	}
	ctx := r.Context()

	var toolCount int
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM tool_integrations`).Scan(&toolCount)
	if toolCount == 0 {
		_, _ = secengine.SyncAllTools(ctx, db)
	}

	var (
		totalScans, activeScans, totalDevices, authorizedDevices int
		totalVulns, criticalVulns, highVulns                     int
		toolsAvailable, toolsUnavailable                         int
		activeTargets, totalReports                              int
	)
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(*) FILTER (WHERE status IN ('queued','running')) FROM security_scans`).Scan(&totalScans, &activeScans)
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(*) FILTER (WHERE auth_state = 'authorized') FROM sec_devices`).Scan(&totalDevices, &authorizedDevices)
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FILTER (WHERE status = 'open'), COUNT(*) FILTER (WHERE status = 'open' AND severity = 'critical'), COUNT(*) FILTER (WHERE status = 'open' AND severity = 'high') FROM sec_vulnerabilities`).Scan(&totalVulns, &criticalVulns, &highVulns)
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FILTER (WHERE status = 'available'), COUNT(*) FILTER (WHERE status <> 'available') FROM tool_integrations`).Scan(&toolsAvailable, &toolsUnavailable)
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM authorized_targets WHERE status = 'active' AND expires_at > now()`).Scan(&activeTargets)
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sec_reports`).Scan(&totalReports)

	ifaces, hasWifi := secengine.DetectNetworkInterfaces()
	rustdeskAddr := strings.TrimSpace(os.Getenv("ARTEX_RUSTDESK_SERVER"))
	rustdeskOK, rustdeskMsg := secengine.CheckTCPHost(ctx, rustdeskAddr)

	writeJSON(w, http.StatusOK, map[string]any{
		"total_scans":        totalScans,
		"active_scans":       activeScans,
		"total_devices":      totalDevices,
		"authorized_devices": authorizedDevices,
		"open_vulns":         totalVulns,
		"critical_vulns":     criticalVulns,
		"high_vulns":         highVulns,
		"tools_available":    toolsAvailable,
		"tools_unavailable":  toolsUnavailable,
		"active_targets":     activeTargets,
		"total_reports":      totalReports,
		"wireless_hardware":  hasWifi,
		"network_interfaces": len(ifaces),
		"rustdesk_server": map[string]any{
			"address": rustdeskAddr,
			"online":  rustdeskOK,
			"detail":  rustdeskMsg,
		},
	})
}

func (s *Server) scListTools(w http.ResponseWriter, r *http.Request) {
	_, db := s.getSecEngine(w)
	if db == nil {
		return
	}
	ctx := r.Context()
	if r.URL.Query().Get("refresh") == "1" {
		tools, err := secengine.SyncAllTools(ctx, db)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"tools": tools})
		return
	}

	rows, err := db.QueryContext(ctx, `
		SELECT id, tool_key, name, category, repo_url, license, integration_mode, status,
		       version, executable_path, endpoint_url, dependencies, hardware_notes,
		       last_checked_at, last_run_at, last_error
		FROM tool_integrations
		ORDER BY CASE status WHEN 'available' THEN 0 WHEN 'service_offline' THEN 1 WHEN 'hardware_required' THEN 2 ELSE 3 END, name ASC
	`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	var list []secengine.ToolStatus
	for rows.Next() {
		var t secengine.ToolStatus
		if err := rows.Scan(
			&t.ID, &t.ToolKey, &t.Name, &t.Category, &t.RepoURL, &t.License, &t.IntegrationMode, &t.Status,
			&t.Version, &t.ExecutablePath, &t.EndpointURL, &t.Dependencies, &t.HardwareNotes,
			&t.LastCheckedAt, &t.LastRunAt, &t.LastError,
		); err == nil {
			list = append(list, t)
		}
	}
	if len(list) == 0 {
		tools, err := secengine.SyncAllTools(ctx, db)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		list = tools
	}
	writeJSON(w, 200, map[string]any{"tools": list})
}

func (s *Server) scProbeTools(w http.ResponseWriter, r *http.Request) {
	_, db := s.getSecEngine(w)
	if db == nil {
		return
	}
	tools, err := secengine.SyncAllTools(r.Context(), db)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), db, "operator", "probe_tools", "artex_engine", "", "allowed", map[string]any{"count": len(tools)})
	writeJSON(w, 200, map[string]any{"tools": tools})
}

func (s *Server) scListTargets(w http.ResponseWriter, r *http.Request) {
	_, db := s.getSecEngine(w)
	if db == nil {
		return
	}
	rows, err := db.QueryContext(r.Context(), `
		SELECT id, project_id, label, target_type, target_value, owner, purpose,
		       scope_notes, authorization_ref, status, expires_at, created_at
		FROM authorized_targets
		ORDER BY created_at DESC
	`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	targets := []secengine.AuthorizedTarget{}
	for rows.Next() {
		var t secengine.AuthorizedTarget
		var proj sql.NullInt64
		if err := rows.Scan(&t.ID, &proj, &t.Label, &t.TargetType, &t.TargetValue, &t.Owner, &t.Purpose, &t.ScopeNotes, &t.AuthorizationRef, &t.Status, &t.ExpiresAt, &t.CreatedAt); err == nil {
			if proj.Valid {
				v := proj.Int64
				t.ProjectID = &v
			}
			t.Permissions = []string{}
			pRows, pErr := db.QueryContext(r.Context(), `SELECT permission FROM target_permissions WHERE target_id = $1 ORDER BY permission`, t.ID)
			if pErr == nil {
				for pRows.Next() {
					var p string
					if pRows.Scan(&p) == nil {
						t.Permissions = append(t.Permissions, p)
					}
				}
				pRows.Close()
			}
			targets = append(targets, t)
		}
	}
	writeJSON(w, 200, map[string]any{"targets": targets})
}

func (s *Server) scCreateTarget(w http.ResponseWriter, r *http.Request) {
	_, db := s.getSecEngine(w)
	if db == nil {
		return
	}
	var body struct {
		Label            string   `json:"label"`
		TargetType       string   `json:"target_type"`
		TargetValue      string   `json:"target_value"`
		Owner            string   `json:"owner"`
		Purpose          string   `json:"purpose"`
		ScopeNotes       string   `json:"scope_notes"`
		AuthorizationRef string   `json:"authorization_ref"`
		ExpiresDays      int      `json:"expires_days"`
		Permissions      []string `json:"permissions"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "JSON inválido")
		return
	}
	if strings.TrimSpace(body.Label) == "" || strings.TrimSpace(body.Owner) == "" || strings.TrimSpace(body.Purpose) == "" || strings.TrimSpace(body.AuthorizationRef) == "" {
		writeErr(w, 400, "label, owner, purpose e authorization_ref são obrigatórios")
		return
	}
	cleanVal, err := secengine.ValidateSafeTarget(body.TargetValue)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if body.TargetType == "" {
		body.TargetType = "domain"
	}
	if body.ExpiresDays <= 0 || body.ExpiresDays > 365 {
		body.ExpiresDays = 30
	}
	expiresAt := time.Now().UTC().Add(time.Duration(body.ExpiresDays) * 24 * time.Hour)
	if len(body.Permissions) == 0 {
		body.Permissions = []string{"network_scan", "web_audit", "api_audit"}
	}

	var id int64
	err = db.QueryRowContext(r.Context(), `
		INSERT INTO authorized_targets (label, target_type, target_value, owner, purpose, scope_notes, authorization_ref, status, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,'active',$8)
		RETURNING id
	`, strings.TrimSpace(body.Label), body.TargetType, cleanVal, strings.TrimSpace(body.Owner),
		strings.TrimSpace(body.Purpose), strings.TrimSpace(body.ScopeNotes), strings.TrimSpace(body.AuthorizationRef), expiresAt,
	).Scan(&id)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	for _, p := range body.Permissions {
		_, _ = db.ExecContext(r.Context(), `
			INSERT INTO target_permissions (target_id, permission, granted_by)
			VALUES ($1, $2, $3) ON CONFLICT DO NOTHING
		`, id, p, strings.TrimSpace(body.Owner))
	}
	secengine.WriteAuditLog(r.Context(), db, body.Owner, "authorize_target", "authorization", cleanVal, "allowed", map[string]any{
		"target_id": id, "authorization_ref": body.AuthorizationRef, "permissions": body.Permissions,
	})
	writeJSON(w, 201, map[string]any{"id": id, "target_value": cleanVal, "expires_at": expiresAt})
}

func (s *Server) scRevokeTarget(w http.ResponseWriter, r *http.Request) {
	_, db := s.getSecEngine(w)
	if db == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "id inválido")
		return
	}
	var val string
	err := db.QueryRowContext(r.Context(), `UPDATE authorized_targets SET status = 'revoked', updated_at = now() WHERE id = $1 RETURNING target_value`, id).Scan(&val)
	if err != nil {
		writeErr(w, 404, "alvo não encontrado")
		return
	}
	secengine.WriteAuditLog(r.Context(), db, "operator", "revoke_target", "authorization", val, "allowed", map[string]any{"target_id": id})
	writeJSON(w, 200, map[string]any{"ok": true, "id": id, "status": "revoked"})
}

func (s *Server) scListScans(w http.ResponseWriter, r *http.Request) {
	_, db := s.getSecEngine(w)
	if db == nil {
		return
	}
	module := strings.TrimSpace(r.URL.Query().Get("module"))
	q := `
		SELECT id, target_id, device_id, module, profile, target_value, status,
		       initiated_by, summary, error_message, started_at, finished_at, created_at
		FROM security_scans
	`
	var args []any
	if module != "" {
		q += ` WHERE module = $1`
		args = append(args, module)
	}
	q += ` ORDER BY created_at DESC LIMIT 100`
	rows, err := db.QueryContext(r.Context(), q, args...)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	scans := []map[string]any{}
	for rows.Next() {
		var (
			id                              int64
			targetID, deviceID              sql.NullInt64
			mod, prof, tval, st, by, sm, em string
			started, finished               sql.NullTime
			created                         time.Time
		)
		if rows.Scan(&id, &targetID, &deviceID, &mod, &prof, &tval, &st, &by, &sm, &em, &started, &finished, &created) == nil {
			item := map[string]any{
				"id": id, "module": mod, "profile": prof, "target_value": tval, "status": st,
				"initiated_by": by, "summary": sm, "error_message": em, "created_at": created,
			}
			if targetID.Valid {
				item["target_id"] = targetID.Int64
			}
			if deviceID.Valid {
				item["device_id"] = deviceID.Int64
			}
			if started.Valid {
				item["started_at"] = started.Time
			}
			if finished.Valid {
				item["finished_at"] = finished.Time
			}
			scans = append(scans, item)
		}
	}
	writeJSON(w, 200, map[string]any{"scans": scans})
}

func (s *Server) scGetScanDetail(w http.ResponseWriter, r *http.Request) {
	_, db := s.getSecEngine(w)
	if db == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "id inválido")
		return
	}
	var mod, prof, tval, st, sm, em string
	var created time.Time
	err := db.QueryRowContext(r.Context(), `
		SELECT module, profile, target_value, status, summary, error_message, created_at
		FROM security_scans WHERE id = $1
	`, id).Scan(&mod, &prof, &tval, &st, &sm, &em, &created)
	if err != nil {
		writeErr(w, 404, "scan não encontrado")
		return
	}

	results := []map[string]any{}
	if rows, err := db.QueryContext(r.Context(), `SELECT id, result_type, title, data_json, created_at FROM scan_results WHERE scan_id = $1 ORDER BY id ASC`, id); err == nil {
		defer rows.Close()
		for rows.Next() {
			var rid int64
			var rtype, title, raw string
			var ts time.Time
			if rows.Scan(&rid, &rtype, &title, &raw, &ts) == nil {
				var parsed any
				_ = json.Unmarshal([]byte(raw), &parsed)
				results = append(results, map[string]any{"id": rid, "result_type": rtype, "title": title, "data": parsed, "created_at": ts})
			}
		}
	}

	evidence := []map[string]any{}
	if rows, err := db.QueryContext(r.Context(), `SELECT id, evidence_type, title, sha256, LEFT(content, 4096), created_at FROM security_evidence WHERE scan_id = $1 ORDER BY id ASC`, id); err == nil {
		defer rows.Close()
		for rows.Next() {
			var eid int64
			var etype, title, sha, preview string
			var ts time.Time
			if rows.Scan(&eid, &etype, &title, &sha, &preview, &ts) == nil {
				evidence = append(evidence, map[string]any{"id": eid, "evidence_type": etype, "title": title, "sha256": sha, "preview": preview, "created_at": ts})
			}
		}
	}

	writeJSON(w, 200, map[string]any{
		"scan":     map[string]any{"id": id, "module": mod, "profile": prof, "target_value": tval, "status": st, "summary": sm, "error_message": em, "created_at": created},
		"results":  results,
		"evidence": evidence,
	})
}

func (s *Server) scCancelScan(w http.ResponseWriter, r *http.Request) {
	eng, db := s.getSecEngine(w)
	if eng == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "id inválido")
		return
	}
	cancelled := eng.CancelScan(id)
	if cancelled {
		_, _ = db.ExecContext(r.Context(), `UPDATE security_scans SET status = 'cancelled', finished_at = now() WHERE id = $1 AND status IN ('queued','running')`, id)
		secengine.WriteAuditLog(r.Context(), db, "operator", "cancel_scan", "artex_engine", fmt.Sprintf("scan:%d", id), "allowed", nil)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "cancelled": cancelled})
}

func (s *Server) scRunNetworkScan(w http.ResponseWriter, r *http.Request) {
	eng, db := s.getSecEngine(w)
	if eng == nil {
		return
	}
	var body struct {
		TargetID int64  `json:"target_id"`
		Target   string `json:"target"`
		Profile  string `json:"profile"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "JSON inválido")
		return
	}
	at, err := secengine.VerifyAuthorization(r.Context(), db, body.TargetID, body.Target, "network_scan")
	if err != nil {
		secengine.WriteAuditLog(r.Context(), db, "operator", "network_scan", "network_scanner", body.Target, "blocked", map[string]any{"reason": err.Error()})
		writeErr(w, 403, err.Error())
		return
	}
	scanTarget := strings.TrimSpace(body.Target)
	if scanTarget == "" {
		scanTarget = at.TargetValue
	}
	if body.Profile == "" {
		body.Profile = "quick_top100"
	}

	var scanID int64
	err = db.QueryRowContext(r.Context(), `
		INSERT INTO security_scans (project_id, target_id, module, profile, target_value, status, initiated_by)
		VALUES ($1, $2, 'network_scanner', $3, $4, 'queued', 'operator')
		RETURNING id
	`, at.ProjectID, at.ID, body.Profile, scanTarget).Scan(&scanID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), db, "operator", "network_scan", "network_scanner", scanTarget, "allowed", map[string]any{"scan_id": scanID, "profile": body.Profile})

	go func() {
		_ = eng.RunNmapScan(context.Background(), scanID, at, scanTarget, body.Profile)
	}()

	writeJSON(w, 202, map[string]any{"scan_id": scanID, "status": "queued", "target": scanTarget, "profile": body.Profile})
}

func (s *Server) scRunWebAudit(w http.ResponseWriter, r *http.Request) {
	eng, db := s.getSecEngine(w)
	if eng == nil {
		return
	}
	var body struct {
		TargetID  int64  `json:"target_id"`
		TargetURL string `json:"target_url"`
		RunNuclei bool   `json:"run_nuclei"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "JSON inválido")
		return
	}
	at, err := secengine.VerifyAuthorization(r.Context(), db, body.TargetID, body.TargetURL, "web_audit")
	if err != nil {
		secengine.WriteAuditLog(r.Context(), db, "operator", "web_audit", "web_security", body.TargetURL, "blocked", map[string]any{"reason": err.Error()})
		writeErr(w, 403, err.Error())
		return
	}
	u := strings.TrimSpace(body.TargetURL)
	if u == "" {
		u = at.TargetValue
	}
	profile := "http_tls"
	if body.RunNuclei {
		profile = "http_tls_nuclei"
	}

	var scanID int64
	err = db.QueryRowContext(r.Context(), `
		INSERT INTO security_scans (project_id, target_id, module, profile, target_value, status, initiated_by)
		VALUES ($1, $2, 'web_security', $3, $4, 'queued', 'operator')
		RETURNING id
	`, at.ProjectID, at.ID, profile, u).Scan(&scanID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), db, "operator", "web_audit", "web_security", u, "allowed", map[string]any{"scan_id": scanID, "nuclei": body.RunNuclei})

	go func() {
		_ = eng.RunWebAudit(context.Background(), scanID, at, u, body.RunNuclei)
	}()

	writeJSON(w, 202, map[string]any{"scan_id": scanID, "status": "queued", "target": u, "profile": profile})
}

func (s *Server) scRunAndroidAPK(w http.ResponseWriter, r *http.Request) {
	eng, db := s.getSecEngine(w)
	if eng == nil {
		return
	}
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "envie o arquivo APK como multipart/form-data (máx. 32 MB)")
		return
	}
	file, header, err := r.FormFile("apk")
	if err != nil {
		writeErr(w, 400, "campo de arquivo 'apk' obrigatório")
		return
	}
	defer file.Close()
	apkBytes, err := io.ReadAll(io.LimitReader(file, 32<<20))
	if err != nil {
		writeErr(w, 400, "falha ao ler arquivo APK")
		return
	}

	var scanID int64
	err = db.QueryRowContext(r.Context(), `
		INSERT INTO security_scans (module, profile, target_value, status, initiated_by)
		VALUES ('android_security', 'apk_static', $1, 'queued', 'operator')
		RETURNING id
	`, header.Filename).Scan(&scanID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), db, "operator", "android_apk_analysis", "android_security", header.Filename, "allowed", map[string]any{"scan_id": scanID, "bytes": len(apkBytes)})

	res, err := eng.RunAPKStaticAnalysis(r.Context(), scanID, nil, header.Filename, apkBytes)
	if err != nil {
		writeErr(w, 422, fmt.Sprintf("falha ao analisar APK: %v", err))
		return
	}
	writeJSON(w, 200, map[string]any{"scan_id": scanID, "analysis": res})
}

func (s *Server) scRunLinuxAudit(w http.ResponseWriter, r *http.Request) {
	eng, db := s.getSecEngine(w)
	if eng == nil {
		return
	}
	var scanID int64
	err := db.QueryRowContext(r.Context(), `
		INSERT INTO security_scans (module, profile, target_value, status, initiated_by)
		VALUES ('linux_security', 'local_readonly', 'local-runtime', 'queued', 'operator')
		RETURNING id
	`).Scan(&scanID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), db, "operator", "linux_posture_audit", "linux_security", "local-runtime", "allowed", map[string]any{"scan_id": scanID})
	data, err := eng.RunLocalLinuxPosture(r.Context(), scanID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"scan_id": scanID, "posture": data})
}

func (s *Server) scWifiStatus(w http.ResponseWriter, r *http.Request) {
	ifaces, hasWifi := secengine.DetectNetworkInterfaces()
	kismetURL := strings.TrimSpace(os.Getenv("ARTEX_KISMET_URL"))
	kismetStatus := "not_configured"
	if kismetURL != "" {
		st := secengine.ProbeTool(r.Context(), secengine.ToolSpec{
			Key: "kismet", IntegrationMode: "hardware_service", EndpointEnv: "ARTEX_KISMET_URL", HealthPath: "/system/status.json",
		})
		kismetStatus = st.Status
	}

	limitation := ""
	if !hasWifi && kismetStatus != "available" {
		limitation = "Nenhum adaptador Wi-Fi em modo monitor foi detectado neste container (Docker Desktop no Windows/WSL2 não expõe placas Wi-Fi físicas). Para auditoria Wi-Fi passiva real, execute o Kismet em um host Linux nativo com adaptador compatível (nl80211) e configure ARTEX_KISMET_URL."
	}

	writeJSON(w, 200, map[string]any{
		"wireless_hardware_detected": hasWifi,
		"interfaces":                 ifaces,
		"kismet_url":                 kismetURL,
		"kismet_status":              kismetStatus,
		"mode":                       "passive_monitoring_and_rogue_ap_detection_only",
		"hardware_limitation":        limitation,
	})
}

func (s *Server) scListDevices(w http.ResponseWriter, r *http.Request) {
	_, db := s.getSecEngine(w)
	if db == nil {
		return
	}
	rows, err := db.QueryContext(r.Context(), `
		SELECT d.id, d.device_uid, d.name, d.platform, d.os_version, d.ip_address,
		       d.connection_state, d.auth_state, d.risk_level, d.last_audit_at, d.created_at,
		       (SELECT COUNT(*) FROM sec_vulnerabilities v WHERE v.device_id = d.id AND v.status = 'open')
		FROM sec_devices d
		ORDER BY d.updated_at DESC
	`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	devices := []map[string]any{}
	for rows.Next() {
		var id int64
		var uid, name, plat, osVer, ip, conn, authSt, risk string
		var lastAudit sql.NullTime
		var created time.Time
		var vulnCount int
		if rows.Scan(&id, &uid, &name, &plat, &osVer, &ip, &conn, &authSt, &risk, &lastAudit, &created, &vulnCount) == nil {
			item := map[string]any{
				"id": id, "device_uid": uid, "name": name, "platform": plat, "os_version": osVer,
				"ip_address": ip, "connection_state": conn, "auth_state": authSt, "risk_level": risk,
				"open_vulnerabilities": vulnCount, "created_at": created,
			}
			if lastAudit.Valid {
				item["last_audit_at"] = lastAudit.Time
			}
			devices = append(devices, item)
		}
	}
	writeJSON(w, 200, map[string]any{"devices": devices})
}

func (s *Server) scCreateDevice(w http.ResponseWriter, r *http.Request) {
	_, db := s.getSecEngine(w)
	if db == nil {
		return
	}
	var body struct {
		Name       string `json:"name"`
		Platform   string `json:"platform"`
		OSVersion  string `json:"os_version"`
		IPAddress  string `json:"ip_address"`
		Authorized bool   `json:"authorized"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "JSON inválido")
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		writeErr(w, 400, "nome do dispositivo é obrigatório")
		return
	}
	if body.Platform == "" {
		body.Platform = "other"
	}
	authState := "discovered"
	if body.Authorized {
		authState = "authorized"
	}
	uid := "dev-" + uuid.NewString()[:8]
	var id int64
	err := db.QueryRowContext(r.Context(), `
		INSERT INTO sec_devices (device_uid, name, platform, os_version, ip_address, connection_state, auth_state)
		VALUES ($1,$2,$3,$4,$5,'unknown',$6) RETURNING id
	`, uid, strings.TrimSpace(body.Name), body.Platform, strings.TrimSpace(body.OSVersion), strings.TrimSpace(body.IPAddress), authState).Scan(&id)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), db, "operator", "register_device", "device_assessment", uid, "allowed", map[string]any{"name": body.Name, "auth_state": authState})
	writeJSON(w, 201, map[string]any{"id": id, "device_uid": uid, "auth_state": authState})
}

func (s *Server) scAuthorizeDevice(w http.ResponseWriter, r *http.Request) {
	s.scUpdateDeviceAuth(w, r, "authorized")
}

func (s *Server) scRevokeDevice(w http.ResponseWriter, r *http.Request) {
	s.scUpdateDeviceAuth(w, r, "revoked")
}

func (s *Server) scUpdateDeviceAuth(w http.ResponseWriter, r *http.Request, state string) {
	_, db := s.getSecEngine(w)
	if db == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "id inválido")
		return
	}
	var uid string
	if err := db.QueryRowContext(r.Context(), `UPDATE sec_devices SET auth_state = $1, updated_at = now() WHERE id = $2 RETURNING device_uid`, state, id).Scan(&uid); err != nil {
		writeErr(w, 404, "dispositivo não encontrado")
		return
	}
	secengine.WriteAuditLog(r.Context(), db, "operator", "device_"+state, "device_assessment", uid, "allowed", map[string]any{"device_id": id})
	writeJSON(w, 200, map[string]any{"ok": true, "id": id, "auth_state": state})
}

func (s *Server) scIngestHostTelemetry(w http.ResponseWriter, r *http.Request) {
	_, db := s.getSecEngine(w)
	if db == nil {
		return
	}
	var body struct {
		DeviceUID       string   `json:"device_uid"`
		Name            string   `json:"name"`
		Platform        string   `json:"platform"` // windows | linux
		OSVersion       string   `json:"os_version"`
		IPAddress       string   `json:"ip_address"`
		FirewallEnabled *bool    `json:"firewall_enabled"`
		PendingUpdates  int      `json:"pending_updates"`
		OpenPorts       []int    `json:"open_ports"`
		SoftwareCount   int      `json:"software_count"`
		ServicesCount   int      `json:"services_count"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "JSON inválido")
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		writeErr(w, 400, "name é obrigatório")
		return
	}
	if body.DeviceUID == "" {
		body.DeviceUID = "agent-" + uuid.NewString()[:8]
	}
	if body.Platform != "windows" && body.Platform != "linux" {
		body.Platform = "windows"
	}

	risk := "low"
	if body.FirewallEnabled != nil && !*body.FirewallEnabled {
		risk = "high"
	} else if body.PendingUpdates > 5 {
		risk = "medium"
	}
	telBytes, _ := json.Marshal(body)

	var devID int64
	err := db.QueryRowContext(r.Context(), `
		INSERT INTO sec_devices (device_uid, name, platform, os_version, ip_address, connection_state, auth_state, risk_level, telemetry_json, last_audit_at)
		VALUES ($1,$2,$3,$4,$5,'online','authorized',$6,$7,now())
		ON CONFLICT (device_uid) DO UPDATE SET
			name = EXCLUDED.name, os_version = EXCLUDED.os_version, ip_address = EXCLUDED.ip_address,
			connection_state = 'online', risk_level = EXCLUDED.risk_level, telemetry_json = EXCLUDED.telemetry_json,
			last_audit_at = now(), updated_at = now()
		RETURNING id
	`, body.DeviceUID, body.Name, body.Platform, body.OSVersion, body.IPAddress, risk, string(telBytes)).Scan(&devID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	if body.FirewallEnabled != nil && !*body.FirewallEnabled {
		_, _ = db.ExecContext(r.Context(), `
			INSERT INTO sec_vulnerabilities (device_id, module, title, severity, description, recommendation, evidence_ref)
			VALUES ($1, $2, 'Firewall do sistema desativado', 'high', $3, 'Ativar o firewall nativo do sistema operacional e revisar regras de entrada.', $4)
		`, devID, body.Platform+"_security", fmt.Sprintf("O agente visível reportou firewall desativado em %s (%s).", body.Name, body.OSVersion), "agent:"+body.DeviceUID)
	}
	secengine.WriteAuditLog(r.Context(), db, "visible-agent", "ingest_telemetry", body.Platform+"_security", body.DeviceUID, "allowed", map[string]any{"device_id": devID, "risk": risk})
	writeJSON(w, 200, map[string]any{"ok": true, "device_id": devID, "device_uid": body.DeviceUID, "risk_level": risk})
}

func (s *Server) scListRemoteSessions(w http.ResponseWriter, r *http.Request) {
	_, db := s.getSecEngine(w)
	if db == nil {
		return
	}
	rows, err := db.QueryContext(r.Context(), `
		SELECT id, device_id, session_code, provider, requested_by, owner_name, purpose,
		       rustdesk_id, status, events_json, approved_at, ended_at, created_at
		FROM remote_sessions ORDER BY created_at DESC LIMIT 50
	`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	sessions := []map[string]any{}
	for rows.Next() {
		var id int64
		var devID sql.NullInt64
		var code, prov, reqBy, owner, purp, rdID, st, evRaw string
		var appr, ended sql.NullTime
		var created time.Time
		if rows.Scan(&id, &devID, &code, &prov, &reqBy, &owner, &purp, &rdID, &st, &evRaw, &appr, &ended, &created) == nil {
			var evs any
			_ = json.Unmarshal([]byte(evRaw), &evs)
			item := map[string]any{
				"id": id, "session_code": code, "provider": prov, "requested_by": reqBy,
				"owner_name": owner, "purpose": purp, "rustdesk_id": rdID, "status": st,
				"events": evs, "created_at": created,
			}
			if devID.Valid {
				item["device_id"] = devID.Int64
			}
			if appr.Valid {
				item["approved_at"] = appr.Time
			}
			if ended.Valid {
				item["ended_at"] = ended.Time
			}
			sessions = append(sessions, item)
		}
	}
	writeJSON(w, 200, map[string]any{"sessions": sessions})
}

func (s *Server) scCreateRemoteSession(w http.ResponseWriter, r *http.Request) {
	_, db := s.getSecEngine(w)
	if db == nil {
		return
	}
	var body struct {
		DeviceID    *int64 `json:"device_id"`
		RequestedBy string `json:"requested_by"`
		OwnerName   string `json:"owner_name"`
		Purpose     string `json:"purpose"`
		RustDeskID  string `json:"rustdesk_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "JSON inválido")
		return
	}
	if strings.TrimSpace(body.OwnerName) == "" || strings.TrimSpace(body.Purpose) == "" {
		writeErr(w, 400, "owner_name e purpose são obrigatórios para suporte remoto autorizado")
		return
	}
	if strings.TrimSpace(body.RequestedBy) == "" {
		body.RequestedBy = "operator"
	}
	code := "RS-" + strings.ToUpper(uuid.NewString()[:8])
	initEvents, _ := json.Marshal([]map[string]any{{
		"at": time.Now().UTC().Format(time.RFC3339), "event": "requested", "by": body.RequestedBy,
	}})
	var id int64
	err := db.QueryRowContext(r.Context(), `
		INSERT INTO remote_sessions (device_id, session_code, provider, requested_by, owner_name, purpose, rustdesk_id, status, events_json)
		VALUES ($1,$2,'rustdesk',$3,$4,$5,$6,'pending_approval',$7) RETURNING id
	`, body.DeviceID, code, body.RequestedBy, strings.TrimSpace(body.OwnerName), strings.TrimSpace(body.Purpose), strings.TrimSpace(body.RustDeskID), string(initEvents)).Scan(&id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), db, body.RequestedBy, "remote_session_requested", "remote_support", code, "allowed", map[string]any{"owner": body.OwnerName})
	writeJSON(w, 201, map[string]any{"id": id, "session_code": code, "status": "pending_approval"})
}

func (s *Server) scRemoteSessionAction(w http.ResponseWriter, r *http.Request) {
	_, db := s.getSecEngine(w)
	if db == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "id inválido")
		return
	}
	var body struct {
		Action string `json:"action"` // approve | activate | end | revoke | reject
		Actor  string `json:"actor"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "JSON inválido")
		return
	}
	statusMap := map[string]string{
		"approve": "approved", "activate": "active", "end": "ended", "revoke": "revoked", "reject": "rejected",
	}
	nextStatus, valid := statusMap[body.Action]
	if !valid {
		writeErr(w, 400, "ação inválida")
		return
	}
	if body.Actor == "" {
		body.Actor = "owner"
	}
	ev, _ := json.Marshal([]map[string]any{{
		"at": time.Now().UTC().Format(time.RFC3339), "event": body.Action, "by": body.Actor,
	}})

	var code string
	var err error
	if nextStatus == "approved" {
		err = db.QueryRowContext(r.Context(), `
			UPDATE remote_sessions SET status = $1, approved_at = now(), events_json = events_json || $2::jsonb, updated_at = now()
			WHERE id = $3 RETURNING session_code
		`, nextStatus, string(ev), id).Scan(&code)
	} else if nextStatus == "ended" || nextStatus == "revoked" || nextStatus == "rejected" {
		err = db.QueryRowContext(r.Context(), `
			UPDATE remote_sessions SET status = $1, ended_at = now(), events_json = events_json || $2::jsonb, updated_at = now()
			WHERE id = $3 RETURNING session_code
		`, nextStatus, string(ev), id).Scan(&code)
	} else {
		err = db.QueryRowContext(r.Context(), `
			UPDATE remote_sessions SET status = $1, events_json = events_json || $2::jsonb, updated_at = now()
			WHERE id = $3 RETURNING session_code
		`, nextStatus, string(ev), id).Scan(&code)
	}
	if err != nil {
		writeErr(w, 404, "sessão não encontrada")
		return
	}
	secengine.WriteAuditLog(r.Context(), db, body.Actor, "remote_session_"+body.Action, "remote_support", code, "allowed", map[string]any{"session_id": id})
	writeJSON(w, 200, map[string]any{"ok": true, "id": id, "status": nextStatus})
}

func (s *Server) scListVulnerabilities(w http.ResponseWriter, r *http.Request) {
	_, db := s.getSecEngine(w)
	if db == nil {
		return
	}
	rows, err := db.QueryContext(r.Context(), `
		SELECT id, scan_id, device_id, module, title, severity, cve, description, recommendation, evidence_ref, status, created_at
		FROM sec_vulnerabilities
		ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, created_at DESC
		LIMIT 200
	`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	vulns := []map[string]any{}
	for rows.Next() {
		var id int64
		var scanID, devID sql.NullInt64
		var mod, title, sev, cve, desc, rec, ev, st string
		var created time.Time
		if rows.Scan(&id, &scanID, &devID, &mod, &title, &sev, &cve, &desc, &rec, &ev, &st, &created) == nil {
			item := map[string]any{
				"id": id, "module": mod, "title": title, "severity": sev, "cve": cve,
				"description": desc, "recommendation": rec, "evidence_ref": ev, "status": st, "created_at": created,
			}
			if scanID.Valid {
				item["scan_id"] = scanID.Int64
			}
			if devID.Valid {
				item["device_id"] = devID.Int64
			}
			vulns = append(vulns, item)
		}
	}
	writeJSON(w, 200, map[string]any{"vulnerabilities": vulns})
}

func (s *Server) scUpdateVulnerability(w http.ResponseWriter, r *http.Request) {
	_, db := s.getSecEngine(w)
	if db == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "id inválido")
		return
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "JSON inválido")
		return
	}
	_, err := db.ExecContext(r.Context(), `UPDATE sec_vulnerabilities SET status = $1, updated_at = now() WHERE id = $2`, body.Status, id)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id, "status": body.Status})
}

func (s *Server) scListEvidence(w http.ResponseWriter, r *http.Request) {
	_, db := s.getSecEngine(w)
	if db == nil {
		return
	}
	rows, err := db.QueryContext(r.Context(), `
		SELECT id, scan_id, module, evidence_type, title, sha256, LEFT(content, 2048), created_at
		FROM security_evidence ORDER BY created_at DESC LIMIT 100
	`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	list := []map[string]any{}
	for rows.Next() {
		var id int64
		var scanID sql.NullInt64
		var mod, etype, title, sha, preview string
		var created time.Time
		if rows.Scan(&id, &scanID, &mod, &etype, &title, &sha, &preview, &created) == nil {
			item := map[string]any{
				"id": id, "module": mod, "evidence_type": etype, "title": title,
				"sha256": sha, "preview": preview, "created_at": created,
			}
			if scanID.Valid {
				item["scan_id"] = scanID.Int64
			}
			list = append(list, item)
		}
	}
	writeJSON(w, 200, map[string]any{"evidence": list})
}

func (s *Server) scListAuditLogs(w http.ResponseWriter, r *http.Request) {
	_, db := s.getSecEngine(w)
	if db == nil {
		return
	}
	rows, err := db.QueryContext(r.Context(), `
		SELECT id, actor, action, module, target_value, outcome, details_json, created_at
		FROM sec_audit_logs ORDER BY created_at DESC LIMIT 150
	`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	logs := []map[string]any{}
	for rows.Next() {
		var id int64
		var actor, action, mod, tval, outcome, details string
		var created time.Time
		if rows.Scan(&id, &actor, &action, &mod, &tval, &outcome, &details, &created) == nil {
			var parsed any
			_ = json.Unmarshal([]byte(details), &parsed)
			logs = append(logs, map[string]any{
				"id": id, "actor": actor, "action": action, "module": mod,
				"target_value": tval, "outcome": outcome, "details": parsed, "created_at": created,
			})
		}
	}
	writeJSON(w, 200, map[string]any{"audit_logs": logs})
}

func (s *Server) scListReports(w http.ResponseWriter, r *http.Request) {
	_, db := s.getSecEngine(w)
	if db == nil {
		return
	}
	rows, err := db.QueryContext(r.Context(), `
		SELECT id, scan_id, title, format, content, generated_by, created_at
		FROM sec_reports ORDER BY created_at DESC LIMIT 50
	`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	reports := []map[string]any{}
	for rows.Next() {
		var id int64
		var scanID sql.NullInt64
		var title, format, content, by string
		var created time.Time
		if rows.Scan(&id, &scanID, &title, &format, &content, &by, &created) == nil {
			item := map[string]any{
				"id": id, "title": title, "format": format, "content": content, "generated_by": by, "created_at": created,
			}
			if scanID.Valid {
				item["scan_id"] = scanID.Int64
			}
			reports = append(reports, item)
		}
	}
	writeJSON(w, 200, map[string]any{"reports": reports})
}

func (s *Server) scGenerateReport(w http.ResponseWriter, r *http.Request) {
	_, db := s.getSecEngine(w)
	if db == nil {
		return
	}
	var body struct {
		Title  string `json:"title"`
		ScanID *int64 `json:"scan_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if strings.TrimSpace(body.Title) == "" {
		body.Title = fmt.Sprintf("Relatório de Segurança Apollo ARTEX — %s", time.Now().Format("2006-01-02 15:04"))
	}

	var totalScans, totalDevices, openVulns, critVulns, highVulns int
	_ = db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM security_scans`).Scan(&totalScans)
	_ = db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM sec_devices`).Scan(&totalDevices)
	_ = db.QueryRowContext(r.Context(), `SELECT COUNT(*) FILTER (WHERE status='open'), COUNT(*) FILTER (WHERE status='open' AND severity='critical'), COUNT(*) FILTER (WHERE status='open' AND severity='high') FROM sec_vulnerabilities`).Scan(&openVulns, &critVulns, &highVulns)

	var sb strings.Builder
	sb.WriteString("# " + body.Title + "\n\n")
	sb.WriteString(fmt.Sprintf("**Gerado em:** %s (UTC)\n\n", time.Now().UTC().Format(time.RFC3339)))
	sb.WriteString("## Resumo Executivo (Dados Reais)\n\n")
	sb.WriteString(fmt.Sprintf("- **Auditorias registradas:** %d\n", totalScans))
	sb.WriteString(fmt.Sprintf("- **Dispositivos inventariados:** %d\n", totalDevices))
	sb.WriteString(fmt.Sprintf("- **Vulnerabilidades abertas:** %d (Críticas: %d | Altas: %d)\n\n", openVulns, critVulns, highVulns))

	sb.WriteString("## Vulnerabilidades Abertas\n\n")
	vRows, err := db.QueryContext(r.Context(), `
		SELECT severity, module, title, description, recommendation, evidence_ref
		FROM sec_vulnerabilities WHERE status = 'open'
		ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, created_at DESC
		LIMIT 100
	`)
	if err == nil {
		defer vRows.Close()
		count := 0
		for vRows.Next() {
			var sev, mod, title, desc, rec, ev string
			if vRows.Scan(&sev, &mod, &title, &desc, &rec, &ev) == nil {
				count++
				sb.WriteString(fmt.Sprintf("### %d. [%s] %s (`%s`)\n", count, strings.ToUpper(sev), title, mod))
				if desc != "" {
					sb.WriteString("- **Descrição:** " + desc + "\n")
				}
				if rec != "" {
					sb.WriteString("- **Recomendação:** " + rec + "\n")
				}
				if ev != "" {
					sb.WriteString("- **Referência de Evidência:** `" + ev + "`\n")
				}
				sb.WriteString("\n")
			}
		}
		if count == 0 {
			sb.WriteString("_Nenhuma vulnerabilidade aberta registrada até o momento._\n\n")
		}
	}

	summaryBytes, _ := json.Marshal(map[string]any{
		"total_scans": totalScans, "total_devices": totalDevices, "open_vulns": openVulns, "critical": critVulns, "high": highVulns,
	})
	var repID int64
	err = db.QueryRowContext(r.Context(), `
		INSERT INTO sec_reports (scan_id, title, format, content, summary_json, generated_by)
		VALUES ($1, $2, 'markdown', $3, $4, 'operator') RETURNING id
	`, body.ScanID, body.Title, sb.String(), string(summaryBytes)).Scan(&repID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), db, "operator", "generate_report", "reports", fmt.Sprintf("report:%d", repID), "allowed", nil)
	writeJSON(w, 201, map[string]any{"id": repID, "title": body.Title, "content": sb.String()})
}
