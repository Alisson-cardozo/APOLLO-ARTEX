package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/secengine"
	"github.com/Autumn-27/artex/server/perm"
	"github.com/Autumn-27/norma/llm"
)

func (s *Server) registerProAIRoutes(mux *apiMux) {
	// Clients, Contracts & Assets (Multi-tenant)
	s.handle(mux, "GET /api/pro/clients", perm.Authenticated, s.proListClients)
	s.handle(mux, "POST /api/pro/clients", perm.Authenticated, s.proCreateClient)
	s.handle(mux, "DELETE /api/pro/clients/{id}", perm.Authenticated, s.proDeleteClient)
	s.handle(mux, "POST /api/pro/clients/{id}/portal-token", perm.Authenticated, s.proCreatePortalToken)

	s.handle(mux, "GET /api/pro/contracts", perm.Authenticated, s.proListContracts)
	s.handle(mux, "POST /api/pro/contracts", perm.Authenticated, s.proCreateContract)
	s.handle(mux, "POST /api/pro/contracts/{id}/emergency-stop", perm.Authenticated, s.proEmergencyStopContract)

	s.handle(mux, "GET /api/pro/assets", perm.Authenticated, s.proListAssets)
	s.handle(mux, "POST /api/pro/assets", perm.Authenticated, s.proCreateAsset)

	// AI Central Audit Planner, Client-Isolated Chat & Remediation Assistant
	s.handle(mux, "GET /api/pro/audit-plans", perm.Authenticated, s.proListAuditPlans)
	s.handle(mux, "POST /api/pro/audit-plans", perm.Authenticated, s.proCreateAuditPlan)
	s.handle(mux, "POST /api/pro/audit-plans/{id}/approve", perm.Authenticated, s.proApproveAuditPlan)
	s.handle(mux, "POST /api/pro/audit-plans/{id}/stop", perm.Authenticated, s.proStopAuditPlan)

	s.handle(mux, "GET /api/pro/ai/chat", perm.Authenticated, s.proListAIChat)
	s.handle(mux, "POST /api/pro/ai/chat", perm.Authenticated, s.proSendAIChat)
	s.handle(mux, "POST /api/pro/vulns/{id}/remediate", perm.Authenticated, s.proRemediateVuln)

	// Vulnerability Lifecycle, Retests & TLS Native Audit
	s.handle(mux, "PATCH /api/pro/vulns/{id}", perm.Authenticated, s.proUpdateVuln)
	s.handle(mux, "GET /api/pro/retests", perm.Authenticated, s.proListRetests)
	s.handle(mux, "POST /api/pro/retests", perm.Authenticated, s.proCreateRetest)
	s.handle(mux, "PATCH /api/pro/retests/{id}", perm.Authenticated, s.proUpdateRetest)
	s.handle(mux, "POST /api/pro/tls-audit", perm.Authenticated, s.proRunTLSAudit)

	// Multi-format Reports (HTML/PDF, JSON, CSV, SARIF, Markdown)
	s.handle(mux, "POST /api/pro/reports/export", perm.Authenticated, s.proExportReport)

	// Real AI Costs, Budgets, Infrastructure Monitor & Backups
	s.handle(mux, "GET /api/pro/costs", perm.Authenticated, s.proGetCosts)
	s.handle(mux, "POST /api/pro/budgets", perm.Authenticated, s.proSaveBudget)
	s.handle(mux, "GET /api/pro/monitor", perm.Authenticated, s.proGetMonitor)
	s.handle(mux, "GET /api/pro/backups", perm.Authenticated, s.proListBackups)
	s.handle(mux, "POST /api/pro/backups", perm.Authenticated, s.proRegisterBackup)

	// Isolated Client Portal (authenticated via SHA-256 scoped client portal token)
	s.handle(mux, "GET /api/client-portal/overview", perm.Public, s.clientPortalOverview)
	s.handle(mux, "POST /api/client-portal/retest", perm.Public, s.clientPortalRequestRetest)
}

// --- Helper: Resolve real LLM provider from ARTEX encrypted llm_profiles ---

func (s *Server) secDB() *sql.DB {
	if s.m == nil || s.m.pg == nil {
		return nil
	}
	return s.m.pg.DB
}

func (s *Server) resolveProLLM(profileID int64) (*db.LLMProfile, llm.Provider, error) {
	if s.m == nil || s.m.pg == nil {
		return nil, nil, fmt.Errorf("banco de dados indisponível")
	}
	var prof *db.LLMProfile
	var err error
	if profileID > 0 {
		prof, err = s.m.pg.ProfileByID(profileID)
	} else {
		prof, err = s.m.pg.ActiveProfile()
	}
	if err != nil {
		return nil, nil, fmt.Errorf("erro ao carregar perfil LLM: %w", err)
	}
	if prof == nil {
		return nil, nil, fmt.Errorf("nenhum perfil de IA (LLM) ativo configurado — configure um provedor em Sistema → Modelos LLM")
	}
	cfg, ok := configFromProfile(prof)
	if !ok {
		return nil, nil, fmt.Errorf("perfil LLM %q incompleto (verifique modelo, endpoint ou chave de API)", prof.Name)
	}
	entry := s.prepareProfileProvider(prof, cfg)
	if entry == nil || entry.prov == nil {
		return nil, nil, fmt.Errorf("não foi possível inicializar o cliente LLM para o perfil %q", prof.Name)
	}
	return prof, entry.prov, nil
}

func (s *Server) checkAIBudgetGuard(ctx context.Context, clientID int64) error {
	pgDB := s.secDB()
	if pgDB == nil {
		return nil
	}
	var dailyLimit, monthlyLimit int64
	var blockOnExceed bool
	err := pgDB.QueryRowContext(ctx, `
		SELECT COALESCE(daily_token_limit,0), COALESCE(monthly_token_limit,0), COALESCE(block_on_exceed,false)
		FROM oz_ai_budgets
		WHERE (client_id = $1 OR client_id IS NULL)
		ORDER BY client_id NULLS LAST LIMIT 1`, clientID).Scan(&dailyLimit, &monthlyLimit, &blockOnExceed)
	if err != nil || !blockOnExceed {
		return nil
	}
	var dayUsed, monthUsed int64
	_ = pgDB.QueryRowContext(ctx, `SELECT COALESCE(SUM(GREATEST(input_tokens,0)+GREATEST(output_tokens,0)),0) FROM llm_usage WHERE ts >= CURRENT_DATE`).Scan(&dayUsed)
	_ = pgDB.QueryRowContext(ctx, `SELECT COALESCE(SUM(GREATEST(input_tokens,0)+GREATEST(output_tokens,0)),0) FROM llm_usage WHERE ts >= date_trunc('month', NOW())`).Scan(&monthUsed)
	if dailyLimit > 0 && dayUsed >= dailyLimit {
		return fmt.Errorf("limite diário de tokens atingido (%d/%d) — ajuste o orçamento em Operações", dayUsed, dailyLimit)
	}
	if monthlyLimit > 0 && monthUsed >= monthlyLimit {
		return fmt.Errorf("limite mensal de tokens atingido (%d/%d) — ajuste o orçamento em Operações", monthUsed, monthlyLimit)
	}
	return nil
}

// --- 1. Clients ---

func (s *Server) proListClients(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	rows, err := pgDB.QueryContext(r.Context(), `
		SELECT c.id, c.name, c.legal_name, c.document_ref, c.contact_name, c.contact_email,
		       c.contact_phone, c.retention_days, c.status, c.notes, c.created_at,
		       (SELECT COUNT(*) FROM oz_assets a WHERE a.client_id = c.id) AS assets_count,
		       (SELECT COUNT(*) FROM oz_contracts ct WHERE ct.client_id = c.id AND ct.status='active') AS active_contracts,
		       (SELECT COUNT(*) FROM sec_vulnerabilities v WHERE v.client_id = c.id AND v.status NOT IN ('fixed','remediated','false_positive')) AS open_vulns
		FROM oz_clients c ORDER BY c.id DESC`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	items := make([]map[string]any, 0)
	for rows.Next() {
		var id int64
		var name, legal, docRef, contact, email, phone, status, notes string
		var retention, assetsCnt, contractsCnt, vulnsCnt int
		var createdAt time.Time
		if err := rows.Scan(&id, &name, &legal, &docRef, &contact, &email, &phone, &retention, &status, &notes, &createdAt, &assetsCnt, &contractsCnt, &vulnsCnt); err == nil {
			items = append(items, map[string]any{
				"id": id, "name": name, "legal_name": legal, "document_ref": docRef,
				"contact_name": contact, "contact_email": email, "contact_phone": phone,
				"retention_days": retention, "status": status, "notes": notes,
				"assets_count": assetsCnt, "active_contracts": contractsCnt, "open_vulns": vulnsCnt,
				"created_at": createdAt,
			})
		}
	}
	writeJSON(w, 200, map[string]any{"clients": items})
}

func (s *Server) proCreateClient(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		Name          string `json:"name"`
		LegalName     string `json:"legal_name"`
		DocumentRef   string `json:"document_ref"`
		ContactName   string `json:"contact_name"`
		ContactEmail  string `json:"contact_email"`
		ContactPhone  string `json:"contact_phone"`
		RetentionDays int    `json:"retention_days"`
		Notes         string `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeErr(w, 400, "nome do cliente é obrigatório")
		return
	}
	if req.RetentionDays < 7 || req.RetentionDays > 3650 {
		req.RetentionDays = 180
	}
	var id int64
	err := pgDB.QueryRowContext(r.Context(), `
		INSERT INTO oz_clients (name, legal_name, document_ref, contact_name, contact_email, contact_phone, retention_days, notes)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		strings.TrimSpace(req.Name), strings.TrimSpace(req.LegalName), strings.TrimSpace(req.DocumentRef),
		strings.TrimSpace(req.ContactName), strings.TrimSpace(req.ContactEmail), strings.TrimSpace(req.ContactPhone),
		req.RetentionDays, strings.TrimSpace(req.Notes)).Scan(&id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "create_client", "clients", req.Name, "allowed", map[string]any{"client_id": id})
	writeJSON(w, 201, map[string]any{"id": id})
}

func (s *Server) proDeleteClient(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	_, err = pgDB.ExecContext(r.Context(), `DELETE FROM oz_clients WHERE id=$1`, id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "delete_client", "clients", fmt.Sprintf("client:%d", id), "allowed", nil)
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) proCreatePortalToken(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	clientID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid client id")
		return
	}
	var req struct {
		Label       string `json:"label"`
		ExpiresDays int    `json:"expires_days"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.Label == "" {
		req.Label = "Acesso Portal do Cliente"
	}
	if req.ExpiresDays <= 0 || req.ExpiresDays > 365 {
		req.ExpiresDays = 30
	}
	rawBytes := make([]byte, 24)
	if _, err := rand.Read(rawBytes); err != nil {
		writeErr(w, 500, "token generation failed")
		return
	}
	plainToken := "ozp_" + hex.EncodeToString(rawBytes)
	sum := sha256.Sum256([]byte(plainToken))
	hashHex := hex.EncodeToString(sum[:])
	expiresAt := time.Now().UTC().Add(time.Duration(req.ExpiresDays) * 24 * time.Hour)

	var id int64
	err = pgDB.QueryRowContext(r.Context(), `
		INSERT INTO oz_client_portal_tokens (client_id, label, token_hash, token_prefix, expires_at)
		VALUES ($1,$2,$3,$4,$5) RETURNING id`,
		clientID, req.Label, hashHex, plainToken[:12], expiresAt).Scan(&id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "issue_portal_token", "client_portal", fmt.Sprintf("client:%d", clientID), "allowed", map[string]any{"token_id": id})
	writeJSON(w, 201, map[string]any{
		"id":         id,
		"client_id":  clientID,
		"token":      plainToken, // shown once to operator
		"expires_at": expiresAt,
		"portal_url": "/portal/?token=" + plainToken,
	})
}

// --- 2. Contracts & Emergency Stop ---

func (s *Server) proListContracts(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	rows, err := pgDB.QueryContext(r.Context(), `
		SELECT ct.id, ct.client_id, c.name, ct.title, ct.contract_ref, ct.responsible_name,
		       ct.emergency_contact, ct.allowed_assets, ct.allowed_checks, ct.prohibited_ops,
		       ct.execution_window, ct.max_requests_per_min, ct.starts_at, ct.expires_at,
		       ct.status, ct.emergency_reason, ct.created_at
		FROM oz_contracts ct
		JOIN oz_clients c ON c.id = ct.client_id
		ORDER BY ct.id DESC`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	items := make([]map[string]any, 0)
	for rows.Next() {
		var id, clientID int64
		var clientName, title, ref, resp, emerg, assets, checks, prohib, win, status, reason string
		var maxRPM int
		var startsAt, expiresAt, createdAt time.Time
		if err := rows.Scan(&id, &clientID, &clientName, &title, &ref, &resp, &emerg, &assets, &checks, &prohib, &win, &maxRPM, &startsAt, &expiresAt, &status, &reason, &createdAt); err == nil {
			items = append(items, map[string]any{
				"id": id, "client_id": clientID, "client_name": clientName, "title": title,
				"contract_ref": ref, "responsible_name": resp, "emergency_contact": emerg,
				"allowed_assets": assets, "allowed_checks": checks, "prohibited_ops": prohib,
				"execution_window": win, "max_requests_per_min": maxRPM, "starts_at": startsAt,
				"expires_at": expiresAt, "status": status, "emergency_reason": reason, "created_at": createdAt,
			})
		}
	}
	writeJSON(w, 200, map[string]any{"contracts": items})
}

func (s *Server) proCreateContract(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		ClientID         int64  `json:"client_id"`
		Title            string `json:"title"`
		ContractRef      string `json:"contract_ref"`
		ResponsibleName  string `json:"responsible_name"`
		EmergencyContact string `json:"emergency_contact"`
		AllowedAssets    string `json:"allowed_assets"`
		AllowedChecks    string `json:"allowed_checks"`
		ProhibitedOps    string `json:"prohibited_ops"`
		ExecutionWindow  string `json:"execution_window"`
		MaxRequestsPerMin int   `json:"max_requests_per_min"`
		ExpiresDays      int    `json:"expires_days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if req.ClientID <= 0 || strings.TrimSpace(req.Title) == "" || strings.TrimSpace(req.ResponsibleName) == "" {
		writeErr(w, 400, "client_id, título e responsável são obrigatórios")
		return
	}
	if req.MaxRequestsPerMin < 1 || req.MaxRequestsPerMin > 600 {
		req.MaxRequestsPerMin = 60
	}
	if req.ExpiresDays < 1 || req.ExpiresDays > 365 {
		req.ExpiresDays = 30
	}
	if req.AllowedChecks == "" {
		req.AllowedChecks = "passive_headers,tls_audit,nmap_safe,nuclei_safe,static_apk,sast,sca"
	}
	if req.ProhibitedOps == "" {
		req.ProhibitedOps = "destructive_tests,dos_stress,credential_theft,persistence,exfiltration"
	}
	if req.ExecutionWindow == "" {
		req.ExecutionWindow = "08:00-22:00 BRT"
	}
	expiresAt := time.Now().UTC().Add(time.Duration(req.ExpiresDays) * 24 * time.Hour)
	var id int64
	err := pgDB.QueryRowContext(r.Context(), `
		INSERT INTO oz_contracts (client_id, title, contract_ref, responsible_name, emergency_contact, allowed_assets, allowed_checks, prohibited_ops, execution_window, max_requests_per_min, expires_at, approved_by, approved_at, status)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'operator',NOW(),'active') RETURNING id`,
		req.ClientID, strings.TrimSpace(req.Title), strings.TrimSpace(req.ContractRef),
		strings.TrimSpace(req.ResponsibleName), strings.TrimSpace(req.EmergencyContact),
		strings.TrimSpace(req.AllowedAssets), req.AllowedChecks, req.ProhibitedOps,
		req.ExecutionWindow, req.MaxRequestsPerMin, expiresAt).Scan(&id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "create_contract", "contracts", req.Title, "allowed", map[string]any{"contract_id": id, "client_id": req.ClientID})
	writeJSON(w, 201, map[string]any{"id": id})
}

func (s *Server) proEmergencyStopContract(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.Reason == "" {
		req.Reason = "Interrupção emergencial acionada pelo operador"
	}
	_, err = pgDB.ExecContext(r.Context(), `UPDATE oz_contracts SET status='emergency_stopped', emergency_reason=$2, updated_at=NOW() WHERE id=$1`, id, req.Reason)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_, _ = pgDB.ExecContext(r.Context(), `UPDATE oz_assets SET status='paused', updated_at=NOW() WHERE contract_id=$1`, id)
	_, _ = pgDB.ExecContext(r.Context(), `UPDATE oz_audit_plans SET status='stopped', updated_at=NOW() WHERE contract_id=$1 AND status IN ('approved','running','pending_approval')`, id)

	// Cancel any running scans in engine for safety
	rows, _ := pgDB.QueryContext(r.Context(), `SELECT id FROM security_scans WHERE status IN ('queued','running')`)
	cancelled := 0
	if rows != nil {
		for rows.Next() {
			var scanID int64
			if rows.Scan(&scanID) == nil && s.secEngine != nil && s.secEngine.CancelScan(scanID) {
				cancelled++
			}
		}
		rows.Close()
	}
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "emergency_stop", "contracts", fmt.Sprintf("contract:%d", id), "allowed", map[string]any{"reason": req.Reason, "cancelled_scans": cancelled})
	writeJSON(w, 200, map[string]any{"status": "emergency_stopped", "cancelled_scans": cancelled})
}

// --- 3. Authorized Assets ---

func (s *Server) proListAssets(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	clientFilter := r.URL.Query().Get("client_id")
	q := `SELECT a.id, a.client_id, c.name, COALESCE(a.contract_id,0), a.name, a.asset_type, a.address,
	             a.environment, a.owner_name, a.responsible_name, a.allowed_tools, a.rate_limit_rpm, a.status, a.created_at
	      FROM oz_assets a JOIN oz_clients c ON c.id = a.client_id`
	var args []any
	if cid, err := strconv.ParseInt(clientFilter, 10, 64); err == nil && cid > 0 {
		q += ` WHERE a.client_id = $1`
		args = append(args, cid)
	}
	q += ` ORDER BY a.id DESC`
	rows, err := pgDB.QueryContext(r.Context(), q, args...)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	items := make([]map[string]any, 0)
	for rows.Next() {
		var id, clientID, contractID int64
		var clientName, name, aType, addr, env, owner, resp, tools, status string
		var rpm int
		var createdAt time.Time
		if err := rows.Scan(&id, &clientID, &clientName, &contractID, &name, &aType, &addr, &env, &owner, &resp, &tools, &rpm, &status, &createdAt); err == nil {
			items = append(items, map[string]any{
				"id": id, "client_id": clientID, "client_name": clientName, "contract_id": contractID,
				"name": name, "asset_type": aType, "address": addr, "environment": env,
				"owner_name": owner, "responsible_name": resp, "allowed_tools": tools,
				"rate_limit_rpm": rpm, "status": status, "created_at": createdAt,
			})
		}
	}
	writeJSON(w, 200, map[string]any{"assets": items})
}

func (s *Server) proCreateAsset(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		ClientID        int64  `json:"client_id"`
		ContractID      *int64 `json:"contract_id"`
		Name            string `json:"name"`
		AssetType       string `json:"asset_type"`
		Address         string `json:"address"`
		Environment     string `json:"environment"`
		OwnerName       string `json:"owner_name"`
		ResponsibleName string `json:"responsible_name"`
		AllowedTools    string `json:"allowed_tools"`
		RateLimitRPM    int    `json:"rate_limit_rpm"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if req.ClientID <= 0 || strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.Address) == "" {
		writeErr(w, 400, "client_id, nome e endereço do ativo são obrigatórios")
		return
	}
	if _, err := secengine.ValidateSafeTarget(req.Address); err != nil {
		writeErr(w, 400, "endereço inválido: "+err.Error())
		return
	}
	if req.AssetType == "" {
		req.AssetType = "webapp"
	}
	if req.Environment == "" {
		req.Environment = "staging"
	}
	if req.RateLimitRPM < 1 || req.RateLimitRPM > 600 {
		req.RateLimitRPM = 30
	}
	if req.AllowedTools == "" {
		req.AllowedTools = "nmap,nuclei,tls_native,trivy,gitleaks,osv_scanner"
	}
	var id int64
	err := pgDB.QueryRowContext(r.Context(), `
		INSERT INTO oz_assets (client_id, contract_id, name, asset_type, address, environment, owner_name, responsible_name, allowed_tools, rate_limit_rpm)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id`,
		req.ClientID, req.ContractID, strings.TrimSpace(req.Name), req.AssetType, strings.TrimSpace(req.Address),
		req.Environment, strings.TrimSpace(req.OwnerName), strings.TrimSpace(req.ResponsibleName),
		req.AllowedTools, req.RateLimitRPM).Scan(&id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "create_asset", "assets", req.Address, "allowed", map[string]any{"asset_id": id, "client_id": req.ClientID})
	writeJSON(w, 201, map[string]any{"id": id})
}

// --- 4. AI Central Audit Planner, Client-Isolated Chat & Remediation Assistant ---

func (s *Server) proListAuditPlans(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	rows, err := pgDB.QueryContext(r.Context(), `
		SELECT p.id, COALESCE(p.client_id,0), COALESCE(c.name,''), COALESCE(p.asset_id,0), COALESCE(a.address,''),
		       p.category, p.objective, p.llm_profile_name, p.llm_model, p.recommended_tools,
		       p.plan_markdown, p.status, p.approved_by, p.created_at
		FROM oz_audit_plans p
		LEFT JOIN oz_clients c ON c.id = p.client_id
		LEFT JOIN oz_assets a ON a.id = p.asset_id
		ORDER BY p.id DESC LIMIT 50`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	items := make([]map[string]any, 0)
	for rows.Next() {
		var id, cid, aid int64
		var cname, addr, cat, obj, prof, model, md, status, appBy string
		var recTools []byte
		var createdAt time.Time
		if err := rows.Scan(&id, &cid, &cname, &aid, &addr, &cat, &obj, &prof, &model, &recTools, &md, &status, &appBy, &createdAt); err == nil {
			var toolsList []string
			_ = json.Unmarshal(recTools, &toolsList)
			items = append(items, map[string]any{
				"id": id, "client_id": cid, "client_name": cname, "asset_id": aid, "asset_address": addr,
				"category": cat, "objective": obj, "llm_profile_name": prof, "llm_model": model,
				"recommended_tools": toolsList, "plan_markdown": md, "status": status,
				"approved_by": appBy, "created_at": createdAt,
			})
		}
	}
	writeJSON(w, 200, map[string]any{"plans": items})
}

func (s *Server) proCreateAuditPlan(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		ClientID     int64  `json:"client_id"`
		AssetID      int64  `json:"asset_id"`
		LLMProfileID int64  `json:"llm_profile_id"`
		Category     string `json:"category"`
		Objective    string `json:"objective"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if strings.TrimSpace(req.Objective) == "" {
		writeErr(w, 400, "descreva o objetivo da auditoria")
		return
	}
	if req.Category == "" {
		req.Category = "webapp"
	}
	if err := s.checkAIBudgetGuard(r.Context(), req.ClientID); err != nil {
		writeErr(w, 429, err.Error())
		return
	}

	// Verify asset + contract if specified
	var assetName, assetAddr, assetEnv, allowedTools, clientName string
	var contractID sql.NullInt64
	if req.AssetID > 0 {
		var contractStatus string
		err := pgDB.QueryRowContext(r.Context(), `
			SELECT a.name, a.address, a.environment, a.allowed_tools, a.contract_id, c.name, COALESCE(ct.status,'none')
			FROM oz_assets a
			JOIN oz_clients c ON c.id = a.client_id
			LEFT JOIN oz_contracts ct ON ct.id = a.contract_id
			WHERE a.id=$1 AND a.status='authorized'`, req.AssetID).
			Scan(&assetName, &assetAddr, &assetEnv, &allowedTools, &contractID, &clientName, &contractStatus)
		if err != nil {
			writeErr(w, 403, "ativo não encontrado ou sem autorização ativa")
			return
		}
		if contractStatus == "emergency_stopped" || contractStatus == "revoked" || contractStatus == "expired" {
			writeErr(w, 403, "contrato vinculado está bloqueado ("+contractStatus+")")
			return
		}
	}

	// Collect real operational tools from DB
	tRows, _ := pgDB.QueryContext(r.Context(), `SELECT tool_key, name, status, version FROM tool_integrations ORDER BY tool_key`)
	var toolsSummary []string
	var operationalKeys []string
	if tRows != nil {
		for tRows.Next() {
			var k, n, st, v string
			if tRows.Scan(&k, &n, &st, &v) == nil {
				toolsSummary = append(toolsSummary, fmt.Sprintf("- %s (%s): status=%s versao=%s", n, k, st, v))
				if st == "available" {
					operationalKeys = append(operationalKeys, k)
				}
			}
		}
		tRows.Close()
	}

	prof, prov, err := s.resolveProLLM(req.LLMProfileID)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	sysPrompt := `Você é o cérebro central de planejamento de cibersegurança defensiva da plataforma Olho de Zeus.
REGRAS INVIOLÁVEIS:
1. Responda exclusivamente em português do Brasil.
2. Nunca invente vulnerabilidades, resultados, CVEs, CWEs, CVSS ou evidências.
3. Recomende APENAS ferramentas adequadas à categoria e ao ativo autorizado — nunca todas indiscriminadamente.
4. Informe claramente quais ferramentas recomendadas estão OPERACIONAIS agora vs NÃO INSTALADAS no ambiente.
5. Todas as verificações devem ser NÃO DESTRUTIVAS por padrão e exigir aprovação humana antes da execução.
6. Estruture a resposta com seções claras: Escopo Verificado, Ferramentas Recomendadas (com justificativa), Etapas de Auditoria Não Destrutiva, Critérios de Parada e Próximos Passos após Aprovação.`

	userPrompt := fmt.Sprintf(
		"Cliente: %s\nAtivo Autorizado: %s (%s — ambiente: %s)\nFerramentas permitidas no ativo: %s\nCategoria: %s\nObjetivo da auditoria: %s\n\nEstado REAL das ferramentas no ambiente agora:\n%s",
		clientName, assetName, assetAddr, assetEnv, allowedTools, req.Category, req.Objective, strings.Join(toolsSummary, "\n"),
	)

	llmCtx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	start := time.Now()
	msg, _, usage, callErr := prov.Complete(llmCtx, llm.CompletionRequest{
		System:    []string{sysPrompt},
		Messages:  []llm.Message{llm.UserText(userPrompt)},
		MaxTokens: 1800,
	})
	statusStr := "ok"
	if callErr != nil {
		statusStr = "error"
	}
	_ = s.m.pg.InsertLLMUsage(&db.LLMUsage{
		TaskID: "pro-audit-plan", Worker: "planner", Model: prof.Model, ProfileName: prof.Name,
		LatencyMs: int(time.Since(start).Milliseconds()), InputTokens: usage.InputTokens,
		OutputTokens: usage.OutputTokens, Status: statusStr,
	})
	if callErr != nil {
		writeErr(w, 502, "erro ao consultar provedor de IA ("+prof.Name+"): "+callErr.Error())
		return
	}

	planMD := msg.Text()
	recJSON, _ := json.Marshal(operationalKeys)
	var clientPtr, assetPtr, contractPtr *int64
	if req.ClientID > 0 {
		clientPtr = &req.ClientID
	}
	if req.AssetID > 0 {
		assetPtr = &req.AssetID
	}
	if contractID.Valid {
		v := contractID.Int64
		contractPtr = &v
	}

	var planID int64
	err = pgDB.QueryRowContext(r.Context(), `
		INSERT INTO oz_audit_plans (client_id, asset_id, contract_id, category, objective, llm_profile_name, llm_model, recommended_tools, plan_markdown, status)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,'pending_approval') RETURNING id`,
		clientPtr, assetPtr, contractPtr, req.Category, req.Objective, prof.Name, prof.Model, string(recJSON), planMD).Scan(&planID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "create_ai_audit_plan", "ai_planner", assetAddr, "allowed", map[string]any{"plan_id": planID, "model": prof.Model, "tokens": usage.InputTokens + usage.OutputTokens})
	writeJSON(w, 201, map[string]any{
		"id": planID, "status": "pending_approval", "llm_profile": prof.Name, "llm_model": prof.Model,
		"plan_markdown": planMD, "input_tokens": usage.InputTokens, "output_tokens": usage.OutputTokens,
	})
}

func (s *Server) proApproveAuditPlan(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	_, err = pgDB.ExecContext(r.Context(), `UPDATE oz_audit_plans SET status='approved', approved_by='operator', approved_at=NOW(), updated_at=NOW() WHERE id=$1`, id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "approve_ai_audit_plan", "ai_planner", fmt.Sprintf("plan:%d", id), "allowed", nil)
	writeJSON(w, 200, map[string]any{"id": id, "status": "approved"})
}

func (s *Server) proStopAuditPlan(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	_, err = pgDB.ExecContext(r.Context(), `UPDATE oz_audit_plans SET status='stopped', updated_at=NOW() WHERE id=$1`, id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "stop_ai_audit_plan", "ai_planner", fmt.Sprintf("plan:%d", id), "allowed", nil)
	writeJSON(w, 200, map[string]any{"id": id, "status": "stopped"})
}

func (s *Server) proListAIChat(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	clientID, err := strconv.ParseInt(r.URL.Query().Get("client_id"), 10, 64)
	if err != nil || clientID <= 0 {
		writeJSON(w, 200, map[string]any{"messages": []any{}})
		return
	}
	rows, err := pgDB.QueryContext(r.Context(), `
		SELECT id, role, content, llm_profile_name, llm_model, input_tokens, output_tokens, created_at
		FROM oz_ai_messages WHERE client_id=$1 ORDER BY id ASC LIMIT 100`, clientID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	items := make([]map[string]any, 0)
	for rows.Next() {
		var id int64
		var role, content, prof, model string
		var inTok, outTok int
		var ts time.Time
		if err := rows.Scan(&id, &role, &content, &prof, &model, &inTok, &outTok, &ts); err == nil {
			items = append(items, map[string]any{
				"id": id, "role": role, "content": content, "llm_profile_name": prof,
				"llm_model": model, "input_tokens": inTok, "output_tokens": outTok, "created_at": ts,
			})
		}
	}
	writeJSON(w, 200, map[string]any{"messages": items})
}

func (s *Server) proSendAIChat(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		ClientID     int64  `json:"client_id"`
		LLMProfileID int64  `json:"llm_profile_id"`
		Message      string `json:"message"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if req.ClientID <= 0 || strings.TrimSpace(req.Message) == "" {
		writeErr(w, 400, "selecione um cliente e informe sua mensagem (isolamento obrigatório por cliente)")
		return
	}
	if err := s.checkAIBudgetGuard(r.Context(), req.ClientID); err != nil {
		writeErr(w, 429, err.Error())
		return
	}

	// Strictly load context ONLY for this client_id
	var clientName string
	if err := pgDB.QueryRowContext(r.Context(), `SELECT name FROM oz_clients WHERE id=$1`, req.ClientID).Scan(&clientName); err != nil {
		writeErr(w, 404, "cliente não encontrado")
		return
	}
	var contextLines []string
	contextLines = append(contextLines, fmt.Sprintf("CLIENTE ISOLADO #%d: %s", req.ClientID, clientName))

	aRows, _ := pgDB.QueryContext(r.Context(), `SELECT name, asset_type, address, environment, status FROM oz_assets WHERE client_id=$1 LIMIT 30`, req.ClientID)
	if aRows != nil {
		for aRows.Next() {
			var n, t, addr, env, st string
			if aRows.Scan(&n, &t, &addr, &env, &st) == nil {
				contextLines = append(contextLines, fmt.Sprintf("Ativo: %s (%s) %s [env=%s status=%s]", n, t, addr, env, st))
			}
		}
		aRows.Close()
	}

	vRows, _ := pgDB.QueryContext(r.Context(), `SELECT id, severity, status, title, description, recommendation FROM sec_vulnerabilities WHERE client_id=$1 ORDER BY id DESC LIMIT 30`, req.ClientID)
	if vRows != nil {
		for vRows.Next() {
			var vid int64
			var sev, st, title, desc, rec string
			if vRows.Scan(&vid, &sev, &st, &title, &desc, &rec) == nil {
				contextLines = append(contextLines, fmt.Sprintf("Vuln #%d [%s/%s]: %s | %s | Rec: %s", vid, sev, st, title, secengine.MaskSecrets(desc), rec))
			}
		}
		vRows.Close()
	}

	prof, prov, err := s.resolveProLLM(req.LLMProfileID)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	// Persist user message
	_, _ = pgDB.ExecContext(r.Context(), `INSERT INTO oz_ai_messages (client_id, role, content) VALUES ($1,'user',$2)`, req.ClientID, strings.TrimSpace(req.Message))

	sysPrompt := `Você é o analista sênior de segurança cibernética do console Olho de Zeus conversando com o administrador sobre UM ÚNICO CLIENTE ISOLADO.
REGRAS:
1. Responda sempre em português do Brasil.
2. Utilize EXCLUSIVAMENTE os dados reais fornecidos abaixo sobre este cliente. Nunca misture nem invente achados, CVEs, CWEs, CVSS ou evidências.
3. Diferencie explicitamente: [Informação Verificada], [Vulnerabilidade Confirmada], [Possível Vulnerabilidade], [Hipótese], [Falso Positivo] e [Recomendação].
4. Nunca sugira modificar produção automaticamente sem aprovação humana e validação em homologação.

CONTEXTO REAL DO CLIENTE:
` + strings.Join(contextLines, "\n")

	llmCtx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	start := time.Now()
	msg, _, usage, callErr := prov.Complete(llmCtx, llm.CompletionRequest{
		System:    []string{sysPrompt},
		Messages:  []llm.Message{llm.UserText(strings.TrimSpace(req.Message))},
		MaxTokens: 1600,
	})
	stStr := "ok"
	if callErr != nil {
		stStr = "error"
	}
	_ = s.m.pg.InsertLLMUsage(&db.LLMUsage{
		TaskID: fmt.Sprintf("pro-chat-client-%d", req.ClientID), Worker: "mainagent", Model: prof.Model, ProfileName: prof.Name,
		LatencyMs: int(time.Since(start).Milliseconds()), InputTokens: usage.InputTokens, OutputTokens: usage.OutputTokens, Status: stStr,
	})
	if callErr != nil {
		writeErr(w, 502, "erro na chamada de IA: "+callErr.Error())
		return
	}

	reply := secengine.MaskSecrets(msg.Text())
	_, _ = pgDB.ExecContext(r.Context(), `
		INSERT INTO oz_ai_messages (client_id, role, content, llm_profile_name, llm_model, input_tokens, output_tokens)
		VALUES ($1,'assistant',$2,$3,$4,$5,$6)`,
		req.ClientID, reply, prof.Name, prof.Model, usage.InputTokens, usage.OutputTokens)

	writeJSON(w, 200, map[string]any{
		"reply": reply, "llm_profile": prof.Name, "llm_model": prof.Model,
		"input_tokens": usage.InputTokens, "output_tokens": usage.OutputTokens,
	})
}

func (s *Server) proRemediateVuln(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	vulnID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid vuln id")
		return
	}
	var module, title, sev, desc, rec, ev string
	var clientID sql.NullInt64
	err = pgDB.QueryRowContext(r.Context(), `
		SELECT module, title, severity, description, recommendation, evidence_ref, client_id
		FROM sec_vulnerabilities WHERE id=$1`, vulnID).
		Scan(&module, &title, &sev, &desc, &rec, &ev, &clientID)
	if err != nil {
		writeErr(w, 404, "vulnerabilidade não encontrada")
		return
	}
	prof, prov, err := s.resolveProLLM(0)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	sysPrompt := `Você é o Assistente de Correções de Segurança do Olho de Zeus.
Gere um plano técnico de correção em português do Brasil contendo:
1. Origem técnica da falha e componentes afetados
2. Impacto real de negócio e técnico
3. Exemplo de alteração segura (Antes vs Depois) ou configuração segura
4. Testes de regressão recomendados para validar em homologação
5. Critérios para o reteste de confirmação
NUNCA invente CVEs/CWEs inexistentes nem sugira alterar produção sem validação humana em homologação.`
	userPrompt := fmt.Sprintf("Vulnerabilidade #%d\nMódulo: %s\nSeveridade: %s\nTítulo: %s\nDescrição: %s\nRecomendação atual: %s\nEvidência sanitizada: %s",
		vulnID, module, sev, title, secengine.MaskSecrets(desc), rec, secengine.MaskSecrets(ev))

	llmCtx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	start := time.Now()
	msg, _, usage, callErr := prov.Complete(llmCtx, llm.CompletionRequest{
		System:    []string{sysPrompt},
		Messages:  []llm.Message{llm.UserText(userPrompt)},
		MaxTokens: 1600,
	})
	stStr := "ok"
	if callErr != nil {
		stStr = "error"
	}
	_ = s.m.pg.InsertLLMUsage(&db.LLMUsage{
		TaskID: fmt.Sprintf("pro-remediate-%d", vulnID), Worker: "mainagent", Model: prof.Model, ProfileName: prof.Name,
		LatencyMs: int(time.Since(start).Milliseconds()), InputTokens: usage.InputTokens, OutputTokens: usage.OutputTokens, Status: stStr,
	})
	if callErr != nil {
		writeErr(w, 502, "erro ao gerar plano de correção via IA: "+callErr.Error())
		return
	}
	plan := secengine.MaskSecrets(msg.Text())
	_, _ = pgDB.ExecContext(r.Context(), `UPDATE sec_vulnerabilities SET ai_remediation_plan=$2, updated_at=NOW() WHERE id=$1`, vulnID, plan)
	writeJSON(w, 200, map[string]any{"vuln_id": vulnID, "ai_remediation_plan": plan, "llm_model": prof.Model})
}

// --- 5. Vulnerability Lifecycle, Retests & TLS Native Audit ---

func (s *Server) proUpdateVuln(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	var req struct {
		Status           string `json:"status"`
		ClientID         *int64 `json:"client_id"`
		CVE              string `json:"cve"`
		CWE              string `json:"cwe"`
		CVSS             string `json:"cvss"`
		Confidence       string `json:"confidence"`
		Impact           string `json:"impact"`
		RemediationOwner string `json:"remediation_owner"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	_, err = pgDB.ExecContext(r.Context(), `
		UPDATE sec_vulnerabilities
		SET status = COALESCE(NULLIF($2,''), status),
		    client_id = COALESCE($3, client_id),
		    cve = COALESCE(NULLIF($4,''), cve),
		    cwe = COALESCE(NULLIF($5,''), cwe),
		    cvss = COALESCE(NULLIF($6,''), cvss),
		    confidence = COALESCE(NULLIF($7,''), confidence),
		    impact = COALESCE(NULLIF($8,''), impact),
		    remediation_owner = COALESCE(NULLIF($9,''), remediation_owner),
		    updated_at = NOW()
		WHERE id = $1`,
		id, req.Status, req.ClientID, req.CVE, req.CWE, req.CVSS, req.Confidence, req.Impact, req.RemediationOwner)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "update_vulnerability", "vulnerabilities", fmt.Sprintf("vuln:%d", id), "allowed", map[string]any{"status": req.Status})
	writeJSON(w, 200, map[string]any{"updated": id})
}

func (s *Server) proListRetests(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	rows, err := pgDB.QueryContext(r.Context(), `
		SELECT rt.id, COALESCE(rt.client_id,0), rt.vulnerability_id, v.title, v.severity,
		       rt.requested_by, rt.notes, rt.status, rt.comparison_summary, rt.created_at, rt.completed_at
		FROM oz_retest_requests rt
		JOIN sec_vulnerabilities v ON v.id = rt.vulnerability_id
		ORDER BY rt.id DESC LIMIT 100`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	items := make([]map[string]any, 0)
	for rows.Next() {
		var id, cid, vid int64
		var vTitle, vSev, reqBy, notes, st, comp string
		var createdAt time.Time
		var completedAt sql.NullTime
		if err := rows.Scan(&id, &cid, &vid, &vTitle, &vSev, &reqBy, &notes, &st, &comp, &createdAt, &completedAt); err == nil {
			item := map[string]any{
				"id": id, "client_id": cid, "vulnerability_id": vid, "vuln_title": vTitle, "vuln_severity": vSev,
				"requested_by": reqBy, "notes": notes, "status": st, "comparison_summary": comp, "created_at": createdAt,
			}
			if completedAt.Valid {
				item["completed_at"] = completedAt.Time
			}
			items = append(items, item)
		}
	}
	writeJSON(w, 200, map[string]any{"retests": items})
}

func (s *Server) proCreateRetest(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		ClientID        *int64 `json:"client_id"`
		VulnerabilityID int64  `json:"vulnerability_id"`
		Notes           string `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.VulnerabilityID <= 0 {
		writeErr(w, 400, "vulnerability_id obrigatório")
		return
	}
	var id int64
	err := pgDB.QueryRowContext(r.Context(), `
		INSERT INTO oz_retest_requests (client_id, vulnerability_id, requested_by, notes, status)
		VALUES ($1,$2,'operator',$3,'pending') RETURNING id`,
		req.ClientID, req.VulnerabilityID, strings.TrimSpace(req.Notes)).Scan(&id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_, _ = pgDB.ExecContext(r.Context(), `UPDATE sec_vulnerabilities SET status='awaiting_retest', updated_at=NOW() WHERE id=$1`, req.VulnerabilityID)
	writeJSON(w, 201, map[string]any{"id": id})
}

func (s *Server) proUpdateRetest(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	var req struct {
		Status            string `json:"status"`
		AfterEvidence     string `json:"after_evidence"`
		ComparisonSummary string `json:"comparison_summary"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	var vulnID int64
	err = pgDB.QueryRowContext(r.Context(), `
		UPDATE oz_retest_requests
		SET status=$2, after_evidence=$3, comparison_summary=$4,
		    completed_at = CASE WHEN $2 IN ('verified_fixed','still_vulnerable') THEN NOW() ELSE completed_at END
		WHERE id=$1 RETURNING vulnerability_id`,
		id, req.Status, secengine.MaskSecrets(req.AfterEvidence), req.ComparisonSummary).Scan(&vulnID)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Status == "verified_fixed" {
		_, _ = pgDB.ExecContext(r.Context(), `UPDATE sec_vulnerabilities SET status='fixed', updated_at=NOW() WHERE id=$1`, vulnID)
	} else if req.Status == "still_vulnerable" {
		_, _ = pgDB.ExecContext(r.Context(), `UPDATE sec_vulnerabilities SET status='confirmed', updated_at=NOW() WHERE id=$1`, vulnID)
	}
	writeJSON(w, 200, map[string]any{"id": id, "status": req.Status})
}

func (s *Server) proRunTLSAudit(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		TargetID int64  `json:"target_id"`
		Host     string `json:"host"`
		Port     string `json:"port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if _, err := secengine.VerifyAuthorization(r.Context(), pgDB, req.TargetID, req.Host, "web_audit"); err != nil {
		secengine.WriteAuditLog(r.Context(), pgDB, "operator", "tls_audit", "tls", req.Host, "denied", map[string]any{"error": err.Error()})
		writeErr(w, 403, err.Error())
		return
	}
	res, err := secengine.InspectTLS(r.Context(), req.Host, req.Port)
	if err != nil {
		writeErr(w, 502, "falha ao inspecionar TLS: "+err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "tls_audit", "tls", req.Host, "allowed", map[string]any{"tls_version": res.TLSVersion, "days_remaining": res.DaysRemaining})
	writeJSON(w, 200, res)
}

// --- 6. Multi-Format Professional Reports (HTML/PDF, JSON, CSV, SARIF, Markdown) ---

func (s *Server) proExportReport(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		Title    string `json:"title"`
		Format   string `json:"format"`
		ClientID int64  `json:"client_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.Format == "" {
		req.Format = "html"
	}
	if req.Title == "" {
		req.Title = fmt.Sprintf("Relatório Profissional Olho de Zeus — %s", time.Now().Format("02/01/2006 15:04"))
	}

	payload := secengine.ReportPayload{
		Title:        req.Title,
		CompanyName:  "Olho de Zeus — Segurança Cibernética",
		ScopeSummary: "Escopo formalmente autorizado no painel Olho de Zeus",
		GeneratedAt:  time.Now().UTC(),
	}
	if req.ClientID > 0 {
		_ = pgDB.QueryRowContext(r.Context(), `SELECT name FROM oz_clients WHERE id=$1`, req.ClientID).Scan(&payload.ClientName)
	}

	// Tools
	if rows, err := pgDB.QueryContext(r.Context(), `SELECT name, version, status, license FROM tool_integrations ORDER BY name`); err == nil {
		for rows.Next() {
			var t secengine.ReportToolRow
			if rows.Scan(&t.Name, &t.Version, &t.Status, &t.License) == nil {
				payload.Tools = append(payload.Tools, t)
			}
		}
		rows.Close()
	}
	// Scans
	if rows, err := pgDB.QueryContext(r.Context(), `SELECT id, module, target_value, status, summary, created_at FROM security_scans ORDER BY id DESC LIMIT 50`); err == nil {
		for rows.Next() {
			var sc secengine.ReportScanRow
			var ts time.Time
			if rows.Scan(&sc.ID, &sc.Module, &sc.Target, &sc.Status, &sc.Summary, &ts) == nil {
				sc.Date = ts.Format(time.RFC3339)
				payload.Scans = append(payload.Scans, sc)
			}
		}
		rows.Close()
	}
	// Findings (filtered by client_id if requested)
	vQuery := `SELECT id, module, title, severity, status, confidence, tool_name, tool_version, cve, cwe, cvss, description, impact, recommendation, evidence_ref, created_at FROM sec_vulnerabilities`
	var vArgs []any
	if req.ClientID > 0 {
		vQuery += ` WHERE client_id = $1`
		vArgs = append(vArgs, req.ClientID)
	}
	vQuery += ` ORDER BY id DESC LIMIT 200`
	if rows, err := pgDB.QueryContext(r.Context(), vQuery, vArgs...); err == nil {
		for rows.Next() {
			var f secengine.ReportFindingRow
			var ts time.Time
			if rows.Scan(&f.ID, &f.Module, &f.Title, &f.Severity, &f.Status, &f.Confidence, &f.ToolName, &f.ToolVersion, &f.CVE, &f.CWE, &f.CVSS, &f.Description, &f.Impact, &f.Recommendation, &f.EvidenceRef, &ts) == nil {
				f.CreatedAt = ts.Format(time.RFC3339)
				payload.Findings = append(payload.Findings, f)
			}
		}
		rows.Close()
	}
	// Retests
	if rows, err := pgDB.QueryContext(r.Context(), `SELECT id, vulnerability_id, status, comparison_summary, created_at FROM oz_retest_requests ORDER BY id DESC LIMIT 50`); err == nil {
		for rows.Next() {
			var rt secengine.ReportRetestRow
			var ts time.Time
			if rows.Scan(&rt.ID, &rt.VulnID, &rt.Status, &rt.Summary, &ts) == nil {
				rt.Date = ts.Format(time.RFC3339)
				payload.Retests = append(payload.Retests, rt)
			}
		}
		rows.Close()
	}

	content, contentType, ext, err := secengine.RenderReport(req.Format, payload)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var clientPtr *int64
	if req.ClientID > 0 {
		clientPtr = &req.ClientID
	}
	normFmt := strings.ToLower(strings.TrimSpace(req.Format))
	if normFmt != "html" && normFmt != "json" && normFmt != "csv" && normFmt != "sarif" {
		normFmt = "markdown"
	}
	var reportID int64
	_ = pgDB.QueryRowContext(r.Context(), `
		INSERT INTO sec_reports (client_id, title, format, content) VALUES ($1,$2,$3,$4) RETURNING id`,
		clientPtr, req.Title, normFmt, content).Scan(&reportID)

	writeJSON(w, 201, map[string]any{
		"id":           reportID,
		"title":        req.Title,
		"format":       normFmt,
		"content_type": contentType,
		"extension":    ext,
		"content":      content,
	})
}

// --- 7. Real AI Costs & Budgets (from llm_usage + llm_profiles) ---

func (s *Server) proGetCosts(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	// Daily & monthly real tokens
	var todayIn, todayOut, todayReqs, monthIn, monthOut, monthReqs int64
	_ = pgDB.QueryRowContext(r.Context(), `
		SELECT COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COUNT(*)
		FROM llm_usage WHERE ts >= CURRENT_DATE`).Scan(&todayIn, &todayOut, &todayReqs)
	_ = pgDB.QueryRowContext(r.Context(), `
		SELECT COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COUNT(*)
		FROM llm_usage WHERE ts >= date_trunc('month', NOW())`).Scan(&monthIn, &monthOut, &monthReqs)

	// Per profile/model breakdown joined with configured pricing (NULL when not configured — NEVER fabricated!)
	byModel := make([]map[string]any, 0)
	rows, err := pgDB.QueryContext(r.Context(), `
		SELECT COALESCE(u.profile_name,''), COALESCE(u.model,''), COUNT(*) AS reqs,
		       COALESCE(SUM(u.input_tokens),0) AS in_tok,
		       COALESCE(SUM(u.output_tokens),0) AS out_tok,
		       p.price_input_per_m, p.price_output_per_m
		FROM llm_usage u
		LEFT JOIN llm_profiles p ON p.name = u.profile_name
		GROUP BY u.profile_name, u.model, p.price_input_per_m, p.price_output_per_m
		ORDER BY (COALESCE(SUM(u.input_tokens),0) + COALESCE(SUM(u.output_tokens),0)) DESC LIMIT 30`)
	var totalEstimatedUSD float64
	hasAnyPrice := false
	if err == nil {
		for rows.Next() {
			var prof, model string
			var reqs, inTok, outTok int64
			var pIn, pOut sql.NullFloat64
			if rows.Scan(&prof, &model, &reqs, &inTok, &outTok, &pIn, &pOut) == nil {
				var estUSD any = nil
				if pIn.Valid && pOut.Valid {
					cost := (float64(inTok)/1_000_000.0)*pIn.Float64 + (float64(outTok)/1_000_000.0)*pOut.Float64
					estUSD = float64(int(cost*10000)) / 10000
					totalEstimatedUSD += cost
					hasAnyPrice = true
				}
				byModel = append(byModel, map[string]any{
					"profile_name":   prof,
					"model":          model,
					"requests":       reqs,
					"input_tokens":   inTok,
					"output_tokens":  outTok,
					"estimated_usd":  estUSD,
					"pricing_source": func() string {
						if pIn.Valid && pOut.Valid {
							return "estimado (tabela de preço configurada no perfil LLM)"
						}
						return "preço não configurado no perfil LLM (não inventado)"
					}(),
				})
			}
		}
		rows.Close()
	}

	budgets := make([]map[string]any, 0)
	bRows, _ := pgDB.QueryContext(r.Context(), `
		SELECT b.id, COALESCE(b.client_id,0), COALESCE(c.name,'Global'), b.scope_label,
		       b.daily_token_limit, b.monthly_token_limit, b.daily_usd_limit, b.monthly_usd_limit,
		       b.alert_threshold_pct, b.block_on_exceed
		FROM oz_ai_budgets b LEFT JOIN oz_clients c ON c.id = b.client_id ORDER BY b.id DESC`)
	if bRows != nil {
		for bRows.Next() {
			var id, cid, dTok, mTok int64
			var cName, label string
			var dUSD, mUSD float64
			var pct int
			var block bool
			if bRows.Scan(&id, &cid, &cName, &label, &dTok, &mTok, &dUSD, &mUSD, &pct, &block) == nil {
				budgets = append(budgets, map[string]any{
					"id": id, "client_id": cid, "client_name": cName, "scope_label": label,
					"daily_token_limit": dTok, "monthly_token_limit": mTok,
					"daily_usd_limit": dUSD, "monthly_usd_limit": mUSD,
					"alert_threshold_pct": pct, "block_on_exceed": block,
				})
			}
		}
		bRows.Close()
	}

	var estTotal any = nil
	if hasAnyPrice {
		estTotal = float64(int(totalEstimatedUSD*10000)) / 10000
	}
	writeJSON(w, 200, map[string]any{
		"today": map[string]any{"input_tokens": todayIn, "output_tokens": todayOut, "requests": todayReqs},
		"month": map[string]any{"input_tokens": monthIn, "output_tokens": monthOut, "requests": monthReqs},
		"estimated_total_usd": estTotal,
		"cost_disclaimer":     "Custos em USD são calculados apenas quando você configura os preços oficiais no perfil LLM; caso contrário são exibidos apenas os tokens reais registrados em llm_usage.",
		"by_model":            byModel,
		"budgets":             budgets,
	})
}

func (s *Server) proSaveBudget(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		ClientID          *int64  `json:"client_id"`
		ScopeLabel        string  `json:"scope_label"`
		DailyTokenLimit   int64   `json:"daily_token_limit"`
		MonthlyTokenLimit int64   `json:"monthly_token_limit"`
		DailyUSDLimit     float64 `json:"daily_usd_limit"`
		MonthlyUSDLimit   float64 `json:"monthly_usd_limit"`
		AlertThresholdPct int     `json:"alert_threshold_pct"`
		BlockOnExceed     bool    `json:"block_on_exceed"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if req.ScopeLabel == "" {
		req.ScopeLabel = "Limite Global"
	}
	if req.AlertThresholdPct < 10 || req.AlertThresholdPct > 100 {
		req.AlertThresholdPct = 80
	}
	var id int64
	err := pgDB.QueryRowContext(r.Context(), `
		INSERT INTO oz_ai_budgets (client_id, scope_label, daily_token_limit, monthly_token_limit, daily_usd_limit, monthly_usd_limit, alert_threshold_pct, block_on_exceed)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		req.ClientID, req.ScopeLabel, req.DailyTokenLimit, req.MonthlyTokenLimit, req.DailyUSDLimit, req.MonthlyUSDLimit, req.AlertThresholdPct, req.BlockOnExceed).Scan(&id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"id": id})
}

// --- 8. Real Infrastructure Monitoring & Backups ---

func (s *Server) proGetMonitor(w http.ResponseWriter, r *http.Request) {
	snap := secengine.CollectInfraSnapshot(r.Context(), s.secDB(), s.secEngine)
	writeJSON(w, 200, snap)
}

func (s *Server) proListBackups(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	rows, err := pgDB.QueryContext(r.Context(), `
		SELECT id, backup_type, file_path, size_bytes, sha256, encrypted, verified, status, notes, created_at
		FROM oz_backups ORDER BY id DESC LIMIT 50`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	items := make([]map[string]any, 0)
	for rows.Next() {
		var id, sz int64
		var bt, fp, sha, st, notes string
		var enc, ver bool
		var ts time.Time
		if err := rows.Scan(&id, &bt, &fp, &sz, &sha, &enc, &ver, &st, &notes, &ts); err == nil {
			items = append(items, map[string]any{
				"id": id, "backup_type": bt, "file_path": fp, "size_bytes": sz, "sha256": sha,
				"encrypted": enc, "verified": ver, "status": st, "notes": notes, "created_at": ts,
			})
		}
	}
	writeJSON(w, 200, map[string]any{"backups": items})
}

func (s *Server) proRegisterBackup(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		BackupType string `json:"backup_type"`
		FilePath   string `json:"file_path"`
		SizeBytes  int64  `json:"size_bytes"`
		SHA256     string `json:"sha256"`
		Encrypted  bool   `json:"encrypted"`
		Verified   bool   `json:"verified"`
		Notes      string `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.FilePath) == "" {
		writeErr(w, 400, "file_path obrigatório")
		return
	}
	if req.BackupType == "" {
		req.BackupType = "full"
	}
	st := "completed"
	if req.Verified {
		st = "verified"
	}
	var id int64
	err := pgDB.QueryRowContext(r.Context(), `
		INSERT INTO oz_backups (backup_type, file_path, size_bytes, sha256, encrypted, verified, status, notes)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		req.BackupType, req.FilePath, req.SizeBytes, req.SHA256, req.Encrypted, req.Verified, st, req.Notes).Scan(&id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "register_backup", "backups", req.FilePath, "allowed", map[string]any{"backup_id": id, "sha256": req.SHA256})
	writeJSON(w, 201, map[string]any{"id": id})
}

// --- 9. Tenant-Isolated Client Portal ---

func (s *Server) authenticatePortalToken(r *http.Request) (int64, string, error) {
	pgDB := s.secDB()
	if pgDB == nil {
		return 0, "", fmt.Errorf("database unavailable")
	}
	tok := strings.TrimSpace(r.Header.Get("X-Portal-Token"))
	if tok == "" {
		tok = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	if tok == "" {
		return 0, "", fmt.Errorf("token do portal do cliente obrigatório")
	}
	sum := sha256.Sum256([]byte(tok))
	hashHex := hex.EncodeToString(sum[:])

	var tokenID, clientID int64
	var clientName string
	var expiresAt time.Time
	var revokedAt sql.NullTime
	err := pgDB.QueryRowContext(r.Context(), `
		SELECT t.id, t.client_id, c.name, t.expires_at, t.revoked_at
		FROM oz_client_portal_tokens t
		JOIN oz_clients c ON c.id = t.client_id
		WHERE t.token_hash = $1`, hashHex).Scan(&tokenID, &clientID, &clientName, &expiresAt, &revokedAt)
	if err != nil {
		return 0, "", fmt.Errorf("token do portal inválido")
	}
	if revokedAt.Valid {
		return 0, "", fmt.Errorf("token do portal revogado")
	}
	if time.Now().UTC().After(expiresAt) {
		return 0, "", fmt.Errorf("token do portal expirado")
	}
	_, _ = pgDB.ExecContext(r.Context(), `UPDATE oz_client_portal_tokens SET last_used_at=NOW() WHERE id=$1`, tokenID)
	return clientID, clientName, nil
}

func (s *Server) clientPortalOverview(w http.ResponseWriter, r *http.Request) {
	clientID, clientName, err := s.authenticatePortalToken(r)
	if err != nil {
		writeErr(w, 401, err.Error())
		return
	}
	pgDB := s.secDB()

	// Strictly scoped to clientID — ZERO cross-tenant visibility
	assets := make([]map[string]any, 0)
	if rows, err := pgDB.QueryContext(r.Context(), `SELECT id, name, asset_type, address, environment, status FROM oz_assets WHERE client_id=$1 ORDER BY id DESC`, clientID); err == nil {
		for rows.Next() {
			var id int64
			var name, aType, addr, env, st string
			if rows.Scan(&id, &name, &aType, &addr, &env, &st) == nil {
				assets = append(assets, map[string]any{"id": id, "name": name, "asset_type": aType, "address": addr, "environment": env, "status": st})
			}
		}
		rows.Close()
	}

	contracts := make([]map[string]any, 0)
	if rows, err := pgDB.QueryContext(r.Context(), `SELECT id, title, contract_ref, responsible_name, status, expires_at FROM oz_contracts WHERE client_id=$1 ORDER BY id DESC`, clientID); err == nil {
		for rows.Next() {
			var id int64
			var title, ref, resp, st string
			var exp time.Time
			if rows.Scan(&id, &title, &ref, &resp, &st, &exp) == nil {
				contracts = append(contracts, map[string]any{"id": id, "title": title, "contract_ref": ref, "responsible_name": resp, "status": st, "expires_at": exp})
			}
		}
		rows.Close()
	}

	vulns := make([]map[string]any, 0)
	if rows, err := pgDB.QueryContext(r.Context(), `
		SELECT id, module, title, severity, status, description, recommendation, evidence_ref, ai_remediation_plan, created_at
		FROM sec_vulnerabilities WHERE client_id=$1 ORDER BY id DESC`, clientID); err == nil {
		for rows.Next() {
			var id int64
			var mod, title, sev, st, desc, rec, ev, plan string
			var ts time.Time
			if rows.Scan(&id, &mod, &title, &sev, &st, &desc, &rec, &ev, &plan, &ts) == nil {
				vulns = append(vulns, map[string]any{
					"id": id, "module": mod, "title": title, "severity": sev, "status": st,
					"description": secengine.MaskSecrets(desc), "recommendation": rec,
					"evidence_ref": secengine.MaskSecrets(ev), "ai_remediation_plan": plan, "created_at": ts,
				})
			}
		}
		rows.Close()
	}

	reports := make([]map[string]any, 0)
	if rows, err := pgDB.QueryContext(r.Context(), `SELECT id, title, format, content, created_at FROM sec_reports WHERE client_id=$1 ORDER BY id DESC LIMIT 20`, clientID); err == nil {
		for rows.Next() {
			var id int64
			var title, format, content string
			var ts time.Time
			if rows.Scan(&id, &title, &format, &content, &ts) == nil {
				reports = append(reports, map[string]any{"id": id, "title": title, "format": format, "content": content, "created_at": ts})
			}
		}
		rows.Close()
	}

	retests := make([]map[string]any, 0)
	if rows, err := pgDB.QueryContext(r.Context(), `
		SELECT rt.id, rt.vulnerability_id, v.title, rt.status, rt.comparison_summary, rt.created_at
		FROM oz_retest_requests rt JOIN sec_vulnerabilities v ON v.id = rt.vulnerability_id
		WHERE rt.client_id=$1 ORDER BY rt.id DESC`, clientID); err == nil {
		for rows.Next() {
			var id, vid int64
			var vt, st, comp string
			var ts time.Time
			if rows.Scan(&id, &vid, &vt, &st, &comp, &ts) == nil {
				retests = append(retests, map[string]any{"id": id, "vulnerability_id": vid, "vuln_title": vt, "status": st, "comparison_summary": comp, "created_at": ts})
			}
		}
		rows.Close()
	}

	writeJSON(w, 200, map[string]any{
		"client":    map[string]any{"id": clientID, "name": clientName},
		"assets":    assets,
		"contracts": contracts,
		"vulns":     vulns,
		"reports":   reports,
		"retests":   retests,
	})
}

func (s *Server) clientPortalRequestRetest(w http.ResponseWriter, r *http.Request) {
	clientID, clientName, err := s.authenticatePortalToken(r)
	if err != nil {
		writeErr(w, 401, err.Error())
		return
	}
	pgDB := s.secDB()
	var req struct {
		VulnerabilityID int64  `json:"vulnerability_id"`
		Notes           string `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.VulnerabilityID <= 0 {
		writeErr(w, 400, "vulnerability_id obrigatório")
		return
	}
	// Verify vulnerability belongs strictly to this clientID!
	var ownerClientID sql.NullInt64
	if err := pgDB.QueryRowContext(r.Context(), `SELECT client_id FROM sec_vulnerabilities WHERE id=$1`, req.VulnerabilityID).Scan(&ownerClientID); err != nil || !ownerClientID.Valid || ownerClientID.Int64 != clientID {
		writeErr(w, 403, "acesso negado: vulnerabilidade fora do escopo deste cliente")
		return
	}
	var id int64
	err = pgDB.QueryRowContext(r.Context(), `
		INSERT INTO oz_retest_requests (client_id, vulnerability_id, requested_by, notes, status)
		VALUES ($1,$2,$3,$4,'pending') RETURNING id`,
		clientID, req.VulnerabilityID, "client:"+clientName, strings.TrimSpace(req.Notes)).Scan(&id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_, _ = pgDB.ExecContext(r.Context(), `UPDATE sec_vulnerabilities SET status='awaiting_retest', updated_at=NOW() WHERE id=$1`, req.VulnerabilityID)
	secengine.WriteAuditLog(r.Context(), pgDB, "client:"+clientName, "request_retest", "client_portal", fmt.Sprintf("vuln:%d", req.VulnerabilityID), "allowed", map[string]any{"retest_id": id, "client_id": clientID})
	writeJSON(w, 201, map[string]any{"id": id, "status": "pending"})
}
