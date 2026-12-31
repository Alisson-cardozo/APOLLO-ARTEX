package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/secengine"
	"github.com/Autumn-27/artex/server/perm"
	"github.com/Autumn-27/norma/llm"
)

var (
	ngrokMgrOnce sync.Once
	globalNgrok  *secengine.NgrokManager
)

func getNgrokMgr() *secengine.NgrokManager {
	ngrokMgrOnce.Do(func() {
		globalNgrok = secengine.NewNgrokManager()
	})
	return globalNgrok
}

func (s *Server) registerExtModulesRoutes(mux *apiMux) {
	// 1. OSINT Central (Sherlock & Maigret + AI False-Positive Analysis)
	s.handle(mux, "GET /api/ext/osint/history", perm.Authenticated, s.extOsintHistory)
	s.handle(mux, "POST /api/ext/osint/search", perm.Authenticated, s.extOsintSearch)
	s.handle(mux, "POST /api/ext/osint/{id}/analyze", perm.Authenticated, s.extOsintAnalyzeAI)

	// 2. Official ngrok Manager (golang.ngrok.com/ngrok SDK + Admin Approved Apps Only)
	s.handle(mux, "GET /api/ext/ngrok/state", perm.Authenticated, s.extNgrokState)
	s.handle(mux, "POST /api/ext/ngrok/config", perm.Authenticated, s.extNgrokSaveConfig)
	s.handle(mux, "POST /api/ext/ngrok/verify", perm.Authenticated, s.extNgrokVerify)
	s.handle(mux, "POST /api/ext/ngrok/apps", perm.Authenticated, s.extNgrokCreateApp)
	s.handle(mux, "DELETE /api/ext/ngrok/apps/{id}", perm.Authenticated, s.extNgrokDeleteApp)
	s.handle(mux, "POST /api/ext/ngrok/tunnels/start", perm.Authenticated, s.extNgrokStartTunnel)
	s.handle(mux, "POST /api/ext/ngrok/tunnels/{id}/stop", perm.Authenticated, s.extNgrokStopTunnel)

	// 3. Official OAuth 2.0 Providers (Google, Facebook, Instagram, Microsoft, GitHub)
	s.handle(mux, "GET /api/ext/oauth/providers", perm.Authenticated, s.extOAuthListProviders)
	s.handle(mux, "POST /api/ext/oauth/providers/{provider}", perm.Authenticated, s.extOAuthSaveProvider)
	s.handle(mux, "POST /api/ext/oauth/providers/{provider}/authorize-url", perm.Authenticated, s.extOAuthAuthorizeURL)
	s.handle(mux, "GET /api/ext/oauth/callback/{provider}", perm.Public, s.extOAuthCallback)

	// 4. Defensive Wi-Fi Security & Digital Forensics (Kismet, Wireshark/PCAP, Zeek, Suricata)
	s.handle(mux, "GET /api/ext/wifi/dashboard", perm.Authenticated, s.extWifiDashboard)
	s.handle(mux, "POST /api/ext/wifi/baselines", perm.Authenticated, s.extWifiCreateBaseline)
	s.handle(mux, "POST /api/ext/wifi/observations", perm.Authenticated, s.extWifiRecordObservation)
	s.handle(mux, "POST /api/ext/wifi/sync-kismet", perm.Authenticated, s.extWifiSyncKismet)
	s.handle(mux, "PATCH /api/ext/wifi/alerts/{id}", perm.Authenticated, s.extWifiUpdateAlert)
	s.handle(mux, "POST /api/ext/wifi/analyze-ai", perm.Authenticated, s.extWifiAnalyzeAI)

	s.handle(mux, "GET /api/ext/forensics/artifacts", perm.Authenticated, s.extForensicsList)
	s.handle(mux, "POST /api/ext/forensics/ingest", perm.Authenticated, s.extForensicsIngest)
	s.handle(mux, "POST /api/ext/forensics/{id}/analyze-ai", perm.Authenticated, s.extForensicsAnalyzeAI)
}

// ======================= 1. CENTRAL OSINT =======================

func (s *Server) extOsintHistory(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	rows, err := pgDB.QueryContext(r.Context(), `
		SELECT id, COALESCE(client_id,0), tool_used, username, purpose, status, found_count, results_json, ai_analysis, error_message, created_at
		FROM oz_osint_searches ORDER BY id DESC LIMIT 40`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	items := make([]map[string]any, 0)
	for rows.Next() {
		var id, cid int64
		var tool, user, purpose, st, aiText, errMsg string
		var cnt int
		var resRaw []byte
		var ts time.Time
		if rows.Scan(&id, &cid, &tool, &user, &purpose, &st, &cnt, &resRaw, &aiText, &errMsg, &ts) == nil {
			var profiles []secengine.OSINTProfile
			_ = json.Unmarshal(resRaw, &profiles)
			items = append(items, map[string]any{
				"id": id, "client_id": cid, "tool_used": tool, "username": user,
				"purpose": purpose, "status": st, "found_count": cnt, "results": profiles,
				"ai_analysis": aiText, "error_message": errMsg, "created_at": ts,
			})
		}
	}
	writeJSON(w, 200, map[string]any{"searches": items})
}

func (s *Server) extOsintSearch(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		ClientID *int64 `json:"client_id"`
		Tool     string `json:"tool"`
		Username string `json:"username"`
		Purpose  string `json:"purpose"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if req.Tool == "" {
		req.Tool = "sherlock"
	}
	safeUser, err := secengine.ValidateOSINTUsername(req.Username)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if strings.TrimSpace(req.Purpose) == "" {
		writeErr(w, 400, "informe a finalidade autorizada da pesquisa (ex.: exposição de marca da empresa)")
		return
	}

	var searchID int64
	err = pgDB.QueryRowContext(r.Context(), `
		INSERT INTO oz_osint_searches (client_id, tool_used, username, purpose, status)
		VALUES ($1,$2,$3,$4,'running') RETURNING id`,
		req.ClientID, req.Tool, safeUser, strings.TrimSpace(req.Purpose)).Scan(&searchID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	profiles, _, runErr := secengine.RunOSINTSearch(r.Context(), req.Tool, safeUser)
	if runErr != nil {
		st := "failed"
		if strings.Contains(runErr.Error(), "não está instalada") {
			st = "unavailable"
		}
		_, _ = pgDB.ExecContext(r.Context(), `UPDATE oz_osint_searches SET status=$2, error_message=$3, completed_at=NOW() WHERE id=$1`, searchID, st, runErr.Error())
		secengine.WriteAuditLog(r.Context(), pgDB, "operator", "osint_search", "osint", safeUser, "failed", map[string]any{"tool": req.Tool, "error": runErr.Error()})
		writeErr(w, 502, runErr.Error())
		return
	}

	resJSON, _ := json.Marshal(profiles)
	_, _ = pgDB.ExecContext(r.Context(), `
		UPDATE oz_osint_searches SET status='completed', found_count=$2, results_json=$3::jsonb, completed_at=NOW() WHERE id=$1`,
		searchID, len(profiles), string(resJSON))
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "osint_search", "osint", safeUser, "allowed", map[string]any{"tool": req.Tool, "found_count": len(profiles)})

	writeJSON(w, 200, map[string]any{
		"id": searchID, "tool_used": req.Tool, "username": safeUser,
		"status": "completed", "found_count": len(profiles), "results": profiles,
	})
}

func (s *Server) extOsintAnalyzeAI(w http.ResponseWriter, r *http.Request) {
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
	var tool, user, purpose string
	var resRaw []byte
	if err := pgDB.QueryRowContext(r.Context(), `SELECT tool_used, username, purpose, results_json FROM oz_osint_searches WHERE id=$1`, id).Scan(&tool, &user, &purpose, &resRaw); err != nil {
		writeErr(w, 404, "pesquisa OSINT não encontrada")
		return
	}
	prof, prov, err := s.resolveProLLM(0)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	sysPrompt := `Você é o analista defensivo de OSINT e proteção de marca do Olho de Zeus.
Analise APENAS os resultados reais retornados pela ferramenta oficial abaixo.
Responda em português do Brasil com:
1. Resumo da exposição pública observada (apenas links reais retornados)
2. Possíveis falsos positivos (ex.: nomes genéricos ou plataformas com alta taxa de colisão)
3. Riscos potenciais para a marca/empresa (ex.: personificação ou contas abandonadas)
4. Recomendações defensivas de proteção de marca.
NUNCA invente perfis, dados privados ou resultados que não estejam na lista.`
	userPrompt := fmt.Sprintf("Ferramenta oficial: %s\nUsername pesquisado: %s\nFinalidade autorizada: %s\nResultados reais JSON:\n%s", tool, user, purpose, string(resRaw))

	llmCtx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	start := time.Now()
	msg, _, usage, callErr := prov.Complete(llmCtx, llm.CompletionRequest{
		System:    []string{sysPrompt},
		Messages:  []llm.Message{llm.UserText(userPrompt)},
		MaxTokens: 1400,
	})
	stStr := "ok"
	if callErr != nil {
		stStr = "error"
	}
	_ = s.m.pg.InsertLLMUsage(&db.LLMUsage{
		TaskID: fmt.Sprintf("osint-ai-%d", id), Worker: "mainagent", Model: prof.Model, ProfileName: prof.Name,
		LatencyMs: int(time.Since(start).Milliseconds()), InputTokens: usage.InputTokens, OutputTokens: usage.OutputTokens, Status: stStr,
	})
	if callErr != nil {
		writeErr(w, 502, "erro na análise IA: "+callErr.Error())
		return
	}
	analysis := secengine.MaskSecrets(msg.Text())
	_, _ = pgDB.ExecContext(r.Context(), `UPDATE oz_osint_searches SET ai_analysis=$2 WHERE id=$1`, id, analysis)
	writeJSON(w, 200, map[string]any{"id": id, "ai_analysis": analysis, "model": prof.Model})
}

// ======================= 2. OFFICIAL NGROK MANAGER =======================

func (s *Server) extNgrokState(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	cfg := map[string]any{
		"configured":          false,
		"token_hint":          "",
		"default_region":      "sa",
		"default_ttl_minutes": 60,
		"last_status":         "unconfigured",
		"last_error":          "",
		"active_live_tunnels": getNgrokMgr().ActiveCount(),
	}
	var hint, reg, st, lerr string
	var ttl int
	var lver sql.NullTime
	if err := pgDB.QueryRowContext(r.Context(), `SELECT token_hint, default_region, default_ttl_minutes, last_status, last_error, last_verified_at FROM oz_ngrok_config WHERE id=1`).Scan(&hint, &reg, &ttl, &st, &lerr, &lver); err == nil {
		cfg["configured"] = hint != ""
		cfg["token_hint"] = hint
		cfg["default_region"] = reg
		cfg["default_ttl_minutes"] = ttl
		cfg["last_status"] = st
		cfg["last_error"] = lerr
		if lver.Valid {
			cfg["last_verified_at"] = lver.Time
		}
	}

	apps := make([]map[string]any, 0)
	if rows, err := pgDB.QueryContext(r.Context(), `SELECT id, name, description, local_url, access_policy, approved_by, enabled, created_at FROM oz_ngrok_apps ORDER BY id DESC`); err == nil {
		for rows.Next() {
			var id int64
			var name, desc, lurl, pol, appBy string
			var enabled bool
			var ts time.Time
			if rows.Scan(&id, &name, &desc, &lurl, &pol, &appBy, &enabled, &ts) == nil {
				apps = append(apps, map[string]any{"id": id, "name": name, "description": desc, "local_url": lurl, "access_policy": pol, "approved_by": appBy, "enabled": enabled, "created_at": ts})
			}
		}
		rows.Close()
	}

	tunnels := make([]map[string]any, 0)
	if rows, err := pgDB.QueryContext(r.Context(), `SELECT id, COALESCE(app_id,0), app_name, local_url, public_url, ngrok_tunnel_id, status, expires_at, closed_at, error_message, created_at FROM oz_ngrok_tunnels ORDER BY id DESC LIMIT 40`); err == nil {
		for rows.Next() {
			var id, appID int64
			var aname, lurl, purl, tid, st, emsg string
			var exp, cr time.Time
			var closed sql.NullTime
			if rows.Scan(&id, &appID, &aname, &lurl, &purl, &tid, &st, &exp, &closed, &emsg, &cr) == nil {
				item := map[string]any{"id": id, "app_id": appID, "app_name": aname, "local_url": lurl, "public_url": purl, "ngrok_tunnel_id": tid, "status": st, "expires_at": exp, "error_message": emsg, "created_at": cr}
				if closed.Valid {
					item["closed_at"] = closed.Time
				}
				tunnels = append(tunnels, item)
			}
		}
		rows.Close()
	}

	writeJSON(w, 200, map[string]any{"config": cfg, "apps": apps, "tunnels": tunnels})
}

func (s *Server) extNgrokSaveConfig(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		Authtoken         string `json:"authtoken"`
		DefaultRegion     string `json:"default_region"`
		DefaultTTLMinutes int    `json:"default_ttl_minutes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	tok := strings.TrimSpace(req.Authtoken)
	if tok == "" {
		writeErr(w, 400, "informe o authtoken oficial da sua conta ngrok")
		return
	}
	if req.DefaultTTLMinutes < 5 || req.DefaultTTLMinutes > 1440 {
		req.DefaultTTLMinutes = 60
	}
	if req.DefaultRegion == "" {
		req.DefaultRegion = "sa"
	}
	hint := "****"
	if len(tok) > 8 {
		hint = tok[:4] + "****" + tok[len(tok)-4:]
	}
	_, err := pgDB.ExecContext(r.Context(), `
		INSERT INTO oz_ngrok_config (id, authtoken_encrypted, token_hint, default_region, default_ttl_minutes, last_status, updated_at)
		VALUES (1, $1, $2, $3, $4, 'configured_unverified', NOW())
		ON CONFLICT (id) DO UPDATE SET authtoken_encrypted=$1, token_hint=$2, default_region=$3, default_ttl_minutes=$4, last_status='configured_unverified', updated_at=NOW()`,
		tok, hint, req.DefaultRegion, req.DefaultTTLMinutes)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "save_ngrok_config", "ngrok", hint, "allowed", nil)
	writeJSON(w, 200, map[string]any{"configured": true, "token_hint": hint})
}

func (s *Server) extNgrokVerify(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var tok string
	if err := pgDB.QueryRowContext(r.Context(), `SELECT authtoken_encrypted FROM oz_ngrok_config WHERE id=1`).Scan(&tok); err != nil || strings.TrimSpace(tok) == "" {
		writeErr(w, 400, "configure o authtoken oficial do ngrok primeiro")
		return
	}
	if err := getNgrokMgr().VerifyToken(r.Context(), tok); err != nil {
		_, _ = pgDB.ExecContext(r.Context(), `UPDATE oz_ngrok_config SET last_status='error', last_error=$1, last_verified_at=NOW() WHERE id=1`, err.Error())
		writeErr(w, 502, err.Error())
		return
	}
	_, _ = pgDB.ExecContext(r.Context(), `UPDATE oz_ngrok_config SET last_status='connected', last_error='', last_verified_at=NOW() WHERE id=1`)
	writeJSON(w, 200, map[string]any{"status": "connected", "verified": true})
}

func (s *Server) extNgrokCreateApp(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		Name         string `json:"name"`
		Description  string `json:"description"`
		LocalURL     string `json:"local_url"`
		AccessPolicy string `json:"access_policy"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if _, err := secengine.ValidateApprovedLocalApp(req.Name, req.LocalURL); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.AccessPolicy == "" {
		req.AccessPolicy = "admin_only"
	}
	var id int64
	err := pgDB.QueryRowContext(r.Context(), `
		INSERT INTO oz_ngrok_apps (name, description, local_url, access_policy, approved_by)
		VALUES ($1,$2,$3,$4,'operator') RETURNING id`,
		strings.TrimSpace(req.Name), strings.TrimSpace(req.Description), strings.TrimSpace(req.LocalURL), req.AccessPolicy).Scan(&id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "approve_ngrok_app", "ngrok", req.LocalURL, "allowed", map[string]any{"app_id": id, "name": req.Name})
	writeJSON(w, 201, map[string]any{"id": id})
}

func (s *Server) extNgrokDeleteApp(w http.ResponseWriter, r *http.Request) {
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
	_, _ = pgDB.ExecContext(r.Context(), `DELETE FROM oz_ngrok_apps WHERE id=$1`, id)
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) extNgrokStartTunnel(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		AppID      int64 `json:"app_id"`
		TTLMinutes int   `json:"ttl_minutes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.AppID <= 0 {
		writeErr(w, 400, "selecione uma aplicação pré-aprovada pelo administrador (app_id)")
		return
	}
	var appName, localURL string
	var enabled bool
	if err := pgDB.QueryRowContext(r.Context(), `SELECT name, local_url, enabled FROM oz_ngrok_apps WHERE id=$1`, req.AppID).Scan(&appName, &localURL, &enabled); err != nil || !enabled {
		writeErr(w, 403, "aplicação não encontrada ou desabilitada")
		return
	}
	var tok string
	var defTTL int
	if err := pgDB.QueryRowContext(r.Context(), `SELECT authtoken_encrypted, default_ttl_minutes FROM oz_ngrok_config WHERE id=1`).Scan(&tok, &defTTL); err != nil || strings.TrimSpace(tok) == "" {
		writeErr(w, 400, "configure o authtoken oficial do ngrok primeiro")
		return
	}
	ttl := req.TTLMinutes
	if ttl < 5 || ttl > 1440 {
		ttl = defTTL
	}
	expiresAt := time.Now().UTC().Add(time.Duration(ttl) * time.Minute)
	var rowID int64
	if err := pgDB.QueryRowContext(r.Context(), `
		INSERT INTO oz_ngrok_tunnels (app_id, app_name, local_url, status, expires_at)
		VALUES ($1,$2,$3,'starting',$4) RETURNING id`, req.AppID, appName, localURL, expiresAt).Scan(&rowID); err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	pubURL, tunID, err := getNgrokMgr().StartTunnel(r.Context(), pgDB, rowID, tok, appName, localURL, ttl)
	if err != nil {
		_, _ = pgDB.ExecContext(r.Context(), `UPDATE oz_ngrok_tunnels SET status='error', error_message=$2, closed_at=NOW() WHERE id=$1`, rowID, err.Error())
		secengine.WriteAuditLog(r.Context(), pgDB, "operator", "start_ngrok_tunnel", "ngrok", localURL, "failed", map[string]any{"error": err.Error()})
		writeErr(w, 502, err.Error())
		return
	}
	_, _ = pgDB.ExecContext(r.Context(), `UPDATE oz_ngrok_tunnels SET status='online', public_url=$2, ngrok_tunnel_id=$3 WHERE id=$1`, rowID, pubURL, tunID)
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "start_ngrok_tunnel", "ngrok", pubURL, "allowed", map[string]any{"app": appName, "ttl_minutes": ttl})
	writeJSON(w, 201, map[string]any{"id": rowID, "public_url": pubURL, "ngrok_tunnel_id": tunID, "expires_at": expiresAt, "status": "online"})
}

func (s *Server) extNgrokStopTunnel(w http.ResponseWriter, r *http.Request) {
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
	getNgrokMgr().StopTunnel(id, pgDB)
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "stop_ngrok_tunnel", "ngrok", fmt.Sprintf("tunnel:%d", id), "allowed", nil)
	writeJSON(w, 200, map[string]any{"id": id, "status": "closed"})
}

// ======================= 3. OFFICIAL OAUTH 2.0 =======================

var officialOAuthAuthURLs = map[string]string{
	"google":    "https://accounts.google.com/o/oauth2/v2/auth",
	"facebook":  "https://www.facebook.com/v20.0/dialog/oauth",
	"instagram": "https://www.instagram.com/oauth/authorize",
	"microsoft": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
	"github":    "https://github.com/login/oauth/authorize",
}

func (s *Server) extOAuthListProviders(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	rows, err := pgDB.QueryContext(r.Context(), `SELECT provider, display_name, client_id, secret_hint, redirect_uri, scopes, enabled, updated_at FROM oz_oauth_providers ORDER BY provider`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	items := make([]map[string]any, 0)
	for rows.Next() {
		var p, dn, cid, hint, redir, scopes string
		var en bool
		var upd time.Time
		if rows.Scan(&p, &dn, &cid, &hint, &redir, &scopes, &en, &upd) == nil {
			items = append(items, map[string]any{
				"provider": p, "display_name": dn, "client_id": cid, "secret_hint": hint,
				"configured": cid != "" && hint != "", "redirect_uri": redir, "scopes": scopes,
				"enabled": en, "official_auth_url": officialOAuthAuthURLs[p], "updated_at": upd,
			})
		}
	}
	writeJSON(w, 200, map[string]any{"providers": items})
}

func (s *Server) extOAuthSaveProvider(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	provider := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))
	if _, ok := officialOAuthAuthURLs[provider]; !ok {
		writeErr(w, 400, "provedor OAuth não suportado")
		return
	}
	var req struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		RedirectURI  string `json:"redirect_uri"`
		Scopes       string `json:"scopes"`
		Enabled      bool   `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	hint := ""
	sec := strings.TrimSpace(req.ClientSecret)
	if len(sec) >= 6 {
		hint = sec[:3] + "****" + sec[len(sec)-3:]
	} else if sec != "" {
		hint = "****"
	}
	_, err := pgDB.ExecContext(r.Context(), `
		UPDATE oz_oauth_providers
		SET client_id=$2,
		    client_secret = CASE WHEN $3 <> '' THEN $3 ELSE client_secret END,
		    secret_hint = CASE WHEN $4 <> '' THEN $4 ELSE secret_hint END,
		    redirect_uri=$5,
		    scopes = COALESCE(NULLIF($6,''), scopes),
		    enabled=$7,
		    updated_at=NOW()
		WHERE provider=$1`,
		provider, strings.TrimSpace(req.ClientID), sec, hint, strings.TrimSpace(req.RedirectURI), strings.TrimSpace(req.Scopes), req.Enabled)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "configure_oauth", "oauth", provider, "allowed", map[string]any{"enabled": req.Enabled})
	writeJSON(w, 200, map[string]any{"provider": provider, "saved": true})
}

func (s *Server) extOAuthAuthorizeURL(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	provider := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))
	authBase, ok := officialOAuthAuthURLs[provider]
	if !ok {
		writeErr(w, 400, "provedor OAuth inválido")
		return
	}
	var cid, redir, scopes string
	var enabled bool
	if err := pgDB.QueryRowContext(r.Context(), `SELECT client_id, redirect_uri, scopes, enabled FROM oz_oauth_providers WHERE provider=$1`, provider).Scan(&cid, &redir, &scopes, &enabled); err != nil {
		writeErr(w, 404, "provedor não encontrado")
		return
	}
	if !enabled || strings.TrimSpace(cid) == "" {
		writeErr(w, 400, "configure o Client ID oficial e habilite o provedor "+provider+" primeiro")
		return
	}
	if redir == "" {
		redir = "http://127.0.0.1:8787/api/ext/oauth/callback/" + provider
	}
	stateRaw := make([]byte, 20)
	_, _ = rand.Read(stateRaw)
	state := hex.EncodeToString(stateRaw)
	sum := sha256.Sum256([]byte(state))
	_, _ = pgDB.ExecContext(r.Context(), `INSERT INTO oz_oauth_sessions (provider, state_hash, expires_at) VALUES ($1,$2,$3)`,
		provider, hex.EncodeToString(sum[:]), time.Now().UTC().Add(10*time.Minute))

	q := url.Values{}
	q.Set("client_id", cid)
	q.Set("redirect_uri", redir)
	q.Set("response_type", "code")
	q.Set("scope", scopes)
	q.Set("state", state)
	writeJSON(w, 200, map[string]any{"provider": provider, "authorize_url": authBase + "?" + q.Encode()})
}

func (s *Server) extOAuthCallback(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	provider := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))
	state := strings.TrimSpace(r.URL.Query().Get("state"))
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	errParam := strings.TrimSpace(r.URL.Query().Get("error"))
	if pgDB == nil || state == "" {
		writeErr(w, 400, "parâmetro state ausente")
		return
	}
	sum := sha256.Sum256([]byte(state))
	stateHash := hex.EncodeToString(sum[:])
	var sessID int64
	var exp time.Time
	if err := pgDB.QueryRowContext(r.Context(), `SELECT id, expires_at FROM oz_oauth_sessions WHERE provider=$1 AND state_hash=$2 AND status='pending'`, provider, stateHash).Scan(&sessID, &exp); err != nil || time.Now().UTC().After(exp) {
		writeErr(w, 400, "sessão OAuth inválida ou expirada (proteção CSRF)")
		return
	}
	if errParam != "" || code == "" {
		_, _ = pgDB.ExecContext(r.Context(), `UPDATE oz_oauth_sessions SET status='failed', error_message=$2 WHERE id=$1`, sessID, errParam)
		writeErr(w, 400, "consentimento OAuth cancelado ou negado: "+errParam)
		return
	}
	_, _ = pgDB.ExecContext(r.Context(), `UPDATE oz_oauth_sessions SET status='authorized' WHERE id=$1`, sessID)
	secengine.WriteAuditLog(r.Context(), pgDB, "oauth_user", "oauth_consent_callback", "oauth", provider, "allowed", map[string]any{"session_id": sessID})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(`<!doctype html><html lang="pt-BR"><body style="background:#040806;color:#00ff66;font-family:sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh"><div><h2>Consentimento OAuth oficial recebido (` + provider + `)</h2><p>Você pode fechar esta aba e voltar ao Olho de Zeus.</p></div></body></html>`))
}

// ======================= 4. DEFENSIVE WI-FI & DIGITAL FORENSICS =======================

func (s *Server) extWifiDashboard(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	baselines := make([]secengine.WifiBaseline, 0)
	if rows, err := pgDB.QueryContext(r.Context(), `SELECT id, ssid, expected_bssid, expected_encryption, expected_channel, location_label FROM oz_wifi_baselines ORDER BY id DESC`); err == nil {
		for rows.Next() {
			var b secengine.WifiBaseline
			if rows.Scan(&b.ID, &b.SSID, &b.ExpectedBSSID, &b.ExpectedEncryption, &b.ExpectedChannel, &b.LocationLabel) == nil {
				baselines = append(baselines, b)
			}
		}
		rows.Close()
	}

	observations := make([]map[string]any, 0)
	if rows, err := pgDB.QueryContext(r.Context(), `SELECT id, source_tool, ssid, bssid, channel, encryption, signal_dbm, classification, is_lab_data, observed_at FROM oz_wifi_observations ORDER BY id DESC LIMIT 60`); err == nil {
		for rows.Next() {
			var id int64
			var src, ssid, bssid, enc, cls string
			var ch, sig int
			var lab bool
			var ts time.Time
			if rows.Scan(&id, &src, &ssid, &bssid, &ch, &enc, &sig, &cls, &lab, &ts) == nil {
				observations = append(observations, map[string]any{
					"id": id, "source_tool": src, "ssid": ssid, "bssid": bssid, "channel": ch,
					"encryption": enc, "signal_dbm": sig, "classification": cls, "is_lab_data": lab, "observed_at": ts,
				})
			}
		}
		rows.Close()
	}

	alerts := make([]map[string]any, 0)
	if rows, err := pgDB.QueryContext(r.Context(), `SELECT id, alert_type, severity, ssid, bssid, source_tool, description, recommendation, is_lab_data, status, ai_analysis, created_at FROM oz_wifi_alerts ORDER BY id DESC LIMIT 60`); err == nil {
		for rows.Next() {
			var id int64
			var at, sev, ssid, bssid, src, desc, rec, st, ai string
			var lab bool
			var ts time.Time
			if rows.Scan(&id, &at, &sev, &ssid, &bssid, &src, &desc, &rec, &lab, &st, &ai, &ts) == nil {
				alerts = append(alerts, map[string]any{
					"id": id, "alert_type": at, "severity": sev, "ssid": ssid, "bssid": bssid,
					"source_tool": src, "description": desc, "recommendation": rec,
					"is_lab_data": lab, "status": st, "ai_analysis": ai, "created_at": ts,
				})
			}
		}
		rows.Close()
	}

	ifaces, hasWifi := secengine.DetectNetworkInterfaces()
	kismetURL := strings.TrimSpace(os.Getenv("ARTEX_KISMET_URL"))
	limitation := ""
	if !hasWifi && kismetURL == "" {
		limitation = "Hardware Wi-Fi em modo monitor não detectado neste container (Docker Desktop sobre Windows/WSL2). Conecte um sensor Kismet em host Linux com adaptador compatível (ARTEX_KISMET_URL) ou use a ingestão de laboratório controlado/artefatos."
	}

	writeJSON(w, 200, map[string]any{
		"wireless_hardware": hasWifi,
		"interfaces":        ifaces,
		"kismet_url":        kismetURL,
		"hardware_note":     limitation,
		"baselines":         baselines,
		"observations":      observations,
		"alerts":            alerts,
	})
}

func (s *Server) extWifiCreateBaseline(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req secengine.WifiBaseline
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.SSID) == "" {
		writeErr(w, 400, "SSID da rede autorizada é obrigatório")
		return
	}
	if req.ExpectedEncryption == "" {
		req.ExpectedEncryption = "WPA2/WPA3"
	}
	var id int64
	err := pgDB.QueryRowContext(r.Context(), `
		INSERT INTO oz_wifi_baselines (ssid, expected_bssid, expected_encryption, expected_channel, location_label)
		VALUES ($1,$2,$3,$4,$5) RETURNING id`,
		strings.TrimSpace(req.SSID), strings.ToUpper(strings.TrimSpace(req.ExpectedBSSID)),
		req.ExpectedEncryption, req.ExpectedChannel, strings.TrimSpace(req.LocationLabel)).Scan(&id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "create_wifi_baseline", "wifi", req.SSID, "allowed", map[string]any{"baseline_id": id})
	writeJSON(w, 201, map[string]any{"id": id})
}

func (s *Server) extWifiRecordObservation(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var obs secengine.WifiObservation
	if err := json.NewDecoder(r.Body).Decode(&obs); err != nil || strings.TrimSpace(obs.SSID) == "" || strings.TrimSpace(obs.BSSID) == "" {
		writeErr(w, 400, "SSID e BSSID são obrigatórios")
		return
	}
	if obs.SourceTool == "" {
		obs.SourceTool = "lab_controlled"
	}
	cls, generatedAlerts, err := s.ingestOneWifiObservation(r.Context(), pgDB, obs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"classification": cls, "alerts_created": len(generatedAlerts), "alerts": generatedAlerts})
}

func (s *Server) ingestOneWifiObservation(ctx context.Context, pgDB *sql.DB, obs secengine.WifiObservation) (string, []secengine.WifiAlertFinding, error) {
	baselines := make([]secengine.WifiBaseline, 0)
	if rows, err := pgDB.QueryContext(ctx, `SELECT id, ssid, expected_bssid, expected_encryption, expected_channel, location_label FROM oz_wifi_baselines WHERE status='monitored'`); err == nil {
		for rows.Next() {
			var b secengine.WifiBaseline
			if rows.Scan(&b.ID, &b.SSID, &b.ExpectedBSSID, &b.ExpectedEncryption, &b.ExpectedChannel, &b.LocationLabel) == nil {
				baselines = append(baselines, b)
			}
		}
		rows.Close()
	}
	cls, alerts := secengine.EvaluateWifiObservation(obs, baselines)
	_, err := pgDB.ExecContext(ctx, `
		INSERT INTO oz_wifi_observations (source_tool, ssid, bssid, channel, frequency_mhz, encryption, signal_dbm, classification, is_lab_data)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		obs.SourceTool, obs.SSID, strings.ToUpper(obs.BSSID), obs.Channel, obs.FrequencyMHz, obs.Encryption, obs.SignalDBM, cls, obs.IsLabData)
	if err != nil {
		return cls, alerts, err
	}
	for _, al := range alerts {
		_, _ = pgDB.ExecContext(ctx, `
			INSERT INTO oz_wifi_alerts (alert_type, severity, ssid, bssid, source_tool, description, recommendation, is_lab_data)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			al.AlertType, al.Severity, al.SSID, al.BSSID, obs.SourceTool, al.Description, al.Recommendation, obs.IsLabData)
	}
	return cls, alerts, nil
}

func (s *Server) extWifiSyncKismet(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	kismetURL := strings.TrimSpace(os.Getenv("ARTEX_KISMET_URL"))
	obsList, err := secengine.FetchKismetDevices(r.Context(), kismetURL)
	if err != nil {
		writeErr(w, 502, "não foi possível coletar do Kismet real: "+err.Error())
		return
	}
	alertsTotal := 0
	for _, obs := range obsList {
		_, alerts, _ := s.ingestOneWifiObservation(r.Context(), pgDB, obs)
		alertsTotal += len(alerts)
	}
	writeJSON(w, 200, map[string]any{"synced_aps": len(obsList), "alerts_created": alertsTotal})
}

func (s *Server) extWifiUpdateAlert(w http.ResponseWriter, r *http.Request) {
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
		Status string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	_, err = pgDB.ExecContext(r.Context(), `UPDATE oz_wifi_alerts SET status=$2 WHERE id=$1`, id, req.Status)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "status": req.Status})
}

func (s *Server) extWifiAnalyzeAI(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	rows, err := pgDB.QueryContext(r.Context(), `SELECT id, alert_type, severity, ssid, bssid, description, is_lab_data FROM oz_wifi_alerts ORDER BY id DESC LIMIT 20`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var lines []string
	for rows.Next() {
		var id int64
		var at, sev, ssid, bssid, desc string
		var lab bool
		if rows.Scan(&id, &at, &sev, &ssid, &bssid, &desc, &lab) == nil {
			tag := "REAL"
			if lab {
				tag = "LAB"
			}
			lines = append(lines, fmt.Sprintf("#%d [%s/%s/%s] SSID=%s BSSID=%s: %s", id, tag, sev, at, ssid, bssid, desc))
		}
	}
	rows.Close()
	if len(lines) == 0 {
		writeErr(w, 400, "nenhum alerta Wi-Fi registrado para análise")
		return
	}
	prof, prov, err := s.resolveProLLM(0)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	llmCtx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	start := time.Now()
	msg, _, usage, callErr := prov.Complete(llmCtx, llm.CompletionRequest{
		System:    []string{"Você é especialista defensivo em segurança wireless (WIDS/WIPS) do Olho de Zeus. Correlacione os alertas abaixo em português do Brasil, diferencie eventos de laboratório [LAB] de eventos reais [REAL], identifique sinais de Evil Twin ou downgrade e recomende contramedidas defensivas (802.1X, WPA3, WIPS). Nunca invente eventos."},
		Messages:  []llm.Message{llm.UserText("Alertas registrados:\n" + strings.Join(lines, "\n"))},
		MaxTokens: 1400,
	})
	stStr := "ok"
	if callErr != nil {
		stStr = "error"
	}
	_ = s.m.pg.InsertLLMUsage(&db.LLMUsage{
		TaskID: "wifi-ai-correlation", Worker: "mainagent", Model: prof.Model, ProfileName: prof.Name,
		LatencyMs: int(time.Since(start).Milliseconds()), InputTokens: usage.InputTokens, OutputTokens: usage.OutputTokens, Status: stStr,
	})
	if callErr != nil {
		writeErr(w, 502, callErr.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"analysis": msg.Text(), "model": prof.Model})
}

// --- Digital Forensics (PCAP / Suricata eve.json / Zeek logs) ---

func (s *Server) extForensicsList(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	rows, err := pgDB.QueryContext(r.Context(), `
		SELECT id, source_tool, filename, size_bytes, sha256, events_parsed, anomalies_found, summary_json, ai_correlation, created_at
		FROM oz_forensics_artifacts ORDER BY id DESC LIMIT 40`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	items := make([]map[string]any, 0)
	for rows.Next() {
		var id, sz int64
		var src, fn, sha, ai string
		var ev, anom int
		var sumRaw []byte
		var ts time.Time
		if rows.Scan(&id, &src, &fn, &sz, &sha, &ev, &anom, &sumRaw, &ai, &ts) == nil {
			var sumObj map[string]any
			_ = json.Unmarshal(sumRaw, &sumObj)
			items = append(items, map[string]any{
				"id": id, "source_tool": src, "filename": fn, "size_bytes": sz, "sha256": sha,
				"events_parsed": ev, "anomalies_found": anom, "summary": sumObj,
				"ai_correlation": ai, "created_at": ts,
			})
		}
	}
	writeJSON(w, 200, map[string]any{"artifacts": items})
}

func (s *Server) extForensicsIngest(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	if err := r.ParseMultipartForm(25 << 20); err != nil {
		writeErr(w, 400, "envie multipart/form-data com arquivo (máximo 25 MB)")
		return
	}
	sourceTool := strings.TrimSpace(r.FormValue("source_tool"))
	file, header, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "arquivo de evidência obrigatório")
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 25<<20))
	if err != nil {
		writeErr(w, 400, "falha ao ler arquivo")
		return
	}
	summary, err := secengine.ParseForensicsArtifact(sourceTool, data)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	sumJSON, _ := json.Marshal(summary)
	var id int64
	err = pgDB.QueryRowContext(r.Context(), `
		INSERT INTO oz_forensics_artifacts (source_tool, filename, size_bytes, sha256, events_parsed, anomalies_found, summary_json)
		VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb) RETURNING id`,
		sourceTool, header.Filename, len(data), summary.SHA256, summary.EventsParsed, summary.AnomaliesFound, string(sumJSON)).Scan(&id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "forensics_ingest", "forensics", header.Filename, "allowed", map[string]any{"artifact_id": id, "sha256": summary.SHA256, "anomalies": summary.AnomaliesFound})
	writeJSON(w, 201, map[string]any{"id": id, "summary": summary})
}

func (s *Server) extForensicsAnalyzeAI(w http.ResponseWriter, r *http.Request) {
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
	var src, fn, sha string
	var sumRaw []byte
	if err := pgDB.QueryRowContext(r.Context(), `SELECT source_tool, filename, sha256, summary_json FROM oz_forensics_artifacts WHERE id=$1`, id).Scan(&src, &fn, &sha, &sumRaw); err != nil {
		writeErr(w, 404, "artefato forense não encontrado")
		return
	}
	prof, prov, err := s.resolveProLLM(0)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	llmCtx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	start := time.Now()
	msg, _, usage, callErr := prov.Complete(llmCtx, llm.CompletionRequest{
		System:    []string{"Você é especialista em investigação forense digital e IDS/NSM (Wireshark, Zeek, Suricata) do Olho de Zeus. Analise APENAS os dados reais extraídos do artefato abaixo, explique anomalias, correlações e próximos passos de contenção/investigação em português do Brasil. Nunca invente pacotes ou alertas."},
		Messages:  []llm.Message{llm.UserText(fmt.Sprintf("Artefato #%d\nFerramenta: %s\nArquivo: %s\nSHA-256: %s\nResumo extraído:\n%s", id, src, fn, sha, string(sumRaw)))},
		MaxTokens: 1400,
	})
	stStr := "ok"
	if callErr != nil {
		stStr = "error"
	}
	_ = s.m.pg.InsertLLMUsage(&db.LLMUsage{
		TaskID: fmt.Sprintf("forensics-ai-%d", id), Worker: "mainagent", Model: prof.Model, ProfileName: prof.Name,
		LatencyMs: int(time.Since(start).Milliseconds()), InputTokens: usage.InputTokens, OutputTokens: usage.OutputTokens, Status: stStr,
	})
	if callErr != nil {
		writeErr(w, 502, callErr.Error())
		return
	}
	out := secengine.MaskSecrets(msg.Text())
	_, _ = pgDB.ExecContext(r.Context(), `UPDATE oz_forensics_artifacts SET ai_correlation=$2 WHERE id=$1`, id, out)
	writeJSON(w, 200, map[string]any{"id": id, "ai_correlation": out, "model": prof.Model})
}
