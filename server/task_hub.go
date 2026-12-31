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
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/secengine"
	"github.com/Autumn-27/artex/server/perm"
	"github.com/Autumn-27/norma/llm"
)

var (
	hubRunnerOnce sync.Once
	globalHubRun  *secengine.HubRunner
)

func getHubRunner() *secengine.HubRunner {
	hubRunnerOnce.Do(func() {
		globalHubRun = secengine.NewHubRunner()
	})
	return globalHubRun
}

func (s *Server) registerTaskHubRoutes(mux *apiMux) {
	// Central Tool Registry (auto-reflects every registered tool)
	s.handle(mux, "GET /api/hub/tools", perm.Authenticated, s.hubListTools)

	// Unified Task Hub (Manual / Smart / Custom) with inline asset authorization
	s.handle(mux, "GET /api/hub/tasks", perm.Authenticated, s.hubListTasks)
	s.handle(mux, "GET /api/hub/tasks/{id}", perm.Authenticated, s.hubGetTask)
	s.handle(mux, "POST /api/hub/tasks/plan", perm.Authenticated, s.hubPlanWithAI)
	s.handle(mux, "POST /api/hub/tasks", perm.Authenticated, s.hubCreateAndStartTask)
	s.handle(mux, "POST /api/hub/tasks/{id}/cancel", perm.Authenticated, s.hubCancelTask)
	s.handle(mux, "POST /api/hub/tasks/{id}/ai-summary", perm.Authenticated, s.hubSummarizeWithAI)

	// Direct AI Workspace Chat (no commercial client required)
	s.handle(mux, "POST /api/hub/ai/chat", perm.Authenticated, s.hubWorkspaceAIChat)

	// Share Links Manager (Reports, Audit Results, Approved Apps, Lab Envs, Dashboards)
	s.handle(mux, "GET /api/hub/links", perm.Authenticated, s.hubListLinks)
	s.handle(mux, "POST /api/hub/links", perm.Authenticated, s.hubCreateLink)
	s.handle(mux, "POST /api/hub/links/{id}/revoke", perm.Authenticated, s.hubRevokeLink)
	s.handle(mux, "GET /api/public/share/{token}", perm.Public, s.hubResolvePublicLink)
}

func (s *Server) hubListTools(w http.ResponseWriter, r *http.Request) {
	tools := secengine.BuildCentralToolRegistry(r.Context(), s.secDB())
	writeJSON(w, 200, map[string]any{"tools": tools})
}

func (s *Server) hubListTasks(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	rows, err := pgDB.QueryContext(r.Context(), `
		SELECT id, title, mode, objective, asset_type, asset_value, authorized_by, authorization_ref,
		       purpose, selected_tools, ai_plan, ai_summary, status, progress_pct, current_tool,
		       logs_json, results_json, findings_count, error_message, duration_ms, created_at
		FROM oz_hub_tasks ORDER BY id DESC LIMIT 50`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	items := make([]map[string]any, 0)
	for rows.Next() {
		var id, durMs int64
		var title, mode, obj, atype, aval, authBy, authRef, purp, aiPlan, aiSum, st, curTool, errMsg string
		var pct, findings int
		var toolsRaw, logsRaw, resRaw []byte
		var ts time.Time
		if rows.Scan(&id, &title, &mode, &obj, &atype, &aval, &authBy, &authRef, &purp, &toolsRaw, &aiPlan, &aiSum, &st, &pct, &curTool, &logsRaw, &resRaw, &findings, &errMsg, &durMs, &ts) == nil {
			var tools []string
			var logs []secengine.HubLogLine
			var results []secengine.HubToolResult
			_ = json.Unmarshal(toolsRaw, &tools)
			_ = json.Unmarshal(logsRaw, &logs)
			_ = json.Unmarshal(resRaw, &results)
			items = append(items, map[string]any{
				"id": id, "title": title, "mode": mode, "objective": obj,
				"asset_type": atype, "asset_value": aval, "authorized_by": authBy,
				"authorization_ref": authRef, "purpose": purp, "selected_tools": tools,
				"ai_plan": aiPlan, "ai_summary": aiSum, "status": st, "progress_pct": pct,
				"current_tool": curTool, "logs": logs, "results": results,
				"findings_count": findings, "error_message": errMsg, "duration_ms": durMs,
				"created_at": ts,
			})
		}
	}
	writeJSON(w, 200, map[string]any{"tasks": items})
}

func (s *Server) hubGetTask(w http.ResponseWriter, r *http.Request) {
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
	var durMs int64
	var title, mode, obj, atype, aval, authBy, authRef, purp, aiPlan, aiSum, st, curTool, errMsg string
	var pct, findings int
	var toolsRaw, logsRaw, resRaw []byte
	var ts time.Time
	err = pgDB.QueryRowContext(r.Context(), `
		SELECT title, mode, objective, asset_type, asset_value, authorized_by, authorization_ref,
		       purpose, selected_tools, ai_plan, ai_summary, status, progress_pct, current_tool,
		       logs_json, results_json, findings_count, error_message, duration_ms, created_at
		FROM oz_hub_tasks WHERE id=$1`, id).
		Scan(&title, &mode, &obj, &atype, &aval, &authBy, &authRef, &purp, &toolsRaw, &aiPlan, &aiSum, &st, &pct, &curTool, &logsRaw, &resRaw, &findings, &errMsg, &durMs, &ts)
	if err != nil {
		writeErr(w, 404, "tarefa não encontrada")
		return
	}
	var tools []string
	var logs []secengine.HubLogLine
	var results []secengine.HubToolResult
	_ = json.Unmarshal(toolsRaw, &tools)
	_ = json.Unmarshal(logsRaw, &logs)
	_ = json.Unmarshal(resRaw, &results)
	writeJSON(w, 200, map[string]any{
		"id": id, "title": title, "mode": mode, "objective": obj,
		"asset_type": atype, "asset_value": aval, "authorized_by": authBy,
		"authorization_ref": authRef, "purpose": purp, "selected_tools": tools,
		"ai_plan": aiPlan, "ai_summary": aiSum, "status": st, "progress_pct": pct,
		"current_tool": curTool, "logs": logs, "results": results,
		"findings_count": findings, "error_message": errMsg, "duration_ms": durMs,
		"created_at": ts,
	})
}

func (s *Server) hubPlanWithAI(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		Mode          string   `json:"mode"`
		AssetType     string   `json:"asset_type"`
		AssetValue    string   `json:"asset_value"`
		Objective     string   `json:"objective"`
		SelectedTools []string `json:"selected_tools"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if strings.TrimSpace(req.Objective) == "" || strings.TrimSpace(req.AssetValue) == "" {
		writeErr(w, 400, "informe o ativo autorizado e o objetivo da auditoria")
		return
	}
	registry := secengine.BuildCentralToolRegistry(r.Context(), pgDB)
	var toolLines []string
	var autoKeys []string
	for _, t := range registry {
		toolLines = append(toolLines, fmt.Sprintf("- key=%s | %s | status=%s | auto_runnable=%v | ativos=%v | perms=%s",
			t.Key, t.Name, t.Status, t.AutoRunnable, t.AssetTypes, t.RequiredPermissions))
		if t.AutoRunnable {
			autoKeys = append(autoKeys, t.Key)
		}
	}

	prof, prov, err := s.resolveProLLM(0)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	sysPrompt := `Você é o orquestrador de auditorias autorizadas do Olho de Zeus.
REGRAS:
1. A IA NÃO tem acesso irrestrito ao terminal e NÃO pode sugerir comandos arbitrários ou destrutivos.
2. Recomende APENAS chaves (key) existentes no Registro Central abaixo que sejam compatíveis com o tipo de ativo e estejam com status=available.
3. Responda em JSON puro no formato:
{"recommended_tools":["key1","key2"],"workflow_markdown":"plano claro em português do Brasil com etapas não destrutivas, justificativa de cada ferramenta e avisos de limitação"}`

	userPrompt := fmt.Sprintf(
		"Modo: %s\nTipo de ativo: %s\nAtivo autorizado: %s\nFerramentas pré-escolhidas pelo operador: %v\nObjetivo: %s\n\nRegistro Central de Ferramentas:\n%s",
		req.Mode, req.AssetType, req.AssetValue, req.SelectedTools, req.Objective, strings.Join(toolLines, "\n"),
	)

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
		TaskID: "hub-ai-planner", Worker: "planner", Model: prof.Model, ProfileName: prof.Name,
		LatencyMs: int(time.Since(start).Milliseconds()), InputTokens: usage.InputTokens, OutputTokens: usage.OutputTokens, Status: stStr,
	})
	if callErr != nil {
		writeErr(w, 502, "erro na consulta à IA: "+callErr.Error())
		return
	}

	rawText := strings.TrimSpace(msg.Text())
	// Strip markdown fences if present
	cleanJSON := rawText
	if idx := strings.Index(cleanJSON, "{"); idx >= 0 {
		if end := strings.LastIndex(cleanJSON, "}"); end > idx {
			cleanJSON = cleanJSON[idx : end+1]
		}
	}
	var parsed struct {
		RecommendedTools []string `json:"recommended_tools"`
		WorkflowMarkdown string   `json:"workflow_markdown"`
	}
	if json.Unmarshal([]byte(cleanJSON), &parsed) != nil || parsed.WorkflowMarkdown == "" {
		parsed.WorkflowMarkdown = rawText
	}
	// Filter strictly against registered auto-runnable or available keys (prevent hallucinated tools)
	allowedSet := map[string]bool{}
	for _, k := range autoKeys {
		allowedSet[k] = true
	}
	validRecommended := make([]string, 0)
	for _, k := range parsed.RecommendedTools {
		if allowedSet[k] {
			validRecommended = append(validRecommended, k)
		}
	}
	if len(validRecommended) == 0 && len(req.SelectedTools) > 0 {
		validRecommended = req.SelectedTools
	}
	writeJSON(w, 200, map[string]any{
		"recommended_tools": validRecommended,
		"workflow_markdown": parsed.WorkflowMarkdown,
		"model":             prof.Model,
		"tokens":            usage.InputTokens + usage.OutputTokens,
	})
}

func (s *Server) hubCreateAndStartTask(w http.ResponseWriter, r *http.Request) {
	secEng, pgDB := s.getSecEngine(w)
	if pgDB == nil {
		return
	}
	var req struct {
		Title            string            `json:"title"`
		Mode             string            `json:"mode"`
		Objective        string            `json:"objective"`
		AssetType        string            `json:"asset_type"`
		AssetValue       string            `json:"asset_value"`
		AuthorizedBy     string            `json:"authorized_by"`
		AuthorizationRef string            `json:"authorization_ref"`
		Purpose          string            `json:"purpose"`
		SelectedTools    []string          `json:"selected_tools"`
		ToolParams       map[string]string `json:"tool_params"`
		AIPlan           string            `json:"ai_plan"`
		AuthorizationOK  bool              `json:"authorization_confirmed"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if !req.AuthorizationOK || strings.TrimSpace(req.AuthorizedBy) == "" {
		writeErr(w, 403, "validação obrigatória de autorização: informe o responsável autorizador e confirme que o ativo está dentro do escopo permitido")
		return
	}
	if strings.TrimSpace(req.AssetValue) == "" {
		writeErr(w, 400, "informe o valor do ativo autorizado (URL, domínio, IP, etc.)")
		return
	}
	if _, err := secengine.ValidateSafeTarget(req.AssetValue); err != nil {
		writeErr(w, 400, "ativo inválido: "+err.Error())
		return
	}
	if req.Mode != "manual" && req.Mode != "smart" && req.Mode != "custom" {
		req.Mode = "manual"
	}
	if req.AssetType == "" {
		req.AssetType = "url"
	}
	if strings.TrimSpace(req.Title) == "" {
		req.Title = fmt.Sprintf("Auditoria %s — %s", req.AssetType, req.AssetValue)
	}
	if len(req.SelectedTools) == 0 {
		writeErr(w, 400, "selecione pelo menos uma ferramenta registrada (ou gere o plano inteligente primeiro)")
		return
	}

	// Create inline authorized_target record directly for this task (no commercial CRM required!)
	mappedTargetType := "domain"
	switch req.AssetType {
	case "url", "lab_env":
		mappedTargetType = "url"
	case "ip":
		mappedTargetType = "ip"
	}
	expiresAt := time.Now().UTC().Add(24 * time.Hour)
	var authTargetID int64
	err := pgDB.QueryRowContext(r.Context(), `
		INSERT INTO authorized_targets (label, target_type, target_value, owner, purpose, authorization_ref, status, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,'active',$7) RETURNING id`,
		req.Title, mappedTargetType, strings.TrimSpace(req.AssetValue), strings.TrimSpace(req.AuthorizedBy),
		strings.TrimSpace(req.Purpose), strings.TrimSpace(req.AuthorizationRef), expiresAt).Scan(&authTargetID)
	if err != nil {
		writeErr(w, 500, "erro ao registrar autorização inline do ativo: "+err.Error())
		return
	}
	for _, permName := range []string{"network_scan", "web_audit", "android_audit", "host_audit", "wifi_passive"} {
		_, _ = pgDB.ExecContext(r.Context(), `INSERT INTO target_permissions (target_id, permission) VALUES ($1,$2) ON CONFLICT DO NOTHING`, authTargetID, permName)
	}
	authTarget := &secengine.AuthorizedTarget{
		ID:          authTargetID,
		Label:       req.Title,
		TargetType:  mappedTargetType,
		TargetValue: strings.TrimSpace(req.AssetValue),
		Owner:       strings.TrimSpace(req.AuthorizedBy),
		Status:      "active",
		ExpiresAt:   expiresAt,
	}

	toolsJSON, _ := json.Marshal(req.SelectedTools)
	paramsJSON, _ := json.Marshal(req.ToolParams)
	var taskID int64
	err = pgDB.QueryRowContext(r.Context(), `
		INSERT INTO oz_hub_tasks (title, mode, objective, asset_type, asset_value, authorized_by, authorization_ref, purpose, selected_tools, tool_params, ai_plan, status)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb,$11,'queued') RETURNING id`,
		strings.TrimSpace(req.Title), req.Mode, strings.TrimSpace(req.Objective), req.AssetType,
		strings.TrimSpace(req.AssetValue), strings.TrimSpace(req.AuthorizedBy), strings.TrimSpace(req.AuthorizationRef),
		strings.TrimSpace(req.Purpose), string(toolsJSON), string(paramsJSON), req.AIPlan).Scan(&taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	secengine.WriteAuditLog(r.Context(), pgDB, strings.TrimSpace(req.AuthorizedBy), "start_hub_task", "task_hub", req.AssetValue, "allowed", map[string]any{
		"task_id": taskID, "mode": req.Mode, "tools": req.SelectedTools, "auth_ref": req.AuthorizationRef,
	})

	getHubRunner().StartHubTask(pgDB, secEng, taskID, authTarget, req.AssetType, strings.TrimSpace(req.AssetValue), req.SelectedTools, req.ToolParams)
	writeJSON(w, 201, map[string]any{"id": taskID, "status": "queued"})
}

func (s *Server) hubCancelTask(w http.ResponseWriter, r *http.Request) {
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
	cancelled := getHubRunner().Cancel(id)
	_, _ = pgDB.ExecContext(r.Context(), `UPDATE oz_hub_tasks SET status='cancelled', completed_at=NOW() WHERE id=$1 AND status IN ('queued','running')`, id)
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "cancel_hub_task", "task_hub", fmt.Sprintf("task:%d", id), "allowed", nil)
	writeJSON(w, 200, map[string]any{"id": id, "cancelled": cancelled, "status": "cancelled"})
}

func (s *Server) hubSummarizeWithAI(w http.ResponseWriter, r *http.Request) {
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
	var title, aval, obj string
	var resRaw []byte
	if err := pgDB.QueryRowContext(r.Context(), `SELECT title, asset_value, objective, results_json FROM oz_hub_tasks WHERE id=$1`, id).Scan(&title, &aval, &obj, &resRaw); err != nil {
		writeErr(w, 404, "tarefa não encontrada")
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
		System:    []string{"Você é o analista sênior do Olho de Zeus. Interprete APENAS os resultados reais da tarefa abaixo em português do Brasil, correlacione evidências, diferencie achados confirmados de itens ignorados/informativos e recomende correções práticas. Nunca invente resultados."},
		Messages:  []llm.Message{llm.UserText(fmt.Sprintf("Tarefa: %s\nAtivo: %s\nObjetivo: %s\nResultados reais JSON:\n%s", title, aval, obj, string(resRaw)))},
		MaxTokens: 1600,
	})
	stStr := "ok"
	if callErr != nil {
		stStr = "error"
	}
	_ = s.m.pg.InsertLLMUsage(&db.LLMUsage{
		TaskID: fmt.Sprintf("hub-summary-%d", id), Worker: "mainagent", Model: prof.Model, ProfileName: prof.Name,
		LatencyMs: int(time.Since(start).Milliseconds()), InputTokens: usage.InputTokens, OutputTokens: usage.OutputTokens, Status: stStr,
	})
	if callErr != nil {
		writeErr(w, 502, callErr.Error())
		return
	}
	summary := secengine.MaskSecrets(msg.Text())
	_, _ = pgDB.ExecContext(r.Context(), `UPDATE oz_hub_tasks SET ai_summary=$2 WHERE id=$1`, id, summary)
	writeJSON(w, 200, map[string]any{"id": id, "ai_summary": summary, "model": prof.Model})
}

func (s *Server) hubWorkspaceAIChat(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		Message string `json:"message"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Message) == "" {
		writeErr(w, 400, "escreva sua mensagem para a IA")
		return
	}
	prof, prov, err := s.resolveProLLM(0)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Provide live real snapshot of tools, recent hub tasks, and vulnerabilities
	var ctxLines []string
	if rows, err := pgDB.QueryContext(r.Context(), `SELECT tool_key, name, status, version FROM tool_integrations ORDER BY tool_key`); err == nil {
		for rows.Next() {
			var k, n, st, v string
			if rows.Scan(&k, &n, &st, &v) == nil {
				ctxLines = append(ctxLines, fmt.Sprintf("Ferramenta %s (%s): status=%s ver=%s", n, k, st, v))
			}
		}
		rows.Close()
	}
	if rows, err := pgDB.QueryContext(r.Context(), `SELECT id, title, asset_value, status, findings_count FROM oz_hub_tasks ORDER BY id DESC LIMIT 10`); err == nil {
		for rows.Next() {
			var id int64
			var t, a, st string
			var fc int
			if rows.Scan(&id, &t, &a, &st, &fc) == nil {
				ctxLines = append(ctxLines, fmt.Sprintf("Tarefa #%d (%s): ativo=%s status=%s achados=%d", id, t, a, st, fc))
			}
		}
		rows.Close()
	}
	if rows, err := pgDB.QueryContext(r.Context(), `SELECT id, severity, status, title FROM sec_vulnerabilities ORDER BY id DESC LIMIT 15`); err == nil {
		for rows.Next() {
			var id int64
			var sev, st, t string
			if rows.Scan(&id, &sev, &st, &t) == nil {
				ctxLines = append(ctxLines, fmt.Sprintf("Vuln #%d [%s/%s]: %s", id, sev, st, t))
			}
		}
		rows.Close()
	}

	llmCtx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	start := time.Now()
	msg, _, usage, callErr := prov.Complete(llmCtx, llm.CompletionRequest{
		System:    []string{"Você é a inteligência artificial central do Olho de Zeus. Você conhece o registro real de ferramentas, tarefas e vulnerabilidades abaixo. Responda em português do Brasil, sempre distinguindo dados verificados de hipóteses, nunca invente resultados e nunca sugira comandos destrutivos ou sem autorização.\n\nESTADO REAL DO CONSOLE:\n" + strings.Join(ctxLines, "\n")},
		Messages:  []llm.Message{llm.UserText(strings.TrimSpace(req.Message))},
		MaxTokens: 1600,
	})
	stStr := "ok"
	if callErr != nil {
		stStr = "error"
	}
	_ = s.m.pg.InsertLLMUsage(&db.LLMUsage{
		TaskID: "hub-ai-chat", Worker: "mainagent", Model: prof.Model, ProfileName: prof.Name,
		LatencyMs: int(time.Since(start).Milliseconds()), InputTokens: usage.InputTokens, OutputTokens: usage.OutputTokens, Status: stStr,
	})
	if callErr != nil {
		writeErr(w, 502, callErr.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"reply": secengine.MaskSecrets(msg.Text()), "model": prof.Model, "tokens": usage.InputTokens + usage.OutputTokens})
}

// --- Share Links Manager (Reports, Audit Results, Approved Apps, Lab Envs, Dashboards) ---

func (s *Server) hubListLinks(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	rows, err := pgDB.QueryContext(r.Context(), `
		SELECT id, link_type, title, target_ref, token_prefix, expires_at, revoked_at, access_count, created_at
		FROM oz_shared_links ORDER BY id DESC LIMIT 50`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	items := make([]map[string]any, 0)
	for rows.Next() {
		var id int64
		var lt, title, tref, pref string
		var exp, cr time.Time
		var rev sql.NullTime
		var cnt int
		if rows.Scan(&id, &lt, &title, &tref, &pref, &exp, &rev, &cnt, &cr) == nil {
			st := "active"
			if rev.Valid {
				st = "revoked"
			} else if time.Now().UTC().After(exp) {
				st = "expired"
			}
			items = append(items, map[string]any{
				"id": id, "link_type": lt, "title": title, "target_ref": tref, "token_prefix": pref,
				"status": st, "expires_at": exp, "access_count": cnt, "created_at": cr,
			})
		}
	}
	writeJSON(w, 200, map[string]any{"links": items})
}

func (s *Server) hubCreateLink(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		LinkType     string `json:"link_type"`
		Title        string `json:"title"`
		TargetRef    string `json:"target_ref"`
		ExpiresHours int    `json:"expires_hours"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if strings.TrimSpace(req.Title) == "" || strings.TrimSpace(req.TargetRef) == "" {
		writeErr(w, 400, "título e referência do destino são obrigatórios")
		return
	}
	if req.LinkType == "" {
		req.LinkType = "report"
	}
	if req.ExpiresHours < 1 || req.ExpiresHours > 720 {
		req.ExpiresHours = 24
	}
	raw := make([]byte, 20)
	_, _ = rand.Read(raw)
	plain := "ozl_" + hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(plain))
	exp := time.Now().UTC().Add(time.Duration(req.ExpiresHours) * time.Hour)

	var id int64
	err := pgDB.QueryRowContext(r.Context(), `
		INSERT INTO oz_shared_links (link_type, title, target_ref, token_hash, token_prefix, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
		req.LinkType, strings.TrimSpace(req.Title), strings.TrimSpace(req.TargetRef), hex.EncodeToString(sum[:]), plain[:10], exp).Scan(&id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	secengine.WriteAuditLog(r.Context(), pgDB, "operator", "create_shared_link", "links", req.Title, "allowed", map[string]any{"link_id": id, "type": req.LinkType})
	writeJSON(w, 201, map[string]any{
		"id":         id,
		"share_url":  "/api/public/share/" + plain,
		"expires_at": exp,
	})
}

func (s *Server) hubRevokeLink(w http.ResponseWriter, r *http.Request) {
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
	_, _ = pgDB.ExecContext(r.Context(), `UPDATE oz_shared_links SET revoked_at=NOW() WHERE id=$1`, id)
	writeJSON(w, 200, map[string]any{"id": id, "status": "revoked"})
}

func (s *Server) hubResolvePublicLink(w http.ResponseWriter, r *http.Request) {
	pgDB := s.secDB()
	if pgDB == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	tok := strings.TrimSpace(r.PathValue("token"))
	sum := sha256.Sum256([]byte(tok))
	var id int64
	var lt, title, tref string
	var exp time.Time
	var rev sql.NullTime
	err := pgDB.QueryRowContext(r.Context(), `
		SELECT id, link_type, title, target_ref, expires_at, revoked_at
		FROM oz_shared_links WHERE token_hash=$1`, hex.EncodeToString(sum[:])).Scan(&id, &lt, &title, &tref, &exp, &rev)
	if err != nil || rev.Valid || time.Now().UTC().After(exp) {
		writeErr(w, 404, "link expirado, revogado ou inválido")
		return
	}
	_, _ = pgDB.ExecContext(r.Context(), `UPDATE oz_shared_links SET access_count = access_count + 1 WHERE id=$1`, id)

	if lt == "report" {
		if repID, err := strconv.ParseInt(tref, 10, 64); err == nil {
			var format, content string
			if pgDB.QueryRowContext(r.Context(), `SELECT format, content FROM sec_reports WHERE id=$1`, repID).Scan(&format, &content) == nil {
				if format == "html" {
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
				} else {
					w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				}
				_, _ = w.Write([]byte(content))
				return
			}
		}
	}
	if lt == "audit_result" {
		if taskID, err := strconv.ParseInt(tref, 10, 64); err == nil {
			var tTitle, asset, st, aiSum string
			var resRaw []byte
			if pgDB.QueryRowContext(r.Context(), `SELECT title, asset_value, status, ai_summary, results_json FROM oz_hub_tasks WHERE id=$1`, taskID).Scan(&tTitle, &asset, &st, &aiSum, &resRaw) == nil {
				var res any
				_ = json.Unmarshal(resRaw, &res)
				writeJSON(w, 200, map[string]any{"title": tTitle, "asset": asset, "status": st, "ai_summary": aiSum, "results": res})
				return
			}
		}
	}
	writeJSON(w, 200, map[string]any{"title": title, "link_type": lt, "target_ref": tref, "expires_at": exp})
}
