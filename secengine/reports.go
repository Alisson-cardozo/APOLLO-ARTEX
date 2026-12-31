package secengine

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"regexp"
	"strings"
	"time"
)

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`sk-[A-Za-z0-9_-]{16,}`),
	regexp.MustCompile(`ghp_[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
	regexp.MustCompile(`(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*["']?[A-Za-z0-9_\-\.]{8,}["']?`),
}

// MaskSecrets redacts known token/credential shapes before rendering evidence or reports.
func MaskSecrets(input string) string {
	out := input
	for _, re := range secretPatterns {
		out = re.ReplaceAllStringFunc(out, func(m string) string {
			if len(m) <= 8 {
				return "********"
			}
			return m[:4] + "****" + m[len(m)-4:]
		})
	}
	return out
}

// ReportPayload carries real database records to render professional multi-format reports.
type ReportPayload struct {
	Title        string              `json:"title"`
	CompanyName  string              `json:"company_name"`
	ClientName   string              `json:"client_name"`
	ProjectName  string              `json:"project_name"`
	ScopeSummary string              `json:"scope_summary"`
	GeneratedAt  time.Time           `json:"generated_at"`
	Tools        []ReportToolRow     `json:"tools"`
	Scans        []ReportScanRow     `json:"scans"`
	Findings     []ReportFindingRow  `json:"findings"`
	Retests      []ReportRetestRow   `json:"retests"`
}

type ReportToolRow struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Status  string `json:"status"`
	License string `json:"license"`
}

type ReportScanRow struct {
	ID      int64  `json:"id"`
	Module  string `json:"module"`
	Target  string `json:"target"`
	Status  string `json:"status"`
	Summary string `json:"summary"`
	Date    string `json:"date"`
}

type ReportFindingRow struct {
	ID             int64  `json:"id"`
	Module         string `json:"module"`
	Title          string `json:"title"`
	Severity       string `json:"severity"`
	Status         string `json:"status"`
	Confidence     string `json:"confidence"`
	ToolName       string `json:"tool_name"`
	ToolVersion    string `json:"tool_version"`
	CVE            string `json:"cve"`
	CWE            string `json:"cwe"`
	CVSS           string `json:"cvss"`
	Description    string `json:"description"`
	Impact         string `json:"impact"`
	Recommendation string `json:"recommendation"`
	EvidenceRef    string `json:"evidence_ref"`
	CreatedAt      string `json:"created_at"`
}

type ReportRetestRow struct {
	ID      int64  `json:"id"`
	VulnID  int64  `json:"vuln_id"`
	Status  string `json:"status"`
	Summary string `json:"summary"`
	Date    string `json:"date"`
}

// RenderReport exports real findings into markdown, html (PDF-print-ready), json, csv, or sarif 2.1.0.
func RenderReport(format string, data ReportPayload) (content string, contentType string, ext string, err error) {
	if data.CompanyName == "" {
		data.CompanyName = "Olho de Zeus — Segurança Cibernética"
	}
	if data.GeneratedAt.IsZero() {
		data.GeneratedAt = time.Now().UTC()
	}

	// Sanitize any accidental secrets in descriptions/evidence before export
	for i := range data.Findings {
		data.Findings[i].Description = MaskSecrets(data.Findings[i].Description)
		data.Findings[i].EvidenceRef = MaskSecrets(data.Findings[i].EvidenceRef)
	}

	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		b, err := json.MarshalIndent(data, "", "  ")
		return string(b), "application/json; charset=utf-8", "json", err

	case "csv":
		var buf bytes.Buffer
		w := csv.NewWriter(&buf)
		_ = w.Write([]string{"id", "module", "severity", "status", "confidence", "tool", "version", "cve", "cwe", "cvss", "title", "description", "recommendation", "evidence_ref", "created_at"})
		for _, f := range data.Findings {
			_ = w.Write([]string{
				fmt.Sprint(f.ID), f.Module, f.Severity, f.Status, f.Confidence,
				f.ToolName, f.ToolVersion, f.CVE, f.CWE, f.CVSS,
				f.Title, f.Description, f.Recommendation, f.EvidenceRef, f.CreatedAt,
			})
		}
		w.Flush()
		return buf.String(), "text/csv; charset=utf-8", "csv", w.Error()

	case "sarif":
		return renderSARIF(data)

	case "html":
		return renderHTML(data), "text/html; charset=utf-8", "html", nil

	default:
		return renderMarkdown(data), "text/markdown; charset=utf-8", "md", nil
	}
}

func sarifLevel(sev string) string {
	switch strings.ToLower(sev) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func renderSARIF(data ReportPayload) (string, string, string, error) {
	results := make([]map[string]any, 0, len(data.Findings))
	for _, f := range data.Findings {
		ruleID := fmt.Sprintf("OZ-%s-%d", strings.ToUpper(f.Module), f.ID)
		if f.CWE != "" {
			ruleID = f.CWE
		}
		results = append(results, map[string]any{
			"ruleId": ruleID,
			"level":  sarifLevel(f.Severity),
			"message": map[string]any{
				"text": fmt.Sprintf("[%s] %s — %s", strings.ToUpper(f.Severity), f.Title, f.Description),
			},
			"properties": map[string]any{
				"severity":       f.Severity,
				"status":         f.Status,
				"confidence":     f.Confidence,
				"tool":           f.ToolName,
				"tool_version":   f.ToolVersion,
				"cve":            f.CVE,
				"cvss":           f.CVSS,
				"recommendation": f.Recommendation,
				"evidence_ref":   f.EvidenceRef,
			},
		})
	}
	sarifDoc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "Olho de Zeus",
						"informationUri": "https://github.com/Alisson-cardozo/APOLLO-ARTEX",
						"version":        "0.7.2",
					},
				},
				"results": results,
			},
		},
	}
	b, err := json.MarshalIndent(sarifDoc, "", "  ")
	return string(b), "application/sarif+json; charset=utf-8", "sarif.json", err
}

func renderMarkdown(data ReportPayload) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("# %s\n\n", data.Title))
	b.WriteString(fmt.Sprintf("- **Organização:** %s\n", data.CompanyName))
	if data.ClientName != "" {
		b.WriteString(fmt.Sprintf("- **Cliente:** %s\n", data.ClientName))
	}
	if data.ProjectName != "" {
		b.WriteString(fmt.Sprintf("- **Projeto:** %s\n", data.ProjectName))
	}
	b.WriteString(fmt.Sprintf("- **Escopo Autorizado:** %s\n", data.ScopeSummary))
	b.WriteString(fmt.Sprintf("- **Gerado em:** %s\n\n", data.GeneratedAt.Format(time.RFC3339)))

	b.WriteString("## 1. Resumo Executivo\n")
	b.WriteString(fmt.Sprintf("- Total de auditorias registradas: **%d**\n", len(data.Scans)))
	b.WriteString(fmt.Sprintf("- Total de achados/vulnerabilidades registradas: **%d**\n", len(data.Findings)))
	b.WriteString(fmt.Sprintf("- Total de retestes registrados: **%d**\n\n", len(data.Retests)))

	b.WriteString("## 2. Ferramentas Verificadas no Ambiente\n")
	for _, t := range data.Tools {
		b.WriteString(fmt.Sprintf("- **%s** (`%s`) — status: `%s` · licença: `%s`\n", t.Name, t.Version, t.Status, t.License))
	}

	b.WriteString("\n## 3. Vulnerabilidades & Recomendações\n")
	if len(data.Findings) == 0 {
		b.WriteString("Nenhuma vulnerabilidade registrada para este recorte até o momento.\n")
	}
	for _, f := range data.Findings {
		b.WriteString(fmt.Sprintf("\n### [%s] %s (Status: %s)\n", strings.ToUpper(f.Severity), f.Title, f.Status))
		b.WriteString(fmt.Sprintf("- **Módulo / Ferramenta:** %s (%s %s)\n", f.Module, f.ToolName, f.ToolVersion))
		if f.CVE != "" || f.CWE != "" || f.CVSS != "" {
			b.WriteString(fmt.Sprintf("- **Referências:** CVE=%s · CWE=%s · CVSS=%s\n", f.CVE, f.CWE, f.CVSS))
		}
		b.WriteString(fmt.Sprintf("- **Descrição:** %s\n", f.Description))
		if f.Impact != "" {
			b.WriteString(fmt.Sprintf("- **Impacto:** %s\n", f.Impact))
		}
		b.WriteString(fmt.Sprintf("- **Recomendação:** %s\n", f.Recommendation))
		if f.EvidenceRef != "" {
			b.WriteString(fmt.Sprintf("- **Evidência sanitizada:** `%s`\n", f.EvidenceRef))
		}
	}

	if len(data.Retests) > 0 {
		b.WriteString("\n## 4. Retestes e Validação de Correções\n")
		for _, r := range data.Retests {
			b.WriteString(fmt.Sprintf("- Reteste #%d (Vuln #%d) — **%s**: %s (%s)\n", r.ID, r.VulnID, r.Status, r.Summary, r.Date))
		}
	}

	b.WriteString("\n## 5. Limitações e Aviso Técnico\n")
	b.WriteString("Este relatório reflete exclusivamente as verificações autorizadas executadas no período informado. A ausência de vulnerabilidades detectadas não constitui garantia absoluta de segurança contra ameaças futuras, alterações de código ou vetores fora do escopo contratado.\n")
	return b.String()
}

func renderHTML(data ReportPayload) string {
	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">`)
	b.WriteString("<title>" + html.EscapeString(data.Title) + "</title>")
	b.WriteString(`<style>
body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;margin:0;padding:32px;background:#07100c;color:#e6f7ec;line-height:1.55}
.sheet{max-width:980px;margin:0 auto;background:#0c1711;border:1px solid rgba(0,255,102,.28);border-radius:16px;padding:32px}
.header{display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid rgba(0,255,102,.22);padding-bottom:18px;margin-bottom:24px}
.brand{display:flex;align-items:center;gap:14px}
.brand img{width:56px;height:56px;border-radius:12px;border:1px solid rgba(0,255,102,.45)}
h1{margin:0;font-size:22px;color:#00ff66}
h2{margin:28px 0 12px;font-size:16px;color:#6bffa8;border-bottom:1px solid rgba(255,255,255,.08);padding-bottom:6px}
.meta{font-size:12px;color:#9bc4ab}
.kpi-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:16px 0}
.kpi{background:#08120d;border:1px solid rgba(0,255,102,.2);border-radius:10px;padding:12px}
.kpi b{display:block;font-size:22px;color:#00ff66}
table{width:100%;border-collapse:collapse;font-size:12px;margin-top:8px}
th,td{border:1px solid rgba(255,255,255,.1);padding:8px;text-align:left;vertical-align:top}
th{background:#091810;color:#6bffa8}
.badge{display:inline-block;padding:2px 8px;border-radius:99px;font-size:11px;font-weight:700;text-transform:uppercase}
.critical{background:#5c1111;color:#ffb4b4}.high{background:#5c2b0e;color:#ffd0a6}.medium{background:#54400c;color:#ffe69b}.low{background:#0c3b47;color:#9eeeff}.info{background:#123822;color:#8bffb8}
.disclaimer{margin-top:28px;padding:14px;border-radius:10px;background:#08120d;border:1px solid rgba(255,193,7,.3);font-size:12px;color:#d6e6dc}
.print-btn{background:#00ff66;color:#031a0c;border:0;border-radius:8px;padding:8px 14px;font-weight:700;cursor:pointer}
@media print{body{background:#fff;color:#111;padding:0}.sheet{border:none;background:#fff;box-shadow:none}.print-btn{display:none}th{background:#eee;color:#111}td,th{border-color:#ccc}h1,h2,.kpi b{color:#0b5e2e}.kpi,.disclaimer{background:#f7faf8;border-color:#ccc;color:#222}}
</style></head><body><div class="sheet">`)
	b.WriteString(`<div class="header"><div class="brand"><img src="/logo.png" alt="Olho de Zeus"/><div><h1>` + html.EscapeString(data.Title) + `</h1><div class="meta">` + html.EscapeString(data.CompanyName))
	if data.ClientName != "" {
		b.WriteString(" · Cliente: " + html.EscapeString(data.ClientName))
	}
	b.WriteString(" · Gerado em: " + html.EscapeString(data.GeneratedAt.Format("02/01/2006 15:04 UTC")) + `</div></div></div><button class="print-btn" onclick="window.print()">Salvar / Imprimir PDF</button></div>`)

	b.WriteString(`<div class="kpi-grid">`)
	b.WriteString(fmt.Sprintf(`<div class="kpi"><span class="meta">Auditorias Executadas</span><b>%d</b></div>`, len(data.Scans)))
	b.WriteString(fmt.Sprintf(`<div class="kpi"><span class="meta">Vulnerabilidades / Achados</span><b>%d</b></div>`, len(data.Findings)))
	b.WriteString(fmt.Sprintf(`<div class="kpi"><span class="meta">Retestes Registrados</span><b>%d</b></div>`, len(data.Retests)))
	b.WriteString(`</div>`)

	b.WriteString(`<h2>Escopo Autorizado</h2><p class="meta">` + html.EscapeString(data.ScopeSummary) + `</p>`)

	b.WriteString(`<h2>Vulnerabilidades Confirmadas e Achados</h2><table><thead><tr><th>Severidade</th><th>Título</th><th>Ferramenta</th><th>Status</th><th>Recomendação</th></tr></thead><tbody>`)
	if len(data.Findings) == 0 {
		b.WriteString(`<tr><td colspan="5">Nenhuma vulnerabilidade registrada neste recorte.</td></tr>`)
	}
	for _, f := range data.Findings {
		sev := strings.ToLower(f.Severity)
		b.WriteString(fmt.Sprintf(`<tr><td><span class="badge %s">%s</span></td><td><strong>%s</strong><div class="meta">%s</div></td><td>%s %s</td><td>%s</td><td>%s</td></tr>`,
			html.EscapeString(sev), html.EscapeString(f.Severity), html.EscapeString(f.Title),
			html.EscapeString(f.Description), html.EscapeString(f.ToolName), html.EscapeString(f.ToolVersion),
			html.EscapeString(f.Status), html.EscapeString(f.Recommendation)))
	}
	b.WriteString(`</tbody></table>`)

	b.WriteString(`<h2>Ferramentas Verificadas no Ambiente</h2><table><thead><tr><th>Ferramenta</th><th>Versão</th><th>Status</th><th>Licença</th></tr></thead><tbody>`)
	for _, t := range data.Tools {
		b.WriteString(fmt.Sprintf(`<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>`,
			html.EscapeString(t.Name), html.EscapeString(t.Version), html.EscapeString(t.Status), html.EscapeString(t.License)))
	}
	b.WriteString(`</tbody></table>`)

	b.WriteString(`<div class="disclaimer"><strong>Limitações da Auditoria:</strong> Este relatório documenta exclusivamente testes autorizados e não destrutivos realizados no escopo e período definidos. A ausência de vulnerabilidades detectadas não garante segurança absoluta contra falhas futuras ou fora do escopo avaliado.</div>`)
	b.WriteString(`</div></body></html>`)
	return b.String()
}
