package secengine

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var safeHostRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,252}$`)

// AuthorizedTarget represents an operator-registered target with explicit scope and expiry.
type AuthorizedTarget struct {
	ID               int64     `json:"id"`
	ProjectID        *int64    `json:"project_id,omitempty"`
	Label            string    `json:"label"`
	TargetType       string    `json:"target_type"`
	TargetValue      string    `json:"target_value"`
	Owner            string    `json:"owner"`
	Purpose          string    `json:"purpose"`
	ScopeNotes       string    `json:"scope_notes"`
	AuthorizationRef string    `json:"authorization_ref"`
	Status           string    `json:"status"`
	ExpiresAt        time.Time `json:"expires_at"`
	Permissions      []string  `json:"permissions"`
	CreatedAt        time.Time `json:"created_at"`
}

// ValidateSafeTarget ensures no shell metacharacters, flags, or invalid targets enter tool runners.
func ValidateSafeTarget(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", errors.New("alvo vazio não é permitido")
	}
	if strings.HasPrefix(v, "-") {
		return "", errors.New("alvo inválido: não pode começar com '-'")
	}
	if strings.ContainsAny(v, " \t\r\n;|&$`><'\"\\(){}[]!*?") {
		return "", errors.New("alvo contém caracteres não permitidos")
	}
	if strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") {
		u, err := url.Parse(v)
		if err != nil || u.Host == "" {
			return "", errors.New("URL de alvo inválida")
		}
		return v, nil
	}
	if _, _, err := net.ParseCIDR(v); err == nil {
		return v, nil
	}
	if ip := net.ParseIP(v); ip != nil {
		return ip.String(), nil
	}
	if !safeHostRE.MatchString(v) {
		return "", errors.New("hostname ou IP de alvo inválido")
	}
	return v, nil
}

// ExtractHost returns the normalized lowercase hostname or IP from a URL or host target.
func ExtractHost(target string) string {
	v := strings.TrimSpace(target)
	if strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") {
		if u, err := url.Parse(v); err == nil {
			return strings.ToLower(u.Hostname())
		}
	}
	if host, _, err := net.SplitHostPort(v); err == nil {
		return strings.ToLower(host)
	}
	return strings.ToLower(strings.TrimSuffix(v, "."))
}

// TargetMatchesAuthorized checks whether candidate falls inside an authorized target record.
func TargetMatchesAuthorized(authTarget AuthorizedTarget, candidate string) bool {
	c := strings.TrimSpace(candidate)
	a := strings.TrimSpace(authTarget.TargetValue)
	if strings.EqualFold(c, a) {
		return true
	}
	cHost := ExtractHost(c)
	aHost := ExtractHost(a)
	if cHost != "" && aHost != "" && cHost == aHost {
		return true
	}
	if authTarget.TargetType == "cidr" {
		_, ipNet, err := net.ParseCIDR(a)
		if err == nil {
			if ip := net.ParseIP(cHost); ip != nil && ipNet.Contains(ip) {
				return true
			}
		}
	}
	if authTarget.TargetType == "domain" && cHost != "" && aHost != "" {
		if strings.HasSuffix(cHost, "."+aHost) {
			return true
		}
	}
	return false
}

// VerifyAuthorization enforces that a target has an active, non-expired authorization record
// and the specific module permission before any scan executes.
func VerifyAuthorization(ctx context.Context, db *sql.DB, targetID int64, candidateTarget, requiredPerm string) (*AuthorizedTarget, error) {
	if db == nil {
		return nil, errors.New("banco de dados indisponível")
	}
	var at AuthorizedTarget
	var proj sql.NullInt64
	err := db.QueryRowContext(ctx, `
		SELECT id, project_id, label, target_type, target_value, owner, purpose,
		       scope_notes, authorization_ref, status, expires_at, created_at
		FROM authorized_targets
		WHERE id = $1
	`, targetID).Scan(
		&at.ID, &proj, &at.Label, &at.TargetType, &at.TargetValue, &at.Owner, &at.Purpose,
		&at.ScopeNotes, &at.AuthorizationRef, &at.Status, &at.ExpiresAt, &at.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("alvo autorizado não encontrado; cadastre a autorização formal antes de executar")
	}
	if err != nil {
		return nil, fmt.Errorf("consulta de autorização: %w", err)
	}
	if proj.Valid {
		v := proj.Int64
		at.ProjectID = &v
	}
	if at.Status != "active" {
		return nil, fmt.Errorf("autorização do alvo #%d está com status '%s'", at.ID, at.Status)
	}
	if time.Now().UTC().After(at.ExpiresAt) {
		return nil, fmt.Errorf("autorização do alvo #%d expirou em %s", at.ID, at.ExpiresAt.Format(time.RFC3339))
	}
	if strings.TrimSpace(candidateTarget) != "" && !TargetMatchesAuthorized(at, candidateTarget) {
		return nil, fmt.Errorf("alvo '%s' está fora do escopo autorizado '%s'", candidateTarget, at.TargetValue)
	}

	rows, err := db.QueryContext(ctx, `SELECT permission FROM target_permissions WHERE target_id = $1`, at.ID)
	if err != nil {
		return nil, fmt.Errorf("consulta de permissões: %w", err)
	}
	defer rows.Close()
	hasPerm := false
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err == nil {
			at.Permissions = append(at.Permissions, p)
			if p == requiredPerm {
				hasPerm = true
			}
		}
	}
	if requiredPerm != "" && !hasPerm {
		return nil, fmt.Errorf("autorização #%d não possui a permissão '%s'", at.ID, requiredPerm)
	}
	return &at, nil
}

// WriteAuditLog inserts an immutable audit event into sec_audit_logs.
func WriteAuditLog(ctx context.Context, db *sql.DB, actor, action, module, targetValue, outcome string, details map[string]any) {
	if db == nil {
		return
	}
	if actor == "" {
		actor = "operator"
	}
	b, _ := json.Marshal(details)
	if len(b) == 0 {
		b = []byte("{}")
	}
	_, _ = db.ExecContext(ctx, `
		INSERT INTO sec_audit_logs (actor, action, module, target_value, outcome, details_json)
		VALUES ($1, $2, $3, $4, $5, $6)
	`, actor, action, module, targetValue, outcome, string(b))
}
