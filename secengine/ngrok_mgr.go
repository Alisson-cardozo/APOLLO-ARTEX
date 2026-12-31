package secengine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.ngrok.com/ngrok"
	"golang.ngrok.com/ngrok/config"
)

var forbiddenAppKeywords = []string{
	"phish", "credential", "harvest", "steal", "clone-login", "fake-login", "evil-twin", "captive-fake",
}

// ValidateApprovedLocalApp strictly validates that only legitimate local applications
// approved by the administrator can be registered for ngrok exposure.
func ValidateApprovedLocalApp(name string, localURL string) (*url.URL, error) {
	nameLower := strings.ToLower(strings.TrimSpace(name))
	if nameLower == "" {
		return nil, errors.New("nome da aplicação é obrigatório")
	}
	urlLower := strings.ToLower(strings.TrimSpace(localURL))
	for _, kw := range forbiddenAppKeywords {
		if strings.Contains(nameLower, kw) || strings.Contains(urlLower, kw) {
			return nil, fmt.Errorf("bloqueado por política de segurança: termo proibido (%q) não é permitido em aplicações publicadas", kw)
		}
	}
	u, err := url.Parse(strings.TrimSpace(localURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("local_url inválida: use formato http://127.0.0.1:PORTA ou http://host-interno:PORTA")
	}
	host := strings.ToLower(u.Hostname())
	// Allow only loopback or internal container service names (no dots / local lab)
	isLocal := host == "127.0.0.1" || host == "localhost" || host == "host.docker.internal" || !strings.Contains(host, ".")
	if !isLocal {
		return nil, errors.New("por segurança, o gerenciador ngrok só permite expor aplicações locais/internas aprovadas pelo administrador")
	}
	return u, nil
}

type activeTunnel struct {
	ID        int64
	PublicURL string
	TunnelID  string
	LocalURL  string
	ExpiresAt time.Time
	srv       *http.Server
	tun       ngrok.Tunnel
	timer     *time.Timer
}

// NgrokManager manages real HTTPS tunnels via official golang.ngrok.com/ngrok SDK.
type NgrokManager struct {
	mu      sync.Mutex
	tunnels map[int64]*activeTunnel
}

func NewNgrokManager() *NgrokManager {
	return &NgrokManager{tunnels: make(map[int64]*activeTunnel)}
}

// VerifyToken opens a short-lived official ngrok session to prove real token connectivity without faking.
func (m *NgrokManager) VerifyToken(ctx context.Context, authtoken string) error {
	authtoken = strings.TrimSpace(authtoken)
	if authtoken == "" {
		return errors.New("authtoken do ngrok não configurado")
	}
	vCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	sess, err := ngrok.Connect(vCtx, ngrok.WithAuthtoken(authtoken))
	if err != nil {
		return fmt.Errorf("falha na autenticação oficial do ngrok: %w", err)
	}
	_ = sess.Close()
	return nil
}

// StartTunnel starts a real official ngrok HTTPS endpoint forwarding to an admin-approved local app with TTL expiry.
func (m *NgrokManager) StartTunnel(ctx context.Context, db *sql.DB, rowID int64, authtoken string, appName string, localURL string, ttlMinutes int) (publicURL string, tunnelID string, err error) {
	targetURL, err := ValidateApprovedLocalApp(appName, localURL)
	if err != nil {
		return "", "", err
	}
	if strings.TrimSpace(authtoken) == "" {
		return "", "", errors.New("authtoken do ngrok não configurado")
	}
	if ttlMinutes < 5 || ttlMinutes > 1440 {
		ttlMinutes = 60
	}

	dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	tun, err := ngrok.Listen(dialCtx, config.HTTPEndpoint(), ngrok.WithAuthtoken(strings.TrimSpace(authtoken)))
	if err != nil {
		return "", "", fmt.Errorf("erro ao abrir túnel oficial ngrok: %w", err)
	}

	proxy := httputil.NewSingleHostReverseProxy(targetURL)
	srv := &http.Server{
		Handler:           proxy,
		ReadHeaderTimeout: 15 * time.Second,
	}

	expiresAt := time.Now().UTC().Add(time.Duration(ttlMinutes) * time.Minute)
	at := &activeTunnel{
		ID:        rowID,
		PublicURL: tun.URL(),
		TunnelID:  tun.ID(),
		LocalURL:  localURL,
		ExpiresAt: expiresAt,
		srv:       srv,
		tun:       tun,
	}

	at.timer = time.AfterFunc(time.Duration(ttlMinutes)*time.Minute, func() {
		m.stopInternal(rowID, db, "expired")
	})

	m.mu.Lock()
	m.tunnels[rowID] = at
	m.mu.Unlock()

	go func() {
		_ = srv.Serve(tun)
	}()

	return tun.URL(), tun.ID(), nil
}

// StopTunnel immediately terminates an active ngrok tunnel and updates DB ledger.
func (m *NgrokManager) StopTunnel(rowID int64, db *sql.DB) bool {
	return m.stopInternal(rowID, db, "closed")
}

func (m *NgrokManager) stopInternal(rowID int64, db *sql.DB, finalStatus string) bool {
	m.mu.Lock()
	at, ok := m.tunnels[rowID]
	if ok {
		delete(m.tunnels, rowID)
	}
	m.mu.Unlock()

	if ok && at != nil {
		if at.timer != nil {
			at.timer.Stop()
		}
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = at.srv.Shutdown(shutCtx)
		_ = at.tun.Close()
	}
	if db != nil {
		_, _ = db.Exec(`UPDATE oz_ngrok_tunnels SET status=$2, closed_at=NOW() WHERE id=$1 AND status IN ('starting','online')`, rowID, finalStatus)
	}
	return ok
}

// ActiveCount returns the live count of open ngrok tunnels in this process.
func (m *NgrokManager) ActiveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.tunnels)
}
