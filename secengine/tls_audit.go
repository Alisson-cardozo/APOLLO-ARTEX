package secengine

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"
)

// TLSAuditResult contains real certificate & TLS protocol inspection findings.
type TLSAuditResult struct {
	Host            string    `json:"host"`
	Port            string    `json:"port"`
	TLSVersion      string    `json:"tls_version"`
	CipherSuite     string    `json:"cipher_suite"`
	Subject         string    `json:"subject"`
	Issuer          string    `json:"issuer"`
	NotBefore       time.Time `json:"not_before"`
	NotAfter        time.Time `json:"not_after"`
	DaysRemaining   int       `json:"days_remaining"`
	SANs            []string  `json:"sans"`
	SelfSigned      bool      `json:"self_signed"`
	WeakProtocol    bool      `json:"weak_protocol"`
	Expired         bool      `json:"expired"`
	ExpiringSoon    bool      `json:"expiring_soon"`
	Recommendations []string  `json:"recommendations"`
}

// InspectTLS connects with a read-only TLS handshake to an authorized host:port and inspects certificate & protocol posture.
func InspectTLS(ctx context.Context, host string, port string) (*TLSAuditResult, error) {
	host = strings.TrimSpace(host)
	if _, err := ValidateSafeTarget(host); err != nil {
		return nil, err
	}
	if port == "" {
		port = "443"
	}
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // Required only to inspect invalid/self-signed certs during authorized audit
		MinVersion:         tls.VersionTLS10,
	})
	defer tlsConn.Close()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	st := tlsConn.ConnectionState()
	res := &TLSAuditResult{
		Host:         host,
		Port:         port,
		TLSVersion:   tlsVersionName(st.Version),
		CipherSuite:  tls.CipherSuiteName(st.CipherSuite),
		WeakProtocol: st.Version < tls.VersionTLS12,
	}
	if res.WeakProtocol {
		res.Recommendations = append(res.Recommendations, "Desabilitar TLS 1.0/1.1 e exigir TLS 1.2+ (preferencialmente TLS 1.3).")
	}
	if len(st.PeerCertificates) > 0 {
		c := st.PeerCertificates[0]
		res.Subject = c.Subject.String()
		res.Issuer = c.Issuer.String()
		res.NotBefore = c.NotBefore
		res.NotAfter = c.NotAfter
		res.SANs = c.DNSNames
		res.DaysRemaining = int(time.Until(c.NotAfter).Hours() / 24)
		res.SelfSigned = c.Issuer.String() == c.Subject.String()
		res.Expired = time.Now().After(c.NotAfter)
		res.ExpiringSoon = !res.Expired && res.DaysRemaining <= 30
		if res.Expired {
			res.Recommendations = append(res.Recommendations, "Certificado TLS expirado: renovar imediatamente com CA confiável.")
		} else if res.ExpiringSoon {
			res.Recommendations = append(res.Recommendations, fmt.Sprintf("Certificado expira em %d dias: programar renovação automática.", res.DaysRemaining))
		}
		if res.SelfSigned {
			res.Recommendations = append(res.Recommendations, "Certificado autoassinado detectado: substituir por certificado emitido por CA confiável em produção.")
		}
	}
	return res, nil
}
