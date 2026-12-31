// Package secengine implements the ARTEX ENGINE: real external tool discovery,
// version probing, authorization enforcement, structured non-destructive scan
// execution, evidence hashing, and immutable audit logging.
package secengine

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ToolSpec defines one known integration managed by ARTEX ENGINE.
type ToolSpec struct {
	Key             string
	Name            string
	Category        string
	RepoURL         string
	License         string
	IntegrationMode string // cli_local | api_service | hardware_service | native_go
	Binary          string
	VersionArgs     []string
	EndpointEnv     string
	HealthPath      string
	Dependencies    string
	HardwareNotes   string
}

// ToolStatus is the live, persisted health record of an integration.
type ToolStatus struct {
	ID              int64      `json:"id"`
	ToolKey         string     `json:"tool_key"`
	Name            string     `json:"name"`
	Category        string     `json:"category"`
	RepoURL         string     `json:"repo_url"`
	License         string     `json:"license"`
	IntegrationMode string     `json:"integration_mode"`
	Status          string     `json:"status"`
	Version         string     `json:"version"`
	ExecutablePath  string     `json:"executable_path"`
	EndpointURL     string     `json:"endpoint_url"`
	Dependencies    string     `json:"dependencies"`
	HardwareNotes   string     `json:"hardware_notes"`
	LastCheckedAt   *time.Time `json:"last_checked_at,omitempty"`
	LastRunAt       *time.Time `json:"last_run_at,omitempty"`
	LastError       string     `json:"last_error"`
}

// DefaultToolCatalog lists the 12 mandatory open-source tools plus native/baked companions.
var DefaultToolCatalog = []ToolSpec{
	{
		Key:             "nmap",
		Name:            "Nmap",
		Category:        "Rede & Infraestrutura",
		RepoURL:         "https://github.com/nmap/nmap",
		License:         "NPSL (GPLv2-derived)",
		IntegrationMode: "cli_local",
		Binary:          "nmap",
		VersionArgs:     []string{"--version"},
		Dependencies:    "Sistema Linux/POSIX; varredura TCP connect (-sT) não exige raw sockets root.",
		HardwareNotes:   "Funciona nativamente em container Docker sem hardware especial.",
	},
	{
		Key:             "kismet",
		Name:            "Kismet",
		Category:        "Wi-Fi & Wireless",
		RepoURL:         "https://github.com/KismetWireless/kismet",
		License:         "GPL-2.0",
		IntegrationMode: "hardware_service",
		Binary:          "kismet",
		VersionArgs:     []string{"--version"},
		EndpointEnv:     "ARTEX_KISMET_URL",
		HealthPath:      "/system/status.json",
		Dependencies:    "Host Linux nativo com adaptador Wi-Fi compatível com modo monitor (nl80211).",
		HardwareNotes:   "Requer adaptador Wi-Fi físico com suporte a modo monitor. Docker Desktop (Windows/WSL2) não expõe placas Wi-Fi ao container.",
	},
	{
		Key:             "wireshark",
		Name:            "Wireshark (tshark)",
		Category:        "Rede & Tráfego",
		RepoURL:         "https://gitlab.com/wireshark/wireshark",
		License:         "GPL-2.0",
		IntegrationMode: "cli_local",
		Binary:          "tshark",
		VersionArgs:     []string{"--version"},
		Dependencies:    "Pacote tshark instalado para inspeção read-only de arquivos .pcap autorizados.",
		HardwareNotes:   "Captura ao vivo em interface física exige privilégio CAP_NET_RAW/host Linux; análise de .pcap funciona sem hardware extra.",
	},
	{
		Key:             "osquery",
		Name:            "osquery",
		Category:        "Windows & Linux Security",
		RepoURL:         "https://github.com/osquery/osquery",
		License:         "Apache-2.0 / GPL-2.0",
		IntegrationMode: "cli_local",
		Binary:          "osqueryi",
		VersionArgs:     []string{"--version"},
		Dependencies:    "osqueryi no host/endpoint auditado ou agente visível autenticado enviando telemetria.",
		HardwareNotes:   "Compatível com Windows e Linux para inventário read-only de SO, processos, firewall e pacotes.",
	},
	{
		Key:             "mobsf",
		Name:            "MobSF",
		Category:        "Android & Mobile",
		RepoURL:         "https://github.com/MobSF/Mobile-Security-Framework-MobSF",
		License:         "GPL-3.0",
		IntegrationMode: "api_service",
		EndpointEnv:     "ARTEX_MOBSF_URL",
		HealthPath:      "/",
		Dependencies:    "Serviço Docker sidecar (docker-compose.seclab.yml) + ARTEX_MOBSF_URL e ARTEX_MOBSF_API_KEY.",
		HardwareNotes:   "Serviço HTTP independente. A análise estática básica de APK já funciona nativamente via motor Go do Olho de Zeus.",
	},
	{
		Key:             "android_native",
		Name:            "Olho de Zeus APK Static Analyzer",
		Category:        "Android & Mobile",
		RepoURL:         "https://github.com/Alisson-cardozo/APOLLO-ARTEX",
		License:         "AGPL-3.0",
		IntegrationMode: "native_go",
		Dependencies:    "Embutido no binário Go (pacote android/ — análise determinística offline de APK).",
		HardwareNotes:   "Sem dependências externas; analisa manifesto, permissões, componentes exportados, certificados e segredos.",
	},
	{
		Key:             "jadx",
		Name:            "JADX",
		Category:        "Android & Mobile",
		RepoURL:         "https://github.com/skylot/jadx",
		License:         "Apache-2.0",
		IntegrationMode: "cli_local",
		Binary:          "jadx",
		VersionArgs:     []string{"--version"},
		Dependencies:    "Java Runtime (JRE 11+) e binário jadx no PATH.",
		HardwareNotes:   "Opcional para descompilação completa DEX -> Java.",
	},
	{
		Key:             "apktool",
		Name:            "Apktool",
		Category:        "Android & Mobile",
		RepoURL:         "https://github.com/iBotPeaches/Apktool",
		License:         "Apache-2.0",
		IntegrationMode: "cli_local",
		Binary:          "apktool",
		VersionArgs:     []string{"--version"},
		Dependencies:    "Java Runtime (JRE 11+) e binário apktool no PATH.",
		HardwareNotes:   "Opcional para decodificação de recursos/smali.",
	},
	{
		Key:             "adb",
		Name:            "Android ADB",
		Category:        "Android & Mobile",
		RepoURL:         "https://developer.android.com/tools/adb",
		License:         "Apache-2.0",
		IntegrationMode: "cli_local",
		Binary:          "adb",
		VersionArgs:     []string{"version"},
		Dependencies:    "Android Platform-Tools (adb) + emulador ou aparelho de teste autorizado com depuração USB aprovada.",
		HardwareNotes:   "Requer dispositivo/emulador explicitamente autorizado pelo proprietário.",
	},
	{
		Key:             "zap",
		Name:            "OWASP ZAP",
		Category:        "Web & API Security",
		RepoURL:         "https://github.com/zaproxy/zaproxy",
		License:         "Apache-2.0",
		IntegrationMode: "api_service",
		Binary:          "zap.sh",
		VersionArgs:     []string{"-version"},
		EndpointEnv:     "ARTEX_ZAP_URL",
		HealthPath:      "/JSON/core/view/version/",
		Dependencies:    "Serviço Docker sidecar (docker-compose.seclab.yml) + ARTEX_ZAP_URL e ARTEX_ZAP_API_KEY.",
		HardwareNotes:   "Integrado via API REST oficial do ZAP em modo não-destrutivo por padrão.",
	},
	{
		Key:             "nuclei",
		Name:            "Nuclei",
		Category:        "Web & API Security",
		RepoURL:         "https://github.com/projectdiscovery/nuclei",
		License:         "MIT",
		IntegrationMode: "cli_local",
		Binary:          "nuclei",
		VersionArgs:     []string{"-version"},
		Dependencies:    "Binário nuclei + templates fixados em /opt/nuclei-templates (NUCLEI_TEMPLATES_DIR).",
		HardwareNotes:   "Instalado nativamente no container com mais de 10.000 templates verificados.",
	},
	{
		Key:             "openvas",
		Name:            "OpenVAS / Greenbone",
		Category:        "Web & Vulnerabilidades",
		RepoURL:         "https://github.com/greenbone/openvas-scanner",
		License:         "GPL-2.0 / AGPL-3.0",
		IntegrationMode: "api_service",
		Binary:          "gvm-cli",
		VersionArgs:     []string{"--version"},
		EndpointEnv:     "ARTEX_OPENVAS_URL",
		HealthPath:      "/",
		Dependencies:    "Stack externa Greenbone Community Containers (>4 GB RAM e feed NVT dedicado) + ARTEX_OPENVAS_URL.",
		HardwareNotes:   "Recomendado rodar em host dedicado por consumo elevado de memória/disco.",
	},
	{
		Key:             "rustdesk",
		Name:            "RustDesk Client & Server",
		Category:        "Remote Support Lab",
		RepoURL:         "https://github.com/rustdesk/rustdesk-server",
		License:         "AGPL-3.0",
		IntegrationMode: "api_service",
		Binary:          "rustdesk",
		VersionArgs:     []string{"--version"},
		EndpointEnv:     "ARTEX_RUSTDESK_SERVER",
		Dependencies:    "Servidor próprio hbbs/hbbr (docker-compose.seclab.yml) + ARTEX_RUSTDESK_SERVER (ex.: rustdesk-hbbs:21116).",
		HardwareNotes:   "Opera exclusivamente sob solicitação, aprovação explícita do proprietário e sessão auditada.",
	},
	{
		Key:             "artex",
		Name:            "ARTEX Core (Olho de Zeus)",
		Category:        "Plataforma Principal",
		RepoURL:         "https://github.com/baarai/artex",
		License:         "AGPL-3.0",
		IntegrationMode: "native_go",
		Dependencies:    "Backend Go + PostgreSQL 16 + Sandbox Runner isolado (artex-runner).",
		HardwareNotes:   "Motor principal ativo: orquestração de agentes, autorizações, tráfego e evidências.",
	},
	{
		Key:             "httpx",
		Name:            "HTTPX",
		Category:        "Web & Reconhecimento",
		RepoURL:         "https://github.com/projectdiscovery/httpx",
		License:         "MIT",
		IntegrationMode: "cli_local",
		Binary:          "httpx",
		VersionArgs:     []string{"-version"},
		Dependencies:    "Binário httpx pré-instalado no container.",
		HardwareNotes:   "Verificação rápida de serviços HTTP/HTTPS, TLS e tecnologias.",
	},
	{
		Key:             "nikto",
		Name:            "Nikto",
		Category:        "Web & Servidores",
		RepoURL:         "https://github.com/sullo/nikto",
		License:         "GPL-2.0",
		IntegrationMode: "cli_local",
		Binary:          "nikto",
		VersionArgs:     []string{"-Version"},
		Dependencies:    "Binário nikto ou container sidecar (docker-compose.seclab.yml --profile scanners).",
		HardwareNotes:   "Auditoria de servidores web, cabeçalhos e componentes desatualizados em escopo autorizado.",
	},
	{
		Key:             "wapiti",
		Name:            "Wapiti",
		Category:        "Web & API Security",
		RepoURL:         "https://github.com/wapiti-scanner/wapiti",
		License:         "GPL-2.0",
		IntegrationMode: "cli_local",
		Binary:          "wapiti",
		VersionArgs:     []string{"--version"},
		Dependencies:    "Python CLI wapiti ou container isolado (docker-compose.seclab.yml --profile scanners).",
		HardwareNotes:   "Scanner black-box de aplicações web autorizadas.",
	},
	{
		Key:             "trivy",
		Name:            "Trivy",
		Category:        "Containers & Dependências",
		RepoURL:         "https://github.com/aquasecurity/trivy",
		License:         "Apache-2.0",
		IntegrationMode: "api_service",
		Binary:          "trivy",
		VersionArgs:     []string{"--version"},
		EndpointEnv:     "ARTEX_TRIVY_URL",
		HealthPath:      "/healthz",
		Dependencies:    "Binário trivy ou servidor sidecar (docker-compose.seclab.yml --profile scanners + ARTEX_TRIVY_URL).",
		HardwareNotes:   "Auditoria de imagens Docker, SBOM, dependências e IaC/configurações.",
	},
	{
		Key:             "gitleaks",
		Name:            "Gitleaks",
		Category:        "Segredos & Código",
		RepoURL:         "https://github.com/gitleaks/gitleaks",
		License:         "MIT",
		IntegrationMode: "cli_local",
		Binary:          "gitleaks",
		VersionArgs:     []string{"version"},
		Dependencies:    "Binário gitleaks ou container isolado (docker-compose.seclab.yml --profile scanners).",
		HardwareNotes:   "Detecção de segredos, credenciais e chaves expostas em repositórios autorizados com mascaramento automático.",
	},
	{
		Key:             "semgrep",
		Name:            "Semgrep",
		Category:        "Análise Estática (SAST)",
		RepoURL:         "https://github.com/semgrep/semgrep",
		License:         "LGPL-2.1",
		IntegrationMode: "cli_local",
		Binary:          "semgrep",
		VersionArgs:     []string{"--version"},
		Dependencies:    "CLI semgrep ou container isolado (docker-compose.seclab.yml --profile scanners).",
		HardwareNotes:   "Análise estática de código-fonte (SAST) com regras abertas; recursos comerciais Semgrep Pro não são assumidos gratuitos.",
	},
	{
		Key:             "opengrep",
		Name:            "Opengrep",
		Category:        "Análise Estática (SAST)",
		RepoURL:         "https://github.com/opengrep/opengrep",
		License:         "LGPL-2.1",
		IntegrationMode: "cli_local",
		Binary:          "opengrep",
		VersionArgs:     []string{"--version"},
		Dependencies:    "Binário oficial opengrep instalado em worker dedicado.",
		HardwareNotes:   "Fork 100% open source complementar para validação de regras SAST sem dependência de licença proprietária.",
	},
	{
		Key:             "testssl",
		Name:            "testssl.sh",
		Category:        "TLS & Certificados",
		RepoURL:         "https://github.com/testssl/testssl.sh",
		License:         "GPL-2.0",
		IntegrationMode: "cli_local",
		Binary:          "testssl.sh",
		VersionArgs:     []string{"--version"},
		Dependencies:    "Script oficial testssl.sh + OpenSSL em worker dedicado (auditoria TLS básica já opera nativamente via Go crypto/tls).",
		HardwareNotes:   "Auditoria profunda de cifras, protocolos TLS e certificados digitais.",
	},
	{
		Key:             "tls_native",
		Name:            "Olho de Zeus TLS & Cert Inspector",
		Category:        "TLS & Certificados",
		RepoURL:         "https://github.com/Alisson-cardozo/APOLLO-ARTEX",
		License:         "AGPL-3.0",
		IntegrationMode: "native_go",
		Dependencies:    "Embutido no binário Go (crypto/tls + crypto/x509).",
		HardwareNotes:   "Inspeciona versão TLS, suíte de cifra, validade, emissor, SANs e autoassinatura em alvos autorizados.",
	},
	{
		Key:             "osv_scanner",
		Name:            "OSV-Scanner",
		Category:        "Dependências (SCA)",
		RepoURL:         "https://github.com/google/osv-scanner",
		License:         "Apache-2.0",
		IntegrationMode: "cli_local",
		Binary:          "osv-scanner",
		VersionArgs:     []string{"--version"},
		Dependencies:    "Binário oficial Google OSV-Scanner ou container isolado.",
		HardwareNotes:   "Consulta vulnerabilidades conhecidas em lockfiles e bibliotecas com base OSV.dev.",
	},
	{
		Key:             "grype",
		Name:            "Grype",
		Category:        "Containers & Pacotes",
		RepoURL:         "https://github.com/anchore/grype",
		License:         "Apache-2.0",
		IntegrationMode: "cli_local",
		Binary:          "grype",
		VersionArgs:     []string{"version"},
		Dependencies:    "Binário oficial Anchore Grype ou container isolado.",
		HardwareNotes:   "Auditoria de pacotes de SO e imagens de container contra base de CVEs.",
	},
	{
		Key:             "defectdojo",
		Name:            "DefectDojo",
		Category:        "Gestão de Vulnerabilidades",
		RepoURL:         "https://github.com/DefectDojo/django-DefectDojo",
		License:         "BSD-3-Clause",
		IntegrationMode: "api_service",
		EndpointEnv:     "ARTEX_DEFECTDOJO_URL",
		HealthPath:      "/api/v2/",
		Dependencies:    "Instância externa DefectDojo (stack própria Django/Celery/PG) + ARTEX_DEFECTDOJO_URL e ARTEX_DEFECTDOJO_API_KEY.",
		HardwareNotes:   "Integração de centralização/deduplicação via API v2 oficial (não é ferramenta de ataque).",
	},
	{
		Key:             "wazuh",
		Name:            "Wazuh SIEM / XDR",
		Category:        "Monitoramento & SIEM",
		RepoURL:         "https://github.com/wazuh/wazuh",
		License:         "GPL-2.0",
		IntegrationMode: "api_service",
		EndpointEnv:     "ARTEX_WAZUH_URL",
		HealthPath:      "/",
		Dependencies:    "Cluster externo Wazuh Manager/Indexer (>4 GB RAM dedicado) + ARTEX_WAZUH_URL.",
		HardwareNotes:   "Componente defensivo de monitoramento de logs, integridade (FIM) e alertas — não é ferramenta de ataque.",
	},
	{
		Key:             "securecodebox",
		Name:            "SecureCodeBox",
		Category:        "Orquestração Kubernetes",
		RepoURL:         "https://github.com/secureCodeBox/secureCodeBox",
		License:         "Apache-2.0",
		IntegrationMode: "api_service",
		EndpointEnv:     "ARTEX_SCB_URL",
		HealthPath:      "/healthz",
		Dependencies:    "Requer cluster Kubernetes com SecureCodeBox Operator + CRDs instalados + ARTEX_SCB_URL.",
		HardwareNotes:   "Incompatível com Docker Compose puro sem Kubernetes; recomendado apenas quando implantado em cluster K8s.",
	},
	{
		Key:             "sherlock",
		Name:            "Sherlock (OSINT)",
		Category:        "OSINT & Exposição Digital",
		RepoURL:         "https://github.com/sherlock-project/sherlock",
		License:         "MIT",
		IntegrationMode: "cli_local",
		Binary:          "sherlock",
		VersionArgs:     []string{"--version"},
		Dependencies:    "CLI oficial sherlock-project instalado em venv isolado (/opt/osint-venv/bin/sherlock).",
		HardwareNotes:   "Pesquisa pública autorizada de nomes de usuário e exposição de marcas em redes sociais.",
	},
	{
		Key:             "maigret",
		Name:            "Maigret (OSINT)",
		Category:        "OSINT & Exposição Digital",
		RepoURL:         "https://github.com/soxoj/maigret",
		License:         "MIT",
		IntegrationMode: "cli_local",
		Binary:          "maigret",
		VersionArgs:     []string{"--version"},
		Dependencies:    "CLI oficial maigret (opcional via container dedicado ou venv Python).",
		HardwareNotes:   "Busca OSINT complementar em perfis públicos autorizados.",
	},
	{
		Key:             "ngrok_sdk",
		Name:            "ngrok Official Go SDK",
		Category:        "Túneis HTTPS Autorizados",
		RepoURL:         "https://github.com/ngrok/ngrok-go",
		License:         "Apache-2.0",
		IntegrationMode: "native_go",
		Dependencies:    "SDK oficial golang.ngrok.com/ngrok v1.14.0 embutido no binário Go + authtoken configurado no painel.",
		HardwareNotes:   "Expõe apenas aplicações locais previamente aprovadas pelo administrador com expiração automática.",
	},
	{
		Key:             "zeek",
		Name:            "Zeek Network Security Monitor",
		Category:        "Wi-Fi & Forense de Rede",
		RepoURL:         "https://github.com/zeek/zeek",
		License:         "BSD-3-Clause",
		IntegrationMode: "cli_local",
		Binary:          "zeek",
		VersionArgs:     []string{"--version"},
		Dependencies:    "Sensor Zeek em host Linux ou container dedicado (parser nativo de logs Zeek já ativo no Olho de Zeus).",
		HardwareNotes:   "Análise comportamental de tráfego e logs estruturados (conn.log, dns.log, notice.log).",
	},
	{
		Key:             "suricata",
		Name:            "Suricata IDS / IPS",
		Category:        "Wi-Fi & Forense de Rede",
		RepoURL:         "https://github.com/OISF/suricata",
		License:         "GPL-2.0",
		IntegrationMode: "cli_local",
		Binary:          "suricata",
		VersionArgs:     []string{"-V"},
		Dependencies:    "Sensor Suricata em host Linux ou sidecar dedicado (parser nativo de eve.json já ativo no Olho de Zeus).",
		HardwareNotes:   "Detecção de intrusões (IDS) e análise de alertas em tráfego autorizado.",
	},
}

// ProbeTool inspects one tool's real runtime status without faking availability.
func ProbeTool(ctx context.Context, spec ToolSpec) ToolStatus {
	now := time.Now().UTC()
	st := ToolStatus{
		ToolKey:         spec.Key,
		Name:            spec.Name,
		Category:        spec.Category,
		RepoURL:         spec.RepoURL,
		License:         spec.License,
		IntegrationMode: spec.IntegrationMode,
		Status:          "unavailable",
		Dependencies:    spec.Dependencies,
		HardwareNotes:   spec.HardwareNotes,
		LastCheckedAt:   &now,
	}

	if spec.IntegrationMode == "native_go" {
		st.Status = "available"
		st.Version = "olho-de-zeus-built-in"
		st.ExecutablePath = "embedded://" + spec.Key
		return st
	}

	if spec.EndpointEnv != "" {
		endpoint := strings.TrimSpace(os.Getenv(spec.EndpointEnv))
		st.EndpointURL = endpoint
		if endpoint != "" {
			if spec.Key == "rustdesk" && !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
				hostPort := endpoint
				if !strings.Contains(hostPort, ":") {
					hostPort += ":21116"
				}
				d := net.Dialer{Timeout: 3 * time.Second}
				conn, err := d.DialContext(ctx, "tcp", hostPort)
				if err == nil {
					_ = conn.Close()
					st.Status = "available"
					st.Version = "tcp-reachable"
					return st
				}
				st.Status = "service_offline"
				st.LastError = fmt.Sprintf("servidor RustDesk inacessível em %s: %v", hostPort, err)
				return st
			}

			probeURL := strings.TrimRight(endpoint, "/") + spec.HealthPath
			reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, probeURL, nil)
			if err == nil {
				client := &http.Client{Timeout: 4 * time.Second}
				resp, err := client.Do(req)
				if err == nil {
					_ = resp.Body.Close()
					if resp.StatusCode < 500 {
						st.Status = "available"
						st.Version = fmt.Sprintf("HTTP %d", resp.StatusCode)
						return st
					}
					st.Status = "service_offline"
					st.LastError = fmt.Sprintf("serviço respondeu HTTP %d", resp.StatusCode)
					return st
				}
				st.Status = "service_offline"
				st.LastError = err.Error()
				return st
			}
		}
	}

	if spec.Binary != "" {
		binPath, err := exec.LookPath(spec.Binary)
		if err != nil {
			venvPath := "/opt/osint-venv/bin/" + spec.Binary
			if fi, sErr := os.Stat(venvPath); sErr == nil && !fi.IsDir() {
				binPath = venvPath
				err = nil
			}
		}
		if err == nil {
			st.ExecutablePath = binPath
			ver, vErr := runVersionProbe(ctx, binPath, spec.VersionArgs)
			if vErr != nil {
				st.Status = "error"
				st.LastError = vErr.Error()
			} else {
				st.Status = "available"
				st.Version = ver
			}
			return st
		}
	}

	if spec.IntegrationMode == "hardware_service" {
		if !HasWirelessInterface() {
			st.Status = "hardware_required"
			st.LastError = "nenhum adaptador Wi-Fi compatível detectado neste ambiente e ARTEX_KISMET_URL não configurado"
			return st
		}
	}

	if spec.EndpointEnv != "" && st.EndpointURL == "" {
		st.Status = "service_offline"
		st.LastError = fmt.Sprintf("serviço externo não configurado (defina %s ou suba docker-compose.seclab.yml)", spec.EndpointEnv)
		return st
	}

	st.Status = "unavailable"
	if spec.Binary != "" {
		st.LastError = fmt.Sprintf("binário '%s' não encontrado no PATH do ambiente", spec.Binary)
	}
	return st
}

func runVersionProbe(ctx context.Context, binPath string, args []string) (string, error) {
	pCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(pCtx, binPath, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	raw := strings.TrimSpace(out.String())
	firstLine := ""
	for _, line := range strings.Split(raw, "\n") {
		l := strings.TrimSpace(line)
		if l != "" && !strings.HasPrefix(l, "[INF]") && !strings.HasPrefix(l, "__") {
			firstLine = l
			break
		}
	}
	if firstLine == "" && raw != "" {
		lines := strings.Split(raw, "\n")
		firstLine = strings.TrimSpace(lines[0])
	}
	if len(firstLine) > 120 {
		firstLine = firstLine[:120]
	}
	if err != nil && firstLine == "" {
		return "", err
	}
	return firstLine, nil
}

// WirelessAdapter describes a network interface discovered on the Linux host/container.
type WirelessAdapter struct {
	Name        string `json:"name"`
	IsWireless  bool   `json:"is_wireless"`
	OperState   string `json:"oper_state"`
	MACAddress  string `json:"mac_address,omitempty"`
	MonitorCap  bool   `json:"monitor_capable"`
	DriverNotes string `json:"driver_notes"`
}

// DetectNetworkInterfaces inspects /sys/class/net honestly for wireless hardware.
func DetectNetworkInterfaces() ([]WirelessAdapter, bool) {
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return nil, false
	}
	var out []WirelessAdapter
	hasWifi := false
	for _, e := range entries {
		name := e.Name()
		if name == "lo" {
			continue
		}
		base := filepath.Join("/sys/class/net", name)
		_, wirelessErr := os.Stat(filepath.Join(base, "wireless"))
		isWifi := wirelessErr == nil
		if isWifi {
			hasWifi = true
		}
		stateBytes, _ := os.ReadFile(filepath.Join(base, "operstate"))
		macBytes, _ := os.ReadFile(filepath.Join(base, "address"))
		note := "Interface Ethernet/Virtual (sem rádio Wi-Fi)"
		if isWifi {
			note = "Adaptador wireless detectado em /sys/class/net"
		}
		out = append(out, WirelessAdapter{
			Name:        name,
			IsWireless:  isWifi,
			OperState:   strings.TrimSpace(string(stateBytes)),
			MACAddress:  strings.TrimSpace(string(macBytes)),
			MonitorCap:  false,
			DriverNotes: note,
		})
	}
	return out, hasWifi
}

// HasWirelessInterface reports whether at least one wireless interface exists.
func HasWirelessInterface() bool {
	_, ok := DetectNetworkInterfaces()
	return ok
}

// SyncAllTools probes every catalog integration and upserts live results into tool_integrations.
func SyncAllTools(ctx context.Context, db *sql.DB) ([]ToolStatus, error) {
	results := make([]ToolStatus, 0, len(DefaultToolCatalog))
	for _, spec := range DefaultToolCatalog {
		st := ProbeTool(ctx, spec)
		if db != nil {
			cfgBytes, _ := json.Marshal(map[string]any{
				"endpoint_env": spec.EndpointEnv,
				"health_path":  spec.HealthPath,
				"binary":       spec.Binary,
			})
			err := db.QueryRowContext(ctx, `
				INSERT INTO tool_integrations (
					tool_key, name, category, repo_url, license, integration_mode,
					status, version, executable_path, endpoint_url, dependencies,
					hardware_notes, config_json, last_checked_at, last_error
				) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
				ON CONFLICT (tool_key) DO UPDATE SET
					name = EXCLUDED.name,
					category = EXCLUDED.category,
					repo_url = EXCLUDED.repo_url,
					license = EXCLUDED.license,
					integration_mode = EXCLUDED.integration_mode,
					status = EXCLUDED.status,
					version = EXCLUDED.version,
					executable_path = EXCLUDED.executable_path,
					endpoint_url = EXCLUDED.endpoint_url,
					dependencies = EXCLUDED.dependencies,
					hardware_notes = EXCLUDED.hardware_notes,
					config_json = EXCLUDED.config_json,
					last_checked_at = EXCLUDED.last_checked_at,
					last_error = EXCLUDED.last_error
				RETURNING id, last_run_at
			`, st.ToolKey, st.Name, st.Category, st.RepoURL, st.License, st.IntegrationMode,
				st.Status, st.Version, st.ExecutablePath, st.EndpointURL, st.Dependencies,
				st.HardwareNotes, string(cfgBytes), st.LastCheckedAt, st.LastError,
			).Scan(&st.ID, &st.LastRunAt)
			if err != nil {
				return nil, fmt.Errorf("upsert tool %s: %w", spec.Key, err)
			}
		}
		results = append(results, st)
	}
	return results, nil
}
