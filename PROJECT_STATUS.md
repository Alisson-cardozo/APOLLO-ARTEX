# PROJECT_STATUS — Olho de Zeus (Cyber Security Professional AI)

> Registro honesto e verificável do estado real da plataforma. Nenhuma ferramenta não instalada é marcada como operacional.

## 1. Branch e Base
- **Base oficial preservada:** `https://github.com/baarai/artex` (`v0.7.2`)
- **Branch de desenvolvimento:** `feat/olho-de-zeus-pro-ai`
- **Identidade visual preservada:** **Olho de Zeus** (logo, favicon, banner, tema Matrix Dark/Light, PWA instalável)

## 2. Funcionalidades Concluídas e Verificadas
- **ARTEX Original Preservado:** 100% das tabelas, agentes, proxy HTTP `:8788`, sandbox `artex-runner`, chat e perfil de LLM criptografado em `llm_profiles` preservados intactos.
- **Banco Multi-Tenant & Governança (`db/migrations/olho_de_zeus_pro_ai.sql`):** 9 novas tabelas (`oz_clients`, `oz_contracts`, `oz_assets`, `oz_audit_plans`, `oz_ai_messages`, `oz_ai_budgets`, `oz_client_portal_tokens`, `oz_retest_requests`, `oz_backups`) + colunas aditivas em `sec_vulnerabilities` e `sec_reports` + script de rollback reversível.
- **Central de Auditoria IA (`/central-ia`):** Planejador de auditoria usando o perfil de LLM real configurado em `llm_profiles`, fluxo de aprovação humana, chat contextual isolado por `client_id` e assistente de correções (Antes/Depois + testes de regressão).
- **Clientes, Contratos & Ativos (`/clients`):** Cadastro multi-tenant, contratos formais com **Botão de Parada Emergencial**, gestão de ativos, fila de retestes e exportação profissional em **HTML/PDF, JSON, CSV, SARIF 2.1.0 e Markdown** com mascaramento automático de segredos.
- **Portal do Cliente Isolado (`/portal`):** Acesso autenticado por token SHA-256 (`ozp_...`) estritamente restrito ao `client_id` emissor, com solicitação de reteste e download de relatórios.
- **Custos IA, Monitoramento & Backups (`/operations`):** Leitura real de `llm_usage` (nunca inventa preços em USD), orçamentos diários/mensais com bloqueio opcional, telemetria real de CPU/RAM/Disco/Go/PostgreSQL e registro de backups verificados por SHA-256.
- **Laboratório Isolado & Scripts:** `docker-compose.lab.yml` (OWASP Juice Shop, WebGoat, DVWA), `docker-compose.seclab.yml` (OWASP ZAP, MobSF, Trivy Server, RustDesk Server) e scripts `backup-olho-de-zeus.ps1` / `restore-olho-de-zeus.ps1` / `start-olho-de-zeus.ps1`.
- **Central OSINT, ngrok Oficial & OAuth (`/osint-ngrok`):** Sherlock oficial instalado em `/opt/osint-venv/bin/sherlock`, SDK oficial `golang.ngrok.com/ngrok v1.14.0` para exposição HTTPS apenas de aplicações locais pré-aprovadas (bloqueio contra phishing/captura de credenciais e expiração TTL automática), e OAuth 2.0 oficial com proteção CSRF (`state`) para Google, Facebook, Instagram, Microsoft e GitHub.
- **Segurança Wi-Fi & Forense Digital (`/wifi-forensics`):** Baselines autorizados de SSID/BSSID/criptografia, detecção defensiva de Evil Twin / SSID duplicado / downgrade de criptografia, sincronização Kismet real (`ARTEX_KISMET_URL`), modo explícito de Laboratório Controlado `[LAB]` (sem interceptação de credenciais), e parsers forenses reais com cadeia de custódia SHA-256 para Wireshark (`.pcap`/`.pcapng`), Suricata (`eve.json`) e logs Zeek + correlação por IA real.

## 3. Estado Real das 16 Ferramentas Oficiais

| Ferramenta | Status Atual neste Container | Observação Técnica Real |
| --- | --- | --- |
| **ARTEX Core (Olho de Zeus)** | **Operacional** | Motor principal ativo em `http://127.0.0.1:8787`. |
| **Nuclei (+10k templates)** | **Operacional** | Binário pré-instalado em `/usr/local/bin/nuclei`. |
| **Nmap & HTTPX** | **Operacional** | Pré-instalados no container (`/usr/bin/nmap`, `/usr/local/bin/httpx`). |
| **Olho de Zeus TLS & APK Native** | **Operacional** | Motores nativos em Go (`crypto/tls`, `android.ParseAPK`). |
| **OWASP ZAP** | Opcional (`service_offline` até subir `--profile seclab`) | Configurado em `docker-compose.seclab.yml`. |
| **Trivy** | Opcional (`service_offline` até subir `--profile scanners`) | Configurado em `docker-compose.seclab.yml`. |
| **Nikto, Wapiti, Gitleaks, Semgrep, Opengrep, testssl.sh, OSV-Scanner, Grype** | **Não instalados no container core** | Catálogo oficial + detecção real ativos; instalar em workers dedicados para não inflar o container core. |
| **OpenVAS / Greenbone** | **Externo / Não instalado** | Exige stack dedicada (>4 GB RAM + feed NVT). |
| **DefectDojo** | **Externo / Não instalado** | Conecta via `ARTEX_DEFECTDOJO_URL` quando houver instância ativa. |
| **Wazuh** | **Externo / Não instalado** | Cluster SIEM/XDR dedicado (>4 GB RAM); conecta via `ARTEX_WAZUH_URL`. |
| **SecureCodeBox** | **Incompatível com Docker Compose puro** | Exige cluster Kubernetes com Operator + CRDs. |

## 4. Pendente para Implantação Comercial em Produção
- Configurar MFA (TOTP) e reverse proxy TLS (Nginx/Caddy com HTTPS obrigatório) em VPS Linux.
- Provisionar workers isolados para as ferramentas SAST/SCA adicionais (`gitleaks`, `semgrep`, `osv-scanner`, `grype`, `nikto`, `testssl.sh`) conforme demanda contratual.
- Executar bateria de testes ponta a ponta no laboratório isolado (`docker-compose.lab.yml --profile lab up -d`) antes de habilitar novos scanners para clientes.
