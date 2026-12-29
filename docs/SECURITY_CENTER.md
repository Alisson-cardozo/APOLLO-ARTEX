# Apollo ARTEX Security Center & ARTEX ENGINE

Documentação técnica da central de segurança integrada ao **Apollo ARTEX**.

## 1. Visão Geral da Arquitetura

O **Apollo Security Center** estende o Apollo ARTEX de forma modular e independente, sem alterar tabelas ou APIs existentes:

- **ARTEX ENGINE (`secengine/`):** gerencia descoberta real de binários, verificação de versões, probes HTTP/TCP de serviços externos, validação estrita de escopo/autorização, fila com concorrência limitada, timeouts, cancelamento e auditoria imutável.
- **Banco de Dados (`db/migrations/apollo_security_center.sql`):** 13 tabelas aditivas (`sec_projects`, `authorized_targets`, `target_permissions`, `sec_devices`, `security_scans`, `scan_results`, `sec_vulnerabilities`, `security_evidence`, `tool_integrations`, `tool_executions`, `sec_audit_logs` com trigger de imutabilidade, `remote_sessions`, `sec_reports`). Rollback documentado em `docs/migrations/apollo_security_center_down.sql`.
- **APIs (`server/security_center.go`):** expostas sob `/api/security-center/*`, protegidas pelo middleware JWT (`perm.Authenticated`).
- **Frontend (`web/src/app/(main)/security-center/page.tsx`):** interface Matrix Dark com dados 100% reais do PostgreSQL e do `ARTEX ENGINE`.

---

## 2. Matriz das 12 Ferramentas Open Source Avaliadas

| Ferramenta | Repositório | Licença | Modo no ARTEX ENGINE | Variável / Observação |
| :--- | :--- | :--- | :--- | :--- |
| **Nmap** | `nmap/nmap` | NPSL (GPLv2-derived) | CLI local (`/usr/bin/nmap -oX -`) | Pré-instalado no container; perfis não-destrutivos fixos |
| **Kismet** | `KismetWireless/kismet` | GPL-2.0 | Serviço externo REST (`ARTEX_KISMET_URL`) | Requer host Linux nativo + adaptador Wi-Fi modo monitor |
| **Wireshark (`tshark`)** | `wireshark/wireshark` | GPL-2.0 | CLI local opcional | Detectado automaticamente quando instalado |
| **osquery** | `osquery/osquery` | Apache-2.0 / GPL-2.0 | CLI/Agente externo + Telemetria autenticada | Coletor visível Windows em `scripts/apollo-windows-audit-agent.ps1` |
| **MobSF** | `MobSF/Mobile-Security-Framework-MobSF` | GPL-3.0 | Docker sidecar (`docker-compose.seclab.yml`) | `ARTEX_MOBSF_URL`, `ARTEX_MOBSF_API_KEY`; análise APK nativa Go já ativa |
| **JADX** | `skylot/jadx` | Apache-2.0 | CLI local opcional | Detectado no `PATH` quando instalado |
| **Apktool** | `iBotPeaches/Apktool` | Apache-2.0 | CLI local opcional | Detectado no `PATH` quando instalado |
| **OWASP ZAP** | `zaproxy/zaproxy` | Apache-2.0 | Docker sidecar (`docker-compose.seclab.yml`) | `ARTEX_ZAP_URL`, `ARTEX_ZAP_API_KEY` |
| **Nuclei** | `projectdiscovery/nuclei` | MIT | CLI local (`/usr/local/bin/nuclei -jsonl`) | Pré-instalado com +10k templates em `/opt/nuclei-templates` |
| **OpenVAS / GVM** | `greenbone/openvas-scanner` | GPL-2.0 / AGPL-3.0 | Serviço externo dedicado | `ARTEX_OPENVAS_URL` (requer stack Greenbone dedicada >4 GB RAM) |
| **RustDesk** | `rustdesk/rustdesk` | AGPL-3.0 | Cliente visível sob consentimento | Fluxo solicitação → aprovação → sessão → encerramento/revogação |
| **RustDesk Server** | `rustdesk/rustdesk-server` | AGPL-3.0 | Docker sidecar (`hbbs`/`hbbr`) | `ARTEX_RUSTDESK_SERVER` em `docker-compose.seclab.yml` |

---

## 3. Como Subir os Serviços Opcionais do Security Lab

Para iniciar o Apollo ARTEX com os containers opcionais (**MobSF**, **OWASP ZAP** e **RustDesk Server**):

```bash
docker compose \
  -f docker-compose.ghcr.yml \
  -f docker-compose.desktop.yml \
  -f docker-compose.apollo.yml \
  -f docker-compose.seclab.yml \
  --profile seclab up -d
```

---

## 4. Fluxo Operacional & Segurança

1. **Verifique o ENGINE:** abra **Security Center → ARTEX ENGINE** para ver quais ferramentas estão disponíveis, offline ou aguardando hardware específico.
2. **Registre a Autorização:** em **Autorizações**, cadastre o alvo autorizado com responsável, finalidade, documento de referência e prazo. Qualquer varredura sem autorização válida recebe `HTTP 403` e gera evento `blocked` em `sec_audit_logs`.
3. **Execute Auditorias Controladas:** use **Network (Nmap)**, **Web & API**, **Android Lab** (upload de `.apk`) ou **Windows & Linux**.
4. **Gere Relatórios:** na aba **Achados & Relatórios**, consolide os resultados reais do banco em Markdown exportável (`.md`).

## 5. Solução de Problemas

- **Wi-Fi Lab mostra `hardware_required`:** o Docker Desktop no Windows/WSL2 não expõe placas Wi-Fi físicas ao container. Para monitoramento Wi-Fi passivo real, execute o Kismet em um host Linux nativo com adaptador compatível e informe `ARTEX_KISMET_URL`.
- **MobSF / ZAP / RustDesk aparecem como `service_offline`:** suba o perfil `--profile seclab` usando `docker-compose.seclab.yml`.
- **Varredura bloqueada (`403`):** confirme que o alvo possui autorização `active`, dentro da validade (`expires_at`) e com a permissão do módulo habilitada.
