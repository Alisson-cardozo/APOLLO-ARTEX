# Arquitetura Modular — Olho de Zeus (Cyber Security Professional AI)

## Visão Geral
O **Olho de Zeus** preserva integralmente a arquitetura original do [ARTEX](https://github.com/baarai/artex) (Go + Next.js + PostgreSQL 16 + `artex-runner` isolado) e adiciona três camadas desacopladas:

1. **Camada `secengine/` (Motor de Ferramentas, Monitoramento e Relatórios)**
   - `tools.go`: Catálogo oficial com verificação real de binários, endpoints HTTP/TCP e hardware.
   - `authz.go`: Validação estrita de alvos (bloqueio de metacaracteres), verificação de escopo e trilha de auditoria imutável (`sec_audit_logs`).
   - `runners.go` & `tls_audit.go`: Execução controlada com concorrência limitada (`max=3`), timeout, cancelamento e inspeção TLS nativa.
   - `monitor.go`: Telemetria real do SO/container (`/proc/loadavg`, `/proc/meminfo`, `Statfs`, runtime Go e PostgreSQL).
   - `reports.go`: Mascaramento automático de segredos e exportação em `HTML/PDF`, `JSON`, `CSV`, `SARIF 2.1.0` e `Markdown`.

2. **Camada `server/pro_ai.go` & `server/security_center.go` (Governança Multi-Tenant & Cérebro IA)**
   - Isolamento estrito por `client_id` em clientes, contratos, ativos, conversas IA, vulnerabilidades, retestes e Portal do Cliente (`X-Portal-Token` com hash SHA-256).
   - Integração direta com o pool criptografado `llm_profiles` e medidor `llm_usage` do ARTEX (sem expor chaves).
   - Botão de **Parada Emergencial** que bloqueia contratos, pausa ativos e cancela scans em andamento.

3. **Camada de Containers Isolados (`docker-compose.*.yml`)**
   - `docker-compose.apollo.yml`: Core **Olho de Zeus** (lean).
   - `docker-compose.seclab.yml`: Sidecars opcionais sob demanda (`--profile seclab` e `--profile scanners`).
   - `docker-compose.lab.yml`: Laboratório isolado (`OWASP Juice Shop`, `WebGoat`, `DVWA`) somente em `127.0.0.1`.
