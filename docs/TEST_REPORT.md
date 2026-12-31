# Relatório de Testes e Evidências Reais — Olho de Zeus Pro AI

- **Branch:** `feat/olho-de-zeus-pro-ai`
- **Data da Execução:** `2026-12-31`
- **Ambiente:** Windows 11 + Docker Desktop 29.8.2 + WSL2 + PostgreSQL 16 + `golang:1.26.12-bookworm` + Next.js 16.5.3

## 1. Testes Unitários Go (`go test -v ./secengine/...`)
Resultado: **`7/7 PASS`** (`ok github.com/Autumn-27/artex/secengine 0.008s`)
- `TestValidateSafeTarget` — PASS (bloqueio de metacaracteres e flags de shell)
- `TestTargetMatchesAuthorized` — PASS (isolamento de escopo domínio/CIDR)
- `TestParseNmapXML` — PASS (parser XML real do Nmap)
- `TestProbeToolNativeGo` — PASS (detecção real sem simulação)
- `TestMandatoryToolCatalogCoverage` — PASS (cobertura verificada das 16 ferramentas oficiais)
- `TestMaskSecretsAndMultiFormatReports` — PASS (mascaramento de segredos + exportação `markdown`, `html`, `json`, `csv`, `sarif 2.1.0`)
- `TestCollectInfraSnapshot` — PASS (leitura real de CPU/memória/goroutines)

## 2. Validação de Infraestrutura Docker Compose
- `docker compose -f docker-compose.lab.yml --profile lab config --quiet` → **Exit 0**
- `docker compose -f docker-compose.ghcr.yml -f docker-compose.desktop.yml -f docker-compose.apollo.yml -f docker-compose.seclab.yml --profile seclab --profile scanners config --quiet` → **Exit 0**

## 3. Build Frontend & Backend + Banco de Dados ao Vivo
- Next.js build estático: **38/38 páginas geradas sem erros TypeScript**
- Binário Go compilado e container `artex-artex-1` recriado e saudável (`GET /api/health` → `{"ok":true}`)
- Rotas frontend verificadas ao vivo (`HTTP 200`): `/dashboard/`, `/security-center/`, `/central-ia/`, `/clients/`, `/portal/`, `/operations/`
- Proteção de autenticação verificada (`HTTP 401` sem sessão/token): `/api/pro/clients`, `/api/pro/monitor`, `/api/client-portal/overview`
- Migração aplicada ao vivo em PostgreSQL: **9 novas tabelas `oz_*` criadas** sem afetar tabelas ou dados existentes do ARTEX.

## 4. Teste Real de Backup & Restauração (Dry-Run)
- `scripts/backup-olho-de-zeus.ps1`: gerado `olho-de-zeus-backup-20261231-195553.zip` (`7.966.987 bytes`, dump SQL `31.072.244 bytes`), registrado em `oz_backups`.
- `scripts/restore-olho-de-zeus.ps1 -DryRun`: integridade **SHA-256** (`a9ea11b1d0b1c12936930f86ed0ecb979fb5a57e6c5cb6a80586d650a3563085`) validada com sucesso sem alterar o banco em produção.

## 5. Validação dos Módulos OSINT, ngrok Oficial, OAuth, Wi-Fi & Forense Digital
- `go test -v ./secengine/...`: **`11/11 PASS`** (incluindo `TestValidateOSINTUsernameAndSherlockParser`, `TestValidateApprovedLocalApp`, `TestEvaluateWifiEvilTwinAndDowngrade`, `TestParseForensicsArtifacts`).
- **Sherlock oficial instalado e verificado ao vivo:** `docker exec artex-artex-1 /opt/osint-venv/bin/sherlock --version` → `Sherlock v0.16.2`.
- **SDK oficial `ngrok-go`:** `golang.ngrok.com/ngrok v1.14.0` compilado no binário Go com validação rígida contra apps não aprovados ou termos de phishing.
- **Rotas verificadas (`HTTP 200`):** `/osint-ngrok/`, `/wifi-forensics/` · **Proteção Auth (`HTTP 401`):** `/api/ext/osint/history`, `/api/ext/ngrok/state`, `/api/ext/wifi/dashboard`, `/api/ext/forensics/artifacts`.
- **Banco de dados ao vivo:** 19 tabelas `oz_*` ativas no PostgreSQL sem alterar dados do ARTEX original.

## 6. Validação da Reestruturação Central de Tarefas & Registro Central de Ferramentas
- `go test -v ./secengine/...`: **`13/13 PASS`** (`0.014s`), incluindo `TestBuildCentralToolRegistry` e `TestExtractHostAndNormalizeURL`.
- **Rotas verificadas (`HTTP 200`):** `/central-tarefas/`, `/links/`, `/central-ia/`, `/security-center/`, `/wifi-forensics/`, `/osint-ngrok/`, `/dashboard/`.
- **Proteção Auth (`HTTP 401`):** `/api/hub/tools`, `/api/hub/tasks`, `/api/hub/links`.
- **Banco ao vivo:** migração `olho_de_zeus_task_hub.sql` aplicada (`oz_hub_tasks` e `oz_shared_links`), removendo dependência de cadastros comerciais e mantendo validação de autorização inline diretamente na criação da tarefa.


