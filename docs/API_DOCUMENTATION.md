# Documentação de APIs — Olho de Zeus Pro AI

Todas as rotas `/api/pro/*` e `/api/security-center/*` exigem sessão autenticada JWT (`perm.Authenticated`).
As rotas `/api/client-portal/*` exigem cabeçalho `X-Portal-Token` com token `ozp_...` validado por SHA-256 e isolado estritamente ao `client_id`.

## Endpoints Principais (`/api/pro/*`)
- `GET / POST /api/pro/clients` · `DELETE /api/pro/clients/{id}` — Gestão multi-tenant de clientes
- `POST /api/pro/clients/{id}/portal-token` — Emite token SHA-256 exclusivo do Portal do Cliente
- `GET / POST /api/pro/contracts` · `POST /api/pro/contracts/{id}/emergency-stop` — Contratos e parada emergencial
- `GET / POST /api/pro/assets` — Cadastro de ativos autorizados
- `GET / POST /api/pro/audit-plans` · `POST /api/pro/audit-plans/{id}/approve|stop` — Planejador IA + aprovação humana
- `GET / POST /api/pro/ai/chat` — Chat contextual isolado por `client_id`
- `POST /api/pro/vulns/{id}/remediate` — Assistente de correções IA (Antes/Depois + regressão)
- `PATCH /api/pro/vulns/{id}` — Ciclo de vida de vulnerabilidades
- `GET / POST /api/pro/retests` · `PATCH /api/pro/retests/{id}` — Solicitação e validação de retestes
- `POST /api/pro/tls-audit` — Auditoria TLS/Certificado nativa em Go (mediante autorização ativa)
- `POST /api/pro/reports/export` — Exportação em `html`, `json`, `csv`, `sarif` e `markdown`
- `GET /api/pro/costs` · `POST /api/pro/budgets` — Consumo real de tokens (`llm_usage`) e orçamentos
- `GET /api/pro/monitor` — Telemetria real de CPU, RAM, Disco, Go e PostgreSQL
- `GET / POST /api/pro/backups` — Registro de backups verificados

## Endpoints do Portal do Cliente (`/api/client-portal/*`)
- `GET /api/client-portal/overview` — Retorna apenas ativos, contratos, vulnerabilidades sanitizadas, relatórios e retestes do cliente dono do token
- `POST /api/client-portal/retest` — Solicita reteste apenas para vulnerabilidades pertencentes ao próprio cliente
