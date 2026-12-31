# Política de Autorização, Segurança & Backup — Olho de Zeus

## Política de Autorização Formal
1. Nenhuma auditoria pode ser executada sem contrato/autorização ativa e dentro do prazo de validade.
2. Operações destrutivas, testes de negação de serviço (DoS), coleta de credenciais reais, persistência e exfiltração são **desabilitadas por padrão**.
3. O botão **PARADA EMERGENCIAL** (em `/clients`) suspende imediatamente o contrato, pausa ativos vinculados e cancela varreduras em execução, registrando o evento na tabela imutável `sec_audit_logs`.
4. Retenção de dados configurável por cliente (`retention_days`) para conformidade com a **LGPD**.

## Backup e Restauração Verificada
- **Criar backup com verificação SHA-256:**
  ```powershell
  powershell -ExecutionPolicy Bypass -File scripts\backup-olho-de-zeus.ps1
  ```
- **Validar integridade sem alterar o banco (Dry-Run):**
  ```powershell
  powershell -ExecutionPolicy Bypass -File scripts\restore-olho-de-zeus.ps1 -BackupFile backups\<arquivo>.zip -DryRun
  ```
- **Restaurar em caso de desastre:**
  ```powershell
  powershell -ExecutionPolicy Bypass -File scripts\restore-olho-de-zeus.ps1 -BackupFile backups\<arquivo>.zip
  ```

## Implantação (Windows 11 / Linux / VPS)
- **Windows 11 + Docker Desktop + WSL2:** execute `scripts\start-olho-de-zeus.ps1`.
- **Linux / VPS Produção:** utilize Docker Engine + Docker Compose atrás de Nginx/Caddy com **HTTPS (TLS 1.2/1.3)** obrigatório, firewall restrito (apenas portas 80/443 expostas) e nunca exponha PostgreSQL (`5432`) ou `docker-compose.lab.yml` na internet pública.
- **Requisitos mínimos reais de hardware:**
  - Core Olho de Zeus (PG + Runner + Backend): **2 vCPUs, 4 GB RAM, 20 GB SSD**.
  - Com sidecars (`OWASP ZAP`, `MobSF`, `Trivy`): **4 vCPUs, 8–12 GB RAM, 40 GB SSD**.
  - Com stacks externas pesadas (`OpenVAS` ou `Wazuh`): **host dedicado adicional com >= 8 GB RAM**.
