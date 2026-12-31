-- Olho de Zeus Cyber Security Professional AI — Additive Multi-Tenant & Governance Schema
-- Preserves 100% of existing ARTEX and Apollo Security Center tables and data.
-- Reversible via docs/migrations/olho_de_zeus_pro_ai_down.sql

-- 1. Clients / Tenant Companies
CREATE TABLE IF NOT EXISTS oz_clients (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    legal_name TEXT NOT NULL DEFAULT '',
    document_ref TEXT NOT NULL DEFAULT '',
    contact_name TEXT NOT NULL DEFAULT '',
    contact_email TEXT NOT NULL DEFAULT '',
    contact_phone TEXT NOT NULL DEFAULT '',
    retention_days INT NOT NULL DEFAULT 180 CHECK (retention_days >= 7 AND retention_days <= 3650),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','archived')),
    notes TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_oz_clients_status ON oz_clients(status);

-- 2. Formal Contracts & Authorizations (with Emergency Stop)
CREATE TABLE IF NOT EXISTS oz_contracts (
    id BIGSERIAL PRIMARY KEY,
    client_id BIGINT NOT NULL REFERENCES oz_clients(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    contract_ref TEXT NOT NULL DEFAULT '',
    responsible_name TEXT NOT NULL,
    emergency_contact TEXT NOT NULL DEFAULT '',
    allowed_assets TEXT NOT NULL DEFAULT '',
    allowed_checks TEXT NOT NULL DEFAULT 'passive_headers,tls_audit,nmap_safe,nuclei_safe,static_apk,sast,sca',
    prohibited_ops TEXT NOT NULL DEFAULT 'destructive_tests,dos_stress,credential_theft,persistence,exfiltration',
    execution_window TEXT NOT NULL DEFAULT '08:00-22:00 BRT',
    max_requests_per_min INT NOT NULL DEFAULT 60 CHECK (max_requests_per_min >= 1 AND max_requests_per_min <= 600),
    starts_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    approved_by TEXT NOT NULL DEFAULT '',
    approved_at TIMESTAMPTZ,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('draft','active','emergency_stopped','expired','revoked')),
    emergency_reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_oz_contracts_client ON oz_contracts(client_id);
CREATE INDEX IF NOT EXISTS idx_oz_contracts_status ON oz_contracts(status);

-- 3. Authorized Assets Inventory (Tenant-Isolated)
CREATE TABLE IF NOT EXISTS oz_assets (
    id BIGSERIAL PRIMARY KEY,
    client_id BIGINT NOT NULL REFERENCES oz_clients(id) ON DELETE CASCADE,
    project_id BIGINT REFERENCES sec_projects(id) ON DELETE SET NULL,
    contract_id BIGINT REFERENCES oz_contracts(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    asset_type TEXT NOT NULL CHECK (asset_type IN ('website','webapp','api','server','repository','container','internal_app','cloud','staging')),
    address TEXT NOT NULL,
    environment TEXT NOT NULL DEFAULT 'staging' CHECK (environment IN ('development','lab','staging','production')),
    owner_name TEXT NOT NULL DEFAULT '',
    responsible_name TEXT NOT NULL DEFAULT '',
    allowed_tools TEXT NOT NULL DEFAULT 'nmap,nuclei,testssl,trivy,gitleaks,osv_scanner',
    rate_limit_rpm INT NOT NULL DEFAULT 30 CHECK (rate_limit_rpm >= 1 AND rate_limit_rpm <= 600),
    status TEXT NOT NULL DEFAULT 'authorized' CHECK (status IN ('authorized','paused','revoked')),
    last_audit_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_oz_assets_client ON oz_assets(client_id);
CREATE INDEX IF NOT EXISTS idx_oz_assets_contract ON oz_assets(contract_id);

-- 4. AI Central Audit Plans (Human-Approved Before Execution)
CREATE TABLE IF NOT EXISTS oz_audit_plans (
    id BIGSERIAL PRIMARY KEY,
    client_id BIGINT REFERENCES oz_clients(id) ON DELETE SET NULL,
    project_id BIGINT REFERENCES sec_projects(id) ON DELETE SET NULL,
    asset_id BIGINT REFERENCES oz_assets(id) ON DELETE SET NULL,
    contract_id BIGINT REFERENCES oz_contracts(id) ON DELETE SET NULL,
    category TEXT NOT NULL DEFAULT 'webapp',
    objective TEXT NOT NULL,
    llm_profile_name TEXT NOT NULL DEFAULT '',
    llm_model TEXT NOT NULL DEFAULT '',
    recommended_tools JSONB NOT NULL DEFAULT '[]'::jsonb,
    plan_markdown TEXT NOT NULL DEFAULT '',
    plan_structured JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL DEFAULT 'pending_approval' CHECK (status IN ('draft','pending_approval','approved','running','stopped','completed','rejected')),
    approved_by TEXT NOT NULL DEFAULT '',
    approved_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_oz_audit_plans_client ON oz_audit_plans(client_id);
CREATE INDEX IF NOT EXISTS idx_oz_audit_plans_status ON oz_audit_plans(status);

-- 5. Contextual AI Conversations Isolated per Client
CREATE TABLE IF NOT EXISTS oz_ai_messages (
    id BIGSERIAL PRIMARY KEY,
    client_id BIGINT NOT NULL REFERENCES oz_clients(id) ON DELETE CASCADE,
    project_id BIGINT REFERENCES sec_projects(id) ON DELETE SET NULL,
    role TEXT NOT NULL CHECK (role IN ('user','assistant','system')),
    content TEXT NOT NULL,
    llm_profile_name TEXT NOT NULL DEFAULT '',
    llm_model TEXT NOT NULL DEFAULT '',
    input_tokens INT NOT NULL DEFAULT 0,
    output_tokens INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_oz_ai_messages_client ON oz_ai_messages(client_id, created_at DESC);

-- 6. AI Cost & Token Budgets (per Client / Project / Daily / Monthly)
CREATE TABLE IF NOT EXISTS oz_ai_budgets (
    id BIGSERIAL PRIMARY KEY,
    client_id BIGINT REFERENCES oz_clients(id) ON DELETE CASCADE,
    project_id BIGINT REFERENCES sec_projects(id) ON DELETE CASCADE,
    scope_label TEXT NOT NULL DEFAULT 'Global',
    daily_token_limit BIGINT NOT NULL DEFAULT 0,
    monthly_token_limit BIGINT NOT NULL DEFAULT 0,
    daily_usd_limit NUMERIC(12,4) NOT NULL DEFAULT 0,
    monthly_usd_limit NUMERIC(12,4) NOT NULL DEFAULT 0,
    alert_threshold_pct INT NOT NULL DEFAULT 80 CHECK (alert_threshold_pct >= 10 AND alert_threshold_pct <= 100),
    block_on_exceed BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_oz_ai_budgets_client ON oz_ai_budgets(client_id);

-- 7. Scoped Client Portal Access Tokens (SHA-256 Hashed, Tenant-Isolated)
CREATE TABLE IF NOT EXISTS oz_client_portal_tokens (
    id BIGSERIAL PRIMARY KEY,
    client_id BIGINT NOT NULL REFERENCES oz_clients(id) ON DELETE CASCADE,
    label TEXT NOT NULL DEFAULT 'Acesso Cliente',
    token_hash TEXT NOT NULL UNIQUE,
    token_prefix TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_oz_portal_tokens_client ON oz_client_portal_tokens(client_id);

-- 8. Vulnerability Retest Requests & Before/After Validation
CREATE TABLE IF NOT EXISTS oz_retest_requests (
    id BIGSERIAL PRIMARY KEY,
    client_id BIGINT REFERENCES oz_clients(id) ON DELETE CASCADE,
    vulnerability_id BIGINT NOT NULL REFERENCES sec_vulnerabilities(id) ON DELETE CASCADE,
    requested_by TEXT NOT NULL DEFAULT 'operator',
    notes TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','in_progress','verified_fixed','still_vulnerable','cancelled')),
    before_evidence TEXT NOT NULL DEFAULT '',
    after_evidence TEXT NOT NULL DEFAULT '',
    comparison_summary TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_oz_retest_vuln ON oz_retest_requests(vulnerability_id);

-- 9. Verified Backups Ledger
CREATE TABLE IF NOT EXISTS oz_backups (
    id BIGSERIAL PRIMARY KEY,
    backup_type TEXT NOT NULL DEFAULT 'full' CHECK (backup_type IN ('database','config','reports','full')),
    file_path TEXT NOT NULL,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL DEFAULT '',
    encrypted BOOLEAN NOT NULL DEFAULT FALSE,
    verified BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'completed' CHECK (status IN ('running','completed','verified','failed','restored')),
    notes TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 10. Non-destructive additive columns on existing Security Center tables
ALTER TABLE sec_projects ADD COLUMN IF NOT EXISTS client_id BIGINT REFERENCES oz_clients(id) ON DELETE SET NULL;
ALTER TABLE sec_vulnerabilities ADD COLUMN IF NOT EXISTS client_id BIGINT REFERENCES oz_clients(id) ON DELETE SET NULL;
ALTER TABLE sec_vulnerabilities ADD COLUMN IF NOT EXISTS asset_id BIGINT REFERENCES oz_assets(id) ON DELETE SET NULL;
ALTER TABLE sec_vulnerabilities ADD COLUMN IF NOT EXISTS tool_name TEXT NOT NULL DEFAULT '';
ALTER TABLE sec_vulnerabilities ADD COLUMN IF NOT EXISTS tool_version TEXT NOT NULL DEFAULT '';
ALTER TABLE sec_vulnerabilities ADD COLUMN IF NOT EXISTS cwe TEXT NOT NULL DEFAULT '';
ALTER TABLE sec_vulnerabilities ADD COLUMN IF NOT EXISTS cvss TEXT NOT NULL DEFAULT '';
ALTER TABLE sec_vulnerabilities ADD COLUMN IF NOT EXISTS confidence TEXT NOT NULL DEFAULT 'confirmed';
ALTER TABLE sec_vulnerabilities ADD COLUMN IF NOT EXISTS impact TEXT NOT NULL DEFAULT '';
ALTER TABLE sec_vulnerabilities ADD COLUMN IF NOT EXISTS remediation_owner TEXT NOT NULL DEFAULT '';
ALTER TABLE sec_vulnerabilities ADD COLUMN IF NOT EXISTS ai_remediation_plan TEXT NOT NULL DEFAULT '';
ALTER TABLE sec_reports ADD COLUMN IF NOT EXISTS client_id BIGINT REFERENCES oz_clients(id) ON DELETE SET NULL;

-- Expand allowed vulnerability lifecycle statuses safely (drop old inline check if named, re-add extended set)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'sec_vulnerabilities_status_check') THEN
        ALTER TABLE sec_vulnerabilities DROP CONSTRAINT sec_vulnerabilities_status_check;
    END IF;
    ALTER TABLE sec_vulnerabilities ADD CONSTRAINT sec_vulnerabilities_status_check
        CHECK (status IN ('open','identified','pending_validation','confirmed','false_positive','in_remediation','awaiting_retest','remediated','fixed','accepted_risk'));
END $$;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'sec_reports_format_check') THEN
        ALTER TABLE sec_reports DROP CONSTRAINT sec_reports_format_check;
    END IF;
    ALTER TABLE sec_reports ADD CONSTRAINT sec_reports_format_check
        CHECK (format IN ('markdown','json','html','csv','sarif'));
END $$;
