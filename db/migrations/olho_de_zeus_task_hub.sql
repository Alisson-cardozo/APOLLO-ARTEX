-- Olho de Zeus — Unified Task Hub (Manual / Smart / Custom) & Expiring Share Links
-- Removes commercial client/contract dependency while enforcing inline asset authorization
-- and immutable audit logging on every execution.

CREATE TABLE IF NOT EXISTS oz_hub_tasks (
    id BIGSERIAL PRIMARY KEY,
    title TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('manual','smart','custom')),
    objective TEXT NOT NULL DEFAULT '',
    asset_type TEXT NOT NULL CHECK (asset_type IN ('url','domain','ip','mac','machine_id','ssid','bssid','device','app','file','repository','lab_env')),
    asset_value TEXT NOT NULL,
    authorized_by TEXT NOT NULL,
    authorization_ref TEXT NOT NULL DEFAULT '',
    purpose TEXT NOT NULL DEFAULT '',
    selected_tools JSONB NOT NULL DEFAULT '[]'::jsonb,
    tool_params JSONB NOT NULL DEFAULT '{}'::jsonb,
    ai_plan TEXT NOT NULL DEFAULT '',
    ai_summary TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','completed','failed','cancelled')),
    progress_pct INT NOT NULL DEFAULT 0 CHECK (progress_pct >= 0 AND progress_pct <= 100),
    current_tool TEXT NOT NULL DEFAULT '',
    logs_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    results_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    findings_count INT NOT NULL DEFAULT 0,
    error_message TEXT NOT NULL DEFAULT '',
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    duration_ms BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_oz_hub_tasks_status ON oz_hub_tasks(status, created_at DESC);

CREATE TABLE IF NOT EXISTS oz_shared_links (
    id BIGSERIAL PRIMARY KEY,
    link_type TEXT NOT NULL CHECK (link_type IN ('report','audit_result','approved_app','lab_env','tracking_panel')),
    title TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    token_prefix TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'operator',
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    access_count INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_oz_shared_links_exp ON oz_shared_links(expires_at DESC);
