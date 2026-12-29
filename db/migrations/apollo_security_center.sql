-- Apollo ARTEX Security Center & ARTEX ENGINE schema (independent additive tables)

CREATE TABLE IF NOT EXISTS sec_projects (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    owner       TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived', 'paused')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS authorized_targets (
    id                BIGSERIAL PRIMARY KEY,
    project_id        BIGINT REFERENCES sec_projects(id) ON DELETE SET NULL,
    label             TEXT NOT NULL,
    target_type       TEXT NOT NULL CHECK (target_type IN ('domain', 'url', 'ip', 'cidr', 'device', 'apk', 'wifi_lab')),
    target_value      TEXT NOT NULL,
    owner             TEXT NOT NULL,
    purpose           TEXT NOT NULL,
    scope_notes       TEXT NOT NULL DEFAULT '',
    authorization_ref TEXT NOT NULL,
    status            TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked', 'expired')),
    expires_at        TIMESTAMPTZ NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_authorized_targets_status_exp ON authorized_targets(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_authorized_targets_project ON authorized_targets(project_id);

CREATE TABLE IF NOT EXISTS target_permissions (
    id          BIGSERIAL PRIMARY KEY,
    target_id   BIGINT NOT NULL REFERENCES authorized_targets(id) ON DELETE CASCADE,
    permission  TEXT NOT NULL CHECK (permission IN (
        'network_scan', 'web_audit', 'api_audit', 'android_analysis',
        'host_audit', 'wifi_passive', 'remote_support'
    )),
    granted_by  TEXT NOT NULL,
    granted_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (target_id, permission)
);

CREATE TABLE IF NOT EXISTS sec_devices (
    id               BIGSERIAL PRIMARY KEY,
    project_id       BIGINT REFERENCES sec_projects(id) ON DELETE SET NULL,
    target_id        BIGINT REFERENCES authorized_targets(id) ON DELETE SET NULL,
    device_uid       TEXT NOT NULL UNIQUE,
    name             TEXT NOT NULL,
    platform         TEXT NOT NULL CHECK (platform IN ('windows', 'linux', 'android', 'ios', 'network', 'other')),
    os_version       TEXT NOT NULL DEFAULT '',
    ip_address       TEXT NOT NULL DEFAULT '',
    connection_state TEXT NOT NULL DEFAULT 'offline' CHECK (connection_state IN ('online', 'offline', 'unknown')),
    auth_state       TEXT NOT NULL DEFAULT 'discovered' CHECK (auth_state IN ('discovered', 'authorized', 'revoked')),
    risk_level       TEXT NOT NULL DEFAULT 'info' CHECK (risk_level IN ('critical', 'high', 'medium', 'low', 'info')),
    telemetry_json   JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_audit_at    TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_sec_devices_platform_auth ON sec_devices(platform, auth_state);

CREATE TABLE IF NOT EXISTS security_scans (
    id            BIGSERIAL PRIMARY KEY,
    project_id    BIGINT REFERENCES sec_projects(id) ON DELETE SET NULL,
    target_id     BIGINT REFERENCES authorized_targets(id) ON DELETE SET NULL,
    device_id     BIGINT REFERENCES sec_devices(id) ON DELETE SET NULL,
    module        TEXT NOT NULL,
    profile       TEXT NOT NULL DEFAULT 'default',
    target_value  TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled', 'blocked')),
    initiated_by  TEXT NOT NULL DEFAULT 'operator',
    summary       TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    started_at    TIMESTAMPTZ,
    finished_at   TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_security_scans_module_status ON security_scans(module, status, created_at DESC);

CREATE TABLE IF NOT EXISTS scan_results (
    id          BIGSERIAL PRIMARY KEY,
    scan_id     BIGINT NOT NULL REFERENCES security_scans(id) ON DELETE CASCADE,
    result_type TEXT NOT NULL,
    title       TEXT NOT NULL,
    data_json   JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_scan_results_scan ON scan_results(scan_id);

CREATE TABLE IF NOT EXISTS sec_vulnerabilities (
    id             BIGSERIAL PRIMARY KEY,
    scan_id        BIGINT REFERENCES security_scans(id) ON DELETE SET NULL,
    device_id      BIGINT REFERENCES sec_devices(id) ON DELETE SET NULL,
    target_id      BIGINT REFERENCES authorized_targets(id) ON DELETE SET NULL,
    module         TEXT NOT NULL,
    title          TEXT NOT NULL,
    severity       TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    cve            TEXT NOT NULL DEFAULT '',
    description    TEXT NOT NULL DEFAULT '',
    recommendation TEXT NOT NULL DEFAULT '',
    evidence_ref   TEXT NOT NULL DEFAULT '',
    status         TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'mitigated', 'false_positive', 'accepted')),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_sec_vulns_sev_status ON sec_vulnerabilities(severity, status, created_at DESC);

CREATE TABLE IF NOT EXISTS security_evidence (
    id            BIGSERIAL PRIMARY KEY,
    scan_id       BIGINT REFERENCES security_scans(id) ON DELETE CASCADE,
    module        TEXT NOT NULL,
    evidence_type TEXT NOT NULL,
    title         TEXT NOT NULL,
    content       TEXT NOT NULL,
    sha256        TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_sec_evidence_scan ON security_evidence(scan_id);

CREATE TABLE IF NOT EXISTS tool_integrations (
    id               BIGSERIAL PRIMARY KEY,
    tool_key         TEXT NOT NULL UNIQUE,
    name             TEXT NOT NULL,
    category         TEXT NOT NULL,
    repo_url         TEXT NOT NULL DEFAULT '',
    license          TEXT NOT NULL DEFAULT '',
    integration_mode TEXT NOT NULL CHECK (integration_mode IN ('cli_local', 'api_service', 'hardware_service', 'native_go')),
    status           TEXT NOT NULL DEFAULT 'unknown' CHECK (status IN ('available', 'unavailable', 'service_offline', 'hardware_required', 'error', 'unknown')),
    version          TEXT NOT NULL DEFAULT '',
    executable_path  TEXT NOT NULL DEFAULT '',
    endpoint_url     TEXT NOT NULL DEFAULT '',
    dependencies     TEXT NOT NULL DEFAULT '',
    hardware_notes   TEXT NOT NULL DEFAULT '',
    config_json      JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_checked_at  TIMESTAMPTZ,
    last_run_at      TIMESTAMPTZ,
    last_error       TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS tool_executions (
    id           BIGSERIAL PRIMARY KEY,
    scan_id      BIGINT REFERENCES security_scans(id) ON DELETE SET NULL,
    tool_key     TEXT NOT NULL,
    params_json  JSONB NOT NULL DEFAULT '{}'::jsonb,
    status       TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed', 'timeout', 'cancelled')),
    exit_code    INTEGER NOT NULL DEFAULT 0,
    duration_ms  BIGINT NOT NULL DEFAULT 0,
    stdout_tail  TEXT NOT NULL DEFAULT '',
    stderr_tail  TEXT NOT NULL DEFAULT '',
    error_detail TEXT NOT NULL DEFAULT '',
    started_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at  TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_tool_executions_tool_time ON tool_executions(tool_key, started_at DESC);

CREATE TABLE IF NOT EXISTS sec_audit_logs (
    id           BIGSERIAL PRIMARY KEY,
    actor        TEXT NOT NULL,
    action       TEXT NOT NULL,
    module       TEXT NOT NULL,
    target_value TEXT NOT NULL DEFAULT '',
    outcome      TEXT NOT NULL CHECK (outcome IN ('allowed', 'blocked', 'error', 'info')),
    details_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_sec_audit_logs_time ON sec_audit_logs(created_at DESC);

CREATE OR REPLACE FUNCTION sec_audit_logs_immutable() RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'sec_audit_logs is immutable: % is not permitted', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_sec_audit_logs_no_update ON sec_audit_logs;
CREATE TRIGGER trg_sec_audit_logs_no_update
    BEFORE UPDATE OR DELETE ON sec_audit_logs
    FOR EACH ROW EXECUTE FUNCTION sec_audit_logs_immutable();

CREATE TABLE IF NOT EXISTS remote_sessions (
    id              BIGSERIAL PRIMARY KEY,
    device_id       BIGINT REFERENCES sec_devices(id) ON DELETE SET NULL,
    target_id       BIGINT REFERENCES authorized_targets(id) ON DELETE SET NULL,
    session_code    TEXT NOT NULL UNIQUE,
    provider        TEXT NOT NULL DEFAULT 'rustdesk',
    requested_by    TEXT NOT NULL,
    owner_name      TEXT NOT NULL,
    purpose         TEXT NOT NULL,
    rustdesk_id     TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'pending_approval' CHECK (status IN (
        'pending_approval', 'approved', 'active', 'ended', 'revoked', 'rejected'
    )),
    events_json     JSONB NOT NULL DEFAULT '[]'::jsonb,
    approved_at     TIMESTAMPTZ,
    ended_at        TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_remote_sessions_status ON remote_sessions(status, created_at DESC);

CREATE TABLE IF NOT EXISTS sec_reports (
    id             BIGSERIAL PRIMARY KEY,
    project_id     BIGINT REFERENCES sec_projects(id) ON DELETE SET NULL,
    scan_id        BIGINT REFERENCES security_scans(id) ON DELETE SET NULL,
    title          TEXT NOT NULL,
    format         TEXT NOT NULL DEFAULT 'markdown' CHECK (format IN ('markdown', 'json')),
    content        TEXT NOT NULL,
    summary_json   JSONB NOT NULL DEFAULT '{}'::jsonb,
    generated_by   TEXT NOT NULL DEFAULT 'operator',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_sec_reports_time ON sec_reports(created_at DESC);
