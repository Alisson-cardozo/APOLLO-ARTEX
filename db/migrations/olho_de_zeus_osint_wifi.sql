-- Olho de Zeus — Additive Schema for OSINT (Sherlock/Maigret), Official ngrok Manager,
-- Official OAuth Providers, Defensive Wi-Fi Security (Kismet) & Digital Forensics (Wireshark/Zeek/Suricata).
-- Preserves 100% of existing ARTEX, Security Center, and Pro AI tables.

-- 1. OSINT Authorized Brand/Exposure Searches
CREATE TABLE IF NOT EXISTS oz_osint_searches (
    id BIGSERIAL PRIMARY KEY,
    client_id BIGINT REFERENCES oz_clients(id) ON DELETE SET NULL,
    tool_used TEXT NOT NULL CHECK (tool_used IN ('sherlock','maigret')),
    username TEXT NOT NULL,
    purpose TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running','completed','failed','unavailable')),
    found_count INT NOT NULL DEFAULT 0,
    results_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    ai_analysis TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_oz_osint_created ON oz_osint_searches(created_at DESC);

-- 2. Official ngrok Configuration (token stored backend-only, never exposed plaintext)
CREATE TABLE IF NOT EXISTS oz_ngrok_config (
    id INT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    authtoken_encrypted TEXT NOT NULL DEFAULT '',
    token_hint TEXT NOT NULL DEFAULT '',
    default_region TEXT NOT NULL DEFAULT 'sa',
    default_ttl_minutes INT NOT NULL DEFAULT 60 CHECK (default_ttl_minutes >= 5 AND default_ttl_minutes <= 1440),
    last_verified_at TIMESTAMPTZ,
    last_status TEXT NOT NULL DEFAULT 'unconfigured',
    last_error TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Administrator Pre-Approved Local Applications Allowed for ngrok Exposure
CREATE TABLE IF NOT EXISTS oz_ngrok_apps (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    local_url TEXT NOT NULL,
    access_policy TEXT NOT NULL DEFAULT 'admin_only' CHECK (access_policy IN ('admin_only','basic_auth','oauth_required','public_approved')),
    approved_by TEXT NOT NULL DEFAULT 'operator',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. ngrok Active Tunnels & Historical Connection Ledger
CREATE TABLE IF NOT EXISTS oz_ngrok_tunnels (
    id BIGSERIAL PRIMARY KEY,
    app_id BIGINT REFERENCES oz_ngrok_apps(id) ON DELETE SET NULL,
    app_name TEXT NOT NULL,
    local_url TEXT NOT NULL,
    public_url TEXT NOT NULL DEFAULT '',
    ngrok_tunnel_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'starting' CHECK (status IN ('starting','online','closed','expired','error')),
    started_by TEXT NOT NULL DEFAULT 'operator',
    expires_at TIMESTAMPTZ NOT NULL,
    closed_at TIMESTAMPTZ,
    error_message TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_oz_ngrok_tunnels_status ON oz_ngrok_tunnels(status);

-- 5. Official OAuth 2.0 Providers (Google, Facebook, Instagram, Microsoft, GitHub)
CREATE TABLE IF NOT EXISTS oz_oauth_providers (
    provider TEXT PRIMARY KEY CHECK (provider IN ('google','facebook','instagram','microsoft','github')),
    display_name TEXT NOT NULL,
    client_id TEXT NOT NULL DEFAULT '',
    client_secret TEXT NOT NULL DEFAULT '',
    secret_hint TEXT NOT NULL DEFAULT '',
    redirect_uri TEXT NOT NULL DEFAULT '',
    scopes TEXT NOT NULL DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    last_verified_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO oz_oauth_providers (provider, display_name, scopes) VALUES
    ('google', 'Google OAuth 2.0', 'openid email profile'),
    ('facebook', 'Facebook Login', 'email public_profile'),
    ('instagram', 'Instagram Official API', 'instagram_business_basic'),
    ('microsoft', 'Microsoft Entra ID / Live', 'openid email profile User.Read'),
    ('github', 'GitHub OAuth App', 'read:user user:email')
ON CONFLICT (provider) DO NOTHING;

CREATE TABLE IF NOT EXISTS oz_oauth_sessions (
    id BIGSERIAL PRIMARY KEY,
    provider TEXT NOT NULL REFERENCES oz_oauth_providers(provider) ON DELETE CASCADE,
    state_hash TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','authorized','failed','expired')),
    subject_email TEXT NOT NULL DEFAULT '',
    subject_name TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 6. Defensive Wi-Fi Security: Authorized Baselines, Observed APs & Evil Twin Alerts
CREATE TABLE IF NOT EXISTS oz_wifi_baselines (
    id BIGSERIAL PRIMARY KEY,
    client_id BIGINT REFERENCES oz_clients(id) ON DELETE SET NULL,
    ssid TEXT NOT NULL,
    expected_bssid TEXT NOT NULL DEFAULT '',
    expected_encryption TEXT NOT NULL DEFAULT 'WPA2/WPA3',
    expected_channel INT NOT NULL DEFAULT 0,
    location_label TEXT NOT NULL DEFAULT '',
    authorized_by TEXT NOT NULL DEFAULT 'operator',
    status TEXT NOT NULL DEFAULT 'monitored' CHECK (status IN ('monitored','paused')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_oz_wifi_baselines_ssid ON oz_wifi_baselines(ssid);

CREATE TABLE IF NOT EXISTS oz_wifi_observations (
    id BIGSERIAL PRIMARY KEY,
    source_tool TEXT NOT NULL DEFAULT 'kismet',
    ssid TEXT NOT NULL,
    bssid TEXT NOT NULL,
    channel INT NOT NULL DEFAULT 0,
    frequency_mhz INT NOT NULL DEFAULT 0,
    encryption TEXT NOT NULL DEFAULT '',
    signal_dbm INT NOT NULL DEFAULT 0,
    classification TEXT NOT NULL DEFAULT 'unknown' CHECK (classification IN ('known','suspicious','evil_twin_suspected','lab_test')),
    is_lab_data BOOLEAN NOT NULL DEFAULT FALSE,
    details_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_oz_wifi_obs_ssid ON oz_wifi_observations(ssid, observed_at DESC);

CREATE TABLE IF NOT EXISTS oz_wifi_alerts (
    id BIGSERIAL PRIMARY KEY,
    alert_type TEXT NOT NULL CHECK (alert_type IN ('duplicate_ssid','evil_twin_suspected','encryption_downgrade','unknown_ap','channel_anomaly','ids_alert')),
    severity TEXT NOT NULL DEFAULT 'high' CHECK (severity IN ('critical','high','medium','low','info')),
    ssid TEXT NOT NULL DEFAULT '',
    bssid TEXT NOT NULL DEFAULT '',
    source_tool TEXT NOT NULL DEFAULT 'kismet',
    description TEXT NOT NULL,
    recommendation TEXT NOT NULL DEFAULT '',
    is_lab_data BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','investigating','resolved','false_positive')),
    ai_analysis TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_oz_wifi_alerts_status ON oz_wifi_alerts(status, created_at DESC);

-- 7. Digital Forensics & Network IDS Artifacts (Wireshark/PCAP, Suricata eve.json, Zeek logs)
CREATE TABLE IF NOT EXISTS oz_forensics_artifacts (
    id BIGSERIAL PRIMARY KEY,
    client_id BIGINT REFERENCES oz_clients(id) ON DELETE SET NULL,
    source_tool TEXT NOT NULL CHECK (source_tool IN ('wireshark_pcap','suricata_eve','zeek_log','kismet_export')),
    filename TEXT NOT NULL,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL,
    events_parsed INT NOT NULL DEFAULT 0,
    anomalies_found INT NOT NULL DEFAULT 0,
    summary_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    ai_correlation TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_oz_forensics_created ON oz_forensics_artifacts(created_at DESC);
