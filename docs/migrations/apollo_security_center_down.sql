-- Reversible rollback script for Apollo ARTEX Security Center tables (manual operator execution only).
DROP TRIGGER IF EXISTS trg_sec_audit_logs_no_update ON sec_audit_logs;
DROP FUNCTION IF EXISTS sec_audit_logs_immutable();
DROP TABLE IF EXISTS sec_reports;
DROP TABLE IF EXISTS remote_sessions;
DROP TABLE IF EXISTS sec_audit_logs;
DROP TABLE IF EXISTS tool_executions;
DROP TABLE IF EXISTS tool_integrations;
DROP TABLE IF EXISTS security_evidence;
DROP TABLE IF EXISTS sec_vulnerabilities;
DROP TABLE IF EXISTS scan_results;
DROP TABLE IF EXISTS security_scans;
DROP TABLE IF EXISTS sec_devices;
DROP TABLE IF EXISTS target_permissions;
DROP TABLE IF EXISTS authorized_targets;
DROP TABLE IF EXISTS sec_projects;
