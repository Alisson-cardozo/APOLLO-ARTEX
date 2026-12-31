-- Reversible Rollback for Olho de Zeus Pro AI Schema (does NOT touch core ARTEX tables)
DROP TABLE IF EXISTS oz_backups CASCADE;
DROP TABLE IF EXISTS oz_retest_requests CASCADE;
DROP TABLE IF EXISTS oz_client_portal_tokens CASCADE;
DROP TABLE IF EXISTS oz_ai_budgets CASCADE;
DROP TABLE IF EXISTS oz_ai_messages CASCADE;
DROP TABLE IF EXISTS oz_audit_plans CASCADE;
DROP TABLE IF EXISTS oz_assets CASCADE;
DROP TABLE IF EXISTS oz_contracts CASCADE;
DROP TABLE IF EXISTS oz_clients CASCADE;
