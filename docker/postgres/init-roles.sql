-- Idempotent database role setup for TriageLedger
-- Enforces strict read-only access for the AI / MCP investigation role (`agent_ro`).

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_ro') THEN
        CREATE ROLE agent_ro WITH LOGIN PASSWORD 'agent_ro_dev_only';
    END IF;
END
$$;

ALTER ROLE agent_ro SET default_transaction_read_only = on;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM agent_ro;
GRANT USAGE ON SCHEMA public TO agent_ro;

GRANT SELECT ON ALL TABLES IN SCHEMA public TO agent_ro;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO agent_ro;
