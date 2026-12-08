-- DRAFT. Run as PostgreSQL superuser on the ENFORIX database server.
CREATE ROLE enforix_owner NOLOGIN;
CREATE ROLE enforix_app LOGIN;          -- peer/socket auth; no password over network
CREATE DATABASE enforix OWNER enforix_owner;
\c enforix
-- schema applied by enforix_owner (migration), app gets DML only
GRANT CONNECT ON DATABASE enforix TO enforix_app;
GRANT USAGE ON SCHEMA public TO enforix_app;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO enforix_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO enforix_app;
REVOKE UPDATE, DELETE ON audit_log FROM enforix_app;   -- append-only audit trail
