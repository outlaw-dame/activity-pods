-- Disposable independent PostgreSQL server ONLY. No account ledger access.
BEGIN;
DO $$ BEGIN
  IF current_database() <> 'paper_independent_checkpoint_test' THEN
    RAISE EXCEPTION 'Wrong disposable database';
  END IF;
END $$;
CREATE ROLE paper_checkpoint_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE paper_checkpoint_reader LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE paper_checkpoint_writer LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
REVOKE ALL ON DATABASE paper_independent_checkpoint_test FROM PUBLIC;
GRANT CONNECT ON DATABASE paper_independent_checkpoint_test TO paper_checkpoint_reader,paper_checkpoint_writer;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA paper_checkpoint AUTHORIZATION paper_checkpoint_owner;
SET ROLE paper_checkpoint_owner;
CREATE TABLE paper_checkpoint.first_transition (
  provider_origin text NOT NULL CHECK (octet_length(provider_origin) BETWEEN 1 AND 256),
  storage_service_id uuid NOT NULL,
  checkpoint bytea NOT NULL CHECK (octet_length(checkpoint) BETWEEN 32 AND 4096),
  CONSTRAINT fixture_subject_only CHECK (provider_origin='https://paper-checkpoint-fixture.example/provider'
    AND storage_service_id='4a4806d3-dca8-4fb1-8b5e-96bc88809f13'::uuid),
  PRIMARY KEY (provider_origin,storage_service_id)
);
REVOKE ALL ON SCHEMA paper_checkpoint FROM PUBLIC;
REVOKE ALL ON paper_checkpoint.first_transition FROM PUBLIC;
GRANT USAGE ON SCHEMA paper_checkpoint TO paper_checkpoint_reader,paper_checkpoint_writer;
GRANT SELECT ON paper_checkpoint.first_transition TO paper_checkpoint_reader;
GRANT INSERT (provider_origin,storage_service_id,checkpoint), SELECT (provider_origin,storage_service_id)
  ON paper_checkpoint.first_transition TO paper_checkpoint_writer;
RESET ROLE;
ALTER ROLE paper_checkpoint_reader SET statement_timeout='1s';
ALTER ROLE paper_checkpoint_writer SET statement_timeout='1s';
COMMIT;
