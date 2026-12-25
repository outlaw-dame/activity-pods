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
-- The restricted writer has no table privileges. Enforce admission in
-- the database as well as the adapter. The function owner is NOLOGIN.
CREATE FUNCTION paper_checkpoint.create_first_checkpoint(p_provider text,p_service uuid,p_checkpoint bytea)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $body$
DECLARE inserted integer;
BEGIN
  IF session_user <> 'paper_checkpoint_writer' OR current_database() <> 'paper_independent_checkpoint_test'
    OR current_setting('synchronous_commit') <> 'on' OR current_setting('fsync') <> 'on'
    OR current_setting('full_page_writes') <> 'on' OR pg_is_in_recovery()
    OR p_provider IS DISTINCT FROM 'https://paper-checkpoint-fixture.example/provider'
    OR p_service IS DISTINCT FROM '4a4806d3-dca8-4fb1-8b5e-96bc88809f13'::uuid
    OR p_checkpoint IS NULL OR octet_length(p_checkpoint) NOT BETWEEN 32 AND 4096 THEN
    RAISE EXCEPTION 'Checkpoint creation refused' USING ERRCODE='42501';
  END IF;
  INSERT INTO paper_checkpoint.first_transition(provider_origin,storage_service_id,checkpoint)
    VALUES(p_provider,p_service,p_checkpoint)
    ON CONFLICT (provider_origin,storage_service_id) DO NOTHING;
  GET DIAGNOSTICS inserted = ROW_COUNT;
  RETURN inserted=1;
END;
$body$;
REVOKE ALL ON FUNCTION paper_checkpoint.create_first_checkpoint(text,uuid,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_checkpoint.create_first_checkpoint(text,uuid,bytea) TO paper_checkpoint_writer;
RESET ROLE;
ALTER ROLE paper_checkpoint_reader SET statement_timeout='1s';
ALTER ROLE paper_checkpoint_writer SET statement_timeout='1s';
COMMIT;
