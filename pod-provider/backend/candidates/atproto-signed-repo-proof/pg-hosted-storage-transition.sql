-- NONACTIVATED operator-only storage transition reservation.
-- Apply only after the disposable reservation/reconciliation migrations.
-- This records a durable proposal, not writer permission or a verified
-- independent checkpoint. No runtime role can read or mutate these rows.
BEGIN;
CREATE TABLE paper_account_reservation_proof.storage_generation_baselines (
  provider_id text NOT NULL CHECK (provider_id ~ '^https://[a-z0-9.-]+/provider$' AND length(provider_id)<=256),
  storage_service_id uuid NOT NULL CHECK (storage_service_id::text ~ '^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$'),
  generation_id uuid NOT NULL CHECK (generation_id::text ~ '^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$'),
  checkpoint_sha256 bytea NOT NULL CHECK (octet_length(checkpoint_sha256)=32 AND checkpoint_sha256<>decode(repeat('00',32),'hex')),
  registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (provider_id,storage_service_id),
  UNIQUE (storage_service_id),
  UNIQUE (provider_id,storage_service_id,generation_id,checkpoint_sha256),
  CHECK (generation_id<>storage_service_id)
);
-- First transition only. No rollover, expiry, release, update or activation
-- path until independent high-water and actual writer exclusion qualify.
CREATE TABLE paper_account_reservation_proof.storage_generation_transition_reservations (
  provider_id text NOT NULL,
  storage_service_id uuid NOT NULL,
  previous_generation_id uuid NOT NULL,
  previous_checkpoint_sha256 bytea NOT NULL CHECK (octet_length(previous_checkpoint_sha256)=32),
  candidate_generation_id uuid NOT NULL CHECK (candidate_generation_id::text ~ '^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$'),
  operation_id uuid NOT NULL UNIQUE CHECK (operation_id::text ~ '^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$'),
  proposal_sha256 bytea NOT NULL CHECK (octet_length(proposal_sha256)=32 AND proposal_sha256<>decode(repeat('00',32),'hex')),
  reserved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (provider_id,storage_service_id),
  UNIQUE (candidate_generation_id),
  FOREIGN KEY (provider_id,storage_service_id,previous_generation_id,previous_checkpoint_sha256)
    REFERENCES paper_account_reservation_proof.storage_generation_baselines(provider_id,storage_service_id,generation_id,checkpoint_sha256),
  CHECK (candidate_generation_id<>storage_service_id AND candidate_generation_id<>previous_generation_id
         AND operation_id<>candidate_generation_id AND operation_id<>previous_generation_id AND operation_id<>storage_service_id),
  CHECK (proposal_sha256<>previous_checkpoint_sha256)
);
REVOKE ALL ON TABLE paper_account_reservation_proof.storage_generation_baselines,
  paper_account_reservation_proof.storage_generation_transition_reservations FROM PUBLIC;
CREATE FUNCTION paper_account_reservation_proof.reserve_storage_generation_transition(
  p_provider text,p_service uuid,p_previous uuid,p_checkpoint bytea,
  p_candidate uuid,p_operation uuid,p_proposal bytea
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE inserted integer;
BEGIN
  IF p_provider IS NULL OR length(p_provider)>256 OR p_provider !~ '^https://[a-z0-9.-]+/provider$'
    OR p_service IS NULL OR p_previous IS NULL OR p_candidate IS NULL OR p_operation IS NULL
    OR p_candidate::text !~ '^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$'
    OR p_operation::text !~ '^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$'
    OR p_candidate IN (p_service,p_previous) OR p_operation IN (p_service,p_previous,p_candidate)
    OR p_checkpoint IS NULL OR octet_length(p_checkpoint)<>32
    OR p_proposal IS NULL OR octet_length(p_proposal)<>32 OR p_proposal=p_checkpoint
    OR p_proposal=decode(repeat('00',32),'hex') THEN RETURN false; END IF;
  -- The exact externally retained checkpoint must already be registered
  -- by the database owner. Never create a baseline from this request.
  PERFORM 1 FROM paper_account_reservation_proof.storage_generation_baselines b
    WHERE b.provider_id=p_provider AND b.storage_service_id=p_service
      AND b.generation_id=p_previous AND b.checkpoint_sha256=p_checkpoint
    FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;
  INSERT INTO paper_account_reservation_proof.storage_generation_transition_reservations(
    provider_id,storage_service_id,previous_generation_id,previous_checkpoint_sha256,
    candidate_generation_id,operation_id,proposal_sha256)
    VALUES(p_provider,p_service,p_previous,p_checkpoint,p_candidate,p_operation,p_proposal)
    ON CONFLICT DO NOTHING;
  GET DIAGNOSTICS inserted=ROW_COUNT;
  RETURN inserted=1;
END;
$$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.reserve_storage_generation_transition(
  text,uuid,uuid,bytea,uuid,uuid,bytea) FROM PUBLIC;
-- Deliberately grant nothing, including to the historical reconciler.
COMMIT;
