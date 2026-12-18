-- Nonactivated hosted integration, after canonical admission and hosted
-- dataset claim migrations. No live migration or operator permit is implied.
-- Only an independently qualified exact creation receipt can be admitted by
-- the operator. A historical readback or local event alone is NOT sufficient.
BEGIN;
ALTER TABLE paper_dataset_admin_proof.claims
  ADD COLUMN creation_receipt_sha256 bytea,
  ADD COLUMN creation_qualification_sha256 bytea,
  ADD COLUMN creation_event_sha256 bytea,
  ADD COLUMN creation_storage_service_id uuid,
  ADD COLUMN creation_storage_generation_id uuid,
  ADD COLUMN creation_event_id uuid,
  ADD COLUMN creation_committed_at_ms bigint,
  ADD CONSTRAINT hosted_creation_settlement_atomic CHECK (
    (num_nonnulls(creation_receipt_sha256,creation_qualification_sha256,
      creation_event_sha256,creation_storage_service_id,creation_storage_generation_id,
      creation_event_id,creation_committed_at_ms)=0
      AND (state='pending' OR signed_ticket_payload IS NULL))
    OR
    (num_nonnulls(creation_receipt_sha256,creation_qualification_sha256,
      creation_event_sha256,creation_storage_service_id,creation_storage_generation_id,
      creation_event_id,creation_committed_at_ms)=7
      AND state='created' AND signed_ticket_payload IS NOT NULL
      AND octet_length(creation_receipt_sha256)=32 AND octet_length(creation_qualification_sha256)=32
      AND octet_length(creation_event_sha256)=32 AND creation_committed_at_ms>0
      AND creation_storage_service_id<>creation_storage_generation_id
      AND creation_receipt_sha256<>signed_ticket_sha256
      AND creation_qualification_sha256<>creation_receipt_sha256
      AND creation_event_sha256<>creation_receipt_sha256
      AND creation_event_sha256<>signed_ticket_sha256
      AND creation_qualification_sha256 NOT IN (signed_ticket_sha256,creation_event_sha256)
      AND creation_receipt_sha256<>decode(repeat('00',32),'hex')
      AND creation_qualification_sha256<>decode(repeat('00',32),'hex')
      AND creation_event_sha256<>decode(repeat('00',32),'hex')
      AND creation_event_id NOT IN (creation_storage_service_id,creation_storage_generation_id)));
CREATE UNIQUE INDEX hosted_creation_receipt_once ON paper_dataset_admin_proof.claims(creation_receipt_sha256)
  WHERE creation_receipt_sha256 IS NOT NULL;
CREATE UNIQUE INDEX hosted_creation_qualification_once ON paper_dataset_admin_proof.claims(creation_qualification_sha256)
  WHERE creation_qualification_sha256 IS NOT NULL;
CREATE UNIQUE INDEX hosted_creation_event_digest_once ON paper_dataset_admin_proof.claims(creation_event_sha256)
  WHERE creation_event_sha256 IS NOT NULL;
CREATE UNIQUE INDEX hosted_creation_event_once ON paper_dataset_admin_proof.claims(creation_storage_service_id,creation_storage_generation_id,creation_event_id)
  WHERE creation_event_id IS NOT NULL;

CREATE ROLE paper_dataset_settlement_writer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
-- One short-lived exact approval, separate from the read-only reconciliation
-- permit. Only the database operator (not the reader, issuer, administrator,
-- coordinator, provider or settlement writer) may register a qualification.
-- qualification_sha256 pins the independently approved evidence package:
-- actual storage commit, current generation/lineage, independently retained
-- immutable receipt/version and the corresponding verification result.
-- No runtime creates these permits from local observations or HTTP replies.
CREATE TABLE paper_account_reservation_proof.dataset_settlement_permits (
  login_name name NOT NULL,
  provider_id text NOT NULL CHECK(provider_id ~ '^https://[a-z0-9.-]+/provider$' AND length(provider_id)<=256),
  app_client_id text NOT NULL CHECK(app_client_id ~ '^[a-f0-9]{64}$'),
  reservation_id uuid PRIMARY KEY REFERENCES paper_account_reservation_proof.reservations(reservation_id),
  ticket_sha256 bytea NOT NULL CHECK(octet_length(ticket_sha256)=32),
  receipt_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(receipt_sha256)=32),
  qualification_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(qualification_sha256)=32),
  event_sha256 bytea NOT NULL CHECK(octet_length(event_sha256)=32),
  storage_service_id uuid NOT NULL,
  storage_generation_id uuid NOT NULL,
  storage_event_id uuid NOT NULL,
  committed_at_ms bigint NOT NULL CHECK(committed_at_ms>0),
  issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  valid_until timestamptz NOT NULL,
  CHECK(storage_service_id<>storage_generation_id),
  CHECK(receipt_sha256<>ticket_sha256 AND qualification_sha256 NOT IN (receipt_sha256,ticket_sha256,event_sha256)
    AND event_sha256 NOT IN (receipt_sha256,ticket_sha256)),
  CHECK(receipt_sha256<>decode(repeat('00',32),'hex') AND qualification_sha256<>decode(repeat('00',32),'hex')
    AND event_sha256<>decode(repeat('00',32),'hex')),
  CHECK(storage_event_id NOT IN (storage_service_id,storage_generation_id)),
  CHECK(valid_until>issued_at AND valid_until<=issued_at+interval '15 minutes'),
  UNIQUE(storage_service_id,storage_generation_id,storage_event_id)
);
REVOKE ALL ON TABLE paper_account_reservation_proof.dataset_settlement_permits FROM PUBLIC;
GRANT USAGE ON SCHEMA paper_account_reservation_proof TO paper_dataset_settlement_writer;

CREATE FUNCTION paper_account_reservation_proof.hosted_settle_qualified_dataset(
  p_provider text,p_app text,p_reservation uuid,p_ticket bytea,p_receipt bytea,p_qualification bytea
) RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp
SET lock_timeout='2s' AS $$
DECLARE
  permit paper_account_reservation_proof.dataset_settlement_permits%ROWTYPE;
  r paper_account_reservation_proof.reservations%ROWTYPE;
  c paper_dataset_admin_proof.claims%ROWTYPE;
  approved integer;
  changed integer;
BEGIN
  IF octet_length(p_ticket)<>32 OR octet_length(p_receipt)<>32 OR octet_length(p_qualification)<>32 THEN RETURN false; END IF;
  SELECT * INTO permit FROM paper_account_reservation_proof.dataset_settlement_permits
    WHERE reservation_id=p_reservation AND login_name=session_user AND provider_id=p_provider
      AND app_client_id=p_app AND ticket_sha256=p_ticket AND receipt_sha256=p_receipt
      AND qualification_sha256=p_qualification AND issued_at<=clock_timestamp()
      AND valid_until>clock_timestamp() FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;
  -- Do not revive a revoked provider/application or a stale claim. Lock
  -- the same operator scopes used by the existing hosted dispatch roles.
  SELECT count(*)::int INTO approved FROM (
    SELECT s.login_name FROM paper_account_reservation_proof.hosted_reservation_scopes s
    WHERE s.provider_id=p_provider AND s.app_client_id=p_app
      AND s.login_name IN ('paper_account_hosted_coordinator_login','paper_account_hosted_issuer_login','paper_dataset_hosted_admin_login')
    ORDER BY s.login_name FOR SHARE
  ) scoped;
  IF approved<>3 THEN RETURN false; END IF;
  SELECT * INTO r FROM paper_account_reservation_proof.reservations
    WHERE reservation_id=p_reservation AND provider_id=p_provider AND app_client_id=p_app FOR UPDATE;
  IF NOT FOUND OR r.state<>'side_effects_started' OR r.signup_claimed_at IS NULL
     OR r.v4_bound_at IS NULL OR r.lease_expires_at>clock_timestamp()
     OR NOT paper_account_reservation_proof.canonical_signup_is_fenced(p_reservation) THEN RETURN false; END IF;
  -- An expired original reservation may be settled as history, but this
  -- transaction cannot restart native account/PLC work or grant a token.
  PERFORM 1 FROM paper_account_candidate.accounts a
    JOIN paper_account_candidate.signup_operations o ON o.account_id=a.account_id AND o.provider_id=a.provider_id
    WHERE a.account_id=r.v4_account_id AND a.provider_id=r.v4_provider_id AND a.username_key=r.username
      AND a.state='reserved' AND a.generation=1 AND a.webid IS NULL
      AND o.operation_id=r.v4_operation_id AND o.state='reconciliation_required' AND o.generation=2
      AND o.may_have_side_effects AND o.app_client_id=r.v4_app_client_id
      AND o.hmac_key_version=r.v4_hmac_key_version AND o.idempotency_hmac=r.v4_idempotency_hmac
      AND o.request_hmac=r.v4_request_hmac FOR SHARE OF a,o;
  IF NOT FOUND THEN RETURN false; END IF;
  SELECT * INTO c FROM paper_dataset_admin_proof.claims
    WHERE reservation_id=p_reservation AND dataset=r.username AND owner_webid=r.expected_webid
      AND signed_ticket_sha256=p_ticket FOR UPDATE;
  IF NOT FOUND OR c.state<>'pending' OR c.signed_ticket_payload IS NULL OR c.signed_ticket_signature IS NULL
     OR permit.committed_at_ms<floor(extract(epoch FROM c.created_at)*1000)::bigint
     OR permit.committed_at_ms>=floor(extract(epoch FROM r.lease_expires_at)*1000)::bigint
     OR permit.valid_until<=clock_timestamp() THEN RETURN false; END IF;
  UPDATE paper_dataset_admin_proof.claims SET state='created',completed_at=clock_timestamp(),
    creation_receipt_sha256=permit.receipt_sha256,creation_qualification_sha256=permit.qualification_sha256,
    creation_event_sha256=permit.event_sha256,creation_storage_service_id=permit.storage_service_id,
    creation_storage_generation_id=permit.storage_generation_id,creation_event_id=permit.storage_event_id,
    creation_committed_at_ms=permit.committed_at_ms
    WHERE reservation_id=p_reservation AND state='pending';
  GET DIAGNOSTICS changed=ROW_COUNT;
  -- The claim is the existing durable ledger, not a competing settlement
  -- registry. A repeat cannot perform another write or obtain a live fence.
  RETURN changed=1;
END $$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_settle_qualified_dataset(text,text,uuid,bytea,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_settle_qualified_dataset(text,text,uuid,bytea,bytea,bytea) TO paper_dataset_settlement_writer;
COMMIT;
