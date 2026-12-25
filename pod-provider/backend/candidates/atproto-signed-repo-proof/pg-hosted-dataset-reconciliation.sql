-- Nonactivated, dedicated hosted proof database only. Apply after
-- pg-hosted-dataset-claim.sql. No provision/complete/release authority.
BEGIN;
CREATE ROLE paper_dataset_reconcile_reader NOLOGIN
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
-- Operator-owned, short-lived permission for ONE exact historical claim.
-- This is an admission permit, not a new operation or completion ledger.
CREATE TABLE paper_account_reservation_proof.dataset_reconciliation_permits (
  login_name name NOT NULL,
  provider_id text NOT NULL CHECK (provider_id ~ '^https://[a-z0-9.-]+/provider$' AND length(provider_id)<=256),
  app_client_id text NOT NULL CHECK (app_client_id ~ '^[a-f0-9]{64}$'),
  reservation_id uuid NOT NULL REFERENCES paper_account_reservation_proof.reservations(reservation_id),
  signed_ticket_sha256 bytea NOT NULL CHECK (octet_length(signed_ticket_sha256)=32),
  issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  valid_until timestamptz NOT NULL,
  PRIMARY KEY (login_name,reservation_id),
  CHECK (valid_until>issued_at AND valid_until<=issued_at+interval '15 minutes')
);
REVOKE ALL ON TABLE paper_account_reservation_proof.dataset_reconciliation_permits FROM PUBLIC;
GRANT USAGE ON SCHEMA paper_account_reservation_proof TO paper_dataset_reconcile_reader;
CREATE FUNCTION paper_account_reservation_proof.hosted_expired_dataset_claim_is_pending(
  p_provider text,p_app text,p_reservation uuid,p_dataset text,p_webid text,p_expiry_ms bigint,p_digest bytea
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE permit_expiry timestamptz;
BEGIN
  IF p_provider IS NULL OR length(p_provider)>256 OR p_app IS NULL OR
     p_app !~ '^[a-f0-9]{64}$' OR p_reservation IS NULL OR p_dataset IS NULL OR
     p_dataset !~ '^claimtest-[a-z0-9]{8,24}$' OR p_webid IS NULL OR length(p_webid)>512 OR
     p_expiry_ms IS NULL OR p_expiry_ms<=0 OR p_digest IS NULL OR octet_length(p_digest)<>32
  THEN RETURN false; END IF;
  -- Lock only the exact currently approved permit. Withdrawal serializes
  -- with the observation; this is not authority for a later external effect.
  SELECT p.valid_until INTO permit_expiry
    FROM paper_account_reservation_proof.dataset_reconciliation_permits p
    WHERE p.login_name=session_user AND p.provider_id=p_provider AND p.app_client_id=p_app
      AND p.reservation_id=p_reservation AND p.signed_ticket_sha256=p_digest
      AND p.issued_at<=clock_timestamp() AND p.valid_until>clock_timestamp()
    FOR SHARE;
  IF NOT FOUND OR permit_expiry<=clock_timestamp() THEN RETURN false; END IF;
  RETURN EXISTS(
    SELECT 1 FROM paper_account_reservation_proof.reservations r
    JOIN paper_dataset_admin_proof.claims c ON c.reservation_id=r.reservation_id
    WHERE r.provider_id=p_provider AND r.app_client_id=p_app AND r.reservation_id=p_reservation
      AND r.username=p_dataset AND r.expected_webid=p_webid
      AND r.state='side_effects_started' AND r.signup_claimed_at IS NOT NULL
      AND r.lease_expires_at<=clock_timestamp()
      AND floor(extract(epoch FROM r.lease_expires_at)*1000)::bigint=p_expiry_ms
      AND c.dataset=p_dataset AND c.owner_webid=p_webid AND c.signed_ticket_sha256=p_digest
      AND c.state='pending'
  ) AND permit_expiry>clock_timestamp();
END;
$$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_expired_dataset_claim_is_pending(
  text,text,uuid,text,text,bigint,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_expired_dataset_claim_is_pending(
  text,text,uuid,text,text,bigint,bytea) TO paper_dataset_reconcile_reader;
-- Exact historical ticket lookup; no list, renew, write or live ticket
-- retrieval capability. The existing permit check takes its share lock.
CREATE FUNCTION paper_account_reservation_proof.hosted_read_expired_dataset_ticket(
  p_provider text,p_app text,p_reservation uuid,p_digest bytea
) RETURNS TABLE(payload bytea,signature bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE d text; w text; expiry bigint; material bytea; sig bytea;
BEGIN
  IF p_provider IS NULL OR length(p_provider)>256 OR p_app IS NULL OR
    p_app !~ '^[a-f0-9]{64}$' OR p_reservation IS NULL OR p_digest IS NULL OR octet_length(p_digest)<>32
  THEN RETURN; END IF;
  SELECT r.username,r.expected_webid,floor(extract(epoch FROM r.lease_expires_at)*1000)::bigint
  INTO d,w,expiry FROM paper_account_reservation_proof.reservations r
  WHERE r.provider_id=p_provider AND r.app_client_id=p_app AND r.reservation_id=p_reservation;
  IF NOT FOUND OR NOT paper_account_reservation_proof.hosted_expired_dataset_claim_is_pending(
    p_provider,p_app,p_reservation,d,w,expiry,p_digest) THEN RETURN; END IF;
  SELECT c.signed_ticket_payload,c.signed_ticket_signature INTO material,sig
  FROM paper_account_reservation_proof.reservations r
  JOIN paper_dataset_admin_proof.claims c USING(reservation_id)
  WHERE r.provider_id=p_provider AND r.app_client_id=p_app AND r.reservation_id=p_reservation
    AND r.state='side_effects_started' AND r.signup_claimed_at IS NOT NULL
    AND r.lease_expires_at<=clock_timestamp() AND r.username=d AND r.expected_webid=w
    AND floor(extract(epoch FROM r.lease_expires_at)*1000)::bigint=expiry
    AND c.state='pending' AND c.dataset=d AND c.owner_webid=w AND c.signed_ticket_sha256=p_digest
    AND c.signed_ticket_payload IS NOT NULL AND c.signed_ticket_signature IS NOT NULL
  FOR SHARE OF r,c;
  IF NOT FOUND OR NOT paper_account_reservation_proof.hosted_expired_dataset_claim_is_pending(
    p_provider,p_app,p_reservation,d,w,expiry,p_digest) THEN RETURN; END IF;
  RETURN QUERY SELECT material,sig;
END;
$$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_read_expired_dataset_ticket(
  text,text,uuid,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_read_expired_dataset_ticket(
  text,text,uuid,bytea) TO paper_dataset_reconcile_reader;
COMMIT;
