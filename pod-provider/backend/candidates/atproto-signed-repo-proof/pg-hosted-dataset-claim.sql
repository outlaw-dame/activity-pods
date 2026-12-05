-- NONACTIVATED: dedicated hosted proof database only.
-- Apply after pg-preaccount-reservations.sql, pg-hosted-precompletion-role.sql,
-- and pg-dataset-admin-claim.sql. No Fuseki effect or completion grant.
BEGIN;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m
      JOIN pg_catalog.pg_roles r ON r.oid=m.roleid
      WHERE r.rolname='paper_dataset_admin_agent') THEN
    RAISE EXCEPTION 'Fixture dataset administrator still has members';
  END IF;
END;
$$;
CREATE ROLE paper_dataset_hosted_admin NOLOGIN
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
REVOKE ALL ON TABLE paper_dataset_admin_proof.claims FROM paper_dataset_admin_agent;
REVOKE SELECT (dataset,owner_webid,reservation_id,signed_ticket_sha256,state,completed_at),
  INSERT (dataset,owner_webid,reservation_id,signed_ticket_sha256),
  UPDATE (state,completed_at) ON paper_dataset_admin_proof.claims FROM paper_dataset_admin_agent;
REVOKE ALL ON SCHEMA paper_dataset_admin_proof FROM paper_dataset_admin_agent;
GRANT USAGE ON SCHEMA paper_account_reservation_proof TO paper_dataset_hosted_admin;

-- Retain the exact signed material atomically with the one-dispatch row.
-- The original fixture schema is unchanged. Existing historical fixture
-- rows cannot be adopted or retroactively filled by a hosted runtime.
ALTER TABLE paper_dataset_admin_proof.claims
  ADD COLUMN signed_ticket_payload bytea,
  ADD COLUMN signed_ticket_signature bytea,
  ADD CONSTRAINT hosted_signed_ticket_material CHECK (
    (signed_ticket_payload IS NULL AND signed_ticket_signature IS NULL) OR
    (signed_ticket_payload IS NOT NULL AND signed_ticket_signature IS NOT NULL AND
     octet_length(signed_ticket_payload) BETWEEN 1 AND 2048 AND
     octet_length(signed_ticket_signature)=64 AND
     sha256(signed_ticket_payload || signed_ticket_signature)=signed_ticket_sha256));

-- The role is trusted to verify the signed ticket in its isolated service,
-- not to supply arbitrary owner/lease assertions. Bind to the live SQL row
-- and current scopes of all three services. Locks serialize scope withdrawal.
CREATE FUNCTION paper_account_reservation_proof.hosted_dataset_claim_scope(
  p_provider text,p_reservation uuid,p_dataset text,p_webid text,p_expiry_ms bigint
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE app text; approved_count integer;
BEGIN
  SELECT r.app_client_id INTO app
  FROM paper_account_reservation_proof.reservations r
  WHERE r.provider_id=p_provider AND r.reservation_id=p_reservation
    AND r.username=p_dataset AND r.expected_webid=p_webid;
  IF NOT FOUND THEN RAISE EXCEPTION 'Dataset claim scope denied' USING ERRCODE='42501'; END IF;
  PERFORM paper_account_reservation_proof.hosted_scope_quota(p_provider,app);
  SELECT count(*)::integer INTO approved_count FROM (
    SELECT s.login_name FROM paper_account_reservation_proof.hosted_reservation_scopes s
    WHERE s.provider_id=p_provider AND s.app_client_id=app
      AND s.login_name IN ('paper_account_hosted_coordinator_login','paper_account_hosted_issuer_login')
    FOR SHARE
  ) AS approved;
  IF approved_count<>2 THEN RAISE EXCEPTION 'Dataset claim scope denied' USING ERRCODE='42501'; END IF;
  PERFORM 1 FROM paper_account_reservation_proof.reservations r
  WHERE r.provider_id=p_provider AND r.app_client_id=app AND r.reservation_id=p_reservation
    AND r.username=p_dataset AND r.expected_webid=p_webid
    AND r.state='side_effects_started' AND r.signup_claimed_at IS NOT NULL
    AND r.lease_expires_at>clock_timestamp()
    AND floor(extract(epoch FROM r.lease_expires_at)*1000)::bigint=p_expiry_ms
  FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Dataset claim lease denied' USING ERRCODE='42501'; END IF;
END;
$$;

CREATE FUNCTION paper_account_reservation_proof.hosted_consume_dataset_claim(
  p_provider text,p_reservation uuid,p_dataset text,p_webid text,p_expiry_ms bigint,p_digest bytea,
  p_payload bytea,p_signature bytea
) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE existing paper_dataset_admin_proof.claims%ROWTYPE;
  domain bytea := convert_to('activitypods:dataset-admin:claim:v1','UTF8') || decode('00','hex');
  expected jsonb;
BEGIN
  IF p_digest IS NULL OR octet_length(p_digest)<>32 THEN
    RAISE EXCEPTION 'Dataset claim digest denied' USING ERRCODE='22023';
  END IF;
  PERFORM paper_account_reservation_proof.hosted_dataset_claim_scope(
    p_provider,p_reservation,p_dataset,p_webid,p_expiry_ms);
  IF p_payload IS NULL OR p_signature IS NULL OR octet_length(p_payload)>2048 OR
    octet_length(p_payload)<=octet_length(domain) OR octet_length(p_signature)<>64 OR
    substring(p_payload from 1 for octet_length(domain))<>domain OR
    sha256(p_payload || p_signature)<>p_digest THEN
    RAISE EXCEPTION 'Dataset claim material denied' USING ERRCODE='42501';
  END IF;
  -- All fields are bound to the actual reservation. The isolated admin
  -- verifies Ed25519 before this call; SQL independently binds digest and
  -- shape. The issuer's deterministic lease start is never caller-chosen.
  expected := jsonb_build_array(1,p_provider,'urn:activitypods:dataset-admin:v1',p_dataset,p_webid,
    p_reservation::text,p_reservation::text,p_expiry_ms-120000,p_expiry_ms);
  IF convert_from(substring(p_payload from octet_length(domain)+1),'UTF8')::jsonb IS DISTINCT FROM expected THEN
    RAISE EXCEPTION 'Dataset claim material scope denied' USING ERRCODE='42501';
  END IF;
  INSERT INTO paper_dataset_admin_proof.claims(dataset,owner_webid,reservation_id,signed_ticket_sha256,
    signed_ticket_payload,signed_ticket_signature)
    VALUES(p_dataset,p_webid,p_reservation,p_digest,p_payload,p_signature) ON CONFLICT DO NOTHING;
  IF FOUND THEN RETURN 'admitted'; END IF;
  SELECT c.* INTO existing FROM paper_dataset_admin_proof.claims c WHERE c.dataset=p_dataset;
  IF NOT FOUND OR existing.owner_webid<>p_webid OR existing.reservation_id<>p_reservation
    OR existing.signed_ticket_sha256<>p_digest OR existing.signed_ticket_payload IS DISTINCT FROM p_payload
    OR existing.signed_ticket_signature IS DISTINCT FROM p_signature THEN
    RAISE EXCEPTION 'Dataset claim conflicts with durable admission' USING ERRCODE='42501';
  END IF;
  -- A committed insertion might already have caused an external effect.
  -- Replays never obtain another first-dispatch admission.
  RETURN 'reconcile_required';
END;
$$;

CREATE FUNCTION paper_account_reservation_proof.hosted_assert_dataset_claim(
  p_provider text,p_reservation uuid,p_dataset text,p_webid text,p_expiry_ms bigint,p_digest bytea
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
  PERFORM paper_account_reservation_proof.hosted_dataset_claim_scope(
    p_provider,p_reservation,p_dataset,p_webid,p_expiry_ms);
  RETURN EXISTS (SELECT 1 FROM paper_dataset_admin_proof.claims c
    WHERE c.dataset=p_dataset AND c.owner_webid=p_webid AND c.reservation_id=p_reservation
      AND c.signed_ticket_sha256=p_digest AND c.state='pending'
      AND c.signed_ticket_payload IS NOT NULL AND c.signed_ticket_signature IS NOT NULL);
END;
$$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_dataset_claim_scope(
  text,uuid,text,text,bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_consume_dataset_claim(
  text,uuid,text,text,bigint,bytea,bytea,bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_assert_dataset_claim(
  text,uuid,text,text,bigint,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_consume_dataset_claim(
  text,uuid,text,text,bigint,bytea,bytea,bytea) TO paper_dataset_hosted_admin;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_assert_dataset_claim(
  text,uuid,text,text,bigint,bytea) TO paper_dataset_hosted_admin;
COMMIT;
