-- Nonactivated hosted native credential creation, after the existing
-- canonical reservation, qualified dataset settlement and private auth schemas.
-- No public action or session issuance. A trusted provider must first
-- freshly authenticate the SAME approved app, user and original request.
BEGIN;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.roleid
    WHERE r.rolname='paper_private_auth_runtime') THEN
    RAISE EXCEPTION 'Local private auth runtime still has members';
  END IF;
END $$;
-- The legacy fixture adapter may not insert initial credentials in the
-- hosted schema. A separate function-only role uses the existing table.
REVOKE ALL ON paper_private_auth.accounts FROM paper_private_auth_runtime;
REVOKE SELECT(id,data), INSERT(id,data), UPDATE(data) ON paper_private_auth.accounts FROM paper_private_auth_runtime;
REVOKE USAGE ON SCHEMA paper_private_auth FROM paper_private_auth_runtime;
CREATE ROLE paper_hosted_native_signup_writer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA paper_account_reservation_proof TO paper_hosted_native_signup_writer;
ALTER TABLE paper_account_reservation_proof.reservations
  ADD COLUMN native_account_id uuid,
  ADD COLUMN native_account_created_at timestamptz,
  ADD CONSTRAINT hosted_native_account_atomic CHECK (
    (native_account_id IS NULL AND native_account_created_at IS NULL) OR
    (native_account_id IS NOT NULL AND native_account_created_at IS NOT NULL
      AND signup_claimed_at IS NOT NULL AND v4_bound_at IS NOT NULL
      AND native_account_created_at>=signup_claimed_at));
CREATE UNIQUE INDEX hosted_native_account_once ON paper_account_reservation_proof.reservations(native_account_id)
  WHERE native_account_id IS NOT NULL;

CREATE FUNCTION paper_account_reservation_proof.hosted_create_native_account(
  p_provider text,p_app text,p_key_hash bytea,p_request_hash bytea,p_reservation uuid,
  p_receipt bytea,p_qualification bytea,p_username text,p_email text,p_bcrypt text
) RETURNS uuid LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp
SET lock_timeout='2s' AS $$
DECLARE
  r paper_account_reservation_proof.reservations%ROWTYPE;
  account_id uuid;
  approved integer;
  changed integer;
BEGIN
  IF octet_length(p_key_hash)<>32 OR octet_length(p_request_hash)<>32
     OR octet_length(p_receipt)<>32 OR octet_length(p_qualification)<>32
     OR p_username !~ '^claimtest-[a-z0-9]{8,24}$'
     OR length(p_email)>254 OR p_email<>btrim(p_email) OR p_email !~ '^[^[:space:]@]+@[^[:space:]@]+[.][^[:space:]@]+$'
     OR octet_length(p_bcrypt)<>60 OR p_bcrypt !~ '^[$]2[aby][$](10|11|12|13|14)[$][./A-Za-z0-9]{53}$'
  THEN RETURN NULL; END IF;
  -- All service scopes must be current; this role can neither register
  -- its own scope nor enumerate reservations or read credential data.
  PERFORM paper_account_reservation_proof.hosted_scope_quota(p_provider,p_app);
  SELECT count(*)::int INTO approved FROM (
    SELECT s.login_name FROM paper_account_reservation_proof.hosted_reservation_scopes s
    WHERE s.provider_id=p_provider AND s.app_client_id=p_app
      AND s.login_name IN ('paper_account_hosted_coordinator_login','paper_account_hosted_issuer_login','paper_dataset_hosted_admin_login')
    ORDER BY s.login_name FOR SHARE
  ) scoped;
  IF approved<>3 THEN RETURN NULL; END IF;
  SELECT * INTO r FROM paper_account_reservation_proof.reservations
    WHERE reservation_id=p_reservation AND provider_id=p_provider AND app_client_id=p_app
      AND idempotency_hash=p_key_hash AND request_hash=p_request_hash AND username=p_username FOR UPDATE;
  IF NOT FOUND OR r.state<>'side_effects_started' OR r.signup_claimed_at IS NULL
    OR r.v4_bound_at IS NULL OR r.native_account_id IS NOT NULL
    OR r.lease_expires_at>clock_timestamp()
    OR NOT paper_account_reservation_proof.canonical_signup_is_fenced(p_reservation) THEN RETURN NULL; END IF;
  PERFORM 1 FROM paper_account_candidate.accounts a
    JOIN paper_account_candidate.signup_operations o ON o.account_id=a.account_id AND o.provider_id=a.provider_id
    WHERE a.account_id=r.v4_account_id AND a.provider_id=r.v4_provider_id
      AND a.username_key=p_username AND a.state='reserved' AND a.generation=1 AND a.webid IS NULL
      AND o.operation_id=r.v4_operation_id AND o.state='reconciliation_required' AND o.generation=2
      AND o.may_have_side_effects AND o.app_client_id=r.v4_app_client_id
      AND o.hmac_key_version=r.v4_hmac_key_version AND o.idempotency_hmac=r.v4_idempotency_hmac
      AND o.request_hmac=r.v4_request_hmac FOR SHARE OF a,o;
  IF NOT FOUND THEN RETURN NULL; END IF;
  PERFORM 1 FROM paper_dataset_admin_proof.claims c
    WHERE c.reservation_id=p_reservation AND c.dataset=p_username AND c.owner_webid=r.expected_webid
      AND c.state='created' AND c.signed_ticket_payload IS NOT NULL
      AND c.creation_receipt_sha256=p_receipt AND c.creation_qualification_sha256=p_qualification
      AND c.creation_committed_at_ms IS NOT NULL FOR SHARE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  -- Persist only the native SemApps account fields needed for first
  -- credential creation. Do not store raw passwords, challenge tokens,
  -- receipt capabilities, WebID, DID, application grant or ready flags.
  account_id:=gen_random_uuid();
  INSERT INTO paper_private_auth.accounts(id,data) VALUES(account_id,
    jsonb_build_object('username',p_username,'email',p_email,'hashedPassword',p_bcrypt,
      'createdAt',to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
      'signupReservationId',p_reservation::text));
  UPDATE paper_account_reservation_proof.reservations SET native_account_id=account_id,
    native_account_created_at=clock_timestamp() WHERE reservation_id=p_reservation AND native_account_id IS NULL;
  GET DIAGNOSTICS changed=ROW_COUNT;
  IF changed<>1 THEN RAISE EXCEPTION 'Native account admission requires reconciliation' USING ERRCODE='55000'; END IF;
  RETURN account_id;
END $$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_create_native_account(text,text,bytea,bytea,uuid,bytea,bytea,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_create_native_account(text,text,bytea,bytea,uuid,bytea,bytea,text,text,text) TO paper_hosted_native_signup_writer;
COMMIT;
