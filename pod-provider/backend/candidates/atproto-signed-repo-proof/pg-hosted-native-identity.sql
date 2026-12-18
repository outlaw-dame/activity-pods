-- Nonactivated hosted identity continuation. Apply after #484 only.
-- No new account, credential, dataset, token or ready-state authority.
BEGIN;
CREATE ROLE paper_hosted_native_identity_writer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA paper_account_reservation_proof TO paper_hosted_native_identity_writer;
ALTER TABLE paper_account_reservation_proof.reservations
  ADD COLUMN native_identity_started_at timestamptz,
  ADD COLUMN native_webid_attached_at timestamptz,
  ADD CONSTRAINT hosted_native_identity_order CHECK(
    (native_identity_started_at IS NULL OR
      (native_account_id IS NOT NULL AND native_identity_started_at>=native_account_created_at))
    AND (native_webid_attached_at IS NULL OR
      (native_identity_started_at IS NOT NULL AND native_webid_attached_at>=native_identity_started_at)));

-- Retire the exact fixture-origin check; all enrolled native records are
-- now bound to the immutable reservation's expected WebID, not a constant.
DO $$
DECLARE name_to_drop name; matches integer;
BEGIN
  SELECT count(*)::int,min(conname::text)::name INTO matches,name_to_drop
  FROM pg_catalog.pg_constraint WHERE conrelid='paper_private_auth.accounts'::regclass
    AND contype='c' AND pg_catalog.pg_get_constraintdef(oid) LIKE '%https://paper.example.org/%';
  IF matches<>1 THEN RAISE EXCEPTION 'Unexpected fixture identity constraint'; END IF;
  IF EXISTS(SELECT 1 FROM paper_private_auth.accounts WHERE data ? 'webId' AND data ? 'signupReservationId')
    THEN RAISE EXCEPTION 'Existing bound native identities require reviewed migration'; END IF;
  EXECUTE format('ALTER TABLE paper_private_auth.accounts DROP CONSTRAINT %I',name_to_drop);
END $$;
ALTER TABLE paper_private_auth.accounts ADD CONSTRAINT hosted_native_webid_type
  CHECK(NOT (data ? 'signupReservationId' AND data ? 'webId') OR jsonb_typeof(data->'webId')='string');

CREATE OR REPLACE FUNCTION paper_private_auth.guard_identity() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
  IF NEW.id IS DISTINCT FROM OLD.id OR NEW.data->'signupReservationId' IS DISTINCT FROM OLD.data->'signupReservationId'
    OR (OLD.data ? 'signupReservationId' AND
      (NEW.data->'username' IS DISTINCT FROM OLD.data->'username'
       OR NEW.data->'email' IS DISTINCT FROM OLD.data->'email'
       OR (OLD.data ? 'webId' AND NEW.data->'webId' IS DISTINCT FROM OLD.data->'webId')
       OR (NEW.data ? 'webId' AND NOT EXISTS (
         SELECT 1 FROM paper_account_reservation_proof.reservations r
         WHERE r.native_account_id=OLD.id AND r.reservation_id::text=OLD.data->>'signupReservationId'
           AND r.username=OLD.data->>'username' AND r.expected_webid=NEW.data->>'webId'
           AND r.native_identity_started_at IS NOT NULL))))
  THEN RAISE EXCEPTION 'Private account identity is immutable' USING ERRCODE='42501'; END IF;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION paper_private_auth.guard_identity() FROM PUBLIC;

-- Internal common admission. Recheck exact original request, current
-- scope, settled evidence, canonical journal and the native row. No
-- runtime receives this function's composite row or underlying table.
CREATE FUNCTION paper_account_reservation_proof.hosted_native_identity_scope(
  p_provider text,p_app text,p_key bytea,p_request bytea,p_reservation uuid,p_native uuid
) RETURNS paper_account_reservation_proof.reservations
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp
SET lock_timeout='2s' AS $$
DECLARE
  r paper_account_reservation_proof.reservations%ROWTYPE;
  approved integer;
BEGIN
  IF octet_length(p_key)<>32 OR octet_length(p_request)<>32 THEN RETURN NULL; END IF;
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
      AND idempotency_hash=p_key AND request_hash=p_request AND native_account_id=p_native FOR UPDATE;
  IF NOT FOUND OR r.state<>'side_effects_started' OR r.v4_bound_at IS NULL
    OR r.signup_claimed_at IS NULL OR r.native_account_created_at IS NULL
    OR r.lease_expires_at>clock_timestamp()
    OR NOT paper_account_reservation_proof.canonical_signup_is_fenced(p_reservation) THEN RETURN NULL; END IF;
  PERFORM 1 FROM paper_account_candidate.accounts a
    JOIN paper_account_candidate.signup_operations o ON o.account_id=a.account_id AND o.provider_id=a.provider_id
    WHERE a.account_id=r.v4_account_id AND a.provider_id=r.v4_provider_id AND a.username_key=r.username
      AND a.state='reserved' AND a.generation=1 AND a.webid IS NULL
      AND o.operation_id=r.v4_operation_id AND o.state='reconciliation_required' AND o.generation=2
      AND o.may_have_side_effects AND o.app_client_id=r.v4_app_client_id
      AND o.hmac_key_version=r.v4_hmac_key_version AND o.idempotency_hmac=r.v4_idempotency_hmac
      AND o.request_hmac=r.v4_request_hmac FOR SHARE OF a,o;
  IF NOT FOUND THEN RETURN NULL; END IF;
  PERFORM 1 FROM paper_dataset_admin_proof.claims c WHERE c.reservation_id=p_reservation
    AND c.dataset=r.username AND c.owner_webid=r.expected_webid AND c.state='created'
    AND c.creation_receipt_sha256 IS NOT NULL AND c.creation_qualification_sha256 IS NOT NULL FOR SHARE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  PERFORM 1 FROM paper_private_auth.accounts n WHERE n.id=p_native
    AND n.data->>'signupReservationId'=r.reservation_id::text AND n.data->>'username'=r.username
    AND coalesce(n.data->'disabled','false'::jsonb)='false'::jsonb
    AND n.data->>'hashedPassword' ~ '^[$]2[aby][$](10|11|12|13|14)[$][./A-Za-z0-9]{53}$'
    AND ((r.native_webid_attached_at IS NULL AND NOT(n.data ? 'webId')) OR
      (r.native_webid_attached_at IS NOT NULL AND n.data->>'webId'=r.expected_webid)) FOR SHARE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  RETURN r;
END $$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_native_identity_scope(text,text,bytea,bytea,uuid,uuid) FROM PUBLIC;

CREATE FUNCTION paper_account_reservation_proof.hosted_claim_native_identity(
  p_provider text,p_app text,p_key bytea,p_request bytea,p_reservation uuid,p_native uuid
) RETURNS TABLE(username text,email text,expected_webid text)
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp
SET lock_timeout='2s' AS $$
DECLARE r paper_account_reservation_proof.reservations%ROWTYPE;
BEGIN
  r:=paper_account_reservation_proof.hosted_native_identity_scope(p_provider,p_app,p_key,p_request,p_reservation,p_native);
  IF r.reservation_id IS NULL OR r.native_identity_started_at IS NOT NULL THEN RETURN; END IF;
  UPDATE paper_account_reservation_proof.reservations SET native_identity_started_at=clock_timestamp()
    WHERE reservation_id=p_reservation AND native_identity_started_at IS NULL;
  IF NOT FOUND THEN RETURN; END IF;
  RETURN QUERY SELECT r.username,n.data->>'email',r.expected_webid FROM paper_private_auth.accounts n WHERE n.id=p_native;
END $$;

CREATE FUNCTION paper_account_reservation_proof.hosted_native_identity_current(
  p_provider text,p_app text,p_key bytea,p_request bytea,p_reservation uuid,p_native uuid
) RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp
SET lock_timeout='2s' AS $$
DECLARE r paper_account_reservation_proof.reservations%ROWTYPE;
BEGIN
  r:=paper_account_reservation_proof.hosted_native_identity_scope(p_provider,p_app,p_key,p_request,p_reservation,p_native);
  RETURN r.reservation_id IS NOT NULL AND r.native_identity_started_at IS NOT NULL;
END $$;

CREATE FUNCTION paper_account_reservation_proof.hosted_attach_native_webid(
  p_provider text,p_app text,p_key bytea,p_request bytea,p_reservation uuid,p_native uuid,p_webid text
) RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp
SET lock_timeout='2s' AS $$
DECLARE r paper_account_reservation_proof.reservations%ROWTYPE;
BEGIN
  r:=paper_account_reservation_proof.hosted_native_identity_scope(p_provider,p_app,p_key,p_request,p_reservation,p_native);
  IF r.reservation_id IS NULL OR r.native_identity_started_at IS NULL OR r.native_webid_attached_at IS NOT NULL
    OR r.expected_webid<>p_webid THEN RETURN false; END IF;
  UPDATE paper_private_auth.accounts SET data=jsonb_set(data,'{webId}',to_jsonb(p_webid))
    WHERE id=p_native AND NOT(data ? 'webId');
  IF NOT FOUND THEN RAISE EXCEPTION 'Native identity reconciliation required' USING ERRCODE='55000'; END IF;
  UPDATE paper_account_reservation_proof.reservations SET native_webid_attached_at=clock_timestamp()
    WHERE reservation_id=p_reservation AND native_webid_attached_at IS NULL;
  IF NOT FOUND THEN RAISE EXCEPTION 'Native identity reconciliation required' USING ERRCODE='55000'; END IF;
  RETURN true;
END $$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_claim_native_identity(text,text,bytea,bytea,uuid,uuid),
  paper_account_reservation_proof.hosted_native_identity_current(text,text,bytea,bytea,uuid,uuid),
  paper_account_reservation_proof.hosted_attach_native_webid(text,text,bytea,bytea,uuid,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_claim_native_identity(text,text,bytea,bytea,uuid,uuid),
  paper_account_reservation_proof.hosted_native_identity_current(text,text,bytea,bytea,uuid,uuid),
  paper_account_reservation_proof.hosted_attach_native_webid(text,text,bytea,bytea,uuid,uuid,text) TO paper_hosted_native_identity_writer;
-- Only the current claimed native identity may use the original settled
-- storage service/generation. The signed endpoint grant is not a SQL lease.
CREATE FUNCTION paper_account_reservation_proof.hosted_native_identity_storage_current(
  p_provider text,p_app text,p_key bytea,p_request bytea,p_reservation uuid,p_native uuid,
  p_service uuid,p_generation uuid
) RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp
SET lock_timeout='2s' AS $fn$
DECLARE r paper_account_reservation_proof.reservations%ROWTYPE;
BEGIN
  r:=paper_account_reservation_proof.hosted_native_identity_scope(p_provider,p_app,p_key,p_request,p_reservation,p_native);
  IF r.reservation_id IS NULL OR r.native_identity_started_at IS NULL THEN RETURN false; END IF;
  PERFORM 1 FROM paper_dataset_admin_proof.claims c
    WHERE c.reservation_id=p_reservation AND c.dataset=r.username AND c.owner_webid=r.expected_webid
      AND c.state='created' AND c.creation_storage_service_id=p_service
      AND c.creation_storage_generation_id=p_generation FOR SHARE;
  RETURN FOUND;
END $fn$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_native_identity_storage_current(text,text,bytea,bytea,uuid,uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_native_identity_storage_current(text,text,bytea,bytea,uuid,uuid,uuid,uuid) TO paper_hosted_native_identity_writer;
COMMIT;
