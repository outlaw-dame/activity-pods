-- Nonactivated hosted consent issuer. Apply after v3 bound enrollment
-- and hosted pending-native-owner lookup. Preserve the original consent CAS.
BEGIN;
DO $fn$
BEGIN
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.roleid
    WHERE r.rolname='paper_atproto_consent_issuer') THEN
    RAISE EXCEPTION 'Local consent issuer still has members';
  END IF;
END $fn$;
REVOKE EXECUTE ON FUNCTION paper_atproto_authority.begin_session_owner_consent(text,text,bytea) FROM paper_atproto_consent_issuer;
REVOKE USAGE ON SCHEMA paper_atproto_authority FROM paper_atproto_consent_issuer;
GRANT USAGE ON SCHEMA paper_account_reservation_proof TO paper_atproto_consent_issuer;
CREATE FUNCTION paper_account_reservation_proof.hosted_begin_session_owner_consent(
  p_provider text,p_app text,p_app_uri text,p_origin text,p_token bytea
) RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER
SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $fn$
DECLARE b record;
BEGIN
  IF octet_length(p_token)<>32 OR p_token=decode(repeat('00',32),'hex')
    OR p_provider NOT LIKE 'https://%/provider'
    OR p_app<>encode(sha256(convert_to('activitypods:approved-app:v1','UTF8')||decode('00','hex')||convert_to(p_app_uri,'UTF8')),'hex')
    OR p_origin NOT IN (left(p_provider,length(p_provider)-9),'https://'||split_part(p_app_uri,'/',3))
  THEN RETURN false; END IF;
  PERFORM paper_account_reservation_proof.hosted_scope_quota(p_provider,p_app);
  PERFORM 1 FROM paper_account_reservation_proof.hosted_reservation_scopes
    WHERE login_name='paper_hosted_native_identity_login' AND provider_id=p_provider AND app_client_id=p_app FOR SHARE;
  IF NOT FOUND THEN RETURN false; END IF;
  SELECT r.reservation_id,s.operation_id,r.expected_webid,r.username INTO b
    FROM paper_account_candidate.signup_operations s
    JOIN paper_account_reservation_proof.reservations r ON r.v4_operation_id=s.operation_id
      AND r.v4_account_id=s.account_id AND r.v4_provider_id=s.provider_id AND r.v4_app_client_id=s.app_client_id
      AND r.v4_hmac_key_version=s.hmac_key_version AND r.v4_idempotency_hmac=s.idempotency_hmac
      AND r.v4_request_hmac=s.request_hmac
    WHERE r.provider_id=p_provider AND r.app_client_id=p_app AND r.v4_app_client_id=p_app_uri
      AND s.enrollment_app_uri=p_app_uri AND s.enrollment_origin=p_origin AND s.enrollment_token_hash=p_token
      AND s.enrollment_state='consent_claimed' AND s.enrollment_expires_at>clock_timestamp()
    FOR SHARE OF r,s;
  IF NOT FOUND THEN RETURN false; END IF;
  PERFORM 1 FROM paper_account_reservation_proof.hosted_pending_native_owner(
    p_provider,p_app,p_app_uri,NULL,b.operation_id,p_token,p_origin,b.expected_webid,b.username);
  IF NOT FOUND THEN RETURN false; END IF;
  RETURN paper_atproto_authority.begin_session_owner_consent(left(p_provider,length(p_provider)-9),p_origin,p_token);
END $fn$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_begin_session_owner_consent(text,text,text,text,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_begin_session_owner_consent(text,text,text,text,bytea) TO paper_atproto_consent_issuer;
-- The issuer needs the original claim lookup BEFORE creating pending consent.
-- The native identity writer must instead prove that the exact canonical
-- consent is STILL pending on every post-reservation lookup. Do not expose
-- the broader pre-reservation helper to its login.
CREATE FUNCTION paper_account_reservation_proof.hosted_pending_enrollment_owner(
  p_provider text,p_app text,p_app_uri text,p_reservation uuid,p_operation uuid,
  p_token bytea,p_origin text,p_webid text,p_username text
) RETURNS TABLE(reservation_id uuid,webid text,username text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
SET lock_timeout='2s' AS $fn$
DECLARE resolved record; b record;
BEGIN
  IF session_user::text<>'paper_hosted_native_identity_login' THEN RETURN; END IF;
  SELECT * INTO resolved FROM paper_account_reservation_proof.hosted_pending_native_owner(
    p_provider,p_app,p_app_uri,p_reservation,p_operation,p_token,p_origin,p_webid,p_username);
  IF NOT FOUND THEN RETURN; END IF;
  IF p_reservation IS NULL THEN
    PERFORM 1 FROM paper_account_reservation_proof.hosted_reservation_scopes s
      WHERE s.login_name='paper_atproto_consent_issuer_login' AND s.provider_id=p_provider AND s.app_client_id=p_app FOR SHARE;
    IF NOT FOUND THEN RETURN; END IF;
    SELECT * INTO b FROM paper_atproto_authority.bound_signup_owner_scope(resolved.reservation_id,p_operation,'begin');
    IF NOT FOUND OR b.owner_webid IS DISTINCT FROM p_webid OR b.app_uri IS DISTINCT FROM p_app_uri THEN RETURN; END IF;
    PERFORM 1 FROM paper_atproto_authority.consents c
      WHERE c.owner_webid=b.owner_webid AND c.app_uri=b.app_uri
        AND c.state='pending' AND c.revision=1
        AND c.activation_operation=p_operation AND c.activation_request_sha256=b.request_sha256
        AND c.activation_native_readback_at IS NULL FOR SHARE;
    IF NOT FOUND THEN RETURN; END IF;
  END IF;
  RETURN QUERY SELECT resolved.reservation_id,resolved.webid,resolved.username;
END $fn$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_pending_enrollment_owner(text,text,text,uuid,uuid,bytea,text,text,text) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_pending_native_owner(text,text,text,uuid,uuid,bytea,text,text,text)
  FROM paper_hosted_native_identity_writer;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_pending_enrollment_owner(text,text,text,uuid,uuid,bytea,text,text,text)
  TO paper_hosted_native_identity_writer;

-- Generation-bound storage admission for the existing, browser-claimed
-- registration operation. No new mutation or raw table privilege.
CREATE FUNCTION paper_account_reservation_proof.hosted_native_registration_storage_current(
  p_provider text,p_app text,p_app_uri text,p_reservation uuid,p_operation uuid,
  p_token bytea,p_origin text,p_webid text,p_username text,p_service uuid,p_generation uuid
) RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER
SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $fn$
DECLARE owner_scope record;
BEGIN
  IF session_user::text<>'paper_hosted_native_identity_login' OR p_service=p_generation THEN RETURN false; END IF;
  SELECT * INTO owner_scope FROM paper_account_reservation_proof.hosted_pending_enrollment_owner(
    p_provider,p_app,p_app_uri,NULL,p_operation,p_token,p_origin,p_webid,p_username);
  IF NOT FOUND OR owner_scope.reservation_id<>p_reservation THEN RETURN false; END IF;
  PERFORM 1 FROM paper_dataset_admin_proof.claims c WHERE c.reservation_id=p_reservation
    AND c.dataset=p_username AND c.owner_webid=p_webid AND c.state='created'
    AND c.creation_storage_service_id=p_service AND c.creation_storage_generation_id=p_generation
    AND c.creation_receipt_sha256 IS NOT NULL AND c.creation_qualification_sha256 IS NOT NULL FOR SHARE;
  RETURN FOUND;
END $fn$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_native_registration_storage_current(text,text,text,uuid,uuid,bytea,text,text,text,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_native_registration_storage_current(text,text,text,uuid,uuid,bytea,text,text,text,uuid,uuid) TO paper_hosted_native_identity_writer;
COMMIT;
