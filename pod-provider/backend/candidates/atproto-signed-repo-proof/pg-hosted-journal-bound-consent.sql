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
COMMIT;
