-- Nonactivated hosted candidate. Bind identity and begin the original
-- browser enrollment in ONE transaction. No public login or consent yet.
BEGIN;
-- The runtime may no longer perform the standalone binding or issue
-- a browser session through the legacy independent enrollment routine.
REVOKE EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_bind_enrollment_identity(text,text,text,uuid,text,text,text,text,text,text,text)
  FROM paper_hosted_native_identity_writer;
REVOKE EXECUTE ON FUNCTION paper_account_candidate.begin_enrollment(text,text,uuid,bytea,bytea,bytea,bytea,text,text,text,jsonb)
  FROM paper_enrollment_runtime;
CREATE FUNCTION paper_account_reservation_proof.hosted_bind_and_begin_enrollment(
  p_provider text,p_app text,p_app_uri text,p_reservation uuid,p_webid text,p_username text,
  p_did text,p_handle text,p_pds text,p_root text,p_rev text,
  p_token bytea,p_csrf bytea,p_origin text,p_return text,p_requirements jsonb
) RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp
SET lock_timeout='2s' AS $$
DECLARE binding record; approved boolean; app_origin text;
BEGIN
  app_origin:='https://'||split_part(p_app_uri,'/',3);
  IF octet_length(p_token)<>32 OR octet_length(p_csrf)<>32 OR p_token=p_csrf
    OR p_token=decode(repeat('00',32),'hex') OR p_csrf=decode(repeat('00',32),'hex')
    OR p_origin NOT IN (left(p_provider,length(p_provider)-9),app_origin)
    OR length(p_return)>2048 OR (p_return<>app_origin AND p_return NOT LIKE app_origin||'/%')
    OR jsonb_typeof(p_requirements)<>'object' OR octet_length(p_requirements::text)>32768
  THEN RETURN false; END IF;
  SELECT * INTO binding FROM paper_account_reservation_proof.hosted_bind_enrollment_identity(
    p_provider,p_app,p_app_uri,p_reservation,p_webid,p_username,p_did,p_handle,p_pds,p_root,p_rev);
  IF NOT FOUND THEN RETURN false; END IF;
  SELECT paper_account_candidate.begin_enrollment(left(p_provider,length(p_provider)-9),p_app_uri,
    binding.operation_id,binding.idempotency_hmac,binding.request_hmac,
    p_token,p_csrf,p_origin,p_app_uri,p_return,p_requirements) INTO approved;
  -- A false/failed issuance MUST roll back the binding and transition.
  IF approved IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'Hosted enrollment admission requires reconciliation' USING ERRCODE='55000';
  END IF;
  RETURN true;
END $$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_bind_and_begin_enrollment(text,text,text,uuid,text,text,text,text,text,text,text,bytea,bytea,text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_bind_and_begin_enrollment(text,text,text,uuid,text,text,text,text,text,text,text,bytea,bytea,text,text,jsonb) TO paper_hosted_native_identity_writer;
COMMIT;
