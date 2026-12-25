-- Nonactivated hosted signup integration. Apply only AFTER the existing
-- hosted scope, v4 bridge and canonical signup migrations. Same ledger,
-- same binder and fence: no new account registry or completion capability.
BEGIN;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.roleid
      WHERE r.rolname IN ('paper_account_signup_reserver','paper_account_bridge_binder')) THEN
    RAISE EXCEPTION 'Local canonical signup writer roles still have members';
  END IF;
END $$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA paper_account_reservation_proof FROM paper_account_bridge_binder;
REVOKE ALL ON ALL TABLES IN SCHEMA paper_account_candidate FROM paper_account_signup_reserver;
-- Column grants are distinct from table grants; explicitly retire the exact
-- legacy privileges too. Local rehearsal databases never apply this file.
REVOKE SELECT(account_id,username_key), INSERT(account_id,provider_id,username_key)
  ON paper_account_candidate.accounts FROM paper_account_signup_reserver;
REVOKE SELECT(operation_id,provider_id,account_id,app_client_id,hmac_key_version,idempotency_hmac,request_hmac,state,generation),
  INSERT(operation_id,provider_id,account_id,app_client_id,hmac_key_version,idempotency_hmac,request_hmac),
  UPDATE(state,may_have_side_effects,generation,changed_at)
  ON paper_account_candidate.signup_operations FROM paper_account_signup_reserver;

CREATE FUNCTION paper_account_reservation_proof.hosted_admit_canonical_signup(
  p_provider text,p_app text,p_key_hash bytea,p_request_hash bytea,p_reservation uuid,
  p_v4_app text,p_account uuid,p_operation uuid,p_version smallint,p_key_hmac bytea,p_request_hmac bytea
) RETURNS TABLE(account_id uuid,operation_id uuid)
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp
SET lock_timeout='2s' AS $$
DECLARE
  r paper_account_reservation_proof.reservations%ROWTYPE;
  canonical_provider text;
  changed integer;
BEGIN
  -- This same operator-controlled row is locked by all hosted mutation
  -- wrappers. Scope withdrawal serializes against this entire transaction.
  PERFORM paper_account_reservation_proof.hosted_scope_quota(p_provider,p_app);
  IF octet_length(p_key_hash)<>32 OR octet_length(p_request_hash)<>32 OR
     octet_length(p_key_hmac)<>32 OR octet_length(p_request_hmac)<>32 OR
     p_version NOT BETWEEN 1 AND 255 OR length(p_v4_app)>256 OR
     p_app<>encode(sha256(convert_to('activitypods:approved-app:v1','UTF8') ||
       decode('00','hex') || convert_to(p_v4_app,'UTF8')),'hex') THEN
    RAISE EXCEPTION 'Canonical signup admission refused' USING ERRCODE='42501';
  END IF;
  SELECT * INTO r FROM paper_account_reservation_proof.reservations
    WHERE reservation_id=p_reservation AND provider_id=p_provider AND app_client_id=p_app
      AND idempotency_hash=p_key_hash AND request_hash=p_request_hash FOR UPDATE;
  IF NOT FOUND OR r.state<>'side_effects_started' OR r.signup_claimed_at IS NOT NULL OR
     r.v4_bound_at IS NOT NULL OR r.lease_expires_at<=clock_timestamp() THEN
    RAISE EXCEPTION 'Canonical signup admission requires reconciliation' USING ERRCODE='55000';
  END IF;
  canonical_provider:=left(p_provider,length(p_provider)-length('/provider'));
  IF r.expected_webid<>canonical_provider||'/'||r.username THEN
    RAISE EXCEPTION 'Canonical signup admission refused' USING ERRCODE='42501';
  END IF;
  -- Insert only the pre-identity canonical reservation, never a WebID, DID,
  -- repo, consent or ready flag. Conflicts abort the entire SQL statement.
  INSERT INTO paper_account_candidate.accounts(account_id,provider_id,username_key)
    VALUES(p_account,canonical_provider,r.username);
  INSERT INTO paper_account_candidate.signup_operations(operation_id,provider_id,account_id,
    app_client_id,hmac_key_version,idempotency_hmac,request_hmac)
    VALUES(p_operation,canonical_provider,p_account,p_v4_app,p_version,p_key_hmac,p_request_hmac);
  IF paper_account_reservation_proof.bind_v4_signup(p_reservation,p_provider,p_app,
    p_key_hash,p_request_hash,canonical_provider,p_v4_app,p_account,p_operation,p_version,
    p_key_hmac,p_request_hmac) IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'Canonical signup admission requires reconciliation' USING ERRCODE='55000';
  END IF;
  UPDATE paper_account_candidate.signup_operations o SET
    state='reconciliation_required',may_have_side_effects=true,
    generation=generation+1,changed_at=clock_timestamp()
    WHERE o.operation_id=p_operation AND o.account_id=p_account AND o.provider_id=canonical_provider
      AND o.app_client_id=p_v4_app AND o.hmac_key_version=p_version
      AND o.idempotency_hmac=p_key_hmac AND o.request_hmac=p_request_hmac
      AND o.state='reserved' AND o.generation=1 AND NOT o.may_have_side_effects;
  GET DIAGNOSTICS changed=ROW_COUNT;
  IF changed<>1 OR paper_account_reservation_proof.canonical_signup_is_fenced(p_reservation) IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'Canonical signup admission requires reconciliation' USING ERRCODE='55000';
  END IF;
  RETURN QUERY SELECT p_account,p_operation;
END $$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_admit_canonical_signup(
  text,text,bytea,bytea,uuid,text,uuid,uuid,smallint,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_admit_canonical_signup(
  text,text,bytea,bytea,uuid,text,uuid,uuid,smallint,bytea,bytea) TO paper_account_precompletion_worker;
COMMIT;
