-- NONACTIVATED hosted-staging exact SAI attestation. Apply after hosted
-- journal-bound consent and v3 bound enrollment, before granting any
-- attestor login membership. Preserve the existing consent CAS and ledger.
BEGIN;
DO $fn$
BEGIN
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.roleid
    WHERE r.rolname='paper_atproto_consent_attestor') THEN
    RAISE EXCEPTION 'Local consent attestor still has members';
  END IF;
END $fn$;
REVOKE EXECUTE ON FUNCTION paper_atproto_authority.attest_bound_owner_consent(uuid,uuid,text,text,bytea),
  paper_atproto_authority.confirm_bound_owner_consent(uuid,uuid,text,text,bytea)
  FROM paper_atproto_consent_attestor;
REVOKE USAGE ON SCHEMA paper_atproto_authority FROM paper_atproto_consent_attestor;
GRANT USAGE ON SCHEMA paper_account_reservation_proof TO paper_atproto_consent_attestor;

-- Canonical manifest bytes, not a caller-asserted digest or a JSONB
-- reserialization, must hash to the revision actually recorded at consent.
-- The receipt currently qualifies only the three Group special rights.
CREATE FUNCTION paper_account_reservation_proof.hosted_exact_sai_scope(
  p_provider text,p_app text,p_app_uri text,p_reservation uuid,p_operation uuid,
  p_owner text,p_registration text,p_manifest text,p_phase text
) RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER
SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $fn$
DECLARE b record; approved jsonb; group_doc jsonb;
  required CONSTANT jsonb:='["apods:CreateGroup","apods:ManageMembers","apods:ReadGroups"]'::jsonb;
  revision text;
BEGIN
  IF session_user::text<>'paper_atproto_consent_attestor_login' OR
    p_phase NOT IN ('attest','confirm') OR octet_length(p_manifest) NOT BETWEEN 1 AND 65536 OR
    p_app<>encode(sha256(convert_to('activitypods:approved-app:v1','UTF8')||decode('00','hex')||convert_to(p_app_uri,'UTF8')),'hex')
  THEN RETURN false; END IF;
  PERFORM paper_account_reservation_proof.hosted_scope_quota(p_provider,p_app);
  PERFORM 1 FROM paper_account_reservation_proof.hosted_reservation_scopes
    WHERE login_name='paper_hosted_native_identity_login' AND provider_id=p_provider AND app_client_id=p_app FOR SHARE;
  IF NOT FOUND THEN RETURN false; END IF;
  PERFORM 1 FROM paper_account_reservation_proof.hosted_reservation_scopes
    WHERE login_name='paper_atproto_consent_issuer_login' AND provider_id=p_provider AND app_client_id=p_app FOR SHARE;
  IF NOT FOUND THEN RETURN false; END IF;
  SELECT * INTO b FROM paper_atproto_authority.bound_signup_owner_scope(p_reservation,p_operation,p_phase);
  IF NOT FOUND OR b.owner_webid IS DISTINCT FROM p_owner OR b.app_uri IS DISTINCT FROM p_app_uri OR
    b.registration_uri IS DISTINCT FROM p_registration THEN RETURN false; END IF;
  revision:=encode(sha256(convert_to('paper:hosted-sai-manifest:v1','UTF8')||decode('00','hex')||convert_to(p_manifest,'UTF8')),'hex');
  BEGIN
    approved:=p_manifest::jsonb;
  EXCEPTION WHEN invalid_text_representation OR character_not_in_repertoire THEN RETURN false;
  END;
  IF jsonb_typeof(approved) IS DISTINCT FROM 'object' OR
    approved->>'appUri' IS DISTINCT FROM p_app_uri OR approved->>'clientId' IS DISTINCT FROM p_app_uri OR
    jsonb_typeof(approved->'groups') IS DISTINCT FROM 'array' THEN RETURN false; END IF;
  IF jsonb_array_length(approved->'groups')<>1 THEN RETURN false; END IF;
  group_doc:=approved->'groups'->0;
  IF group_doc->>'necessity' IS DISTINCT FROM 'required' OR group_doc->'rights' IS DISTINCT FROM required OR
    group_doc->'needs' IS DISTINCT FROM '[]'::jsonb THEN RETURN false; END IF;
  PERFORM 1 FROM paper_account_candidate.signup_operations s
    JOIN paper_account_reservation_proof.reservations r ON r.v4_operation_id=s.operation_id
    WHERE s.operation_id=p_operation AND r.reservation_id=p_reservation
      AND r.provider_id=p_provider AND r.app_client_id=p_app AND r.v4_app_client_id=p_app_uri
      AND r.expected_webid=p_owner AND r.native_webid_attached_at IS NOT NULL
      AND s.enrollment_requirements->>'revision'=revision
      AND s.enrollment_requirements->'required'=required
      AND s.enrollment_requirements->'optional'='[]'::jsonb
      AND s.enrollment_selection->'acceptedAccessNeeds'='[]'::jsonb
      AND s.enrollment_selection->'acceptedSpecialRights'=required
      AND s.enrollment_return_uri=approved->>'callbackUri'
      AND (approved->'redirectUris') ? s.enrollment_return_uri
    FOR SHARE OF s,r;
  RETURN FOUND;
END $fn$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_exact_sai_scope(text,text,text,uuid,uuid,text,text,text,text) FROM PUBLIC;

-- Admit the exact owner, recorded registration and original storage generation
-- BEFORE opening a native read. No raw credential, pool or graph is returned.
-- This is read admission, not a storage lease or proof of physical provenance.
CREATE FUNCTION paper_account_reservation_proof.hosted_read_native_sai_scope(
  p_provider text,p_app text,p_app_uri text,p_reservation uuid,p_operation uuid,
  p_owner text,p_manifest text
) RETURNS TABLE(registration_uri text,storage_service_id uuid,storage_generation_id uuid)
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER
SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $fn$
DECLARE b record;
BEGIN
  IF session_user::text<>'paper_atproto_consent_attestor_login' THEN RETURN; END IF;
  SELECT * INTO b FROM paper_atproto_authority.bound_signup_owner_scope(p_reservation,p_operation,'attest');
  IF NOT FOUND OR b.registration_uri IS NULL OR b.owner_webid IS DISTINCT FROM p_owner
    OR b.app_uri IS DISTINCT FROM p_app_uri THEN RETURN; END IF;
  IF NOT paper_account_reservation_proof.hosted_exact_sai_scope(
    p_provider,p_app,p_app_uri,p_reservation,p_operation,p_owner,b.registration_uri,p_manifest,'attest')
  THEN RETURN; END IF;
  RETURN QUERY SELECT b.registration_uri,c.creation_storage_service_id,c.creation_storage_generation_id
    FROM paper_account_reservation_proof.reservations r
    JOIN paper_dataset_admin_proof.claims c ON c.reservation_id=r.reservation_id
    JOIN paper_private_auth.accounts n ON n.id=r.native_account_id
    JOIN paper_atproto_authority.consents a ON a.owner_webid=r.expected_webid AND a.app_uri=p_app_uri
    WHERE r.reservation_id=p_reservation AND r.provider_id=p_provider AND r.app_client_id=p_app
      AND r.v4_operation_id=p_operation AND r.v4_app_client_id=p_app_uri AND r.expected_webid=p_owner
      AND r.state='side_effects_started' AND r.native_webid_attached_at IS NOT NULL
      AND c.dataset=r.username AND c.owner_webid=p_owner AND c.state='created'
      AND c.creation_receipt_sha256 IS NOT NULL AND c.creation_qualification_sha256 IS NOT NULL
      AND c.creation_storage_service_id IS NOT NULL AND c.creation_storage_generation_id IS NOT NULL
      AND c.creation_storage_service_id<>c.creation_storage_generation_id
      AND n.data->>'signupReservationId'=r.reservation_id::text AND n.data->>'webId'=p_owner
      AND n.data->>'username'=r.username AND coalesce(n.data->'disabled','false'::jsonb)='false'::jsonb
      AND NOT(n.data ? 'deletedAt') AND NOT(n.data ? 'resetPasswordToken')
      AND a.activation_operation=p_operation AND a.activation_request_sha256=b.request_sha256
      AND a.revision=1 AND (a.state='pending' OR
        (a.state='active' AND a.activation_native_readback_at IS NOT NULL))
    FOR SHARE OF r,c,n,a;
END $fn$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_read_native_sai_scope(text,text,text,uuid,uuid,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_read_native_sai_scope(text,text,text,uuid,uuid,text,text) TO paper_atproto_consent_attestor;

CREATE FUNCTION paper_account_reservation_proof.hosted_prepare_native_sai(
  p_provider text,p_app text,p_app_uri text,p_reservation uuid,p_operation uuid,
  p_owner text,p_registration text,p_grant text,p_manifest text,p_native_sha256 bytea,
  p_storage_service uuid,p_storage_generation uuid
) RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER
SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $fn$
BEGIN
  IF octet_length(p_native_sha256)<>32 OR p_native_sha256=decode(repeat('00',32),'hex') OR NOT
    EXISTS (SELECT 1 FROM paper_account_reservation_proof.hosted_read_native_sai_scope(
      p_provider,p_app,p_app_uri,p_reservation,p_operation,p_owner,p_manifest) scope
    WHERE scope.registration_uri=p_registration AND scope.storage_service_id=p_storage_service
      AND scope.storage_generation_id=p_storage_generation)
  THEN RETURN false; END IF;
  -- Preflight only: a failed/changed second native read must never leave
  -- active consent. Keep the original pending grant and journal untouched.
  IF length(p_grant) NOT BETWEEN 8 AND 2048 OR left(p_grant,length(p_owner)+1)<>p_owner||'/' THEN RETURN false; END IF;
  RETURN EXISTS (
    SELECT 1 FROM paper_atproto_authority.bound_signup_owner_scope(p_reservation,p_operation,'attest') b
    JOIN paper_atproto_authority.consents c ON c.owner_webid=b.owner_webid AND c.app_uri=b.app_uri
    WHERE c.activation_operation=p_operation AND c.activation_request_sha256=b.request_sha256
      AND c.revision=1 AND (c.state='pending' OR (c.state='active' AND c.grant_uri=p_grant
        AND c.grant_proof_sha256=p_native_sha256 AND c.activation_native_readback_at IS NOT NULL))
    FOR SHARE OF c
  );
END $fn$;
CREATE FUNCTION paper_account_reservation_proof.hosted_commit_native_sai(
  p_provider text,p_app text,p_app_uri text,p_reservation uuid,p_operation uuid,
  p_owner text,p_registration text,p_grant text,p_manifest text,p_native_sha256 bytea,
  p_storage_service uuid,p_storage_generation uuid
) RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER
SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $fn$
BEGIN
  IF octet_length(p_native_sha256)<>32 OR p_native_sha256=decode(repeat('00',32),'hex') OR NOT
    EXISTS (SELECT 1 FROM paper_account_reservation_proof.hosted_read_native_sai_scope(
      p_provider,p_app,p_app_uri,p_reservation,p_operation,p_owner,p_manifest) scope
    WHERE scope.registration_uri=p_registration AND scope.storage_service_id=p_storage_service
      AND scope.storage_generation_id=p_storage_generation)
  THEN RETURN false; END IF;
  -- The full native scope (including storage generation, account state and
  -- operator admission) has just been locked and rechecked in this transaction.
  -- This does not fence mutations in the separate native RDF store.
  -- Only the final CAS may activate. Confirmation runs in the same
  -- transaction; raising on a failed confirm rolls back activation.
  IF NOT paper_atproto_authority.attest_bound_owner_consent(p_reservation,p_operation,p_registration,p_grant,p_native_sha256)
  THEN RETURN false; END IF;
  IF NOT paper_atproto_authority.confirm_bound_owner_consent(p_reservation,p_operation,p_registration,p_grant,p_native_sha256)
  THEN RAISE EXCEPTION 'Hosted consent confirmation failed' USING ERRCODE='40001'; END IF;
  RETURN true;
END $fn$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_prepare_native_sai(text,text,text,uuid,uuid,text,text,text,text,bytea,uuid,uuid),
  paper_account_reservation_proof.hosted_commit_native_sai(text,text,text,uuid,uuid,text,text,text,text,bytea,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_prepare_native_sai(text,text,text,uuid,uuid,text,text,text,text,bytea,uuid,uuid),
  paper_account_reservation_proof.hosted_commit_native_sai(text,text,text,uuid,uuid,text,text,text,text,bytea,uuid,uuid) TO paper_atproto_consent_attestor;
COMMIT;
