-- Nonactivated hosted enrollment binding. Apply after pending-owner lookup.
-- Retire the broad fixture roles. Reuse the existing account/transition
-- ledger; canonical binding is not consent, signed CAR attestation or ready.
BEGIN;
DO $$
BEGIN
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.roleid
    WHERE r.rolname IN ('paper_enrollment_handoff','paper_enrollment_identity_binder')) THEN
    RAISE EXCEPTION 'Local enrollment roles still have members';
  END IF;
END $$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.enrollment_handoff(uuid,text,text,text,text) FROM paper_enrollment_handoff;
REVOKE USAGE ON SCHEMA paper_account_reservation_proof FROM paper_enrollment_handoff;
REVOKE SELECT(account_id,provider_id,state,webid,atproto_did,generation,activitypub_actor_uri,
  atproto_handle,atproto_pds_url,atproto_repo_initialized),
  UPDATE(webid,activitypub_actor_uri,atproto_did,atproto_handle,atproto_pds_url,
    atproto_repo_initialized,state,generation,changed_at)
  ON paper_account_candidate.accounts FROM paper_enrollment_identity_binder;
REVOKE SELECT(account_id,operation_id,payload_digest,next_generation),
  INSERT(account_id,operation_id,previous_generation,next_generation,kind,payload_digest)
  ON paper_account_candidate.transitions FROM paper_enrollment_identity_binder;
REVOKE USAGE ON SCHEMA paper_account_candidate FROM paper_enrollment_identity_binder;

CREATE FUNCTION paper_account_reservation_proof.hosted_bind_enrollment_identity(
  p_provider text,p_app text,p_app_uri text,p_reservation uuid,p_webid text,p_username text,
  p_did text,p_handle text,p_pds text,p_root text,p_rev text
) RETURNS TABLE(account_id uuid,operation_id uuid,idempotency_hmac bytea,request_hmac bytea)
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp
SET lock_timeout='2s' AS $$
DECLARE r paper_account_reservation_proof.reservations%ROWTYPE; head paper_atproto_repo_proof.repos%ROWTYPE;
  payload text; changed integer;
BEGIN
  IF p_did !~ '^did:plc:[a-z2-7]{24}$' OR length(p_handle) NOT BETWEEN 3 AND 244
    OR p_handle !~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]([a-z0-9-]{0,61}[a-z0-9])?
    OR p_pds<>left(p_provider,length(p_provider)-9)
    OR length(p_root)>128 OR p_root !~ '^bafy[a-z2-7]+$'
    OR p_rev !~ '^[234567abcdefghij][234567abcdefghijklmnopqrstuvwxyz]{12}$' THEN RETURN; END IF;
  PERFORM paper_account_reservation_proof.hosted_scope_quota(p_provider,p_app);
  -- Serialize binding before the shared pending-owner lookup takes row
  -- locks. A competing process never repeats an identity mutation.
  SELECT * INTO r FROM paper_account_reservation_proof.reservations
    WHERE reservation_id=p_reservation AND provider_id=p_provider AND app_client_id=p_app FOR UPDATE;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM 1 FROM paper_account_reservation_proof.hosted_pending_native_owner(
    p_provider,p_app,p_app_uri,p_reservation,NULL,NULL,NULL,p_webid,p_username);
  IF NOT FOUND THEN RETURN; END IF;
  -- Compare the provider's protected identity readback with the canonical
  -- managed identity and the exact signed genesis/pending projection intent.
  -- Do NOT apply protected RDF before owner consent. The established native
  -- post-consent projector and independent attestor remain mandatory.
  PERFORM 1 FROM paper_atproto_authority.identities i
    WHERE i.owner_webid=p_webid AND i.did=p_did AND i.managed AND i.state='active' FOR SHARE;
  IF NOT FOUND THEN RETURN; END IF;
  SELECT * INTO head FROM paper_atproto_repo_proof.repos h
    WHERE h.account_id=p_webid AND h.did=p_did AND h.root_cid=p_root AND h.rev=p_rev
      AND h.generation=1 FOR SHARE;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM 1 FROM paper_atproto_repo_proof.rdf_projection_jobs j
    WHERE j.account_id=p_webid AND j.did=p_did AND j.root_cid=head.root_cid
      AND j.head_cid=head.head_cid AND j.rev=head.rev AND j.generation=head.generation
      AND j.state='pending' AND j.applied_at IS NULL AND j.lease_epoch=0
      AND j.lease_owner IS NULL AND j.lease_until IS NULL FOR SHARE;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM 1 FROM paper_atproto_repo_proof.native_event_outbox e
    WHERE e.did=p_did AND e.commit_cid=head.head_cid AND e.rev=head.rev
      AND e.blocked_at IS NULL AND e.status IN ('pending','delivered') FOR SHARE;
  IF NOT FOUND OR EXISTS(SELECT 1 FROM paper_atproto_repo_proof.native_event_outbox e
      WHERE e.did=p_did AND e.status='pending' AND e.blocked_at IS NOT NULL) THEN RETURN; END IF;
  PERFORM 1 FROM paper_atproto_repo_proof.blocks b WHERE b.did=p_did AND b.cid=head.head_cid FOR SHARE;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM 1 FROM paper_atproto_repo_proof.blocks b WHERE b.did=p_did AND b.cid=head.root_cid FOR SHARE;
  IF NOT FOUND THEN RETURN; END IF;
  -- Preserve the original lifecycle transition digest contract.
  payload:='["bind_unified_identity",'||to_json(r.v4_provider_id)::text||','||
    to_json(r.v4_account_id::text)::text||','||to_json(p_webid)::text||','||
    to_json(p_webid)::text||','||to_json(p_did)::text||','||to_json(p_handle)::text||','||
    to_json(p_pds)::text||',true,null]';
  UPDATE paper_account_candidate.accounts a SET webid=p_webid,activitypub_actor_uri=p_webid,
    atproto_did=p_did,atproto_handle=p_handle,atproto_pds_url=p_pds,atproto_repo_initialized=true,
    state='provisioning',generation=2,changed_at=clock_timestamp()
    WHERE a.account_id=r.v4_account_id AND a.provider_id=r.v4_provider_id AND a.generation=1 AND a.state='reserved';
  GET DIAGNOSTICS changed=ROW_COUNT;
  IF changed<>1 THEN RAISE EXCEPTION 'Enrollment binding requires reconciliation' USING ERRCODE='55000'; END IF;
  INSERT INTO paper_account_candidate.transitions(account_id,operation_id,previous_generation,next_generation,kind,payload_digest)
    VALUES(r.v4_account_id,r.v4_operation_id,1,2,'bind_unified_identity',encode(sha256(convert_to(payload,'UTF8')),'hex'));
  RETURN QUERY SELECT r.v4_account_id,r.v4_operation_id,r.v4_idempotency_hmac,r.v4_request_hmac;
END $$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_bind_enrollment_identity(text,text,text,uuid,text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_bind_enrollment_identity(text,text,text,uuid,text,text,text,text,text,text,text)
  TO paper_hosted_native_identity_writer;
COMMIT;

    OR p_pds NOT IN (left(p_provider,length(p_provider)-9),left(p_provider,length(p_provider)-9)||'/')
    OR length(p_root)>128 OR p_root !~ '^bafy[a-z2-7]+$'
    OR p_rev !~ '^[234567abcdefghij][234567abcdefghijklmnopqrstuvwxyz]{12}$' THEN RETURN; END IF;
  PERFORM paper_account_reservation_proof.hosted_scope_quota(p_provider,p_app);
  -- Serialize binding before the shared pending-owner lookup takes row
  -- locks. A competing process never repeats an identity mutation.
  SELECT * INTO r FROM paper_account_reservation_proof.reservations
    WHERE reservation_id=p_reservation AND provider_id=p_provider AND app_client_id=p_app FOR UPDATE;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM 1 FROM paper_account_reservation_proof.hosted_pending_native_owner(
    p_provider,p_app,p_app_uri,p_reservation,NULL,NULL,NULL,p_webid,p_username);
  IF NOT FOUND THEN RETURN; END IF;
  -- Compare the provider's protected identity readback with the canonical
  -- managed identity and the exact signed genesis/pending projection intent.
  -- Do NOT apply protected RDF before owner consent. The established native
  -- post-consent projector and independent attestor remain mandatory.
  PERFORM 1 FROM paper_atproto_authority.identities i
    WHERE i.owner_webid=p_webid AND i.did=p_did AND i.managed AND i.state='active' FOR SHARE;
  IF NOT FOUND THEN RETURN; END IF;
  SELECT * INTO head FROM paper_atproto_repo_proof.repos h
    WHERE h.account_id=p_webid AND h.did=p_did AND h.root_cid=p_root AND h.rev=p_rev
      AND h.generation=1 FOR SHARE;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM 1 FROM paper_atproto_repo_proof.rdf_projection_jobs j
    WHERE j.account_id=p_webid AND j.did=p_did AND j.root_cid=head.root_cid
      AND j.head_cid=head.head_cid AND j.rev=head.rev AND j.generation=head.generation
      AND j.state='pending' AND j.applied_at IS NULL AND j.lease_epoch=0
      AND j.lease_owner IS NULL AND j.lease_until IS NULL FOR SHARE;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM 1 FROM paper_atproto_repo_proof.native_event_outbox e
    WHERE e.did=p_did AND e.commit_cid=head.head_cid AND e.rev=head.rev
      AND e.blocked_at IS NULL AND e.status IN ('pending','delivered') FOR SHARE;
  IF NOT FOUND OR EXISTS(SELECT 1 FROM paper_atproto_repo_proof.native_event_outbox e
      WHERE e.did=p_did AND e.status='pending' AND e.blocked_at IS NOT NULL) THEN RETURN; END IF;
  PERFORM 1 FROM paper_atproto_repo_proof.blocks b WHERE b.did=p_did AND b.cid=head.head_cid FOR SHARE;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM 1 FROM paper_atproto_repo_proof.blocks b WHERE b.did=p_did AND b.cid=head.root_cid FOR SHARE;
  IF NOT FOUND THEN RETURN; END IF;
  -- Preserve the original lifecycle transition digest contract.
  payload:='["bind_unified_identity",'||to_json(r.v4_provider_id)::text||','||
    to_json(r.v4_account_id::text)::text||','||to_json(p_webid)::text||','||
    to_json(p_webid)::text||','||to_json(p_did)::text||','||to_json(p_handle)::text||','||
    to_json(p_pds)::text||',true,null]';
  UPDATE paper_account_candidate.accounts a SET webid=p_webid,activitypub_actor_uri=p_webid,
    atproto_did=p_did,atproto_handle=p_handle,atproto_pds_url=p_pds,atproto_repo_initialized=true,
    state='provisioning',generation=2,changed_at=clock_timestamp()
    WHERE a.account_id=r.v4_account_id AND a.provider_id=r.v4_provider_id AND a.generation=1 AND a.state='reserved';
  GET DIAGNOSTICS changed=ROW_COUNT;
  IF changed<>1 THEN RAISE EXCEPTION 'Enrollment binding requires reconciliation' USING ERRCODE='55000'; END IF;
  INSERT INTO paper_account_candidate.transitions(account_id,operation_id,previous_generation,next_generation,kind,payload_digest)
    VALUES(r.v4_account_id,r.v4_operation_id,1,2,'bind_unified_identity',encode(sha256(convert_to(payload,'UTF8')),'hex'));
  RETURN QUERY SELECT r.v4_account_id,r.v4_operation_id,r.v4_idempotency_hmac,r.v4_request_hmac;
END $$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_bind_enrollment_identity(text,text,text,uuid,text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_bind_enrollment_identity(text,text,text,uuid,text,text,text,text,text,text,text)
  TO paper_hosted_native_identity_writer;
COMMIT;
