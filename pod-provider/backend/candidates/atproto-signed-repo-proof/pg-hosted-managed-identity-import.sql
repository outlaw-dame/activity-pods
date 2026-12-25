-- Nonactivated hosted candidate. Apply after canonical authority v3,
-- native pending-owner lookup and post-consent projection migrations.
-- Retire broad fixture imports; retain the existing identity authority.
BEGIN;
DO $$
BEGIN
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.roleid
    WHERE r.rolname='paper_atproto_authority_importer') THEN
    RAISE EXCEPTION 'Broad identity importer still has members';
  END IF;
END $$;
REVOKE SELECT,INSERT ON paper_atproto_authority.identities,paper_atproto_authority.consents FROM paper_atproto_authority_importer;
REVOKE USAGE ON SCHEMA paper_atproto_authority FROM paper_atproto_authority_importer;
GRANT USAGE ON SCHEMA paper_account_reservation_proof TO paper_atproto_authority_importer;

-- Exact one-reservation readback, also reused by the import CAS. No
-- identity enumeration, consent access or private credential material.
CREATE FUNCTION paper_account_reservation_proof.hosted_read_managed_genesis(
  p_provider text,p_app text,p_app_uri text,p_reservation uuid
) RETURNS TABLE(webid text,username text,did text,head_cid text,root_cid text,rev text,commit_block bytea,root_block bytea)
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $$
DECLARE r paper_account_reservation_proof.reservations%ROWTYPE;
BEGIN
  PERFORM paper_account_reservation_proof.hosted_scope_quota(p_provider,p_app);
  SELECT * INTO r FROM paper_account_reservation_proof.reservations
    WHERE reservation_id=p_reservation AND provider_id=p_provider AND app_client_id=p_app
      AND v4_app_client_id=p_app_uri FOR UPDATE;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM 1 FROM paper_account_reservation_proof.hosted_pending_native_owner(
    p_provider,p_app,p_app_uri,p_reservation,NULL,NULL,NULL,r.expected_webid,r.username);
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM 1 FROM paper_account_reservation_proof.hosted_reservation_scopes
    WHERE login_name='paper_hosted_native_identity_login' AND provider_id=p_provider AND app_client_id=p_app FOR SHARE;
  IF NOT FOUND THEN RETURN; END IF;
  RETURN QUERY SELECT r.expected_webid,r.username,h.did,h.head_cid,h.root_cid,h.rev,cb.block,rb.block
    FROM paper_atproto_repo_proof.repos h
    JOIN paper_atproto_repo_proof.rdf_projection_jobs j ON j.account_id=h.account_id AND j.did=h.did
      AND j.head_cid=h.head_cid AND j.root_cid=h.root_cid AND j.rev=h.rev AND j.generation=h.generation
    JOIN paper_atproto_repo_proof.blocks cb ON cb.did=h.did AND cb.cid=h.head_cid
    JOIN paper_atproto_repo_proof.blocks rb ON rb.did=h.did AND rb.cid=h.root_cid
    JOIN paper_atproto_repo_proof.native_event_outbox e ON e.did=h.did AND e.commit_cid=h.head_cid AND e.rev=h.rev
    WHERE h.account_id=r.expected_webid AND h.generation=1 AND j.state='pending' AND j.lease_epoch=0
      AND j.lease_owner IS NULL AND j.lease_until IS NULL AND j.applied_at IS NULL
      AND e.status='pending' AND e.blocked_at IS NULL AND e.kind='at.commit.v1'
      AND octet_length(cb.block)+octet_length(rb.block)<=126976
    FOR SHARE OF h,j,cb,rb,e;
END $$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_read_managed_genesis(text,text,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_read_managed_genesis(text,text,text,uuid) TO paper_atproto_authority_importer;

-- The dedicated verifier role is trusted to obtain the actual directory
-- operation and independently verify its signature and repository CAR.
-- The digest is NOT a proof by itself. Check that its first 120 bits encode
-- the precise PLC DID, then bind it to the original pending native owner.
CREATE FUNCTION paper_account_reservation_proof.hosted_import_managed_identity(
  p_provider text,p_app text,p_app_uri text,p_reservation uuid,p_webid text,p_username text,
  p_did text,p_head text,p_root text,p_rev text,p_operation_sha bytea
) RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp
SET lock_timeout='2s' AS $$
DECLARE encoded text:='';
  alphabet constant text:='abcdefghijklmnopqrstuvwxyz234567'; word integer; bitpos integer; changed integer;
BEGIN
  IF octet_length(p_operation_sha)<>32 OR p_operation_sha=decode(repeat('00',32),'hex')
    OR p_did !~ '^did:plc:[a-z2-7]{24}$'
    OR p_head !~ '^bafyre[a-z2-7]{53}$' OR p_root !~ '^bafyre[a-z2-7]{53}$'
    OR p_head=p_root OR p_rev !~ '^[234567abcdefghij][234567abcdefghijklmnopqrstuvwxyz]{12}$' THEN RETURN false; END IF;
  FOR i IN 0..23 LOOP
    bitpos:=i*5;
    word:=(get_byte(p_operation_sha,bitpos/8)*256+get_byte(p_operation_sha,bitpos/8+1))>>(11-bitpos%8);
    encoded:=encoded||substr(alphabet,(word&31)+1,1);
  END LOOP;
  IF p_did<>'did:plc:'||encoded THEN RETURN false; END IF;
  PERFORM 1 FROM paper_account_reservation_proof.hosted_read_managed_genesis(p_provider,p_app,p_app_uri,p_reservation) g
    WHERE g.webid=p_webid AND g.username=p_username AND g.did=p_did AND g.head_cid=p_head AND g.root_cid=p_root AND g.rev=p_rev;
  IF NOT FOUND THEN RETURN false; END IF;
  INSERT INTO paper_atproto_authority.identities(owner_webid,did,state,managed,revision,source_proof_sha256)
    VALUES(p_webid,p_did,'active',true,1,p_operation_sha)
    ON CONFLICT DO NOTHING;
  GET DIAGNOSTICS changed=ROW_COUNT;
  RETURN changed=1;
END $$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_import_managed_identity(text,text,text,uuid,text,text,text,text,text,text,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_import_managed_identity(text,text,text,uuid,text,text,text,text,text,text,bytea)
  TO paper_atproto_authority_importer;
COMMIT;
