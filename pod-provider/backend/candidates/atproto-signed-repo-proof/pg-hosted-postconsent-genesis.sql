-- Nonactivated hosted projection candidate. Fresh migration sequence:
-- v6, owner consent v2/v3, native binder (pending genesis intent), existing
-- provider genesis readback/projection routines, then this migration.
-- Reuse the existing job, journal receipt and monotone lease. No parallel
-- projection registry. The earlier fixtures remain local-only.
BEGIN;
DO $$
BEGIN
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.roleid
    WHERE r.rolname IN ('paper_provider_genesis_reader','paper_provider_genesis_projector','paper_provider_genesis_attestor')) THEN
    RAISE EXCEPTION 'Fixture genesis roles still have members';
  END IF;
END $$;
REVOKE EXECUTE ON FUNCTION paper_account_reservation_proof.read_provider_genesis(uuid,uuid,text) FROM paper_provider_genesis_reader;
REVOKE USAGE ON SCHEMA paper_account_reservation_proof FROM paper_provider_genesis_reader;
REVOKE EXECUTE ON FUNCTION paper_account_reservation_proof.claim_provider_genesis(uuid,uuid,text,text) FROM paper_provider_genesis_projector;
REVOKE EXECUTE ON FUNCTION paper_account_reservation_proof.ack_provider_genesis(uuid,uuid,text,text,uuid,bigint,bytea) FROM paper_provider_genesis_attestor;

-- Locked shared admission; a recorded browser receipt alone is NOT enough.
-- Require the original independently attested canonical owner consent.
CREATE FUNCTION paper_account_reservation_proof.hosted_genesis_owner_scope(
  p_provider text,p_app text,p_app_uri text,p_reservation uuid,p_operation uuid,p_did text
) RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp
SET lock_timeout='2s' AS $$
DECLARE r paper_account_reservation_proof.reservations%ROWTYPE; approved integer; b record;
BEGIN
  PERFORM paper_account_reservation_proof.hosted_scope_quota(p_provider,p_app);
  SELECT count(*)::int INTO approved FROM (
    SELECT login_name FROM paper_account_reservation_proof.hosted_reservation_scopes
    WHERE provider_id=p_provider AND app_client_id=p_app
      AND login_name IN ('paper_account_hosted_coordinator_login','paper_account_hosted_issuer_login',
        'paper_dataset_hosted_admin_login','paper_hosted_native_signup_login','paper_hosted_native_identity_login',
        'paper_provider_genesis_projector_login','paper_provider_genesis_attestor_login',
        'paper_atproto_consent_issuer_login','paper_atproto_consent_attestor_login')
    ORDER BY login_name FOR SHARE
  ) scoped;
  IF approved<>9 THEN RETURN false; END IF;
  SELECT * INTO r FROM paper_account_reservation_proof.reservations
    WHERE reservation_id=p_reservation AND provider_id=p_provider AND app_client_id=p_app
      AND v4_app_client_id=p_app_uri AND v4_operation_id=p_operation
      AND state='side_effects_started' AND native_webid_attached_at IS NOT NULL FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;
  SELECT * INTO b FROM paper_atproto_authority.bound_signup_owner_scope(p_reservation,p_operation,'attest');
  IF NOT FOUND OR b.owner_webid<>r.expected_webid OR b.did<>p_did OR b.app_uri<>p_app_uri THEN RETURN false; END IF;
  PERFORM 1 FROM paper_private_auth.accounts n
    WHERE n.id=r.native_account_id AND n.data->>'signupReservationId'=r.reservation_id::text
      AND n.data->>'webId'=r.expected_webid AND n.data->>'username'=r.username
      AND coalesce(n.data->'disabled','false'::jsonb)='false'::jsonb
      AND NOT(n.data ? 'deletedAt') AND NOT(n.data ? 'resetPasswordToken') FOR SHARE;
  IF NOT FOUND THEN RETURN false; END IF;
  PERFORM 1 FROM paper_dataset_admin_proof.claims c WHERE c.reservation_id=p_reservation
    AND c.owner_webid=r.expected_webid AND c.dataset=r.username AND c.state='created'
    AND c.creation_receipt_sha256 IS NOT NULL AND c.creation_qualification_sha256 IS NOT NULL FOR SHARE;
  IF NOT FOUND THEN RETURN false; END IF;
  PERFORM 1 FROM paper_atproto_authority.consents c WHERE c.owner_webid=b.owner_webid AND c.app_uri=b.app_uri
    AND c.state='active' AND c.revision=1 AND c.activation_operation=p_operation
    AND c.activation_request_sha256=b.request_sha256 AND c.activation_native_readback_at IS NOT NULL FOR SHARE;
  IF NOT FOUND THEN RETURN false; END IF;
  RETURN true;
END $$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_genesis_owner_scope(text,text,text,uuid,uuid,text) FROM PUBLIC;

CREATE FUNCTION paper_account_reservation_proof.hosted_read_provider_genesis(
  p_provider text,p_app text,p_app_uri text,p_reservation uuid,p_operation uuid,p_did text
) RETURNS TABLE(webid text,handle text,pds_origin text,head_cid text,root_cid text,rev text,commit_block bytea,root_block bytea)
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $$
BEGIN
  IF NOT paper_account_reservation_proof.hosted_genesis_owner_scope(p_provider,p_app,p_app_uri,p_reservation,p_operation,p_did) THEN RETURN; END IF;
  RETURN QUERY SELECT * FROM paper_account_reservation_proof.read_provider_genesis(p_reservation,p_operation,p_did);
END $$;

CREATE FUNCTION paper_account_reservation_proof.hosted_claim_provider_genesis(
  p_provider text,p_app text,p_app_uri text,p_reservation uuid,p_operation uuid,p_did text,p_head text
) RETURNS TABLE(lease_owner uuid,lease_epoch bigint)
LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $$
BEGIN
  IF NOT paper_account_reservation_proof.hosted_genesis_owner_scope(p_provider,p_app,p_app_uri,p_reservation,p_operation,p_did) THEN RETURN; END IF;
  PERFORM 1 FROM paper_account_candidate.signup_operations o WHERE o.operation_id=p_operation AND o.provider_genesis_rdf_digest IS NULL FOR UPDATE;
  IF NOT FOUND THEN RETURN; END IF;
  RETURN QUERY SELECT * FROM paper_account_reservation_proof.claim_provider_genesis(p_reservation,p_operation,p_did,p_head);
END $$;

CREATE FUNCTION paper_account_reservation_proof.hosted_provider_genesis_current(
  p_provider text,p_app text,p_app_uri text,p_reservation uuid,p_operation uuid,p_did text,p_head text,
  p_lease uuid,p_epoch bigint
) RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $$
BEGIN
  IF NOT paper_account_reservation_proof.hosted_genesis_owner_scope(p_provider,p_app,p_app_uri,p_reservation,p_operation,p_did) THEN RETURN false; END IF;
  PERFORM 1 FROM paper_account_reservation_proof.read_provider_genesis(p_reservation,p_operation,p_did) g
    JOIN paper_atproto_repo_proof.rdf_projection_jobs j ON j.account_id=g.webid AND j.did=p_did
      AND j.head_cid=g.head_cid AND j.root_cid=g.root_cid AND j.rev=g.rev
    JOIN paper_account_candidate.signup_operations o ON o.operation_id=p_operation
    WHERE g.head_cid=p_head AND j.state='leased' AND j.lease_owner=p_lease
      AND j.lease_epoch=p_epoch AND j.lease_until>clock_timestamp() AND o.provider_genesis_lease=p_lease
      AND o.provider_genesis_rdf_digest IS NULL FOR SHARE OF j,o;
  RETURN FOUND;
END $$;

CREATE FUNCTION paper_account_reservation_proof.hosted_ack_provider_genesis(
  p_provider text,p_app text,p_app_uri text,p_reservation uuid,p_operation uuid,p_did text,p_head text,
  p_lease uuid,p_epoch bigint,p_digest bytea
) RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $$
BEGIN
  IF octet_length(p_digest)<>32 OR p_digest=decode(repeat('00',32),'hex') OR NOT
    paper_account_reservation_proof.hosted_provider_genesis_current(
      p_provider,p_app,p_app_uri,p_reservation,p_operation,p_did,p_head,p_lease,p_epoch) THEN RETURN false; END IF;
  RETURN paper_account_reservation_proof.ack_provider_genesis(p_reservation,p_operation,p_did,p_head,p_lease,p_epoch,p_digest);
END $$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_read_provider_genesis(text,text,text,uuid,uuid,text),
  paper_account_reservation_proof.hosted_claim_provider_genesis(text,text,text,uuid,uuid,text,text),
  paper_account_reservation_proof.hosted_provider_genesis_current(text,text,text,uuid,uuid,text,text,uuid,bigint),
  paper_account_reservation_proof.hosted_ack_provider_genesis(text,text,text,uuid,uuid,text,text,uuid,bigint,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_read_provider_genesis(text,text,text,uuid,uuid,text),
  paper_account_reservation_proof.hosted_provider_genesis_current(text,text,text,uuid,uuid,text,text,uuid,bigint)
  TO paper_provider_genesis_projector,paper_provider_genesis_attestor;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_claim_provider_genesis(text,text,text,uuid,uuid,text,text)
  TO paper_provider_genesis_projector;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_ack_provider_genesis(text,text,text,uuid,uuid,text,text,uuid,bigint,bytea)
  TO paper_provider_genesis_attestor;
COMMIT;
