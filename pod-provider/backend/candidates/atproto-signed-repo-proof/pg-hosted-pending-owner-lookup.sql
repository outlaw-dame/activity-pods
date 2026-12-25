-- Nonactivated hosted pending-owner lookup, after native credential guard,
-- v6 browser enrollment and canonical reservation bridge. No credential
-- access, user enumeration, owner activation or login/session authority.
BEGIN;
CREATE FUNCTION paper_account_reservation_proof.hosted_pending_native_owner(
  p_provider text,p_app text,p_app_uri text,p_reservation uuid,p_operation uuid,
  p_token bytea,p_origin text,p_webid text,p_username text
) RETURNS TABLE(reservation_id uuid,webid text,username text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
SET lock_timeout='2s' AS $$
DECLARE approved integer;
BEGIN
  -- Exactly one mode: trusted pre-enrollment reservation, or the exact
  -- already-claimed browser consent operation and its hashed session.
  IF p_provider IS NULL OR p_app IS NULL OR p_app_uri IS NULL OR p_webid IS NULL OR p_username IS NULL
    OR p_username !~ '^claimtest-[a-z0-9]{8,24}$'
    OR p_provider NOT LIKE 'https://%/provider'
    OR p_webid<>left(p_provider,length(p_provider)-9)||'/'||p_username
    OR (p_reservation IS NOT NULL AND num_nonnulls(p_operation,p_token,p_origin)<>0)
    OR (p_reservation IS NULL AND (num_nonnulls(p_operation,p_token,p_origin)<>3 OR octet_length(p_token)<>32))
  THEN RETURN; END IF;
  PERFORM paper_account_reservation_proof.hosted_scope_quota(p_provider,p_app);
  SELECT count(*)::int INTO approved FROM (
    SELECT s.login_name FROM paper_account_reservation_proof.hosted_reservation_scopes s
    WHERE s.provider_id=p_provider AND s.app_client_id=p_app
      AND s.login_name IN ('paper_account_hosted_coordinator_login','paper_account_hosted_issuer_login',
        'paper_dataset_hosted_admin_login','paper_hosted_native_signup_login')
    ORDER BY s.login_name FOR SHARE
  ) scoped;
  IF approved<>4 THEN RETURN; END IF;
  RETURN QUERY
  SELECT r.reservation_id,r.expected_webid,r.username
  FROM paper_account_reservation_proof.reservations r
  JOIN paper_account_candidate.accounts a ON a.account_id=r.v4_account_id AND a.provider_id=r.v4_provider_id
  JOIN paper_account_candidate.signup_operations o ON o.operation_id=r.v4_operation_id AND o.account_id=a.account_id
    AND o.provider_id=a.provider_id AND o.app_client_id=r.v4_app_client_id
    AND o.hmac_key_version=r.v4_hmac_key_version AND o.idempotency_hmac=r.v4_idempotency_hmac
    AND o.request_hmac=r.v4_request_hmac
  JOIN paper_private_auth.accounts n ON n.id=r.native_account_id
  JOIN paper_dataset_admin_proof.claims c ON c.reservation_id=r.reservation_id
  WHERE r.provider_id=p_provider AND r.app_client_id=p_app AND r.v4_app_client_id=p_app_uri
    AND r.v4_provider_id||'/provider'=p_provider AND r.username=p_username AND r.expected_webid=p_webid
    AND r.state='side_effects_started' AND r.signup_claimed_at IS NOT NULL AND r.v4_bound_at IS NOT NULL
    AND r.native_identity_started_at IS NOT NULL AND r.native_webid_attached_at IS NOT NULL
    AND r.lease_expires_at<=clock_timestamp() AND o.may_have_side_effects
    AND a.username_key=p_username AND n.data->>'signupReservationId'=r.reservation_id::text
    AND n.data->>'webId'=p_webid AND n.data->>'username'=p_username
    AND coalesce(n.data->'disabled','false'::jsonb)='false'::jsonb
    AND NOT(n.data ? 'deletedAt') AND NOT(n.data ? 'resetPasswordToken')
    AND n.data->>'hashedPassword' ~ '^[$]2[aby][$](10|11|12|13|14)[$][./A-Za-z0-9]{53}$'
    AND c.dataset=p_username AND c.owner_webid=p_webid AND c.state='created'
    AND c.creation_receipt_sha256 IS NOT NULL AND c.creation_qualification_sha256 IS NOT NULL
    AND (
      (p_reservation IS NOT NULL AND r.reservation_id=p_reservation
        AND a.state='reserved' AND a.generation=1 AND a.webid IS NULL
        AND o.state='reconciliation_required' AND o.generation=2 AND o.enrollment_state IS NULL)
      OR
      (p_reservation IS NULL AND o.operation_id=p_operation AND o.enrollment_token_hash=p_token
        AND o.enrollment_origin=p_origin AND o.enrollment_expires_at>clock_timestamp()
        AND o.enrollment_app_uri=p_app_uri AND o.enrollment_state='consent_claimed'
        AND a.state='provisioning' AND a.generation=2 AND a.webid=p_webid
        AND a.activitypub_actor_uri=p_webid AND a.atproto_repo_initialized
        AND o.state='reconciliation_required')
    )
  FOR SHARE OF r,a,o,n,c;
END $$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_pending_native_owner(text,text,text,uuid,uuid,bytea,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_pending_native_owner(text,text,text,uuid,uuid,bytea,text,text,text)
  TO paper_hosted_native_identity_writer;
COMMIT;
