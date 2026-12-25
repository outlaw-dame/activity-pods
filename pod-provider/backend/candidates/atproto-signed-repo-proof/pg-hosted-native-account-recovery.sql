-- Nonactivated hosted recovery, after native identity admission.
-- Recovery returns only the existing native row identifier and only while
-- the identity dispatch fence has not been consumed. It cannot recreate
-- credentials, renew the lease, reset a fence or issue a session.
BEGIN;
CREATE FUNCTION paper_account_reservation_proof.hosted_recover_native_account(
  p_provider text,p_app text,p_key bytea,p_request bytea,p_reservation uuid,
  p_receipt bytea,p_qualification bytea,p_username text,p_email text
) RETURNS uuid LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER
SET search_path=pg_catalog,pg_temp SET lock_timeout='2s' AS $$
DECLARE r paper_account_reservation_proof.reservations%ROWTYPE; native_id uuid;
BEGIN
  IF octet_length(p_key)<>32 OR octet_length(p_request)<>32 OR
     octet_length(p_receipt)<>32 OR octet_length(p_qualification)<>32
     OR p_username !~ '^claimtest-[a-z0-9]{8,24}$' OR length(p_email)>254 THEN RETURN NULL; END IF;
  PERFORM paper_account_reservation_proof.hosted_scope_quota(p_provider,p_app);
  -- Only the exact original authenticated request may locate the row.
  -- The shared identity scope rechecks every durable invariant under lock.
  SELECT native_account_id INTO native_id FROM paper_account_reservation_proof.reservations
    WHERE reservation_id=p_reservation AND provider_id=p_provider AND app_client_id=p_app
      AND idempotency_hash=p_key AND request_hash=p_request AND username=p_username;
  IF NOT FOUND OR native_id IS NULL THEN RETURN NULL; END IF;
  r:=paper_account_reservation_proof.hosted_native_identity_scope(
    p_provider,p_app,p_key,p_request,p_reservation,native_id);
  IF r.reservation_id IS NULL OR r.native_identity_started_at IS NOT NULL OR
    r.native_webid_attached_at IS NOT NULL THEN RETURN NULL; END IF;
  PERFORM 1 FROM paper_dataset_admin_proof.claims c
    WHERE c.reservation_id=p_reservation AND c.creation_receipt_sha256=p_receipt
      AND c.creation_qualification_sha256=p_qualification FOR SHARE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  PERFORM 1 FROM paper_private_auth.accounts a WHERE a.id=native_id
    AND a.data->>'email'=p_email AND NOT(a.data ? 'webId')
    AND NOT(a.data ? 'resetPasswordToken') AND NOT(a.data ? 'deletedAt') FOR SHARE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  RETURN native_id;
END $$;
REVOKE ALL ON FUNCTION paper_account_reservation_proof.hosted_recover_native_account(text,text,bytea,bytea,uuid,bytea,bytea,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_recover_native_account(text,text,bytea,bytea,uuid,bytea,bytea,text,text) TO paper_hosted_native_signup_writer;
COMMIT;
