-- Hosted candidate only, after v1/v2/v3 and hosted native identity.
-- Reuse the existing credential epoch guard and native write receipts.
-- Change ONLY the fixture-origin predicate; never introduce a second
-- credential authority, enroll owners early, or certify an external head.
BEGIN;
DO $$
BEGIN
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.roleid
    WHERE r.rolname='paper_private_auth_runtime') THEN
    RAISE EXCEPTION 'Local private auth runtime still has members';
  END IF;
END $$;
CREATE OR REPLACE FUNCTION paper_credential_epoch.initial_native_webid_allowed(
  p_native uuid,p_old jsonb,p_webid text
) RETURNS boolean LANGUAGE sql STABLE STRICT SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $scope$
 SELECT p_old ? 'signupReservationId' AND NOT(p_old ? 'webId') AND EXISTS(
   SELECT 1 FROM paper_account_reservation_proof.reservations r
     JOIN paper_account_candidate.accounts a ON a.account_id=r.v4_account_id AND a.provider_id=r.v4_provider_id
     JOIN paper_account_candidate.signup_operations o ON o.operation_id=r.v4_operation_id AND o.account_id=a.account_id
     JOIN paper_dataset_admin_proof.claims c ON c.reservation_id=r.reservation_id
   WHERE r.native_account_id=p_native AND r.reservation_id::text=p_old->>'signupReservationId'
     AND r.username=p_old->>'username' AND r.expected_webid=p_webid
     AND r.state='side_effects_started' AND r.native_identity_started_at IS NOT NULL
     AND r.native_webid_attached_at IS NULL AND r.lease_expires_at<=clock_timestamp()
     AND a.state='reserved' AND a.generation=1 AND a.webid IS NULL
     AND o.state='reconciliation_required' AND o.generation=2 AND o.may_have_side_effects
     AND c.state='created' AND c.owner_webid=p_webid
     AND c.creation_receipt_sha256 IS NOT NULL AND c.creation_qualification_sha256 IS NOT NULL
 );
$scope$;
REVOKE ALL ON FUNCTION paper_credential_epoch.initial_native_webid_allowed(uuid,jsonb,text) FROM PUBLIC;
COMMIT;
