-- NONACTIVATED hosted-staging candidate. Apply only in a dedicated
-- disposable hosted proof database after pg-preaccount-reservations.sql.
-- Never apply to the original fixture harness or a production database.
-- Reuse the same ledger and transaction/fencing functions; expose only
-- provider/app-scoped pre-completion wrappers to the new coordinator role.
BEGIN;
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_auth_members m
    JOIN pg_catalog.pg_roles r ON r.oid = m.roleid
    WHERE r.rolname IN ('paper_account_proof_worker', 'paper_account_proof_issuer')
  ) THEN
    RAISE EXCEPTION 'Fixture reservation roles still have members';
  END IF;
END;
$$;

CREATE ROLE paper_account_precompletion_worker NOLOGIN
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE paper_account_hosted_issuer NOLOGIN
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

-- The old fixture roles cannot access hosted reservation state.
-- Leave the existing function installed for future reviewed evidence-bound
-- admission, but delegate its execution to NO hosted runtime role.
REVOKE ALL ON SCHEMA paper_account_reservation_proof FROM paper_account_proof_worker, paper_account_proof_issuer;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA paper_account_reservation_proof
  FROM paper_account_proof_worker, paper_account_proof_issuer;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA paper_account_reservation_proof FROM PUBLIC;

-- Operator-owned scope, not another account ledger. A helper cannot
-- add an app, choose a different provider, or increase its approved quota.
CREATE TABLE paper_account_reservation_proof.hosted_reservation_scopes (
  login_name name NOT NULL,
  provider_id text NOT NULL CHECK (
    length(provider_id) BETWEEN 10 AND 256 AND provider_id ~ '^https://[a-z0-9.-]+/provider$'
  ),
  -- Exact existing approved-app SHA-256 scope, not a raw OAuth URL.
  app_client_id text NOT NULL CHECK (app_client_id ~ '^[a-f0-9]{64}$'),
  daily_limit integer NOT NULL CHECK (daily_limit BETWEEN 1 AND 100000),
  PRIMARY KEY (login_name, provider_id, app_client_id)
);
REVOKE ALL ON TABLE paper_account_reservation_proof.hosted_reservation_scopes FROM PUBLIC;
GRANT USAGE ON SCHEMA paper_account_reservation_proof TO paper_account_precompletion_worker, paper_account_hosted_issuer;

CREATE FUNCTION paper_account_reservation_proof.hosted_scope_quota(p_provider text, p_app text)
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE approved integer;
BEGIN
  SELECT s.daily_limit INTO approved
  FROM paper_account_reservation_proof.hosted_reservation_scopes s
  WHERE s.login_name = session_user AND s.provider_id = p_provider AND s.app_client_id = p_app
  FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Hosted reservation scope denied' USING ERRCODE = '42501';
  END IF;
  RETURN approved;
END;
$$;

CREATE FUNCTION paper_account_reservation_proof.hosted_reserve(
  p_provider text, p_app text, p_key_hash bytea, p_request_hash bytea,
  p_username text, p_expected_webid text, p_daily_limit integer, p_lease_seconds integer
) RETURNS TABLE(outcome text, reservation_id uuid, fence_token uuid, lease_expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE approved integer;
BEGIN
  approved := paper_account_reservation_proof.hosted_scope_quota(p_provider, p_app);
  IF p_daily_limit IS NULL OR p_daily_limit < 1 OR p_daily_limit > approved THEN
    RAISE EXCEPTION 'Hosted reservation quota denied' USING ERRCODE = '42501';
  END IF;
  RETURN QUERY SELECT * FROM paper_account_reservation_proof.reserve(
    p_provider, p_app, p_key_hash, p_request_hash, p_username, p_expected_webid,
    p_daily_limit, p_lease_seconds);
END;
$$;

CREATE FUNCTION paper_account_reservation_proof.hosted_start_side_effects(
  p_provider text, p_app text, p_key_hash bytea, p_reservation uuid, p_fence uuid
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM paper_account_reservation_proof.hosted_scope_quota(p_provider, p_app);
  RETURN paper_account_reservation_proof.start_side_effects(
    p_provider, p_app, p_key_hash, p_reservation, p_fence);
END;
$$;

CREATE FUNCTION paper_account_reservation_proof.hosted_claim_signup_once(
  p_provider text, p_app text, p_key_hash bytea, p_fingerprint bytea,
  p_reservation uuid, p_dataset text, p_webid text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM paper_account_reservation_proof.hosted_scope_quota(p_provider, p_app);
  RETURN paper_account_reservation_proof.claim_signup_once(
    p_provider, p_app, p_key_hash, p_fingerprint, p_reservation, p_dataset, p_webid);
END;
$$;

CREATE FUNCTION paper_account_reservation_proof.hosted_dataset_binding_is_live(
  p_provider text, p_app text, p_reservation uuid, p_fence uuid,
  p_dataset text, p_webid text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM paper_account_reservation_proof.hosted_scope_quota(p_provider, p_app);
  RETURN paper_account_reservation_proof.dataset_binding_is_live(
    p_provider, p_app, p_reservation, p_fence, p_dataset, p_webid);
END;
$$;

CREATE FUNCTION paper_account_reservation_proof.hosted_dataset_claim_lease(
  p_provider text, p_app text, p_reservation uuid, p_fence uuid,
  p_dataset text, p_webid text
) RETURNS timestamptz
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM paper_account_reservation_proof.hosted_scope_quota(p_provider, p_app);
  RETURN paper_account_reservation_proof.dataset_claim_lease(
    p_provider, p_app, p_reservation, p_fence, p_dataset, p_webid);
END;
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA paper_account_reservation_proof FROM PUBLIC;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_reserve(
  text,text,bytea,bytea,text,text,integer,integer) TO paper_account_precompletion_worker;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_start_side_effects(
  text,text,bytea,uuid,uuid) TO paper_account_precompletion_worker;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_claim_signup_once(
  text,text,bytea,bytea,uuid,text,text) TO paper_account_precompletion_worker;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_dataset_binding_is_live(
  text,text,uuid,uuid,text,text) TO paper_account_hosted_issuer;
GRANT EXECUTE ON FUNCTION paper_account_reservation_proof.hosted_dataset_claim_lease(
  text,text,uuid,uuid,text,text) TO paper_account_hosted_issuer;
COMMIT;
