# Papel hosted account recovery: current plan

Replaces the Dec 3 handoff in mastopod-federation-architecture#239 (closed as superseded). Production signup stays
**CLOSED** behind mastopod-federation-architecture#186. Checkpoint: 2026-12-21.

## Where staging is

- Hosted staging runs `pod-backend` from activity-pods master through "Pod provider delivery". Signup is open only
  under the signed hosted-staging authorization (#335), and every other production deployment is closed.
- Stores: patched Oxigraph is the only RDF primary and Valkey serves every Redis route (see
  `pod-provider/oxigraph/README.md`, `docs/valkey-migration.md`). Fuseki is retired with its volume retained.
- CI qualifies independent Oxigraph volume recovery (#653). Staging recovery testing is still open.
- OAuth grants, refresh tokens and browser sessions in staging live in Valkey only. The Postgres OAuth epoch policy
  (`utils/oauth-pg-epoch-policy.mts`) and the external restore witness (`docs/paper-oauth-external-pitr-witness.md`)
  are source-gated to `NODE_ENV=test`, so a rewind of staging stores can resurrect revoked access today.

## Order of work

1. **Closed-release boot proof** (`.github/workflows/paper-closed-release-boot.yml`): real backend image, production
   mode, no staging authorization, Oxigraph and Valkey. Proves closed signup and OIDC signing-key continuity across
   restarts. Then retire the Fuseki-era `local-provider` job in mastopod `deploy/paper-staging`.
2. **Independent staging witness**: Railway project `papel-restore-witness` (separate from `papel-staging`), PG18 with
   PITR, witness schema v1–v7 and its restricted roles. Receipts go to the Storj bucket under S3 Object Lock
   COMPLIANCE, with keys created and stored by the operator only.
3. **Hosted-staging witness integration**: activate the PG epoch policy and witness reader only under a verified
   hosted-staging authorization, the same way signup opens. Test-only and production gates are unchanged. Requires
   owner review before merge: the gate comments require a reviewed integration to replace them.
4. **One-account restore rehearsal**: on restored copies (never live staging services), create an account, grant an
   app, revoke the grant, then restore Postgres, Oxigraph and Valkey to before the revocation. Old access tokens,
   refresh tokens, browser sessions and signed PDS writes must stay refused, and the owner must be able to consent
   again with a fresh epoch.
5. **#186**: record what steps 1–4 prove against its items. Independent human security review and DID/PLC key custody
   remain owner actions.

## Not part of this plan

Password reset already exists (`auth.resetPassword`). Production activation, and any change to `release`, stays with
#186.
