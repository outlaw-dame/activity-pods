# Independently administered acquisition infrastructure — reference qualification

No provider migration is approved by this change. Keep Railway application
services, PostgreSQL authority, native Jena, existing signed grant and
archive verification unchanged. Do not attach or move the existing
Railway volume. The current provider cannot demonstrate the required
provider-enforced readonly source and separate acquisition destination
using its documented single-volume and same-service restore mechanisms.

## Candidate assessment

Google Compute Engine zonal Persistent Disk (standard, balanced or SSD)
provides a documented provider READ_ONLY attachment mode. The same disk
cannot concurrently have a READ_WRITE attachment; same-zone restriction
applies. Device name is reflected in /dev/disk/by-id/google-*. Pin the
numeric disk and VM IDs, not only display names; check CMEK, exact source,
attachment mode and sole consumer through authenticated Compute API.
References:
- https://docs.cloud.google.com/compute/docs/disks/attach-disks
- https://docs.cloud.google.com/compute/docs/disks/sharing-disks-between-vms
- https://docs.cloud.google.com/compute/docs/disks/disk-symlinks
- https://docs.cloud.google.com/compute/docs/disks/customer-managed-encryption
- https://docs.cloud.google.com/compute/docs/instances/verifying-instance-identity

AWS EBS supports cross-account encrypted snapshot copies with a separate
customer-managed key and volume-to-NVMe serial mapping. This is a viable
alternative; a restored disk has a different physical identity and must
not be substituted into the current inode/device-bound generation
contract. EBS attachment and OS-only readonly controls require their own
qualification. Do not assume a snapshot copy's volume ID proves original
lineage: https://docs.aws.amazon.com/ebs/latest/userguide/ebs-copy-snapshot.html
and https://docs.aws.amazon.com/ebs/latest/userguide/identify-nvme-ebs-device.html

Scaleway supports Block Storage snapshots and restore. Provider-enforced
readonly attachment and independent access boundary are not demonstrated
by the reviewed docs: https://www.scaleway.com/en/developers/api/block
Hetzner explicitly does not provide snapshots/backups of Cloud Volumes:
https://docs.hetzner.com/cloud/volumes/overview/
Azure managed disk snapshots are readonly point-in-time copies; restored
disk lineage and actual readonly attachment need separate qualification:
https://learn.microsoft.com/en-us/azure/virtual-machines/linux/snapshot-copy-managed-disk

Storj compliance-mode versioned S3 Object Lock remains an archive
candidate, not a substitute for the block acquisition host:
https://storj.dev/dcs/api/s3/object-lock
Use only the existing exact-version receipt and permit-gated verifier.
Do not upload full Pod data to an immutable archive by default. Retain
the minimum signed witness/authorization evidence and digests.

## Reference preflight (read-only, not yet live qualified)

The new standard-library Python helper is deliberately outside the
application/runtime images. It invokes only gcloud compute disks describe
and instances describe with explicit project/zone and operator-pinned
numeric IDs, checks the sole readonly nonboot attachment with autoDelete
false and exact CMEK name, corroborates the local metadata instance ID,
then resolves the expected device symlink and requires whole-disk ext4,
kernel block readonly, matching major/minor and a readonly/no-journal-replay
mount with nodev,nosuid,noexec and no child mounts. Repeat inventory and
local checks before returning. Synthetic tests qualify refusal grammar,
not the actual provider.

Run on a separately controlled GCE acquisition VM, with trusted SDK,
TLS/credential configuration and read-only identity (compute.disks.get,
compute.instances.get), no provisioning credentials or write roles.
Independently validate a Google-signed full instance identity token
against a fresh verifier audience and pinned instance ID. A metadata
numeric ID alone is not a cryptographic attestation. Do not let the
provisioning service control host IAM, disk attach/detach, KMS or key
handoff. No raw host credentials enter the acquisition container.
Keep its existing fixed entrypoint and separately pinned local mount
identities. Preflight is not atomic with dispatch; an independent
operator must fence attachment changes throughout acquisition.

A first disposable live test should create only synthetic single-tenant
data in the selected provider, using a separate operator-controlled
project and compatible VM/PD type. Stop Jena cleanly and detach the
writer before attaching the same original disk readonly to the
acquisition VM. Verify mount identity and generation markers; the
existing device/inode layout proof may refuse cross-host device changes,
which must be treated as a real lineage blocker, never bypassed.
Use a separate encrypted destination and existing signed readback.
Refuse another attached consumer, writable disk, wrong IDs, wrong key,
wrong generation, failed stop or restore. Demonstrate independent IAM,
keys and clock, then measure recovery on actual storage. A copied or
restored volume requires a separately authorized generation transition
and is not interchangeable with the original disk. No live Pod data
or paid resources have been provisioned.

The reference script is neither an admission token nor a witness.
It returns false for independent custody, physical commit certification
and completion. A successful live test still requires independent
administration, trusted clock and durability certification, immutable
custody, authorized generation transitions and canonical completion.
Production remains closed.

## Provider-signed instance identity

The independent verifier now has a reference Node executable in
`pod-provider/backend/scripts/qualify-gce-signed-instance.mjs`, using the
existing locked JOSE dependency. It verifies RS256 against Google's fixed
HTTPS JWKS endpoint. No untrusted token can choose the key source. Require
the exact issuer, service-account subject/authorized party, verified email,
project ID and number, zone, numeric instance ID (preserved as a string),
instance name, and creation timestamp in the full Google Compute Engine
identity claim. Refuse stale tokens, future issuance, untrusted or injected
keys, malformed claims and substituted identities. Verification is deliberately
outside the native acquisition and production application images.

The independent operator chooses the existing acquisition challenge and exact
signed acquisition authorization SHA-256 before obtaining the VM token; the
expected audience is `urn:paper:acquisition-vm:v1:<challenge>:<authorizationSha256>`.
Request a fresh metadata identity token with format=full on the selected VM,
pass it only via a secure channel to the independent verifier (not logs or
command-line arguments), and pipe its bytes to the executable. Positional
arguments are project ID, project number, zone, instance name, instance ID,
service account numeric ID, challenge, authorization SHA-256 and operator
challenge-issued Unix seconds. The operator must independently pin all values;
never derive them from the token or a host-supplied assertion. The 120-second
local freshness bound is not a consumed nonce or a certified clock.

Combine this check with the existing provider inventory and kernel readonly
preflight; the token does not identify an attached volume or attest its content.
A verified token proves the provider signed the selected instance claims, not
that the application runs approved code or that its administrator is independent.
The synthetic RSA fixture exercises actual signature checking and refusal,
not live Google-issued token validation. Independent provider access, attachment
fencing, key custody and actual acquisition remain prerequisites. See
https://docs.cloud.google.com/compute/docs/instances/verifying-instance-identity
and https://developers.google.com/identity/openid-connect/openid-connect.
