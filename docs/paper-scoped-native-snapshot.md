# Scoped stopped-volume snapshot acquisition — nonactivated candidate

This is a bounded, read-only source acquisition and destination readback
contract for the exact qualified initial-generation Jena candidate, not
a storage-provider snapshot API or independently certified storage lineage.

The existing native inspector accepts an optional snapshot UUID. It holds
the source's shared lock (refuses current writer), requires read-only
/fuseki and a distinct writable /snapshot mount with no nested mounts,
rejects same-device alias/ancestor mount roots, and exclusively locks
the destination. It verifies the historical original intent, both
durable slots, exact configured data/ACL/mirror layout, configuration,
registration, event and seal before copying. No HTTP/SQL or provisioning,
data or TLS credentials. The source and destination must be exclusively
administered during the operation; locks are advisory.

Only the selected dataset's physical initial-generation files and its
exact scoped journal/configuration records are copied. No system store,
global credentials or other dataset data. Stream through a 128 KiB
buffer; maximum 400 files, 2 GiB logical content, 90 second elapsed
budget checked between operations. Sparse file allocation is not
preserved; the destination must provision enough capacity. No automatic
retry or cleanup/adoption of a partial copy. The private output namespace
is created exclusively. Each file and parent directory is forced; exact
source content hashes, stable metadata and the protected layout are
rechecked before the manifest is published. The manifest is bounded
canonical TSV, domain paper.dataset.scoped-snapshot.v1, exact snapshot,
service, generation, dataset, reservation, ticket and assembler IDs,
then sorted relative file path, byte length and SHA-256 for each file.
The manifest digest is returned separately; capture is not successful
merely because a partial manifest exists. No content or secret logging.

A separate readback process mounts only the destination, read-only, and
takes the shared destination lock. Given the expected snapshot ID and
manifest hash from a trusted channel, it verifies exact manifest bytes,
scope grammar, bounded exact inventory, individual file content hashes,
regular files, owner-private modes, stable metadata and no alias/extra
files. It does not open Jena or use storage credentials. A copied
configuration and its staged alias are separate files in this evidence
bundle, not a bootable Jena volume; never restore it as one. Verification
is local readback, not receipt issuance or account completion.

The real container fixture exercises stopped source and separate
destination, wrong reservation, writable source, alias destination,
same snapshot replay, wrong expected digest, writable readback, modified,
missing and extra destination files. It uses disposable Docker volumes
under one CI administrator. It is not independent administration or
a real storage-provider snapshot and does not certify privileged
rollback, hardware/power-loss, trusted clock or physical commit time.
A separately administered acquisition service must authenticate the
source mount/volume identity, bind the manifest digest to a signed
independent acquisition statement and current observation authorization,
and prove immutable custody. No production activation or archive writes.

## Readback hardening

Readback additionally checks that the copied generation equals the scoped
service/generation, both intent slots agree, both configuration copies
agree, and registration binds the exact configuration/layout hashes;
local event and seal digests must link back to registration. It checks
the layout file inventory, rechecks readback metadata and elapsed budget,
and rejects a rehashed manifest with a contradictory generation. These
cross-record checks supplement the trusted manifest digest, not replace
historical issuer signature validation or independently authenticated
source identity. A privileged party could fabricate a self-consistent
bundle; the next signed acquisition boundary must address this trust.
