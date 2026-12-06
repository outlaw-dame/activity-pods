# Native storage device reattachment qualification — NONACTIVATED

The existing native initial-generation layout records Linux st_dev,
inode, owner UID and mode for each physical directory and file. A block
device attachment may change st_dev even on the same unchanged
filesystem. Inodes are unique only within that filesystem, so ignoring
device changes at restart would permit substitution. This change does
not change any native gate, runtime image, issuer, SQL role, or signed
authorization contract.

The disposable GitHub-hosted native Jena fixture now places its actual
source on a fresh ext4 loop device (the existing LUKS2 destination is
separate). It runs the existing native creation, TLS, recovery, scoped
copy, signed readback and negative tests, then obtains exact native
inspection and the original layout digest. Only public fixture issuer
material, dataset/reservation IDs and template are retained in private
scratch files. Remove the writer and its disposable Docker volume
before unmounting the source. Protect the original block device
read-only, remount with no journal replay, and measure the scoped
physical inventory and contents. Reattach the same backing file using
a different readonly loop device, detach the original before mounting,
and repeat. Both measurements use the existing protected layout hash
as an external pin, require matching file paths/inodes/owners/modes,
same-volume files, exact directory inventories and scoped journal and
configuration bytes; bounded 128 KiB streaming, 400 files, 2 GiB and
90 second elapsed budget. No write or Jena open by the diagnostic.
A complete content digest must agree, while the observed layout/device
must differ. The original native gate must specifically refuse the
relocated volume, not merely fail to launch a container. The baseline
must pass before reattachment. The existing encrypted destination
recovery proof still runs afterward.

The host diagnostic is not a new admission mechanism. Its result always
denies restart and generation-transition authorization. It compares
observed scoped bytes and metadata, not physical provider provenance:
a byte-for-byte filesystem clone can have the same inodes/content.
Its pinned digest must come from outside the inspected filesystem.
No independently authenticated provider attachment, rollback protection,
global generation sequencing, trusted clock, power-loss certification,
or independent custody is established by a disposable same-host loop
test. It does not certify a whole volume or restored Jena state.

Before supporting any live reattachment, require an independently
retained source checkpoint and provider-authenticated attachment
lineage, an exclusive writer fence and a nonrewindable generation
high-water check. Reuse the existing reservation authority and
independent witness contracts; do not rewrite the historical layout,
registration, event or seal or weaken the strict restart check.
A new-generation authorization must not treat an old creation event
as a new native commit. Live independent infrastructure remains
unavailable. No production deployment or signup activation.
