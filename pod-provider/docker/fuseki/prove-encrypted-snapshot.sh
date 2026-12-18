#!/usr/bin/env bash
# Disposable GitHub-hosted Linux fixture only. Never run on an existing
# data volume. All destructive tools target a newly allocated loop device.
set -euo pipefail
umask 077
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_OS:-}" == Linux &&
   "${RUNNER_ENVIRONMENT:-}" == github-hosted &&
   "${PAPER_ENCRYPTED_SNAPSHOT_REHEARSAL:-}" == confirmed &&
   "${PAPER_NATIVE_GATE_PROOF:-}" == confirmed &&
   "${PAPER_AUTHORIZED_SNAPSHOT_PROOF:-}" == confirmed ]]
[[ -d "${RUNNER_TEMP:?}" && -d /dev/shm ]]
for cmd in cryptsetup losetup mkfs.ext4 mount umount mountpoint blockdev docker; do command -v "$cmd" >/dev/null; done
work="$(mktemp -d "$RUNNER_TEMP/paper-encrypted.XXXXXXXX")"
key=""; wrong=""; loop=""; mapper_owned=false; mapper="paper-ci-${work##*.}"
backing="$work/fixture.luks"
mountdir="$work/mount"
source_backing="$work/source.ext4"
source_mount="$work/source-mount"
source_loop=""; relocated_loop=""
cleanup(){
  local rc=$?
  trap - EXIT
  set +e
  if [[ -d "$mountdir" ]] && mountpoint -q "$mountdir"; then
    sudo umount "$mountdir" || rc=1
  fi
  if [[ "$mapper_owned" == true && -e "/dev/mapper/$mapper" ]] && ! mountpoint -q "$mountdir"; then
    sudo cryptsetup close "$mapper" || rc=1
  fi
  if [[ -n "$loop" ]] && ! mountpoint -q "$mountdir" && [[ ! -e "/dev/mapper/$mapper" ]]; then
    if [[ "$(sudo losetup -n -O BACK-FILE "$loop")" == "$backing" ]]; then
      sudo losetup -d "$loop" || rc=1
    else
      rc=1
    fi
  fi
  if mountpoint -q "$source_mount"; then
    sudo umount "$source_mount" || rc=1
  fi
  if ! mountpoint -q "$source_mount"; then
    for device in "$source_loop" "$relocated_loop"; do
      [[ -n "$device" ]] || continue
      if [[ "$(sudo losetup -n -O BACK-FILE "$device")" == "$source_backing" ]]; then
        sudo losetup -d "$device" || rc=1
      else
        rc=1
      fi
    done
  fi
  [[ -z "$key" ]] || rm -f -- "$key"
  [[ -z "$wrong" ]] || rm -f -- "$wrong"
  # Never recursively delete a potentially still-mounted filesystem.
  if ! mountpoint -q "$mountdir" && ! mountpoint -q "$source_mount" &&
     [[ ! -e "/dev/mapper/$mapper" && -z "$(sudo losetup -j "$source_backing")" ]] &&
     [[ -z "$loop" || -z "$(sudo losetup -j "$backing")" ]]; then
    rm -rf -- "$work"
  else
    rc=1
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
key="$(mktemp /dev/shm/paper-ci-key.XXXXXXXX)"
wrong="$(mktemp /dev/shm/paper-ci-wrong.XXXXXXXX)"
head -c 32 /dev/urandom > "$key"
head -c 32 /dev/urandom > "$wrong"
mkdir "$mountdir"
# Native copies materialize sparse Jena indexes. Cover the full 2 GiB
# admitted logical limit plus encryption/filesystem and metadata slack.
truncate -s 3G "$backing"
loop="$(sudo losetup --find --show "$backing")"
[[ "$loop" =~ ^/dev/loop[0-9]+$ ]]
[[ "$(sudo losetup -n -O BACK-FILE "$loop")" == "$backing" ]]
[[ ! -e "/dev/mapper/$mapper" ]]
mapper_owned=true
sudo cryptsetup luksFormat --type luks2 --batch-mode --key-file "$key" \
  --pbkdf argon2id --pbkdf-memory 32768 --pbkdf-parallel 1 --iter-time 100 "$loop"
sudo cryptsetup isLuks "$loop"
sudo cryptsetup open --key-file "$key" "$loop" "$mapper"
sudo mkfs.ext4 -q -m 0 "/dev/mapper/$mapper"
sudo mount -o nodev,nosuid,noexec "/dev/mapper/$mapper" "$mountdir"
sudo mkdir -m 700 "$mountdir/evidence"
[[ "$(df -B1 --output=avail "$mountdir" | tail -1 | tr -d ' ')" -ge 2200000000 ]]
export PAPER_ENCRYPTED_SNAPSHOT_DIR="$mountdir/evidence"
export PAPER_ENCRYPTED_SNAPSHOT_RECEIPT="$work/receipt"
# Use a real block-backed source for the existing full Jena acceptance.
# Keep the source distinct from the encrypted evidence destination.
mkdir "$source_mount"
truncate -s 3G "$source_backing"
source_loop="$(sudo losetup --find --show "$source_backing")"
[[ "$source_loop" =~ ^/dev/loop[0-9]+$ && "$source_loop" != "$loop" ]]
[[ "$(sudo losetup -n -O BACK-FILE "$source_loop")" == "$source_backing" ]]
sudo mkfs.ext4 -q -m 0 "$source_loop"
sudo mount -o nodev,nosuid,noexec "$source_loop" "$source_mount"
sudo mkdir -m 700 "$source_mount/storage"
export PAPER_REATTACH_SOURCE_DIR="$source_mount/storage"
export PAPER_REATTACH_SOURCE_RECEIPT="$work/source-receipt.json"
node pod-provider/backend/scripts/proof-hosted-fuseki-role-image.mjs
[[ -f "$PAPER_REATTACH_SOURCE_RECEIPT" ]]
[[ -f "$PAPER_ENCRYPTED_SNAPSHOT_RECEIPT" ]]
read -r snapshot digest extra < "$PAPER_ENCRYPTED_SNAPSHOT_RECEIPT"
[[ "$snapshot" =~ ^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$ &&
   "$digest" =~ ^[a-f0-9]{64}$ && -z "$extra" ]]
# Close the actual block device and reopen; no memory-only copy can pass.
sudo umount "$mountdir"
sudo cryptsetup close "$mapper"
[[ ! -e "/dev/mapper/$mapper" ]]
# Use --test-passphrase so a failed negative test cannot create a mapping.
if sudo cryptsetup open --test-passphrase --key-file "$wrong" "$loop"; then
  echo 'Wrong disposable encryption key accepted' >&2
  exit 1
fi
sudo cryptsetup open --readonly --key-file "$key" "$loop" "$mapper"
[[ "$(sudo blockdev --getro "/dev/mapper/$mapper")" == 1 ]]
sudo mount -o ro,noload,nodev,nosuid,noexec "/dev/mapper/$mapper" "$mountdir"
output="$(docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,size=16m \
  --mount "type=bind,src=$mountdir/evidence,dst=/snapshot,readonly" \
  --entrypoint /bin/sh paper-authorized-snapshot:ci /opt/paper/hosted-native-snapshot-verify.sh "$snapshot" "$digest")"
[[ "$output" == "PAPER_SCOPED_SNAPSHOT_VERIFIED $digest" ]]
echo 'ENCRYPTED_NATIVE_SNAPSHOT actualJena=true luks2=true closedMapping=true wrongKeyRefused=true readOnlyBlockDevice=true exactManifestRecovered=true disposableKey=true independentCustody=false powerLossCertified=false'
# Whole-volume checkpoint: include filesystem metadata and unallocated
# blocks, unlike the scoped snapshot manifest. Only on the exact newly
# created, unmounted, kernel-readonly 3 GiB loop device in this fixture.
checkpoint_boundary(){
  local device="$1" major_minor
  [[ "$device" =~ ^/dev/loop[0-9]+$ && "$device" != "$loop" ]] || return 1
  [[ -b "$device" && ! -L "$device" ]] || return 1
  [[ "$(sudo losetup -n -O BACK-FILE "$device")" == "$source_backing" ]] || return 1
  [[ "$(sudo losetup -j "$source_backing" | wc -l)" == 1 ]] || return 1
  [[ "$(sudo blockdev --getro "$device")" == 1 ]] || return 1
  [[ "$(sudo blockdev --getsize64 "$device")" == 3221225472 ]] || return 1
  major_minor="$(lsblk -dn -o MAJ:MIN "$device" | tr -d ' ')" || return 1
  [[ "$major_minor" =~ ^[0-9]+:[0-9]+$ ]] || return 1
  awk -v dev="$major_minor" '$3==dev {found=1} END {exit found?1:0}' /proc/self/mountinfo
}
whole_checkpoint(){
  local device="$1" result hash
  checkpoint_boundary "$device" || return 1
  # Bounded streaming read; no raw bytes, hash or filename logged.
  result="$(sudo timeout --kill-after=5s 120s sha256sum -- "$device")" || return 1
  hash="${result%% *}"
  [[ "$hash" =~ ^[a-f0-9]{64}$ && "$hash" != "$(printf '%064d' 0)" ]] || return 1
  checkpoint_boundary "$device" || return 1
  printf '%s\n' "$hash"
}
# First establish exact unchanged native evidence on the original device
# with kernel readonly protection, after all writer containers exited.
if checkpoint_boundary "$source_loop"; then
  echo 'Writable mounted checkpoint source unexpectedly admitted' >&2
  exit 1
fi
sudo umount "$source_mount"
if checkpoint_boundary "$source_loop"; then
  echo 'Writable unmounted checkpoint source unexpectedly admitted' >&2
  exit 1
fi
sudo blockdev --setro "$source_loop"
[[ "$(sudo blockdev --getro "$source_loop")" == 1 ]]
original_checkpoint="$(whole_checkpoint "$source_loop")"
printf '%s\n' "$original_checkpoint" > "$work/whole-volume-checkpoint"
sudo mount -o ro,noload,nodev,nosuid,noexec "$source_loop" "$source_mount"
python3 pod-provider/docker/fuseki/prove-native-reattachment.py before "$PAPER_REATTACH_SOURCE_DIR" "$PAPER_REATTACH_SOURCE_RECEIPT" "$work/source-before.json"
if checkpoint_boundary "$source_loop"; then
  echo 'Mounted readonly checkpoint source unexpectedly admitted' >&2
  exit 1
fi
sudo umount "$source_mount"
# Allocate a different readonly loop while the original readonly handle
# still exists. Detach the old one BEFORE mounting the same filesystem.
relocated_loop="$(sudo losetup --find --show --read-only "$source_backing")"
[[ "$relocated_loop" =~ ^/dev/loop[0-9]+$ && "$relocated_loop" != "$source_loop" && "$relocated_loop" != "$loop" ]]
[[ "$(sudo losetup -n -O BACK-FILE "$relocated_loop")" == "$source_backing" &&
   "$(sudo blockdev --getro "$relocated_loop")" == 1 ]]
sudo losetup -d "$source_loop"
source_loop=""
[[ "$(sudo losetup -j "$source_backing" | wc -l)" == 1 ]]
relocated_checkpoint="$(whole_checkpoint "$relocated_loop")"
[[ "$relocated_checkpoint" == "$(cat "$work/whole-volume-checkpoint")" ]]
echo 'NATIVE_WHOLE_VOLUME_CHECKPOINT actualBlockDevice=true kernelReadonly=true unmounted=true exactWholeVolumeBytes=true sameBackingAfterReattachment=true writableRefused=true mountedRefused=true independentHighWater=false generationActivated=false'
sudo mount -o ro,noload,nodev,nosuid,noexec "$relocated_loop" "$source_mount"
python3 pod-provider/docker/fuseki/prove-native-reattachment.py after "$PAPER_REATTACH_SOURCE_DIR" "$PAPER_REATTACH_SOURCE_RECEIPT" "$work/source-before.json"
