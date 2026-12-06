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
  [[ -z "$key" ]] || rm -f -- "$key"
  [[ -z "$wrong" ]] || rm -f -- "$wrong"
  # Never recursively delete a potentially still-mounted filesystem.
  if ! mountpoint -q "$mountdir" && [[ ! -e "/dev/mapper/$mapper" ]] &&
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
node pod-provider/backend/scripts/proof-hosted-fuseki-role-image.mjs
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
