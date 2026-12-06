#!/usr/bin/env python3
"""Read-only reference qualification for a directly attached zonal GCE PD.
Not a provider migration, grant signer, cloud credential manager or receipt.
Run only on the separately administered acquisition host.
"""
import argparse
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from urllib.request import Request, build_opener, ProxyHandler

class Refused(ValueError):
    pass

def require(condition):
    if not condition:
        raise Refused("Acquisition source preflight refused")

def resource(value, kind, scope):
    require(isinstance(value, str))
    prefixes = ("https://www.googleapis.com/compute/v1/", "https://compute.googleapis.com/compute/v1/")
    for prefix in prefixes:
        if value.startswith(prefix):
            value = value[len(prefix):]
            break
    require(value == scope + "/" + kind)
    return value

def identifier(value):
    require(type(value) in (str, int) and re.fullmatch(r"[1-9][0-9]{0,19}", str(value)))
    return str(value)

def validate_inventory(disk, vm, pins):
    project, zone = pins["project"], pins["zone"]
    scope = f"projects/{project}/zones/{zone}"
    disk_kind, vm_kind = "disks/" + pins["disk"], "instances/" + pins["instance"]
    resource(disk["selfLink"], disk_kind, scope)
    resource(vm["selfLink"], vm_kind, scope)
    require(identifier(disk["id"]) == pins["disk_id"] and identifier(vm["id"]) == pins["instance_id"])
    require(disk["name"] == pins["disk"] and vm["name"] == pins["instance"])
    require(disk["status"] == "READY" and vm["status"] == "RUNNING")
    require(disk["type"] in [prefix + scope + "/diskTypes/" + t
                            for prefix in ("https://www.googleapis.com/compute/v1/", "https://compute.googleapis.com/compute/v1/", "")
                            for t in ("pd-standard", "pd-balanced", "pd-ssd")])
    require(disk.get("diskEncryptionKey", {}).get("kmsKeyName") == pins["kms_key"])
    users = disk.get("users")
    require(isinstance(users, list) and len(users) == 1)
    resource(users[0], vm_kind, scope)
    # Reject writable attachment, boot disk, auto-delete, name collisions,
    # or a disk alias to a different resource. Never infer by display name.
    attachments = vm["disks"]
    require(isinstance(attachments, list) and len(attachments) <= 128)
    selected = [a for a in attachments if a.get("deviceName") == pins["device"]]
    require(len(selected) == 1)
    a = selected[0]
    resource(a["source"], disk_kind, scope)
    require(a.get("mode") == "READ_ONLY" and a.get("type") == "PERSISTENT"
            and a.get("boot") is False and a.get("autoDelete") is False)
    # The source must appear exactly once, not under another device name.
    matches = [x for x in attachments if isinstance(x.get("source"), str)
               and x["source"].endswith("/" + scope + "/" + disk_kind)]
    # gcloud may return a relative resource as well as a selfLink.
    matches.extend(x for x in attachments if x.get("source") == scope + "/" + disk_kind)
    require(len(matches) == 1 and matches[0] is a)
    return True

def command(args):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=20, check=True)
    require(0 < len(result.stdout) <= 1024 * 1024)
    return result.stdout

def inventory(p):
    common = ["gcloud", "--quiet", "--project", p["project"], "compute"]
    suffix = ["--zone", p["zone"], "--format=json"]
    return (json.loads(command(common + ["disks", "describe", p["disk"]] + suffix)),
            json.loads(command(common + ["instances", "describe", p["instance"]] + suffix)))

def metadata_instance():
    # Corroborating local identity only. Independently validate a full,
    # audience-bound Google-signed VM identity token outside this tool.
    opener = build_opener(ProxyHandler({}))
    request = Request("http://169.254.169.254/computeMetadata/v1/instance/id",
                      headers={"Metadata-Flavor": "Google"})
    with opener.open(request, timeout=3) as response:
        require(response.geturl() == request.full_url and response.headers.get("Metadata-Flavor") == "Google")
        return identifier(response.read(128).decode("ascii").strip())

def validate_mount(record, expected_target, major_minor):
    require(record.get("target") == expected_target and record.get("fstype") == "ext4")
    require(record.get("maj:min") == major_minor)
    require(not record.get("children"))
    options = set(record["options"].split(","))
    require({"ro", "nodev", "nosuid", "noexec"} <= options and "rw" not in options)
    require("noload" in options or "norecovery" in options)
    return True

def local_source(p):
    mount = p["mountpoint"]
    require(mount.startswith("/") and mount != "/" and str(Path(mount).resolve(strict=True)) == mount)
    device = Path("/dev/disk/by-id/google-" + p["device"])
    require(device.is_symlink())
    actual = device.resolve(strict=True)
    require(str(actual).startswith("/dev/"))
    info = actual.stat()
    require(stat.S_ISBLK(info.st_mode))
    # Whole-disk ext4 only; no LVM or partition guessing in this reference.
    require(command(["lsblk", "-dn", "-o", "TYPE", str(actual)]).strip() == b"disk")
    require(command(["blockdev", "--getro", str(actual)]).strip() == b"1")
    require(os.stat(mount).st_dev == info.st_rdev)
    mm = f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"
    records = json.loads(command(["findmnt", "--json", "--submounts", "--mountpoint", mount, "-o",
                                  "TARGET,SOURCE,FSTYPE,OPTIONS,MAJ:MIN"]))["filesystems"]
    require(len(records) == 1)
    validate_mount(records[0], mount, mm)
    return (info.st_rdev, str(actual), os.stat(mount).st_ino)

def preflight(p):
    require(metadata_instance() == p["instance_id"])
    disk, vm = inventory(p)
    validate_inventory(disk, vm, p)
    local = local_source(p)
    # No cache: repeat provider and local observations, fail closed on
    # identity/attachment changes. Not atomic with future capture.
    disk2, vm2 = inventory(p)
    validate_inventory(disk2, vm2, p)
    require(metadata_instance() == p["instance_id"] and local_source(p) == local)
    return {"outcome": "gce_readonly_source_preflight_passed",
            "providerInventoryMatched": True, "kernelReadonlyMatched": True,
            "independentCustodyCertified": False, "physicalCommitCertified": False,
            "canonicalCompletionAuthorized": False}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for n in ("project", "zone", "disk", "disk-id", "instance", "instance-id",
              "device", "kms-key", "mountpoint"):
        parser.add_argument("--" + n, required=True)
    p = vars(parser.parse_args())
    try:
        for n in ("project", "zone", "disk", "instance", "device"):
            require(re.fullmatch(r"[a-z][a-z0-9-]{0,62}", p[n]))
        for n in ("disk_id", "instance_id"):
            identifier(p[n])
        require(re.fullmatch(r"projects/[a-z0-9-]+/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]+/cryptoKeys/[A-Za-z0-9_-]+(?:/cryptoKeyVersions/[1-9][0-9]*)?", p["kms_key"]))
        print(json.dumps(preflight(p), separators=(",", ":")))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print("Acquisition source preflight refused", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
