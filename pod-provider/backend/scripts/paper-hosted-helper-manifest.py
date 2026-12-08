"""NONACTIVATED: distinguish the registry manifest from its config object."""
import hashlib
import json
import re
import sys
import tarfile
from pathlib import Path

DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def exact_object(raw, digest):
    if not DIGEST.fullmatch(digest):
        raise ValueError("object digest")
    if not 0 < len(raw) <= 1024 * 1024:
        raise ValueError("manifest size")
    # Some CLI versions append one presentation LF to raw registry bytes.
    # Accept only bytes hashing to the exact expected digest, not JSON reserialization.
    candidates = [raw, raw[:-1]] if raw.endswith(b"\n") else [raw]
    exact = next((b for b in candidates if "sha256:" + hashlib.sha256(b).hexdigest() == digest), None)
    if exact is None:
        raise ValueError("manifest bytes do not match digest")
    obj = json.loads(exact, object_pairs_hook=unique)
    if not isinstance(obj, dict) or type(obj.get("schemaVersion")) is not int or obj["schemaVersion"] != 2:
        raise ValueError("object schema")
    return exact, obj


def verify(raw, digest, config):
    if not DIGEST.fullmatch(config) or digest == config:
        raise ValueError("manifest and config must be distinct SHA-256 identities")
    exact, obj = exact_object(raw, digest)
    if obj.get("mediaType") not in TYPES:
        raise ValueError("not a single image manifest")
    def descriptor(value):
        return (isinstance(value, dict) and isinstance(value.get("digest"), str)
                and DIGEST.fullmatch(value["digest"]) and type(value.get("size")) is int
                and value["size"] > 0 and isinstance(value.get("mediaType"), str)
                and not value.get("urls"))
    c = obj.get("config")
    layers = obj.get("layers")
    if not descriptor(c) or c["digest"] != config or c["mediaType"] not in {
        "application/vnd.oci.image.config.v1+json", "application/vnd.docker.container.image.v1+json"
    } or not isinstance(layers, list) or not 1 <= len(layers) <= 128 or not all(map(descriptor, layers)):
        raise ValueError("manifest config or layers invalid")
    allowed_layers = {"application/vnd.oci.image.layer.v1.tar",
                      "application/vnd.oci.image.layer.v1.tar+gzip",
                      "application/vnd.oci.image.layer.v1.tar+zstd",
                      "application/vnd.docker.image.rootfs.diff.tar.gzip"}
    if any(layer["mediaType"] not in allowed_layers for layer in layers):
        raise ValueError("unsupported or foreign layer")
    return exact


def select(raw, digest):
    _, obj = exact_object(raw, digest)
    if obj.get("mediaType") in TYPES:
        return digest
    if obj.get("mediaType") not in {"application/vnd.oci.image.index.v1+json",
                                    "application/vnd.docker.distribution.manifest.list.v2+json"}:
        raise ValueError("unsupported registry root")
    entries = obj.get("manifests")
    if not isinstance(entries, list) or not 1 <= len(entries) <= 8:
        raise ValueError("index entries")
    selected, attestations = [], []
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("digest"), str) or not DIGEST.fullmatch(entry["digest"]) or entry["digest"] in seen or entry.get("urls") or entry.get("mediaType") not in TYPES or type(entry.get("size")) is not int or entry["size"] <= 0:
            raise ValueError("index descriptor")
        seen.add(entry["digest"])
        platform = entry.get("platform")
        if platform == {"architecture": "amd64", "os": "linux"}:
            selected.append(entry["digest"])
        elif platform == {"architecture": "unknown", "os": "unknown"}:
            annotations = entry.get("annotations")
            if not isinstance(annotations, dict) or annotations.get("vnd.docker.reference.type") != "attestation-manifest":
                raise ValueError("unrecognized index attachment")
            attestations.append(annotations.get("vnd.docker.reference.digest"))
        else:
            raise ValueError("unexpected image platform")
    if len(selected) != 1 or any(x != selected[0] for x in attestations):
        raise ValueError("ambiguous index or unbound attestation")
    return selected[0]


def archive_config(path):
    # Docker inspect Id is the config digest on the classic store, but
    # the target index/manifest digest with the newer containerd store.
    # Read only the bounded config bytes from a single-platform save.
    if Path(path).stat().st_size > 512 * 1024 * 1024:
        raise ValueError("archive size")
    with tarfile.open(path, "r:") as archive:
        members = archive.getmembers()
        if len(members) > 4096:
            raise ValueError("too many archive entries")
        def read(name):
            found = [member for member in members if member.name == name]
            if len(found) != 1 or not found[0].isfile() or not 0 < found[0].size <= 1024 * 1024:
                raise ValueError("archive metadata member")
            return archive.extractfile(found[0]).read()
        items = json.loads(read("manifest.json"), object_pairs_hook=unique)
        if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict):
            raise ValueError("archive platform count")
        name = items[0].get("Config")
        if not isinstance(name, str) or not re.fullmatch(r"(?:blobs/sha256/[a-f0-9]{64}|[a-f0-9]{64}\.json)", name):
            raise ValueError("archive config path")
        raw = read(name)
        digest = hashlib.sha256(raw).hexdigest()
        if digest not in (name.split("/")[-1], name.removesuffix(".json")):
            raise ValueError("archive config hash")
        obj = json.loads(raw, object_pairs_hook=unique)
        if not isinstance(obj, dict) or obj.get("os") != "linux" or obj.get("architecture") != "amd64" or not isinstance(obj.get("config"), dict) or obj["config"].get("User") != "1000:1000":
            raise ValueError("archive platform or user")
        return "sha256:" + digest


if __name__ == "__main__":
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "archive-config":
            print(archive_config(sys.argv[2]))
            sys.exit(0)
        if len(sys.argv) == 4 and sys.argv[1] == "select":
            path = Path(sys.argv[2])
            if path.stat().st_size > 1024 * 1024:
                raise ValueError("index size")
            print(select(path.read_bytes(), sys.argv[3]))
            sys.exit(0)
        if len(sys.argv) != 5:
            raise ValueError("arguments")
        raw = Path(sys.argv[1])
        if raw.stat().st_size > 1024 * 1024:
            raise ValueError("manifest size")
        exact = verify(raw.read_bytes(), sys.argv[2], sys.argv[3])
        Path(sys.argv[4]).write_bytes(exact)
        print("HOSTED_HELPER_MANIFEST distinctConfig=true exactBytes=true configBound=true")
    except (ValueError, TypeError, OSError, UnicodeError, tarfile.TarError):
        sys.exit("REFUSED: hosted helper registry manifest identity")
