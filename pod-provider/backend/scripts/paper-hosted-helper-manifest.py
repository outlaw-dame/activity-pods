"""NONACTIVATED: distinguish the registry manifest from its config object."""
import hashlib
import json
import re
import sys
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


def verify(raw, digest, config):
    if not DIGEST.fullmatch(digest) or not DIGEST.fullmatch(config) or digest == config:
        raise ValueError("manifest and config must be distinct SHA-256 identities")
    if not 0 < len(raw) <= 1024 * 1024:
        raise ValueError("manifest size")
    # Some CLI versions append one presentation LF to raw registry bytes.
    # Accept only bytes hashing to the exact expected digest, not JSON reserialization.
    candidates = [raw, raw[:-1]] if raw.endswith(b"\n") else [raw]
    exact = next((b for b in candidates if "sha256:" + hashlib.sha256(b).hexdigest() == digest), None)
    if exact is None:
        raise ValueError("manifest bytes do not match digest")
    obj = json.loads(exact, object_pairs_hook=unique)
    if not isinstance(obj, dict) or obj.get("schemaVersion") != 2 or obj.get("mediaType") not in TYPES:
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


if __name__ == "__main__":
    try:
        if len(sys.argv) != 5:
            raise ValueError("arguments")
        raw = Path(sys.argv[1])
        if raw.stat().st_size > 1024 * 1024:
            raise ValueError("manifest size")
        exact = verify(raw.read_bytes(), sys.argv[2], sys.argv[3])
        Path(sys.argv[4]).write_bytes(exact)
        print("HOSTED_HELPER_MANIFEST distinctConfig=true exactBytes=true configBound=true")
    except (ValueError, TypeError, OSError, UnicodeError):
        sys.exit("REFUSED: hosted helper registry manifest identity")
