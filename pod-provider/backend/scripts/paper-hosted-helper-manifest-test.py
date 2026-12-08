"""Verify manifest confusion and substitution are refused before deployment."""
import hashlib
import importlib.util
import json
import io
import tarfile
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("manifest", Path(__file__).with_name("paper-hosted-helper-manifest.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
config = "sha256:" + "1" * 64
layer = "sha256:" + "2" * 64


def make(**overrides):
    data = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"digest": config, "size": 100, "mediaType": "application/vnd.oci.image.config.v1+json"},
            "layers": [{"digest": layer, "size": 10, "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip"}]}
    data.update(overrides)
    raw = json.dumps(data, separators=(",", ":")).encode()
    return raw, "sha256:" + hashlib.sha256(raw).hexdigest()


class ManifestTest(unittest.TestCase):
    def test_valid(self):
        raw, digest = make()
        self.assertEqual(module.verify(raw, digest, config), raw)
        self.assertEqual(module.verify(raw + b"\n", digest, config), raw)

    def test_identity_confusion(self):
        raw, digest = make()
        for value, expected, expected_config in [(raw, config, config), (raw+b" ", digest, config),
                                                (raw, digest, layer), (raw, layer, config)]:
            with self.assertRaises(ValueError):
                module.verify(value, expected, expected_config)

    def test_invalid_structure(self):
        for override in [{"mediaType": "application/vnd.oci.image.index.v1+json"},
                         {"layers": []}, {"schemaVersion": 1}, {"config": None},
                         {"layers": [{"digest": layer, "size": 10, "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "urls": ["https://external.example/layer"]}]},
                         {"layers": [{"digest": layer, "size": 10, "mediaType": "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip"}]}]:
            raw, digest = make(**override)
            with self.assertRaises(ValueError):
                module.verify(raw, digest, config)

    def test_index_selects_single_amd64_and_bound_attestation(self):
        raw, digest = make()
        def index(platforms):
            value = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": platforms}, separators=(",", ":")).encode()
            return value, "sha256:" + hashlib.sha256(value).hexdigest()
        entry = {"digest": digest, "size": len(raw), "mediaType": "application/vnd.oci.image.manifest.v1+json", "platform": {"os": "linux", "architecture": "amd64"}}
        attestation = {**entry, "digest": layer, "platform": {"os": "unknown", "architecture": "unknown"}, "annotations": {"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": digest}}
        root, root_digest = index([entry, attestation])
        self.assertEqual(module.select(root, root_digest), digest)
        self.assertEqual(module.select(raw, digest), digest)
        for entries in [[entry, {**entry, "digest": layer}], [entry, {**attestation, "annotations": {}}], [attestation]]:
            root, root_digest = index(entries)
            with self.assertRaises(ValueError):
                module.select(root, root_digest)

    def test_archive_config_is_not_image_target_id(self):
        raw = json.dumps({"os": "linux", "architecture": "amd64", "config": {"User": "1000:1000"}}).encode()
        digest = hashlib.sha256(raw).hexdigest()
        name = "blobs/sha256/" + digest
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"image.tar"
            for valid in [True, False]:
                with tarfile.open(path, "w") as archive:
                    for key, data in [("manifest.json", json.dumps([{"Config": name}]).encode()), (name, raw if valid else raw+b" ")]:
                        info = tarfile.TarInfo(key)
                        info.size = len(data)
                        archive.addfile(info, io.BytesIO(data))
                if valid:
                    self.assertEqual(module.archive_config(path), "sha256:" + digest)
                else:
                    with self.assertRaises(ValueError):
                        module.archive_config(path)

    def test_duplicate_keys(self):
        raw, _ = make()
        raw = raw[:-1] + b',"schemaVersion":2}'
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        with self.assertRaises(ValueError):
            module.verify(raw, digest, config)


if __name__ == "__main__":
    unittest.main()
