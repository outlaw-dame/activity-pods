"""Verify manifest confusion and substitution are refused before deployment."""
import hashlib
import importlib.util
import json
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

    def test_duplicate_keys(self):
        raw, _ = make()
        raw = raw[:-1] + b',"schemaVersion":2}'
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        with self.assertRaises(ValueError):
            module.verify(raw, digest, config)


if __name__ == "__main__":
    unittest.main()
