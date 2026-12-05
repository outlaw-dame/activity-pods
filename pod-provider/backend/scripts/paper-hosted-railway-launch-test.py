import base64
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("paper-hosted-railway-launch.py")
spec = importlib.util.spec_from_file_location("launcher", SCRIPT)
launcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launcher)


def env_for(role):
    env = dict(NODE_ENV="production", PAPER_RELEASE_MODE="hosted-staging-helper",
               RAILWAY_PRIVATE_DOMAIN="paper-" + role + ".railway.internal",
               RAILWAY_ENVIRONMENT_NAME="staging", RAILWAY_SERVICE_NAME="paper-" + role,
               RAILWAY_REPLICA_REGION="us-west2", PATH="/usr/bin", PORT="8080")
    for name in launcher.BINDINGS[:3]:
        env[name] = "12345678-1234-4123-8123-123456789abc"
    for name in launcher.ROLES[role]:
        env[launcher.secret_name(name)] = base64.b64encode(b'{"fixture":"not a credential"}').decode()
    return env


class LaunchTests(unittest.TestCase):
    def test_exact_role_files_and_child_environment(self):
        for role in launcher.ROLES:
            with self.subTest(role=role), tempfile.TemporaryDirectory() as d:
                directory = Path(d)
                values, child = launcher.documents(role, env_for(role))
                args = launcher.materialize(directory, role, values, child)
                self.assertEqual(set(child), {*launcher.BINDINGS, "NODE_ENV", "PAPER_RELEASE_MODE",
                                 *(launcher.FILES[n] for n in values if n in launcher.FILES)})
                self.assertEqual(set(p.name for p in directory.iterdir()), {n+".json" for n in values})
                for name, raw in values.items():
                    file = directory / (name+".json")
                    self.assertEqual(file.read_bytes(), raw)
                    self.assertEqual(file.stat().st_mode & 0o777, 0o600)
                    self.assertEqual(file.stat().st_uid, os.getuid())
                self.assertTrue(args[0].endswith("hosted-reconcile-once.mjs" if role == "dataset-reconciler"
                                                 else "hosted-start-"+role+".mjs"))
                self.assertEqual(len(args), 1)
                with self.assertRaises(OSError):
                    launcher.materialize(directory, role, values, child)

    def test_reject_ambient_privileges_public_exposure_and_unknown_metadata(self):
        for name in ["PGPASSWORD", "DATABASE_URL", "NODE_OPTIONS", "LD_PRELOAD", "PYTHONPATH",
                     "PAPER_HELPER_CONFIG_FILE", "PAPER_BOOTSTRAP_PEER_B64", "PAPER_BOOTSTRAP_TICKET_B64", "RAILWAY_PUBLIC_DOMAIN",
                     "RAILWAY_TCP_PROXY_DOMAIN", "RAILWAY_VOLUME_MOUNT_PATH", "RAILWAY_UNKNOWN",
                     "APODS_ACCOUNT_COORDINATOR_DISPOSABLE"]:
            env = env_for("issuer")
            env[name] = ""
            with self.subTest(name=name), self.assertRaises(launcher.Refused):
                launcher.documents("issuer", env)
        for name, value in [("NODE_ENV", "test"), ("RAILWAY_ENVIRONMENT_NAME", "production"),
                            ("RAILWAY_SERVICE_NAME", "paper-coordinator"), ("RAILWAY_PRIVATE_DOMAIN", "public.example")]:
            with self.assertRaises(launcher.Refused):
                launcher.documents("issuer", {**env_for("issuer"), name:value})

    def test_reconciler_never_accepts_externally_supplied_ticket_or_transport(self):
        for name in ["PAPER_BOOTSTRAP_TICKET_B64", "PAPER_BOOTSTRAP_TRANSPORT_B64", "PAPER_BOOTSTRAP_PEER_B64"]:
            with self.assertRaises(launcher.Refused):
                launcher.documents("dataset-reconciler", {**env_for("dataset-reconciler"), name:"e30="})

    def test_bounded_canonical_documents(self):
        key = launcher.secret_name("config")
        for raw in [b"[]", b'{"a":1,"a":2}', b'{"x":NaN}', b" "*8193, b"\xff"]:
            with self.subTest(raw=raw[:20]), self.assertRaises(Exception):
                launcher.documents("issuer", {**env_for("issuer"), key:base64.b64encode(raw).decode()})
        for text in ["", "!!", "e30", "e30=\n"]:
            with self.assertRaises(Exception):
                launcher.documents("issuer", {**env_for("issuer"), key:text})

    def test_stale_directory_refuses_without_deleting_or_reusing_material(self):
        with tempfile.TemporaryDirectory() as d:
            directory = launcher.create_private_directory(Path(d))
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
            sentinel = directory / 'previous.json'
            sentinel.write_text('previous material')
            with self.assertRaises(FileExistsError):
                launcher.create_private_directory(Path(d))
            self.assertEqual(sentinel.read_text(), 'previous material')

    def test_existing_symlink_not_followed(self):
        with tempfile.TemporaryDirectory() as d:
            directory = Path(d)
            victim = directory / "untouched"
            victim.write_text("unchanged")
            (directory / "authorization.json").symlink_to(victim)
            values, child = launcher.documents("issuer", env_for("issuer"))
            with self.assertRaises(OSError):
                launcher.materialize(directory, "issuer", values, child)
            self.assertEqual(victim.read_text(), "unchanged")

    def test_missing_documents_refuses_without_logging(self):
        result = subprocess.run([sys.executable, "-I", "-S", str(SCRIPT), "issuer"],
                                env={"PGPASSWORD":"sentinel-secret"}, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, b"Hosted Railway bootstrap refused\n")


if __name__ == "__main__":
    unittest.main()
