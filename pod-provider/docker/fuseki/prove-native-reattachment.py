#!/usr/bin/env python3
"""Disposable runner orchestration; no production credentials or mutation."""
import json
import os
from pathlib import Path
import subprocess
import sys

def require(ok):
    if not ok:
        raise RuntimeError("Native reattachment proof refused")

def main():
    require(os.environ.get("GITHUB_ACTIONS") == "true" and
            os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and
            os.environ.get("PAPER_ENCRYPTED_SNAPSHOT_REHEARSAL") == "confirmed")
    require(len(sys.argv) == 5)
    phase, root, receipt_path, baseline_path = sys.argv[1:]
    require(phase in ("before", "after"))
    receipt = json.loads(Path(receipt_path).read_text())
    keys = {"PAPER_NATIVE_GATE_MODE", "PAPER_NATIVE_STORAGE_SERVICE_ID",
            "PAPER_FUSEKI_GENERATION_ID", "PAPER_NATIVE_PROVIDER_ORIGIN",
            "PAPER_NATIVE_ISSUER_SPKI_B64", "PAPER_NATIVE_ISSUER_SHA256",
            "PAPER_NATIVE_TEMPLATE_B64", "PAPER_NATIVE_TEMPLATE_SHA256"}
    require(set(receipt["environment"]) == keys)
    observed = subprocess.run(
        ["sudo", "env", "PAPER_REATTACH_DISPOSABLE_DIAGNOSTICS=confirmed", "python3", str(Path(__file__).with_name("qualify-native-device-reattachment.py")),
         root, receipt["dataset"], receipt["reservation"], receipt["layoutSha256"]],
        capture_output=True, timeout=95)
    if observed.returncode != 0:
        import re
        for line in observed.stderr.decode("ascii", errors="replace").splitlines():
            if re.fullmatch(r"REATTACH_DIAGNOSTIC [A-Za-z]+ line=[0-9]+", line):
                print(line, file=sys.stderr)
        raise RuntimeError("Read-only diagnostic failed")
    print(f"REATTACH_PHASE {phase} diagnosticPassed=true", flush=True)
    value = json.loads(observed.stdout)
    require(value["generationTransitionAuthorized"] is False and value["restartAuthorized"] is False)
    native = subprocess.run(["docker", "run", "--rm", "--network", "none", "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--tmpfs", "/tmp:rw,nosuid,nodev,size=16m",
        "--mount", "type=bind,src=" + root + ",dst=/fuseki,readonly",
        *[arg for k, v in receipt["environment"].items() for arg in ("-e", k + "=" + v)],
        "--entrypoint", "/bin/sh", "paper-fuseki-hosted-native:ci",
        "/opt/paper/hosted-native-gate-inspect.sh", receipt["dataset"], receipt["reservation"]],
        capture_output=True, timeout=30)
    print(f"REATTACH_PHASE {phase} nativeExit={native.returncode} "
          f"nativeRefusal={b'Native gate bootstrap refused' in native.stderr.splitlines()} "
          f"launcherRefusal={b'Native evidence inspection refused' in native.stderr.splitlines()}", flush=True)
    if phase == "before":
        require(native.returncode == 0 and native.stdout.startswith(b"PAPER_LOCAL_EVENT "))
        require(value["deviceChanged"] is False and value["observedLayoutSha256"] == receipt["layoutSha256"])
        with open(baseline_path, "x") as out:
            json.dump(value, out, separators=(",", ":"))
    else:
        original = json.loads(Path(baseline_path).read_text())
        require(value["deviceChanged"] is True and value["recordedDevice"] == original["recordedDevice"])
        require(value["observedDevice"] != original["observedDevice"])
        require(value["observedLayoutSha256"] != original["observedLayoutSha256"])
        for field in ("originalLayoutSha256", "contentSha256", "fileCount", "logicalBytes"):
            require(value[field] == original[field])
        # Exact refusal from Java's native gate, not generic container
        # startup or inability to read files. No bypass or new gate.
        # Java/Jena may also emit bootstrap diagnostics. Require the exact
        # refusal line (once), the correct exit, no launcher refusal, and
        # no native success record on either stream. Never accept merely
        # a nonzero exit or an incidental substring in a log message.
        require(native.returncode == 64 and
                native.stderr.splitlines().count(b"Native gate bootstrap refused") == 1 and
                b"Native evidence inspection refused" not in native.stderr.splitlines() and
                not any(line.startswith((b"PAPER_LOCAL_EVENT", b"PAPER_SCOPED_SNAPSHOT"))
                        for line in (native.stdout + b"\n" + native.stderr).splitlines()))
        print("NATIVE_DEVICE_REATTACHMENT actualJena=true sameBackingDevice=true changedKernelDevice=true "
              "exactScopedBytes=true sameInodesModesOwners=true nativeInspectorRefused=true "
              "generationTransitionAuthorized=false independentCustody=false")

if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError):
        _, error, tb = sys.exc_info()
        while (tb.tb_next and tb.tb_next.tb_frame.f_code.co_filename == __file__
                   and tb.tb_next.tb_frame.f_code.co_name != "require"):
            tb = tb.tb_next
        print(f"Native reattachment proof refused: {type(error).__name__} line={tb.tb_lineno}", file=sys.stderr)
        sys.exit(1)
