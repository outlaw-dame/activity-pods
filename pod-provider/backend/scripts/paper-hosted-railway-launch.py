#!/usr/bin/env python3
"""Railway-to-helper bootstrap, invoked using absolute Python with -I -S.
Only the fixed role, bounded role-specific documents and reviewed platform
metadata are accepted. No external command, shell, network, or secret logs.
"""
import base64
import json
import os
from pathlib import Path
import re
import shutil
import sys

ROLES = {
    "issuer": ("authorization", "config", "transport"),
    "coordinator": ("authorization", "config", "transport", "peer"),
    "dataset-admin": ("authorization", "config", "transport", "peer"),
    "dataset-reconciler": ("authorization", "config", "ticket"),
}
FILES = {
    "authorization": "PAPER_HELPER_AUTHORIZATION_FILE",
    "config": "PAPER_HELPER_CONFIG_FILE",
    "transport": "PAPER_HELPER_TRANSPORT_FILE",
    "peer": "PAPER_HOSTED_PEER_CHANNEL_FILE",
}
BINDINGS = ("RAILWAY_PROJECT_ID", "RAILWAY_ENVIRONMENT_ID",
            "RAILWAY_SERVICE_ID", "RAILWAY_PRIVATE_DOMAIN")
# Explicitly reviewed infrastructure metadata only, not prefixes or
# arbitrary shared variables. Public endpoints/volume attachments refuse.
METADATA = frozenset({
    "RAILWAY_PROJECT_NAME", "RAILWAY_ENVIRONMENT_NAME", "RAILWAY_SERVICE_NAME",
    "RAILWAY_REPLICA_ID", "RAILWAY_REPLICA_REGION", "RAILWAY_DEPLOYMENT_ID",
    "RAILWAY_SNAPSHOT_ID", "RAILWAY_GIT_COMMIT_SHA", "RAILWAY_GIT_AUTHOR",
    "RAILWAY_GIT_BRANCH", "RAILWAY_GIT_REPO_NAME", "RAILWAY_GIT_REPO_OWNER",
    "RAILWAY_GIT_COMMIT_MESSAGE", "PATH", "HOME", "HOSTNAME", "LANG", "LC_ALL",
    "TZ", "NODE_VERSION", "YARN_VERSION", "PWD", "SHLVL", "PORT",
})
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
DOMAIN = re.compile(r"[a-z0-9-]{1,63}\.railway\.internal")
MAX_FILE = 8192
NODE = "/usr/local/bin/node"
CANDIDATE = Path(__file__).resolve().parents[1] / "candidates" / "atproto-signed-repo-proof"


class Refused(Exception):
    pass


def require(condition):
    if not condition:
        raise Refused()


def secret_name(name):
    return "PAPER_BOOTSTRAP_" + name.upper() + "_B64"


def no_duplicate_keys(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result)
        result[name] = value
    return result


def reject_constant(_):
    raise Refused()


def documents(role, env):
    require(role in ROLES)
    expected = {secret_name(name) for name in ROLES[role]}
    require(set(env) <= expected | set(BINDINGS) | METADATA | {"NODE_ENV", "PAPER_RELEASE_MODE"})
    require(env.get("NODE_ENV") == "production")
    require(env.get("PAPER_RELEASE_MODE") == "hosted-staging-helper")
    require(all(UUID.fullmatch(env.get(name, "")) for name in BINDINGS[:3]))
    require(DOMAIN.fullmatch(env.get(BINDINGS[3], "")))
    require(env.get("RAILWAY_ENVIRONMENT_NAME", "staging") == "staging")
    require(env.get("RAILWAY_SERVICE_NAME", "paper-" + role) == "paper-" + role)
    result = {}
    for name in ROLES[role]:
        value = env.get(secret_name(name), "")
        require(0 < len(value) <= 4 * ((MAX_FILE + 2) // 3))
        raw = base64.b64decode(value, validate=True)
        require(2 <= len(raw) <= MAX_FILE and base64.b64encode(raw).decode("ascii") == value)
        require(isinstance(json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicate_keys,
                                      parse_constant=reject_constant), dict))
        result[name] = raw
    # Do not forward platform metadata, raw secret variables, or ambient
    # process settings. The Node loader separately verifies all signatures.
    child = {name: env[name] for name in (*BINDINGS, "NODE_ENV", "PAPER_RELEASE_MODE")}
    return result, child


def require_tmpfs():
    # Exact Linux mount, not just a directory with a plausible name.
    with open("/proc/self/mountinfo", encoding="utf-8") as stream:
        matches = []
        for line in stream:
            left, right = line.rstrip("\n").split(" - ", 1)
            if left.split()[4] == "/dev/shm":
                matches.append(right.split()[0])
    require(matches == ["tmpfs"])
    require(Path("/dev/shm").resolve() == Path("/dev/shm"))


def create_private_directory(parent):
    # One helper per disposable container. Never recycle or delete stale
    # credentials from a previous process; require a fresh container.
    directory = parent / 'paper-helper'
    directory.mkdir(mode=0o700)
    return directory


def materialize(directory, role, values, child):
    require(set(values) == set(ROLES[role]))
    info = directory.stat()
    require(info.st_uid == os.getuid() and info.st_mode & 0o777 == 0o700)
    for name, raw in values.items():
        target = directory / (name + ".json")
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
        if name in FILES:
            child[FILES[name]] = str(target)
    if role == "dataset-reconciler":
        return [str(CANDIDATE / "hosted-reconcile-once.mjs"), str(directory / "ticket.json")]
    return [str(CANDIDATE / ("hosted-start-" + role + ".mjs"))]


def main():
    directory = None
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.platform == "linux")
        require(os.getuid() != 0 and os.getuid() == os.geteuid())
        require(len(sys.argv) == 2 and sys.argv[1] in ROLES)
        role = sys.argv[1]
        values, child = documents(role, os.environ)
        require_tmpfs()
        os.umask(0o077)
        directory = create_private_directory(Path("/dev/shm"))
        args = materialize(directory, role, values, child)
        # Atomic process replacement: no shell or long-lived bootstrap parent.
        # Node gets only the narrow environment and owner-only file paths.
        os.execve(NODE, [NODE, *args], child)
    except Exception:
        if directory is not None:
            shutil.rmtree(directory, ignore_errors=True)
        sys.stderr.write("Hosted Railway bootstrap refused\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
