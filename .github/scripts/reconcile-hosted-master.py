#!/usr/bin/env python3
"""Disposable exact-head reconciliation; no remote write or application execution."""
import json
import pathlib
import re
import subprocess
import sys

HOSTED = "12d3ecd870134968b6ed942b56d5afbc411d2b41"
MASTER = "4b68d5d0663f2ec4691a24602edc64f671da84f6"
REPORT = pathlib.Path(sys.argv[1])
ROOT = pathlib.Path.cwd()
B = "pod-provider/backend/"
WORKFLOWS = ".github/workflows/"
paths = {
    WORKFLOWS + "collectives-g1-provider-http.yml": 1,
    WORKFLOWS + "collectives-g1-sai-persistence.yml": 1,
    B + "package-lock.json": 1,
    B + "services/sai/access-authorizations.mts": 1,
    B + "tests/apdm-phase8-signup-bootstrap-contract.test.js": 1,
    B + "tests/atproto-sai-native-fence-node.test.cjs": 2,
    "pod-provider/docker/backend.dockerfile": 1,
}
pattern = re.compile(r"^<<<<<<<[^\n]*\n(.*?)^=======\n(.*?)^>>>>>>>[^\n]*\n", re.M | re.S)

def git(*args):
    return subprocess.check_output(["git", *args])

def need(value, message):
    if not value:
        raise RuntimeError(message)

def once(text, old, new):
    need(text.count(old) == 1, "Unexpected exact replacement: " + old[:100])
    return text.replace(old, new, 1)

def resolve(path, ours, theirs):
    if path.endswith("collectives-g1-provider-http.yml"):
        need("solid/solid-oidc.js" in ours and "solid/solid-oidc.mts" in theirs, path)
        return ours.replace("solid/solid-oidc.js", "solid/solid-oidc.mts").replace("services/api.js", "services/api.mts")
    if path.endswith("collectives-g1-sai-persistence.yml"):
        need("scoped-collective-consent-fence.cjs" in ours and "access-authorizations.mts" in theirs, path)
        return ours.replace("access-authorizations.js", "access-authorizations.mts")
    if path.endswith("package-lock.json"):
        need('"node_modules/bcrypt/node_modules/node-addon-api":' in ours and
             '"node_modules/better-sqlite3":' in theirs and '"node_modules/bindings":' in theirs, path)
        # Both branches inserted different packages at the same anchor.
        return ours + "      }\n    },\n" + theirs
    if path.endswith("access-authorizations.mts"):
        need("accessAuthorizationRecord" in ours and "SaiMutationContext" in theirs, path)
        return theirs + "import { accessAuthorizationRecord } from '../utils/sai-native-records.mts';\n"
    if path.endswith("apdm-phase8-signup-bootstrap-contract.test.js"):
        need("IDENTITY_SOURCE" in ours and "services/api.mts" in theirs, path)
        return ours.replace("services/api.js", "services/api.mts")
    if path.endswith("atproto-sai-native-fence-node.test.cjs"):
        need("loadAuthorizationService" in theirs and "sai-native-records.mts" in ours, path)
        return theirs
    if path.endswith("backend.dockerfile"):
        need("yarn install --frozen-lockfile --non-interactive" in ours and "patch-oidc-provider-solid-token.js" in theirs, path)
        return "".join(line for line in theirs.splitlines(keepends=True) if line.startswith("ADD ")) + ours
    raise RuntimeError("Unexpected conflict " + path)

need(git("rev-parse", "HEAD").decode().strip() == HOSTED, "Hosted head drift")
need(git("rev-parse", "MERGE_HEAD").decode().strip() == MASTER, "Master head drift")
actual = set(git("diff", "--name-only", "--diff-filter=U").decode().splitlines())
need(actual == set(paths), "Conflict set drift")
for path, count in paths.items():
    file = ROOT / path
    source = file.read_text(encoding="utf-8")
    need(len(pattern.findall(source)) == count, "Conflict block drift " + path)
    source = pattern.sub(lambda match: resolve(path, match.group(1), match.group(2)), source)
    if path.endswith("atproto-sai-native-fence-node.test.cjs"):
        source = once(source, "const authorizationStubs = {\n", "const authorizationStubs = {\n  '../utils/sai-native-records.mts': require('../services/utils/sai-native-records.mts'),\n")
    need(not re.search(r"^(<<<<<<<|=======|>>>>>>>)", source, re.M), "Unresolved marker " + path)
    file.write_text(source, encoding="utf-8")
    subprocess.check_call(["git", "add", "--", path])

need(not git("ls-files", "-u"), "Unmerged index remains")
need(not (ROOT / (B + "services/sai/access-authorizations.js")).exists(), "Duplicate legacy authorization service")
service = (ROOT / (B + "services/sai/access-authorizations.mts")).read_text()
need("accessAuthorizationRecord({" in service and "export default AccessAuthorizationsService" in service and
     "await beforeSaiMutation" in service, "Typed authorization or shared native constructor missing")
docker = (ROOT / "pod-provider/docker/backend.dockerfile").read_text()
need("patch-oidc-provider-solid-token.js" in docker and "yarn install --frozen-lockfile --non-interactive" in docker, "Build security contract drift")

def no_duplicates(items):
    result = {}
    for key, value in items:
        need(key not in result, "Duplicate JSON key " + key)
        result[key] = value
    return result

pkg = json.loads((ROOT / (B + "package.json")).read_text(), object_pairs_hook=no_duplicates)
lock = json.loads((ROOT / (B + "package-lock.json")).read_text(), object_pairs_hook=no_duplicates)
for key in ("dependencies", "devDependencies", "optionalDependencies", "engines"):
    need(pkg.get(key, {}) == lock["packages"][""].get(key, {}), "Lock root mismatch " + key)
need("better-sqlite3" in pkg["dependencies"] and "node_modules/better-sqlite3" in lock["packages"], "Master repository dependency lost")

# Exact resulting staged tree plus a compact reconstruction recipe for blobs
# absent from either parent. A separate connector-side commit must reproduce
# the same Git tree hash, rather than trusting file names or a prose summary.
tree = git("write-tree").decode().strip()
(REPORT / "resolved-tree.txt").write_text(tree + "\n")
raw = git("diff", "--cached", "--raw", "--no-renames", "--abbrev=40", "-z", HOSTED)
parts = raw.split(b"\0")
changes = []
for offset in range(0, len(parts) - 1, 2):
    header, filename = parts[offset:offset+2]
    old_mode, new_mode, old_sha, new_sha, status = header.decode().lstrip(":").split()
    changes.append({"path": filename.decode(), "oldMode": old_mode, "mode": new_mode,
                    "old": old_sha, "sha": new_sha, "status": status})
(REPORT / "resolved-tree-changes.json").write_text(json.dumps(changes, indent=2))

parent_blobs = set()
for ref in (HOSTED, MASTER):
    for row in git("ls-tree", "-r", "-z", ref).split(b"\0"):
        if row:
            meta, _ = row.split(b"\t", 1)
            parent_blobs.add(meta.decode().split()[2])

recipes = {}
for change in changes:
    if change["status"] == "D" or change["sha"] in parent_blobs:
        continue
    path = change["path"]
    target = git("show", ":" + path).decode("utf-8").splitlines(keepends=True)
    sources = []
    for ref in (HOSTED, MASTER):
        old_path = path
        if ref == HOSTED and path.endswith("/sai/access-authorizations.mts"):
            old_path = path[:-4] + ".js"
        try:
            lines = git("show", ref + ":" + old_path).decode("utf-8").splitlines(keepends=True)
        except subprocess.CalledProcessError:
            continue
        sources.append((ref, old_path, lines))
    # Reuse moved lines from either parent as well as unchanged blocks.
    # Bound lookup to lines actually present in the two exact parent blobs.
    # Prefer the longest contiguous slice; avoid bulky literal lockfile blocks.
    positions = {}
    for i, (_, _, lines) in enumerate(sources):
        for start, line in enumerate(lines):
            positions.setdefault(line, []).append((i, start))
    ops = []
    pos = 0
    literal = []
    while pos < len(target):
        best = None
        for index, start in positions.get(target[pos], []):
            lines = sources[index][2]
            count = 1
            while pos+count < len(target) and start+count < len(lines) and lines[start+count] == target[pos+count]:
                count += 1
            if best is None or count > best[2]:
                best = (index, start, count)
            if count == len(target)-pos:
                break
        if best:
            if literal:
                ops.append(["literal", "".join(literal)])
                literal = []
            ops.append(list(best))
            pos += best[2]
        else:
            literal.append(target[pos])
            pos += 1
    if literal:
        ops.append(["literal", "".join(literal)])
    replay = "".join(op[1] if op[0] == "literal" else "".join(sources[op[0]][2][op[1]:op[1]+op[2]]) for op in ops)
    need(replay == "".join(target), "Reconstruction mismatch " + path)
    recipes[path] = {"sha": change["sha"], "sources": [[ref, old] for ref, old, _ in sources], "ops": ops}
(REPORT / "resolved-blob-recipes.json").write_text(json.dumps(recipes, separators=(",", ":")))
print("HOSTED_MASTER_RECONCILIATION resolvedPaths=7 unmergedPaths=0 tree=" + tree +
      " reconstructedBlobs=" + str(len(recipes)) + " productionReleased=false")
