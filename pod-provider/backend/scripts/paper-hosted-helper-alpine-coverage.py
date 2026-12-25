"""Corroborate the exact Alpine package inventory against vendor secfixes.
Known fixes only; missing entries do not prove absence of vulnerabilities.
No credentials or mutation. Use Alpine's native version comparator.
"""
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~-]{0,127}\Z")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~:-]{0,127}\Z")
RELEASE = re.compile(r"3\.[0-9]{1,2}\.[0-9]{1,3}\Z")
ADVISORY = re.compile(r"[ -~]{1,512}\Z")
MAX_FEED = 16 * 1024 * 1024
MAX_REPORT = 8 * 1024 * 1024

def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result

def load(path, limit):
    with open(path, "rb") as stream:
        raw = stream.read(limit + 1)
    if not 0 < len(raw) <= limit:
        raise ValueError("input size")
    return json.loads(raw, object_pairs_hook=unique), hashlib.sha256(raw).hexdigest()

def inventory(report):
    metadata = report["Metadata"]
    os_info = metadata["OS"]
    if os_info["Family"] != "alpine" or not RELEASE.fullmatch(os_info["Name"]):
        raise ValueError("unsupported operating system")
    if os_info.get("EOSL") is True:
        raise ValueError("end-of-life operating system")
    results = [x for x in report["Results"] if x.get("Class") == "os-pkgs" and x.get("Type") == "alpine"]
    if len(results) != 1:
        raise ValueError("OS inventory result count")
    items = results[0]["Packages"]
    if not 1 <= len(items) <= 512:
        raise ValueError("package count")
    packages = {}
    for item in items:
        name, version, origin, source_version = (item[k] for k in ("Name", "Version", "SrcName", "SrcVersion"))
        if not PACKAGE.fullmatch(name) or not PACKAGE.fullmatch(origin) or not VERSION.fullmatch(version) or not VERSION.fullmatch(source_version) or name in packages or item["Arch"] not in ("x86_64", "noarch"):
            raise ValueError("package metadata")
        packages[name] = (version, origin, source_version)
    return "v" + ".".join(os_info["Name"].split(".")[:2]), packages

def feed(document, branch, repository):
    if document["distroversion"] != branch or document["reponame"] != repository or "x86_64" not in document["archs"]:
        raise ValueError("vendor feed scope")
    items = document["packages"]
    if not isinstance(items, list) or not 1 <= len(items) <= 50000:
        raise ValueError("vendor feed package count")
    result = {}
    for item in items:
        package = item["pkg"]
        name = package["name"]
        if not PACKAGE.fullmatch(name) or name in result:
            raise ValueError("vendor package identity")
        fixes = package["secfixes"]
        if not isinstance(fixes, dict) or len(fixes) > 4096:
            raise ValueError("vendor fixes")
        for version, advisories in fixes.items():
            if not VERSION.fullmatch(version) or not isinstance(advisories, list) or len(advisories) > 4096 or not all(isinstance(a,str) and a.strip() and ADVISORY.fullmatch(a) for a in advisories):
                raise ValueError("vendor advisory format")
        result[name] = fixes
    return result

# Compare only installed origins, not arbitrary code or shell text from feeds.
# APK handles Alpine's revision and pre-release ordering.
COMPARATOR = """import json,subprocess,sys
pairs=json.load(sys.stdin)
if not isinstance(pairs,list) or len(pairs)>4096: sys.exit(1)
out=[]
for installed,fixed in pairs:
    p=subprocess.run(['/sbin/apk','version','-t',installed,fixed],capture_output=True,text=True,timeout=2,check=True)
    value=p.stdout.strip()
    if value not in ('<','=','>'): sys.exit(1)
    out.append(value)
json.dump(out,sys.stdout)
"""

def check(packages, repositories, compare):
    # One source version per origin in a single Alpine image.
    origins = {}
    for _, origin, version in packages.values():
        if origin in origins and origins[origin] != version:
            raise ValueError("inconsistent installed source version")
        origins[origin] = version
    entries = []
    matched = set()
    for repository, data in repositories.items():
        for origin, installed in sorted(origins.items()):
            if origin not in data:
                continue
            matched.add(origin)
            for fixed, ids in data[origin].items():
                # Alpine uses 0 for some fix records; native apk still compares.
                entries.append((origin, installed, fixed, repository, ids))
    pairs = sorted(set((x[1],x[2]) for x in entries))
    if len(pairs) > 4096:
        raise ValueError("comparison limit")
    if not matched or not pairs:
        raise ValueError("no vendor package fix matches")
    comparisons = compare(pairs)
    if len(comparisons) != len(pairs) or any(x not in ("<","=",">") for x in comparisons):
        raise ValueError("invalid comparison")
    lookup = dict(zip(pairs,comparisons))
    findings = []
    for origin, installed, fixed, repository, ids in entries:
        if lookup[(installed,fixed)] == "<":
            findings.append({"origin":origin,"installed":installed,"fixed":fixed,"repository":repository,"advisories":ids})
    return {"installedPackages":len(packages),"installedOrigins":len(origins),"matchedOrigins":len(matched),
            "unmatchedOrigins":sorted(set(origins)-matched),"comparisons":len(pairs),
            "knownFixCandidates":findings,"vendorKnownFixGatePassed":not findings}

def main():
    if len(sys.argv) != 7:
        raise ValueError("arguments")
    report_path, main_path, community_path, log_path, image, output = sys.argv[1:]
    if image != "paper-helper:ci" and not re.fullmatch(r"ghcr\.io/outlaw-dame/activitypods-hosted-helper@sha256:[a-f0-9]{64}",image):
        raise ValueError("image scope")
    report, report_hash = load(report_path, MAX_REPORT)
    branch, packages = inventory(report)
    repositories, hashes = {}, {}
    for repository, path in (("main",main_path),("community",community_path)):
        doc, hashes[repository] = load(path,MAX_FEED)
        repositories[repository] = feed(doc,branch,repository)
    # Cross-check the raw package database independently from scanner inventory.
    command = ["docker","run","--rm","--network=none","--read-only","--cap-drop=ALL",
               "--security-opt=no-new-privileges","--pids-limit=64","--memory=192m"]
    actual = subprocess.run(command+["--entrypoint","/bin/cat",image,"/lib/apk/db/installed"],
                            capture_output=True,text=True,timeout=30,check=True).stdout
    if len(actual) > 8*1024*1024:
        raise ValueError("installed package database size")
    installed = {}
    for record in actual.strip().split("\n\n"):
        fields = {}
        for line in record.splitlines():
            if len(line)>=2 and line[:2] in ("P:","V:","o:"):
                if line[0] in fields:
                    raise ValueError("duplicate package field")
                fields[line[0]]=line[2:]
        name, version, origin = fields["P"], fields["V"], fields.get("o",fields["P"])
        if name in installed:
            raise ValueError("duplicate installed package")
        installed[name]=(version,origin,version)
    if installed != packages:
        raise ValueError("installed and scanned inventory mismatch")
    def compare(pairs):
        completed=subprocess.run(command+["-i","--entrypoint","/usr/bin/python3",image,"-I","-S","-c",COMPARATOR],
                                 input=json.dumps(pairs),capture_output=True,text=True,timeout=90,check=True)
        return json.loads(completed.stdout)
    result=check(packages,repositories,compare)
    # Unknown lifecycle warnings are not equivalent to EOL or full coverage.
    with open(log_path,"rb") as stream:
        log=stream.read(1024*1024+1)
    if len(log)>1024*1024:
        raise ValueError("scanner log size")
    if b"Detected OS" not in log or b"[alpine] Detecting vulnerabilities" not in log:
        raise ValueError("scanner coverage log missing")
    lifecycle_known=b"This OS version is not on the EOL list" not in log
    result.update({"schema":"paper.hosted-helper-alpine-coverage.v1","image":image,
                   "configDigest":report["Metadata"]["ImageID"],"reportSha256":report_hash,
                   "branch":branch,"vendorFeedSha256":hashes,"inventoryMatched":True,
                   "scannerLifecycleKnown":lifecycle_known,"vendorFeedChecked":True,
                   "completeVulnerabilityCoverage":False,"deploymentAuthorized":False,"releaseAccepted":False})
    Path(output).write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k!="knownFixCandidates"}))
    print("ALPINE_VENDOR_COVERAGE candidateFixes="+str(len(result["knownFixCandidates"])))

if __name__ == "__main__":
    try:
        main()
    except (ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError):
        sys.exit("REFUSED: Alpine vendor coverage evidence")
