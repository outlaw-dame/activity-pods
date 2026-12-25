"""Nonactivating runtime identity and reviewed upstream release check.
A fresh release index is not a comprehensive vulnerability database.
Unresolved security notices and expired reviews cannot pass.
"""
import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

SEMVER = re.compile(r"22\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\Z")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
LIMIT = 4 * 1024 * 1024
FIELDS = {"schema","major","reviewedVersion","minimumVersion","reviewedOn","reviewUntil",
          "releaseUrl","pendingNotice","releaseAuthorized"}
NODE = """const fs=require('node:fs'),crypto=require('node:crypto');
if(process.execPath!=='/usr/local/bin/node'||process.platform!=='linux'||process.arch!=='x64'||process.getuid()!==1000)process.exit(1);
const fd=fs.openSync(process.execPath,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
try{
 const st=fs.fstatSync(fd);if(!st.isFile()||st.size<1||st.size>128*1024*1024)process.exit(1);
 const hash=crypto.createHash('sha256'),buf=Buffer.alloc(65536);let count=0,n;
 while((n=fs.readSync(fd,buf,0,buf.length,null))>0){count+=n;if(count>st.size)process.exit(1);hash.update(buf.subarray(0,n))}
 if(count!==st.size)process.exit(1);
 console.log(JSON.stringify({version:process.versions.node,components:process.versions,binarySha256:'sha256:'+hash.digest('hex'),platform:process.platform,arch:process.arch,uid:process.getuid()}));
}finally{fs.closeSync(fd)}
"""

def unique(pairs):
    value={}
    for key,item in pairs:
        if key in value: raise ValueError("duplicate JSON key")
        value[key]=item
    return value

def load(path):
    with open(path,"rb") as stream: raw=stream.read(LIMIT+1)
    if not 0<len(raw)<=LIMIT: raise ValueError("input size")
    return json.loads(raw,object_pairs_hook=unique),hashlib.sha256(raw).hexdigest()

def version(value):
    if not isinstance(value,str) or not SEMVER.fullmatch(value): raise ValueError("unsupported Node version")
    return tuple(map(int,value.split(".")))

def day(value):
    if not isinstance(value,str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}",value): raise ValueError("date")
    return dt.date.fromisoformat(value)

def assess(runtime,index,policy,today):
    if set(policy)!=FIELDS or policy["schema"]!="paper.hosted-helper-node-review.v1" or type(policy["major"]) is not int or policy["major"]!=22 or policy["releaseAuthorized"] is not False:
        raise ValueError("review schema")
    observed=version(runtime["version"])
    reviewed=version(policy["reviewedVersion"])
    floor=version(policy["minimumVersion"])
    if reviewed<floor or policy["releaseUrl"]!="https://nodejs.org/en/blog/release/v"+policy["reviewedVersion"]:
        raise ValueError("review scope")
    start,end=day(policy["reviewedOn"]),day(policy["reviewUntil"])
    if not dt.timedelta(0)<end-start<=dt.timedelta(days=7): raise ValueError("review window")
    notice=policy["pendingNotice"]
    if notice is not None:
        if not isinstance(notice,dict) or set(notice)!={"url","scheduledDate","severity"} or not re.fullmatch(r"https://nodejs\.org/en/blog/vulnerability/[a-z0-9-]{1,128}",notice["url"]) or notice["severity"] not in ("LOW","MEDIUM","HIGH","CRITICAL"):
            raise ValueError("notice scope")
        day(notice["scheduledDate"])
    if runtime["platform"]!="linux" or runtime["arch"]!="x64" or runtime["uid"]!=1000 or not DIGEST.fullmatch(runtime["binarySha256"]):
        raise ValueError("runtime identity")
    components=runtime["components"]
    if not isinstance(components,dict) or len(components)>64 or components.get("node")!=runtime["version"] or not all(k in components for k in ("openssl","v8","uv","nghttp2","zlib")) or not all(isinstance(k,str) and re.fullmatch(r"[A-Za-z0-9_-]{1,40}",k) and isinstance(v,str) and re.fullmatch(r"[A-Za-z0-9_.+~:-]{1,128}",v) for k,v in components.items()):
        raise ValueError("component inventory")
    if not isinstance(index,list) or not 1<=len(index)<=20000: raise ValueError("release index")
    releases={}
    for item in index:
        if not isinstance(item,dict) or not isinstance(item.get("version"),str): raise ValueError("release record")
        v=item["version"]
        if not v.startswith("v22."): continue
        key=version(v[1:])
        released=day(item["date"])
        if key in releases or released>today+dt.timedelta(days=1) or type(item.get("security")) is not bool:
            raise ValueError("release record identity")
        releases[key]=item
    if not releases or observed not in releases or reviewed not in releases or not isinstance(releases[observed].get("lts"),str):
        raise ValueError("runtime not in LTS release index")
    latest=max(releases)
    security=[key for key,item in releases.items() if item["security"]]
    if not security: raise ValueError("security release history missing")
    latest_security=max(security)
    # Never clear a notice merely because its scheduled date has passed.
    fresh=start<=today<end
    current=observed==reviewed==latest and observed>=floor and observed>=latest_security
    return {"schema":"paper.hosted-helper-node-coverage.v1","runtime":runtime,
            "latestUpstreamVersion":".".join(map(str,latest)),
            "latestUpstreamSecurityVersion":".".join(map(str,latest_security)),
            "upstreamReleaseMatched":True,"reviewFresh":fresh,
            "reviewedVersionCurrent":current,"pendingSecurityNotice":notice,
            "nodeRuntimeSecurityGatePassed":fresh and current and notice is None,
            "completeVulnerabilityCoverage":False,"deploymentAuthorized":False,"releaseAccepted":False}

def main():
    if len(sys.argv)!=6: raise ValueError("arguments")
    image,config,index_path,policy_path,out=sys.argv[1:]
    if (image!="paper-helper:ci" and not re.fullmatch(r"ghcr\.io/outlaw-dame/activitypods-hosted-helper@sha256:[a-f0-9]{64}",image)) or not DIGEST.fullmatch(config):
        raise ValueError("image scope")
    index,index_hash=load(index_path)
    policy,policy_hash=load(policy_path)
    command=["docker","run","--rm","--network=none","--read-only","--cap-drop=ALL",
             "--security-opt=no-new-privileges","--pids-limit=64","--memory=192m",
             "--entrypoint","/usr/local/bin/node",image,"-e",NODE]
    raw=subprocess.run(command,capture_output=True,timeout=30,check=True).stdout
    if not 0<len(raw)<=16384: raise ValueError("runtime output size")
    runtime=json.loads(raw,object_pairs_hook=unique)
    result=assess(runtime,index,policy,dt.datetime.now(dt.timezone.utc).date())
    result.update({"image":image,"configDigest":config,"releaseIndexSha256":index_hash,"reviewPolicySha256":policy_hash})
    Path(out).write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result))
    print("NODE_RUNTIME_COVERAGE gate="+str(result["nodeRuntimeSecurityGatePassed"]).lower())

if __name__=="__main__":
    try: main()
    except (ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError):
        sys.exit("REFUSED: Node runtime coverage evidence")
