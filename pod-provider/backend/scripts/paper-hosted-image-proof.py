"""Disposable image proof: no valid signatures or live external effects."""
import base64
import json
import subprocess

IMAGE = "paper-helper:ci"
COMMON = ["docker", "run", "--rm", "--network=none", "--read-only",
          "--cap-drop=ALL", "--security-opt=no-new-privileges",
          "--tmpfs", "/dev/shm:rw,nosuid,nodev,noexec,size=64k,mode=1777",
          "--pids-limit=64", "--memory=192m"]


def run(args, expected=0, stdout=None, stderr=None):
    result = subprocess.run(COMMON + args, capture_output=True, timeout=30)
    assert result.returncode == expected, (result.returncode, result.stderr.decode(errors="replace")[:500])
    if stdout is not None:
        assert result.stdout == stdout, result.stdout
    if stderr is not None:
        assert result.stderr == stderr, result.stderr
    return result


def main():
    info = json.loads(subprocess.check_output(["docker", "image", "inspect", IMAGE], timeout=10))[0]
    assert info["Config"]["User"] == "1000:1000"
    assert info["Config"]["Entrypoint"] == ["/usr/bin/python3", "-I", "-S",
                                             "/app/backend/scripts/paper-hosted-railway-launch.py"]
    assert not info["Config"].get("ExposedPorts")
    run([ "--entrypoint", "/usr/local/bin/node", IMAGE, "--input-type=module", "-e",
          """import assert from 'node:assert/strict';import fs from 'node:fs';
          assert.equal(process.getuid(),1000);assert.equal(process.getgid(),1000);
          assert.throws(()=>fs.accessSync('/app/backend/scripts',fs.constants.W_OK));
          for(const p of ['services/unified-account.service.mts','scripts/run-moleculer-fabric.js',
            'candidates/atproto-signed-repo-proof/hosted-reservation-tls-live.mjs','node_modules/@ipld/car'])
            assert.equal(fs.existsSync(p),false);
          for(const p of ['/usr/local/lib/node_modules/npm','/usr/local/lib/node_modules/corepack',
            '/usr/local/bin/npm','/usr/local/bin/npx','/usr/local/bin/corepack','/usr/local/bin/yarn','/usr/local/bin/yarnpkg'])
            assert.equal(fs.existsSync(p),false);
          const {default:pg}=await import('pg');assert.equal(typeof pg.Pool,'function');
          const {default:template}=await import('@semapps/triplestore/dist/templates/secure-dataset.ttl.js');
          assert.equal(typeof template,'string');assert(template.includes('{dataset}'));
          await import('./candidates/atproto-signed-repo-proof/account-reservation-authority.mjs');
          await import('./candidates/atproto-signed-repo-proof/hosted-fuseki-provisioning.mjs');
          """ ])
    rejected=b"Hosted Railway bootstrap refused\n"
    run([IMAGE],1,b"",rejected)
    run(["--user","0:0",IMAGE,"issuer"],1,b"",rejected)
    fake=base64.b64encode(b'{"fixture":"not an authorization"}').decode()
    roles={"issuer":["TRANSPORT"],"coordinator":["TRANSPORT","PEER"],
           "dataset-admin":["TRANSPORT","PEER"],"dataset-reconciler":[]}
    for role,more in roles.items():
        env={"NODE_ENV":"production","PAPER_RELEASE_MODE":"hosted-staging-helper",
             "RAILWAY_PROJECT_ID":"12345678-1234-4123-8123-123456789abc",
             "RAILWAY_ENVIRONMENT_ID":"12345678-1234-4123-8123-123456789abd",
             "RAILWAY_SERVICE_ID":"12345678-1234-4123-8123-123456789abe",
             "RAILWAY_PRIVATE_DOMAIN":"paper-"+role+".railway.internal",
             "RAILWAY_ENVIRONMENT_NAME":"staging","RAILWAY_SERVICE_NAME":"paper-"+role}
        env.update({"PAPER_BOOTSTRAP_"+k+"_B64":fake for k in ["AUTHORIZATION","CONFIG"]+more})
        args=[v for k,value in env.items() for v in ("-e",k+"="+value)]
        # Valid delivery shape reaches the actual Node entrypoint; synthetic
        # unsigned docs must still be refused. No public network available.
        node_error=(b"Hosted reconciliation observation refused\n" if role=="dataset-reconciler"
                    else b"Hosted helper stopped or refused\n")
        run(args+[IMAGE,role],1,b"",node_error)
        run(args+["-e","PGPASSWORD=synthetic-never-forwarded",IMAGE,role],1,b"",rejected)
    print("HOSTED_HELPER_IMAGE nonroot=true readonly=true minimalClosure=true roleEntrypoints=true unsignedDenied=true mixedCredentialsDenied=true productionReleased=false")


if __name__=="__main__":
    main()
