import {test} from 'node:test';
import assert from 'node:assert/strict';
import {assertDistinctPeerLinks} from './hosted-provider-precompletion.mjs';
const pins='abcdef012345'.split('').map(c=>c.repeat(64));
const a={channel:'coordinator',projectId:'project',environmentId:'environment',providerOrigin:'https://provider.up.railway.app',
  provider:{serviceId:'provider',domain:'provider.railway.internal',baseSha256:pins[8],certSha256:pins[0]},
  helper:{serviceId:'coordinator',domain:'coordinator.railway.internal',certSha256:pins[1]},
  caSha256:pins[2],macSha256:pins[6],claimIssuerKeySha256:pins[9]};
const b={...a,channel:'dataset',provider:{...a.provider,certSha256:pins[3]},
  helper:{serviceId:'dataset',domain:'dataset.railway.internal',certSha256:pins[4]},caSha256:pins[5],macSha256:pins[7]};
test('paired provider links must share exact deployment/issuer but no TLS or MAC trust material',()=>{
  assert.doesNotThrow(()=>assertDistinctPeerLinks(a,b));
  for(const update of [{environmentId:'other'},{claimIssuerKeySha256:pins[10]},{macSha256:a.macSha256},{caSha256:a.caSha256},
    {provider:{...b.provider,baseSha256:pins[11]}},{provider:{...b.provider,certSha256:a.helper.certSha256}},
    {helper:{...b.helper,domain:a.helper.domain}},{helper:{...b.helper,serviceId:a.helper.serviceId}}])
    assert.throws(()=>assertDistinctPeerLinks(a,{...b,...update}));
});
