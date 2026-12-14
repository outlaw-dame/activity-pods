const { ProviderSearchCoordinator } = require('../services/utils/provider-search-coordinator.mts');
const req=(scope,query,limit=10)=>({scope,request:{query,limit}});
const page=(resourceId)=>({results:[{resourceId}]});
const wait=()=>new Promise(resolve=>setImmediate(resolve));

test('only explicitly selected sources receive their own query and preserve grouping',async()=>{
  const pub={search:jest.fn(async()=>page('shared'))};
  const personal={search:jest.fn(async()=>page('shared'))};
  const app={search:jest.fn(async()=>page('app'))};
  const c=new ProviderSearchCoordinator(new Map([['public',pub],['personal',personal],['application',app]]));
  const results=await c.search([req('personal','personal fixture'),req('public','public fixture')]);
  expect(results).toEqual([{scope:'personal',status:'ok',page:page('shared')},{scope:'public',status:'ok',page:page('shared')}]);
  expect(pub.search.mock.calls[0][0]).toEqual({query:'public fixture',limit:10});
  expect(personal.search.mock.calls[0][0]).toEqual({query:'personal fixture',limit:10});
  expect(app.search).not.toHaveBeenCalled();
});
test('missing, failed and invalid sources are unavailable, distinct from empty results',async()=>{
  const c=new ProviderSearchCoordinator(new Map([
    ['public',{search:async()=>({results:[]})}],
    ['personal',{search:async()=>{throw Error('fixture backend details');}}],
    ['provider',{search:async()=>({results:[{resourceId:'one'},{resourceId:'two'}]})}]
  ]));
  expect(await c.search([req('public','a'),req('personal','b'),req('application','c'),req('provider','d',1)]))
    .toEqual([{scope:'public',status:'ok',page:{results:[]}},{scope:'personal',status:'unavailable'},
      {scope:'application',status:'unavailable'},{scope:'provider',status:'unavailable'}]);
});
test('validates the complete plan before invoking any adapter',async()=>{
  const pub={search:jest.fn(async()=>page('one'))};
  const c=new ProviderSearchCoordinator(new Map([['public',pub]]));
  await expect(c.search([req('public','a'),req('public','b')])).rejects.toThrow('Invalid search plan');
  await expect(c.search([req('public','a'),req('personal','b',101)])).rejects.toThrow('Invalid search plan');
  expect(pub.search).not.toHaveBeenCalled();
});
test('cancellation preserves outstanding-operation capacity until the adapter settles',async()=>{
  let complete;
  const source={search:jest.fn(()=>new Promise(resolve=>{complete=resolve;}))};
  const c=new ProviderSearchCoordinator(new Map([['public',source]]),1000,1);
  const ctl=new AbortController();
  const running=c.search([req('public','first')],ctl.signal);
  await wait();
  ctl.abort();
  expect(await running).toEqual([{scope:'public',status:'unavailable'}]);
  expect(await c.search([req('public','second')])).toEqual([{scope:'public',status:'unavailable'}]);
  expect(source.search).toHaveBeenCalledTimes(1);
  complete(page('late'));
  await wait();
  source.search.mockResolvedValueOnce(page('fresh'));
  expect(await c.search([req('public','third')])).toEqual([{scope:'public',status:'ok',page:page('fresh')}]);
});
test('deadline returns unavailable for a slow source without implicit fallback',async()=>{
  let complete;
  const slow={search:jest.fn(()=>new Promise(resolve=>{complete=resolve;}))};
  const other={search:jest.fn(async()=>page('other'))};
  const c=new ProviderSearchCoordinator(new Map([['public',slow],['personal',other]]),100,2);
  expect(await c.search([req('public','a')])).toEqual([{scope:'public',status:'unavailable'}]);
  expect(other.search).not.toHaveBeenCalled();
  complete(page('late'));
});
