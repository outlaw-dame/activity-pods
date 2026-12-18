/**
 * Internal search orchestration for independently authorized source adapters.
 * No HTTP route, session/SAI authorization implementation, raw database access,
 * or public indexing. A caller must construct an already authorized plan from
 * trusted provider context. Adapters are bound per invocation, not registered
 * globally against a possibly different user's session. The caller is still
 * responsible for creating the bindings from trusted authorization context.
 * Each adapter remains responsible for current
 * source-specific eligibility and cursor validation. This component does not
 * grant access or turn a public search failure into a private/app search.
 */
const SCOPES = ['public','provider','personal','application'] as const;
export type SearchScope = typeof SCOPES[number];
export interface SourceSearchRequest {
  readonly query: string;
  readonly limit: number;
  readonly cursor?: string;
}
export interface AuthorizedSourceSearch {
  readonly scope: SearchScope;
  readonly request: SourceSearchRequest;
}
export interface SourceSearchPage {
  readonly results: readonly {readonly resourceId:string}[];
  readonly cursor?: string;
}
export interface SearchSource {
  search(request:SourceSearchRequest,signal:AbortSignal):Promise<SourceSearchPage>;
}
export type SourceOutcome =
  | {scope:SearchScope;status:'ok';page:SourceSearchPage}
  | {scope:SearchScope;status:'unavailable'};
// eslint-disable-next-line no-control-regex -- Reject control code points at the typed input boundary.
const control=/[\u0000-\u001f\u007f]/u;
const validText=(value:unknown,max:number):value is string=>
  typeof value==='string'&&value.trim().length>0&&Buffer.byteLength(value)<=max&&!control.test(value);
const validLimit=(value:number)=>Number.isSafeInteger(value)&&value>=1&&value<=100;
const unavailable=(scope:SearchScope):SourceOutcome=>({scope,status:'unavailable'});

function checkedPage(page:SourceSearchPage,limit:number):SourceSearchPage {
  if (!page||!Array.isArray(page.results)||page.results.length>limit||
    (page.cursor!==undefined&&!validText(page.cursor,8192))) throw Error('Invalid search source page');
  const seen=new Set<string>();
  const results=Array.from(page.results,(row,index)=>{
    if(!Object.hasOwn(page.results,index)||!row||!validText(row.resourceId,2048)||seen.has(row.resourceId)) throw Error('Invalid search source page');
    seen.add(row.resourceId);
    return {resourceId:row.resourceId};
  });
  return {results,...(page.cursor!==undefined?{cursor:page.cursor}:{})};
}

/** Bound outstanding source operations across requests, including adapters
 * which ignore cancellation. Return each source in plan order. Never merge
 * raw scores, deduplicate across authorities, or turn failures into emptiness.
 * Optional provider-configured scope caps limit expensive sources independently;
 * the global cap still applies and no pending queue is introduced. */
export class ProviderSearchCoordinator {
  private active=0;
  private readonly activeByScope=new Map<SearchScope,number>();
  private readonly scopeLimits:ReadonlyMap<SearchScope,number>;
  private readonly timeoutMs:number;
  private readonly maxActive:number;
  constructor(timeoutMs=5000,maxActive=8,scopeLimits:Partial<Record<SearchScope,number>>={}) {
    if(!Number.isSafeInteger(timeoutMs)||timeoutMs<100||timeoutMs>15000||
      !Number.isSafeInteger(maxActive)||maxActive<1||maxActive>32) throw Error('Invalid search coordinator configuration');
    if(!scopeLimits||typeof scopeLimits!=='object'||Array.isArray(scopeLimits))throw Error('Invalid search coordinator configuration');
    const limits=new Map<SearchScope,number>();
    for(const [scope,limit] of Object.entries(scopeLimits)) {
      if(!SCOPES.includes(scope as SearchScope)||typeof limit!=='number'||!Number.isSafeInteger(limit)||limit<1||limit>maxActive)
        throw Error('Invalid search coordinator configuration');
      limits.set(scope as SearchScope,limit);
    }
    this.scopeLimits=limits;
    this.timeoutMs=timeoutMs;
    this.maxActive=maxActive;
  }

  async search(plan:readonly AuthorizedSourceSearch[],sources:ReadonlyMap<SearchScope,SearchSource>,
    signal?:AbortSignal):Promise<SourceOutcome[]>{
    if(!Array.isArray(plan)||plan.length<1||plan.length>SCOPES.length)throw Error('Invalid search plan');
    const seen=new Set<SearchScope>();
    const checked=Array.from(plan,(item,index)=>{
      if(!Object.hasOwn(plan,index)||!item||!SCOPES.includes(item.scope)||seen.has(item.scope)||!item.request||
        !validText(item.request.query,2048)||!validLimit(item.request.limit)||
        (item.request.cursor!==undefined&&!validText(item.request.cursor,8192)))throw Error('Invalid search plan');
      seen.add(item.scope);
      // Only forward the exact source's typed fields, never the entire plan.
      return {scope:item.scope,request:Object.freeze({query:item.request.query,limit:item.request.limit,
        ...(item.request.cursor!==undefined?{cursor:item.request.cursor}:{})})};
    });
    // Resolve every binding before starting any work. No adapter lookup can
    // observe a later mutation of a caller's request-local registry.
    const bound=checked.map(item=>{
      const source=sources.get(item.scope);
      if(source!==undefined&&(!source||typeof source.search!=='function'))throw Error('Invalid search source');
      return {item,source};
    });
    return Promise.all(bound.map(({item,source})=>this.run(item,source,signal)));
  }

  private async run(item:AuthorizedSourceSearch,source:SearchSource|undefined,signal?:AbortSignal):Promise<SourceOutcome>{
    const scopeActive=this.activeByScope.get(item.scope)??0;
    if(!source||signal?.aborted||this.active>=this.maxActive||scopeActive>=(this.scopeLimits.get(item.scope)??this.maxActive))return unavailable(item.scope);
    this.active++;
    this.activeByScope.set(item.scope,scopeActive+1);
    const release=()=>{
      this.active--;
      const remaining=(this.activeByScope.get(item.scope)??1)-1;
      if(remaining===0)this.activeByScope.delete(item.scope);
      else this.activeByScope.set(item.scope,remaining);
    };
    const controller=new AbortController();
    const combined=signal?AbortSignal.any([signal,controller.signal]):controller.signal;
    let timeout:ReturnType<typeof setTimeout>|undefined;
    let stop:(()=>void)|undefined;
    const work=Promise.resolve().then(async()=>{
      combined.throwIfAborted();
      const page=checkedPage(await source.search(item.request,combined),item.request.limit);
      combined.throwIfAborted();
      return {scope:item.scope,status:'ok' as const,page};
    });
    void work.then(release,release);
    try{
      const deadline=new Promise<SourceOutcome>(resolve=>{
        stop=()=>resolve(unavailable(item.scope));
        combined.addEventListener('abort',stop,{once:true});
        timeout=setTimeout(()=>controller.abort(),this.timeoutMs);
        if(combined.aborted)stop();
      });
      return await Promise.race([work,deadline]);
    }catch{
      return unavailable(item.scope);
    }finally{
      if(timeout!==undefined)clearTimeout(timeout);
      if(stop)combined.removeEventListener('abort',stop);
    }
  }
}
