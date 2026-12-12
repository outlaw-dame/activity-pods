import { Errors } from 'moleculer';
import { nativeScopedEndpointEnabled, disposableApp, disposableOrigin } from '../services/utils/sai-scoped-release.mts';
import { scopedAppAdmissionOpen } from '../services/utils/sai-scoped-lifecycle.mts';

interface AccessContext {
  params: { webId?: unknown; resourceUri?: unknown };
  meta: { webId?: unknown; impersonatedUser?: unknown; dataset?: unknown };
  call: <T=unknown>(action:string,params:Record<string,unknown>,opts?:Record<string,unknown>)=>Promise<T>;
}
/** A blocked lifecycle denies actual ACL evaluation before cleanup, not
 * just new mutation admission. Scoped cache predicate independently
 * prevents a cached decision bypassing this action in the test cell. */
export function ScopedLifecycleAccessMiddleware({enabled=nativeScopedEndpointEnabled()}={}) {
  return {
    name:'ScopedLifecycleAccessMiddleware',
    localAction(next:(ctx:AccessContext)=>unknown,action:{name:string}){
      if(!enabled||!['webacl.resource.hasRights','webacl.resource.getRights'].includes(action.name))return next;
      return async(ctx:AccessContext)=>{
        const app=ctx.params.webId??ctx.meta.webId, uri=ctx.params.resourceUri;
        if(app===disposableApp&&typeof uri==='string'&&uri.startsWith(disposableOrigin+'/')){
          const owner=disposableOrigin+'/'+new URL(uri).pathname.split('/')[1];
          if(!await scopedAppAdmissionOpen(ctx,owner,app))
            throw new Errors.MoleculerError('Application lifecycle blocked',403,'SAI_LIFECYCLE_BLOCKED');
        }
        return next(ctx);
      };
    }
  };
}
