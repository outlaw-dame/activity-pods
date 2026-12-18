import { createHash, randomUUID } from 'node:crypto';
import { checkedIri } from './sai-native-membership.mts';

const graph = '<urn:apods:sai:mutation-ledger:v1>';
const prefix = 'urn:apods:sai:mutation:v1:';
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const term = (s: string) => '<' + s + '>';
const pred = (s: string) => term(prefix + s);
const keys = ['epochOwner','epochGrantee','epochToken','epochStatus'] as const;
type Status = 'open' | 'blocked' | 'closed';
export interface ScopedEpoch { token: string; status: Status }
export interface ScopedAdmissionEpoch { grantee: string; token: string }
export interface ScopedEpochStore {
  select: (query: string) => Promise<unknown>;
  update: (query: string) => Promise<unknown>;
}
function deny(): never { throw new Error('Scoped lifecycle epoch refused'); }
function subject(owner: string, grantee: string) {
  checkedIri(owner); checkedIri(grantee);
  if (!owner.startsWith('https://') || !grantee.startsWith('https://') || owner === grantee) deny();
  return term(prefix + 'app-epoch:' + createHash('sha256').update(JSON.stringify([owner,grantee])).digest('hex'));
}
function triples(owner: string, grantee: string, state: ScopedEpoch | null): string[][] {
  const s = subject(owner,grantee);
  if (!state) return [];
  if (!uuid.test(state.token) || !['open','blocked','closed'].includes(state.status)) deny();
  return [[s,pred(keys[0]),term(owner)],[s,pred(keys[1]),term(grantee)],
    [s,pred(keys[2]),'"'+state.token+'"'],[s,pred(keys[3]),'"'+state.status+'"']];
}
function statements(rows: string[][]) { return rows.map(t=>t.join(' ')+' .').join('\n'); }
function inGraph(s: string) { return 'GRAPH '+graph+' { '+s+' }'; }
function exact(owner: string, grantee: string, state: ScopedEpoch | null) {
  const rows=triples(owner,grantee,state);
  const allowed=rows.map(t=>'(sameTerm(?epochP, '+t[1]+') && sameTerm(?epochO, '+t[2]+'))').join(' || ');
  return (rows.length ? inGraph(statements(rows))+' ' : '') +
    'FILTER NOT EXISTS { '+inGraph(subject(owner,grantee)+' ?epochP ?epochO . '+
      (allowed?'FILTER(!('+allowed+'))':''))+' }';
}
/** No epoch is permitted only for principals never managed by this
 * lifecycle. An old pre-lifecycle grant plan cannot survive a transition. */
export function scopedEpochWhere(owner: string, grantee: string, admission?: string) {
  return exact(owner,grantee,admission === undefined ? null : {token:admission,status:'open'});
}
function binding(value: unknown, iri: boolean): string {
  if (!value || typeof value!=='object') deny();
  const t=value as Record<string,unknown>;
  if (typeof t.value!=='string' || (t.type===undefined && t.termType===undefined) ||
    (t.type!==undefined && !(iri?['uri']:['literal','typed-literal']).includes(String(t.type))) ||
    (t.termType!==undefined && t.termType!==(iri?'NamedNode':'Literal'))) deny();
  if (!iri) {
    const dt=typeof t.datatype==='string'?t.datatype:(t.datatype as {value?:unknown}|undefined)?.value;
    if (dt!==undefined && dt!=='http://www.w3.org/2001/XMLSchema#string') deny();
    if (t['xml:lang'] || t.language) deny();
  }
  return t.value;
}
export async function readScopedEpoch(store: Pick<ScopedEpochStore,'select'>,owner:string,grantee:string):Promise<ScopedEpoch|null> {
  const rows=await store.select('SELECT ?p ?o WHERE { '+inGraph(subject(owner,grantee)+' ?p ?o .')+' } LIMIT 5');
  if (!Array.isArray(rows)) deny();
  if (!rows.length) return null;
  if (rows.length!==4) deny();
  const values=new Map<string,string>();
  for (const row of rows) {
    if (!row || typeof row!=='object') deny();
    const p=binding(row.p,true), key=keys.find(k=>prefix+k===p);
    if (!key || values.has(key)) deny();
    values.set(key,binding(row.o,key==='epochOwner'||key==='epochGrantee'));
  }
  const token=values.get('epochToken'), status=values.get('epochStatus');
  if (values.get('epochOwner')!==owner || values.get('epochGrantee')!==grantee ||
      !token || !uuid.test(token) || !status || !['open','blocked','closed'].includes(status)) deny();
  return {token,status:status as Status};
}
async function transition(store:ScopedEpochStore,owner:string,grantee:string,before:ScopedEpoch|null,after:ScopedEpoch) {
  try {
    await store.update('DELETE { '+inGraph(statements(triples(owner,grantee,before)))+' } INSERT { '+
      inGraph(statements(triples(owner,grantee,after)))+' } WHERE { '+exact(owner,grantee,before)+' }');
  } catch { /* Lost response does not imply rollback. Verify authoritative state. */ }
  const current=await readScopedEpoch(store,owner,grantee);
  if (current?.token!==after.token || current.status!==after.status) deny();
  return current;
}
export async function beginScopedEpoch(store:ScopedEpochStore,owner:string,grantee:string) {
  const before=await readScopedEpoch(store,owner,grantee);
  // No automatic takeover of an ambiguous previous lifecycle mutation.
  // A crash leaves a durable blocked state for explicit reconciliation.
  if (before?.status==='blocked') deny();
  return transition(store,owner,grantee,before,{token:randomUUID(),status:'blocked'});
}
export async function finishScopedEpoch(store:ScopedEpochStore,owner:string,grantee:string,token:string,status:'open'|'closed') {
  return transition(store,owner,grantee,{token,status:'blocked'},{token,status});
}
