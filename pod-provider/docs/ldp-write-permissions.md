# LDP write permissions

Status: fixed by `backend/middlewares/ldp-write-permissions.mts`, on by default.

## What was wrong

SemApps 1.3.6 checks reads in Node (`WebAclMiddleware`) but leaves the write checks of `ldp.resource.put`, `patch` and
`delete` to Fuseki's WebACL plugin, which only runs on SemApps "secure" datasets. Our Pods are plain TDB2 datasets
(see `pod-sparql-access-control.md`, section 2), so nothing refused a write over the LDP HTTP API:

- anyone, signed in or not, could PATCH (add or remove triples of) any resource in any Pod;
- anyone who could read a resource could replace it with PUT or delete it;
- anyone could POST new resources into any container.

`backend/scripts/proof-ldp-write-permissions.js` shows it with the real SemApps services and the production Fuseki image
(a Pod dataset created like production): with the middleware off, an anonymous PATCH, another user's PUT, PATCH, POST and
DELETE all go through. The HTTP layer adds no check of its own: `ldp.api.*` passes the authenticated WebID (or `anon`)
straight to those actions (read in code). Upstream SemApps fixed the same gap on its next line by checking permissions in
Node (assemblee-virtuelle/semapps#1453), before it moved from Fuseki to Oxigraph.

## The fix

The middleware wraps `ldp.api.put`, `ldp.api.patch`, `ldp.api.delete` and `ldp.api.post`:

| Request | Needs |
| --- | --- |
| PUT, DELETE | `acl:Write` on the target |
| PATCH that removes triples (or a body it cannot read) | `acl:Write` |
| PATCH that only adds triples | `acl:Append` (or `acl:Write`) |
| POST to a container | `acl:Append` on the container (or `acl:Write`) |

`system` and a Pod owner writing in their own Pod pass without a lookup (the same rule SemApps uses for reads: the URI is
the WebID or starts with the WebID and a slash). Everyone else needs the rights in the WebACL graph, read by
`webacl.resource.hasRights`, which applies container default rights. With a Solid-OIDC token the application (`azp`) is
checked, not the user it acts for, so an application can only write where its SAI data grants gave it rights.

SAI data grants (`services/sai/data-authorizations.mts`) now also give an application with `acl:Append` Append on the
container itself, so it can POST new resources there; before, Append was only recorded as a default right for the
contained resources. For grants recorded before that change, a POST refused by WebACL is still allowed when one of the
application's data authorizations in that Pod has `acl:Append` and registers that very container; the middleware then
adds the missing container right, so later POSTs pass the WebACL check directly.

Internal calls to `ldp.resource.*` from other services are not affected. This also keeps working after a move from Fuseki
to Oxigraph, which has no permission layer at all.

## Off switch

`APODS_LDP_WRITE_CHECKS=false` turns the checks off (escape hatch only; the backend logs a warning at start).

## Tests

- `backend/tests/ldp-write-permissions.test.js`: modes, owner rule (a WebID that only shares a prefix is not the owner),
  applications, PATCH body parsing, off switch.
- `backend/scripts/proof-ldp-write-permissions.js` (`yarn proof:ldp-write-permissions`, run by the Backend workflow
  against `semapps/jena-fuseki-webacl`): the control run must show the gap, the protected run must refuse every attack
  while the owner and an application with Append keep working.
