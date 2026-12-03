# Private media

Uploads used to be world-readable from the moment they were created, whatever the audience of the post that used them,
and the media pipeline published every processed image under a public, year-long cached URL (and, on Filebase, a public
IPFS CID). This change makes media follow the post.

## What happens now

| Step | Before | Now |
| --- | --- | --- |
| Upload (`semapps:File`) | anonymous read | owner only (`POD_UPLOADS_PUBLIC_BY_DEFAULT=true` restores the old default) |
| Media pipeline ingest at upload | public CDN keys `<sha256>.webp` | `visibility: private`: nothing uploaded (default), or a private tier served only through signed links |
| Public post attaches the file | nothing | anonymous read on the file, and the pipeline promotes it to the public tier (same public keys as before, so existing public URLs and caches still work) |
| Followers-only or direct post attaches the file | nothing | read for the post's recipients (the actors SemApps gives read on the post); the attachment URL becomes `<file>?cap=<exp>.<sig>` when `POD_MEDIA_CAPABILITY_SECRET` is set |
| GET of a file's bytes, not public | `Cache-Control: public, max-age=31536000` | `Cache-Control: private, max-age<=3600`, `Vary: Accept, Authorization, Signature` |
| GET of a file held in the private tier | n/a | `302` to a signed CDN link valid for `POD_MEDIA_SIGNED_URL_TTL_SECONDS` (600 s), after the pod's access check |

### Why followers-only posts carry an expiring link

Mastodon and Pleroma download a post's media with an unsigned GET, so a file only the followers can read would not load
on their servers. The pod therefore puts a capability link in the federated attachment. It is an HMAC over the file URI
and an expiry (30 days by default, `POD_MEDIA_FEDERATION_LINK_TTL_SECONDS`; `0` turns it off), checked in constant time,
and the pod refuses capabilities longer than `POD_MEDIA_CAPABILITY_MAX_TTL_SECONDS` (90 days). After expiry, only readers
the pod can authenticate (the owner, Solid-OIDC apps, servers that sign their fetches) get the file. Before this change
the same media had a permanent public URL. Rotating `POD_MEDIA_CAPABILITY_SECRET` revokes every outstanding link.

### Signed CDN links

The pod and the media pipeline sidecar share `MEDIA_URL_SIGNING_SECRET` (32+ characters). A link is
`<base>/_s/<exp>/<sig>/private/<name>/<role>` with
`sig = base64url(HMAC-SHA256(secret, "apods-media-v1\n" + exp + "\n" + "private/<name>/"))`. One signature covers all
renditions of an asset, including HLS/DASH segments. The algorithm lives in `pod-provider/backend/utils/media-signing.js`
and in `media-pipeline-sidecar/src/storage/mediaSigning.ts` (mastopod-federation-architecture); both test suites pin
the same vector. Expiries are rounded up to 5-minute windows so readers in one window share a URL and caches stay useful.

## Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `POD_UPLOADS_PUBLIC_BY_DEFAULT` | `false` | `true` keeps every upload world-readable (old behaviour) |
| `MEDIA_URL_SIGNING_SECRET` | none | shared with the media pipeline; needed for the private CDN tier |
| `POD_MEDIA_SIGNED_URL_TTL_SECONDS` | `600` | lifetime of a signed CDN link |
| `POD_MEDIA_CAPABILITY_SECRET` | none | 32+ characters, pod only; enables capability links |
| `POD_MEDIA_FEDERATION_LINK_TTL_SECONDS` | `2592000` | capability lifetime in non-public posts |
| `POD_MEDIA_CAPABILITY_MAX_TTL_SECONDS` | `7776000` | longest capability accepted |
| `POD_MEDIA_PRIVATE_MAX_CACHE_SECONDS` | `3600` | browser cache cap for non-public files |

## What changes for app developers

- A newly uploaded file returns 401/403 to anonymous readers until a post shares it. Show previews of a pending upload
  through an authenticated fetch (the app's Solid-OIDC token), not a bare `<img src>`.
- Attach media by the pod file URI. For a public post the file's `url` becomes the public CDN URL after promotion; for a
  non-public post keep the pod URI, which redirects authorised readers to a signed link.
- Expect a `302` from the pod for private-tier files and follow it (browsers and `fetch` do by default). Don't store the
  signed link; it expires.
- Narrowing a post's audience later (Update) does not revoke readers already granted, matching SemApps' handling of the
  post itself.
- Apps that cannot cope yet can set `POD_UPLOADS_PUBLIC_BY_DEFAULT=true` on the provider while they migrate.

## Migrating existing uploads (plan, not run)

Nothing changes for files that already exist: their anonymous read stays, and their public CDN objects stay. The steps
below need to run against production data and have not been run.

1. **Inventory, read only.** For each pod, list `semapps:File` resources with anonymous read and the posts that attach
   them. Classify each file as *public* (attached by at least one public post), *non-public* (attached only by
   non-public posts) or *unattached*.
2. **Pod ACLs.** For *non-public* files, remove anonymous read and grant read to the posts' recipients, as the
   middleware now does for new posts. For *unattached* files, remove anonymous read. Do it in batches with the
   dry-run output reviewed first.
3. **Pipeline records.** Re-submit *non-public* and *unattached* files with `visibility: private` so their asset records
   and pod `url` stop pointing at public keys. Note the asset store keeps the public record when any owner has the same
   bytes in a public post; those bytes are already public.
4. **Public objects.** For assets with no public reference left, delete `<sha256>.webp`, `-preview.webp`, `-thumb.webp`
   (and video renditions) from the public bucket and purge them from the CDN. On Filebase, deleting unpins the CID, but
   copies other IPFS nodes or gateways fetched stay reachable by CID; that part cannot be undone.
5. **Remote copies.** Media already federated sits on remote servers; send nothing new, and treat those copies like any
   other federated content.
6. **Watch.** After switching, track 401/403 rates on file GETs per app for a week to find apps that still need an update.
