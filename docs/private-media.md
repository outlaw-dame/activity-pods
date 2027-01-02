# Private media

Uploads used to be world-readable from the moment they were created, whatever the audience of the post that used them,
and the media pipeline published every processed image under a public, year-long cached URL (and, on Filebase, a public
IPFS CID). This change makes media follow the post.

## What happens now

| Step                                                                                                 | Before                                    | Now                                                                                                                                                     |
| ---------------------------------------------------------------------------------------------------- | ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Upload (`semapps:File`)                                                                              | anonymous read                            | owner only (`POD_UPLOADS_PUBLIC_BY_DEFAULT=true` restores the old default)                                                                              |
| Media pipeline ingest at upload                                                                      | public CDN keys `<sha256>.webp`           | `visibility: private`: nothing uploaded (default), or a private tier served only through signed links                                                   |
| Public post attaches the file                                                                        | nothing                                   | anonymous read on the file, and the pipeline promotes it to the public tier (same public keys as before, so existing public URLs and caches still work) |
| Owner sets an avatar or banner (`icon`/`image` on their actor, by LDP PUT/PATCH or an outbox Update) | nothing                                   | anonymous read on those files (own pod only), and the pipeline promotes them                                                                            |
| Followers-only or direct post attaches the file                                                      | nothing                                   | read for the post's recipients (the actors SemApps gives read on the post); the attachment URL becomes `<file>?cap=<exp>.<sig>`                         |
| GET of a file's bytes, not public                                                                    | `Cache-Control: public, max-age=31536000` | `Cache-Control: private, max-age<=3600`, `Vary: Accept, Authorization, Signature`                                                                       |
| GET of a file held in the private tier                                                               | n/a                                       | `302` to a signed CDN link valid for `POD_MEDIA_SIGNED_URL_TTL_SECONDS` (600 s), after the pod's access check                                           |
| GET of a public file's original bytes (not processed, or no verifiable processed copy)               | `Cache-Control: public, max-age=31536000` | `Cache-Control: public, max-age=300` (`POD_MEDIA_PUBLIC_ORIGINAL_CACHE_SECONDS`), `Vary` on the caller's credentials                                    |
| Part of a file the pod serves itself (`Range`)                                                       | all of it, read whole into memory         | `206` with that part, streamed from disk; Safari on iPhone and Mac plays nothing without it                                                             |

### Which delivery URL the pod trusts

A file's `url` is a property of the file resource, and its owner (or an app with write access) can change it with an LDP
PUT. The pod therefore only redirects to, or signs, a delivery URL that the media pipeline reported for that file
through the internal pipeline API: the callback stores `apods:mediaPipelineUrlBinding`, an HMAC over the file URI and
the URL keyed by a pod-only secret, and the URL's origin must be one of the configured media origins. Otherwise the pod
serves the file itself. Files the pipeline reported before this binding existed, or after the key changed, are served
by the pod until the pipeline reports them again.

### Why followers-only posts carry an expiring link

Mastodon and Pleroma download a post's media with an unsigned GET, so a file only the followers can read would not load
on their servers. The pod therefore puts a capability link in the federated attachment. It is an HMAC over the file URI
and an expiry (30 days by default, `POD_MEDIA_FEDERATION_LINK_TTL_SECONDS`; `0` turns it off), checked in constant time,
and the pod refuses capabilities longer than `POD_MEDIA_CAPABILITY_MAX_TTL_SECONDS` (90 days). After expiry, only readers
the pod can authenticate (the owner, Solid-OIDC apps, servers that sign their fetches) get the file. Before this change
the same media had a permanent public URL. Changing
`POD_MEDIA_CAPABILITY_SECRET` (or, when it isn't set, `POD_MEDIA_BINDING_SECRET`) revokes every outstanding link.

### Signed CDN links

The pod and the media pipeline sidecar share `MEDIA_URL_SIGNING_SECRET` (32+ characters). A link is
`<base>/_s/<exp>/<sig>/private/<name>/<role>` with
`sig = base64url(HMAC-SHA256(secret, "apods-media-v1\n" + exp + "\n" + "private/<name>/"))`. One signature covers all
renditions of an asset, including HLS/DASH segments. The algorithm lives in `pod-provider/backend/utils/media-signing.mts`
and in `media-pipeline-sidecar/src/storage/mediaSigning.ts` (mastopod-federation-architecture); both test suites pin
the same vector. Expiries are rounded up to 5-minute windows so readers in one window share a URL and caches stay useful.

## Settings

| Variable                                  | Default                                                        | Meaning                                                                                                                                                                                                                                          |
| ----------------------------------------- | -------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `POD_UPLOADS_PUBLIC_BY_DEFAULT`           | `false`                                                        | `true` keeps every upload world-readable (old behaviour)                                                                                                                                                                                         |
| `MEDIA_URL_SIGNING_SECRET`                | none                                                           | shared with the media pipeline; needed for the private CDN tier                                                                                                                                                                                  |
| `POD_MEDIA_SIGNED_URL_TTL_SECONDS`        | `600`                                                          | lifetime of a signed CDN link                                                                                                                                                                                                                    |
| `POD_MEDIA_CAPABILITY_SECRET`             | made from `POD_MEDIA_BINDING_SECRET`, else none                | 32+ characters, pod only; key of the capability links. Without any key there are none                                                                                                                                                            |
| `POD_MEDIA_FEDERATION_LINK_TTL_SECONDS`   | `2592000`                                                      | capability lifetime in non-public posts                                                                                                                                                                                                          |
| `POD_MEDIA_CAPABILITY_MAX_TTL_SECONDS`    | `7776000`                                                      | longest capability accepted                                                                                                                                                                                                                      |
| `POD_MEDIA_PRIVATE_MAX_CACHE_SECONDS`     | `3600`                                                         | browser cache cap for non-public files                                                                                                                                                                                                           |
| `POD_MEDIA_PUBLIC_ORIGINAL_CACHE_SECONDS` | `300`                                                          | cache lifetime of a public file's original bytes served by the pod (at most 3600)                                                                                                                                                                |
| `POD_MEDIA_PROMOTE_WAIT_MS`               | `3000`                                                         | longest a public post waits for its media to be promoted; slower promotions finish in the background                                                                                                                                             |
| `POD_MEDIA_GIF_HOLD_MS`                   | `20000`                                                        | longest a post waits for the media pipeline's result on an attached GIF (for a public post, the public-tier one), so it goes out already describing a GIF published as video; `0` sends at once, and past the limit the post goes out as written |
| `POD_MEDIA_REVIEW_HOLD_MS`                | `5000`                                                         | longest a new public post waits for the media pipeline to look at its pictures, so one that may show nudity or gore goes out marked sensitive; `0` sends at once, and past the limit the post goes out as written                                |
| `POD_MEDIA_BINDING_SECRET`                | `POD_MEDIA_CAPABILITY_SECRET`, else `MEDIA_URL_SIGNING_SECRET` | 32+ characters; binds a file to the delivery URL the pipeline reported. With none set the pod never redirects                                                                                                                                    |
| `MEDIA_PUBLIC_ORIGINS`                    | none                                                           | origins of our own public media (CDN). `MEDIA_OBJECT_PUBLIC_BASE_URL`, `S3_PUBLIC_BASE_URL` and `CLOUDFLARE_MEDIA_DOMAIN`, the pipeline's settings, count too when set on the pod                                                                |
| `MEDIA_PRIVATE_BASE_URL`                  | the public media origins                                       | the pipeline's private-tier base; private links are only signed on its origin                                                                                                                                                                    |

## What changes for app developers

- A newly uploaded file returns 401/403 to anonymous readers until a post shares it. Show previews of a pending upload
  through an authenticated fetch (the app's Solid-OIDC token), not a bare `<img src>`.
- Attach media by the pod file URI. For a public post the file's `url` becomes the public CDN URL after promotion; for a
  non-public post keep the pod URI, which redirects authorised readers to a signed link.
- Expect a `302` from the pod for private-tier files and follow it (browsers and `fetch` do by default). Don't store the
  signed link; it expires.
- Narrowing a post's audience later (Update) does not revoke readers already granted, matching SemApps' handling of the
  post itself. If posting fails, public read granted for it is taken back, unless another post (or the profile) that
  attaches the same file succeeded meanwhile.
- Apps that cannot cope yet can set `POD_UPLOADS_PUBLIC_BY_DEFAULT=true` on the provider while they migrate.

## Migrating existing uploads (plan, not run)

Nothing changes for files that already exist: their anonymous read stays, and their public CDN objects stay. The steps
below need to run against production data and have not been run.

1. **Inventory, read only.** For each pod, list `semapps:File` resources with anonymous read and the posts that attach
   them. Classify each file as _public_ (attached by at least one public post), _non-public_ (attached only by
   non-public posts) or _unattached_.
2. **Pod ACLs.** For _non-public_ files, remove anonymous read and grant read to the posts' recipients, as the
   middleware now does for new posts. For _unattached_ files, remove anonymous read. Do it in batches with the
   dry-run output reviewed first.
3. **Pipeline records.** Re-submit _non-public_ and _unattached_ files with `visibility: private` so their asset records
   and pod `url` stop pointing at public keys. Note the asset store keeps the public record when any owner has the same
   bytes in a public post; those bytes are already public.
4. **Public objects.** For assets with no public reference left, delete `<sha256>.webp`, `-preview.webp`, `-thumb.webp`
   (and video renditions) from the public bucket and purge them from the CDN. On Filebase, deleting unpins the CID, but
   copies other IPFS nodes or gateways fetched stay reachable by CID; that part cannot be undone.
5. **Remote copies.** Media already federated sits on remote servers; send nothing new, and treat those copies like any
   other federated content.
6. **Watch.** After switching, track 401/403 rates on file GETs per app for a week to find apps that still need an update.
