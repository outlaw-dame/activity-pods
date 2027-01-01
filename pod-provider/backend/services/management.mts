import { createRequire } from 'node:module';
import path from 'node:path';
import fs from 'fs';
import archiver from 'archiver';
import urlJoin from 'url-join';
import QueueService from 'moleculer-bull';
import { throw403, throw404, throw500 } from '@semapps/middlewares';
import { MIME_TYPES } from '@semapps/mime-types';
import { ACTIVITY_TYPES, PUBLIC_URI } from '@semapps/activitypub';
import { sanitizeSparqlQuery } from '@semapps/triplestore';
import { arrayOf } from '@semapps/ldp';
import { raiseSignInFence } from '../utils/credential-fence.mts';
import { deleteAccountRepo } from '../lib/atproto-repo/repo-router.mts';
import type { RouterBroker } from '../lib/atproto-repo/repo-router.mts';
import { fillSharedBodies } from '../middlewares/shared-remote-store.mts';

/** The parts of the @rdfjs/data-model factory the methods use. */
interface RdfDataModel {
  namedNode: (value: string) => unknown;
  quad: (subject: unknown, predicate: unknown, object: unknown, graph: unknown) => unknown;
}
/** A row of a SPARQL SELECT answer, as triplestore.query gives it. */
type SparqlRow = Record<string, unknown>;
/** The parts of readable-stream's Readable the methods use. */
interface ReadableClass {
  from: (items: unknown[]) => unknown;
}
/** The parts of an @rdfjs/formats N-Triples serializer the methods use. */
type NTriplesSerializerClass = new () => { import: (stream: unknown) => NodeJS.EventEmitter };
/** An account, as auth.account.findByUsername answers it. */
interface Account {
  webId: string;
  group?: unknown;
  owner?: unknown;
}
/** An ActivityPub actor, as ldp.resource.get answers it. */
interface Actor {
  id: string;
  outbox: string;
  followers: string;
  'apods:contacts': string;
}
/** The parts of a Moleculer Context the actions use. */
interface ManagementContext {
  params: { username: string; withBackups?: boolean; withSettings?: boolean };
  meta: { webId?: string; $responseType?: string };
  call: <T = unknown>(action: string, params: object, opts?: object) => Promise<T>;
}
/** A moleculer-bull job, as the queue handlers read it. */
interface Job<Data> {
  data: Data;
  progress: (percent: number) => void;
}
/** The parts of the service the lifecycle handler, the actions, the methods and the queue handlers use. */
interface ManagementServiceThis {
  settings: { settingsDataset: string; exportDir: string; retainTmpExportsMs: number };
  broker: {
    call: <T = unknown>(action: string, params?: object, opts?: object) => Promise<T>;
    registry: { hasService: (name: string) => boolean } & RouterBroker['registry'];
  };
  logger: { warn: (message: string) => void; error: (message: string, error: Error) => void };
  createJob?: (queueName: string, jobName: string, payload: object, opts?: object) => unknown;
  findRecentExport: (dataset: string, offsetMs?: number) => Promise<string | undefined>;
  deleteOutdatedExports: (offsetMs: number) => Promise<void>;
  getFilesInDir: (originalDirPath: string, dirPath?: string, filesArr?: string[]) => Promise<string[]>;
  deleteDataset: (dataset: string) => Promise<void>;
  serializeQuads: (quads: unknown[]) => Promise<string>;
  createRdfDump: (dataset: string, webId: string, withSettings?: boolean) => Promise<string>;
}

// @rdfjs/data-model is read with require(), as before: under Jest, an .mts file's default import of an ES module
// package gets the whole module instead of its default export. config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const dataModel = (require('@rdfjs/data-model').default || require('@rdfjs/data-model')) as RdfDataModel;
const namedNode = (value: string) => dataModel.namedNode(value);
const quad = (subject: unknown, predicate: unknown, object: unknown, graph: unknown) =>
  dataModel.quad(subject, predicate, object, graph);
const CONFIG = require('../config/config.js') as Record<string, string>;

/**
 * Predicates that hold private key material or other secrets. A Pod export never contains them, for any subject, in
 * any graph: key resources keep their type, owner, controller and public key, without their private part.
 * - sec:privateKeyPem: the RSA (ActivityPub) and secp256k1 (ATProto commit and rotation) keys of the `/key` container
 * - sec:secretKeyMultibase: Ed25519 Multikeys of the same container; the other sec: names are spellings no code here
 *   writes today, listed so that a key stored under one of them is not exported either
 * - mls:*PrivateKey: MLS KeyPackage private keys, which an earlier mls.keys service kept in the Pod dataset (MLS keys now
 *   stay on the user's devices; still filtered so that a Pod holding old ones never exports them)
 * - semapps:hashedPassword and semapps:resetPasswordToken: the account record that `withSettings` adds
 */
const EXPORT_SECRET_PREDICATES = [
  'https://w3id.org/security#privateKeyPem',
  'https://w3id.org/security#secretKeyMultibase',
  'https://w3id.org/security#privateKeyMultibase',
  'https://w3id.org/security#privateKeyJwk',
  'https://w3id.org/security#privateKeyBase58',
  'https://w3id.org/security#privateKeyHex',
  'https://w3id.org/security#password',
  'https://purl.archive.org/socialweb/mls#initPrivateKey',
  'https://purl.archive.org/socialweb/mls#hpkePrivateKey',
  'https://purl.archive.org/socialweb/mls#signaturePrivateKey',
  'http://semapps.org/ns/core#hashedPassword',
  'http://semapps.org/ns/core#resetPasswordToken'
];

/**
 * The filters that keep secrets out of an export query's ?s ?p ?o pattern: the predicates above; any predicate whose
 * last segment names a private or secret key, in whatever vocabulary; and any literal that holds a PEM private key,
 * whatever its predicate or datatype.
 */
const EXPORT_SECRET_FILTERS = `
  FILTER (?p NOT IN (${EXPORT_SECRET_PREDICATES.map(iri => `<${iri}>`).join(', ')}))
  FILTER (!REGEX(STR(?p), "(private|secret)[-_]?key[^#/]*$", "i"))
  FILTER (!(isLiteral(?o) && CONTAINS(STR(?o), "PRIVATE KEY-----")))
`;

let Readable: ReadableClass, NTriplesSerializer: NTriplesSerializerClass;
const importAsync = async () => {
  ({ Readable } = (await import('readable-stream')) as unknown as { Readable: ReadableClass });
  ({ NTriplesSerializer } = (await import('@rdfjs/formats')) as unknown as {
    NTriplesSerializer: NTriplesSerializerClass;
  });
};
importAsync();

export const ManagementService = {
  name: 'management',
  mixins: [QueueService(CONFIG.QUEUE_SERVICE_URL)],
  dependencies: ['api', 'ldp'],
  settings: {
    settingsDataset: CONFIG.AUTH_ACCOUNTS_DATASET,
    exportDir: './exports',
    retainTmpExportsMs: 5 * 60 * 1000
  },
  async started(this: ManagementServiceThis) {
    if (!this.createJob) {
      this.logger.warn(
        'The moleculer-bull scheduler is not available for the management service. Some feature might not work.'
      );
    }
    const basePath = await this.broker.call<string>('ldp.getBasePath');
    this.broker.call('api.addRoute', {
      route: {
        name: 'management',
        path: path.join(basePath, '/.account'),
        authentication: true,
        aliases: {
          'POST /:username/export': 'management.exportAccount',
          'DELETE /:username': 'management.deleteAccount'
        }
      }
    });

    if (!fs.existsSync(this.settings.exportDir)) fs.mkdirSync(this.settings.exportDir);
    // An export left from before a restart is never served: one made by an earlier version may hold private keys.
    await this.deleteOutdatedExports(0);
  },
  actions: {
    deleteAccount: {
      params: {
        username: { type: 'string' }
      },
      async handler(this: ManagementServiceThis, ctx: ManagementContext) {
        const { username } = ctx.params;
        const webId = ctx.meta.webId;

        // Validate that the actor exists.
        const account = await ctx.call<Account | null>('auth.account.findByUsername', { username });
        if (!account) throw404('Actor not found');

        // Validate that the authenticated user has the right to delete
        if (webId !== 'system') {
          if (!webId) {
            throw403('You are not allowed to delete this actor.');
          }
          if (account.group && !arrayOf(account.owner).includes(webId)) {
            throw403('You are not allowed to delete this group.');
          }
          if (!account.group && webId !== account.webId) {
            throw403('You are not allowed to delete this actor.');
          }
        }

        // Other Pods that open with this account's sign-in would be left with no way in: refused while there are any.
        if (this.broker.registry.hasService('login-identities')) {
          await ctx.call('login-identities.refuseWhileOpeningOthers', { webId: account.webId });
        }

        // An account that was still moving in was never announced, so nothing else tells the blob store to forget it.
        if (this.broker.registry.hasService('atproto-move-in')) {
          await ctx.call('atproto-move-in.forget', { canonicalAccountId: account.webId });
        }

        // Delete the Pod's ATProto repository first: if its shard is unavailable the deletion stops here, before
        // anything else changed, and can be retried.
        await deleteAccountRepo(this.broker, this.broker, account.webId);

        // Remove the account's passkeys and app passwords (which also signs its ATProto sessions out) while the
        // deletion can still stop and be retried: a deleted account keeps no way to sign in.
        if (this.broker.registry.hasService('passkeys-api')) {
          await ctx.call('passkeys-api.removeAllForWebId', { webId: account.webId });
        }
        if (this.broker.registry.hasService('app-passwords-api')) {
          await ctx.call('app-passwords-api.removeAllForWebId', { webId: account.webId });
        }

        // End its Solid-OIDC app sign-ins too: the Pod's data stays for a day, and ID tokens last a year.
        await raiseSignInFence((action, params) => ctx.call(action, params), account.webId, Date.now());

        // Delete account information settings data.
        await ctx.call('auth.account.setTombstone', { webId: account.webId });

        // Starter packs: the account leaves the packs it is featured in here, and the consent records of its own
        // packs' members are deleted (bounded; it never throws, and the deletion goes on whatever happens there).
        if (this.broker.registry.hasService('starter-packs')) {
          await ctx
            .call('starter-packs.forgetAccount', { webId: account.webId })
            .catch((error: unknown) =>
              this.logger.warn(
                `[management] starter packs not cleared for a deleted account: ${(error as Error)?.message}`
              )
            );
        }

        // Their own translation key, if they set one.
        if (this.broker.registry.hasService('translation-api')) {
          await ctx
            .call('translation-api.forgetAccount', { webId: account.webId })
            .catch((error: unknown) =>
              this.logger.warn(
                `[management] translation key not cleared for a deleted account: ${(error as Error)?.message}`
              )
            );
        }

        // Their domains, if they used one for their fediverse address.
        if (this.broker.registry.hasService('fediverse-address')) {
          await ctx
            .call('fediverse-address.forgetAccount', { webId: account.webId })
            .catch((error: unknown) =>
              this.logger.warn(`[management] own domains not cleared for a deleted account: ${(error as Error)?.message}`)
            );
        }

        // The sign-in it opened with.
        if (this.broker.registry.hasService('login-identities')) {
          await ctx
            .call('login-identities.forgetAccount', { webId: account.webId })
            .catch((error: unknown) =>
              this.logger.warn(`[management] sign-in not cleared for a deleted account: ${(error as Error)?.message}`)
            );
        }

        // Where bringing in their old posts stands.
        if (this.broker.registry.hasService('old-posts')) {
          await ctx
            .call('old-posts.forgetAccount', { webId: account.webId })
            .catch((error: unknown) =>
              this.logger.warn(`[management] old posts not cleared for a deleted account: ${(error as Error)?.message}`)
            );
        }

        // Delete uploads.
        const uploadsPath = path.join('./uploads/', username);
        await fs.promises.rm(uploadsPath, { recursive: true, force: true });

        // Backups: forget the Pod's weekly reference (stored copies expire with the bucket's retention). It must not
        // stop the deletion.
        if (this.broker.registry.hasService('backup')) {
          await ctx
            .call('backup.deleteDataset', { dataset: username })
            .catch((error: unknown) =>
              this.logger.warn(
                `[management] backup reference not cleared for a deleted account: ${(error as Error)?.message}`
              )
            );
        }

        // Send `Delete` activity to the outside world (so they delete cached data and contact info, etc.).
        const actor = await ctx.call<Actor>('ldp.resource.get', {
          resourceUri: account.webId,
          accept: MIME_TYPES.JSON
        });
        let recipients;

        // Get recipients
        // TODO In the future, it would be good to send the activity to as many servers as possible
        // This is in order to delete cached versions of the account.
        if (account.group) {
          // TODO get the whole list of members and add them as recipients
          recipients = [actor.followers, ...arrayOf(account.owner), PUBLIC_URI];
        } else {
          const contactsCollection = await ctx.call<{ items?: unknown }>('activitypub.collection.get', {
            resourceUri: actor['apods:contacts'],
            webId: 'system'
          });
          recipients = [actor.followers, ...arrayOf(contactsCollection.items), PUBLIC_URI];
        }

        await ctx.call(
          'activitypub.outbox.post',
          {
            '@context': 'https://www.w3.org/ns/activitystreams',
            collectionUri: actor.outbox,
            type: ACTIVITY_TYPES.DELETE,
            object: actor.id,
            actor: actor.id,
            to: recipients
          },
          {
            meta: {
              webId: actor.id,
              doNotProcessObject: true // If we don't set this, we will trigger delete of the actor's webId document locally.
            }
          }
        );

        // Wait for the actual deletion of the dataset until remote actors had time to process `Delete` action.
        // (Because they will need the webId's publicKey to validate the activity's signature.)
        if (this.createJob) {
          this.createJob('deleteDataset', username, { dataset: username }, { delay: 24 * 60 * 60 * 1000 });
          // Delete account after one year. Meanwhile, new users won't be able to register an account under this name.
          this.createJob('deleteAccountInfo', username, { webId: actor.id }, { delay: 365 * 24 * 60 * 60 * 1000 });
        } else {
          // Moleculer scheduler not available. The timing here is a tradeoff
          //  between waiting a bit for the delete activity to have gone through
          //  and not relying on the server to be up for forever.
          setTimeout(() => this.deleteDataset(username), 1000 * 60 * 5);
        }
      }
    },
    /**
     * Create an export of all actor data, without private keys or other secrets (see EXPORT_SECRET_PREDICATES).
     * Creates a zip archive file with rdf db dump and binaries.
     * Stores it on disk temporarily in the `settings.exportDir`.
     * If a backup exists which is younger than five minutes, the existing backup is served.
     * `withBackups` is still accepted but adds nothing: the store's backups are raw copies of the whole dataset,
     * private keys included.
     * @returns {Promise<object>} The backup file promise as returned by `fs.promises.readFile`
     */
    exportAccount: {
      params: {
        username: { type: 'string' },
        withBackups: { type: 'boolean', default: false, convert: true },
        withSettings: { type: 'boolean', default: false, convert: true }
      },
      async handler(this: ManagementServiceThis, ctx: ManagementContext) {
        const { username, withSettings } = ctx.params;
        const webId = ctx.meta.webId;

        // Validate that the actor exists
        const account = await ctx.call<Account | null>('auth.account.findByUsername', { username });
        if (!account) throw404('Actor not found');

        // Validate that the authenticated user has the right to export
        if (webId !== 'system') {
          if (!webId) {
            throw403('You are not allowed to delete this actor.');
          }
          if (account.group && !arrayOf(account.owner).includes(webId)) {
            throw403('You are not allowed to delete this group.');
          }
          if (!account.group && webId !== account.webId) {
            throw403('You are not allowed to delete this actor.');
          }
        }

        const storageUrl = await ctx.call<string>('solid-storage.getUrl', { webId: account.webId });

        // If there has been an export less than 5 minutes ago, we won't create a new one.
        // The last one might have stopped during download.
        const recentExport = await this.findRecentExport(username, this.settings.retainTmpExportsMs);
        if (recentExport) {
          // Return file stream.
          ctx.meta.$responseType = 'application/zip';
          return fs.promises.readFile(recentExport);
        }

        const serializedQuads = await this.createRdfDump(username, account.webId, withSettings);

        const currentDateStr = new Date().toISOString().replace(/:/g, '-');
        const fileName = path.join(this.settings.exportDir, `${username}_${currentDateStr}.zip`);

        // Create zip archiver. An error it emits fails the export below, once logged.
        const archive = archiver('zip', {});
        const archiveFailed = new Promise<never>((_resolve, reject) => {
          archive.on('error', err => {
            this.logger.error('Error while exporting pod data ', err);
            reject(err);
          });
        });
        // Nothing awaits it until finalize: keep an early error from being reported as unhandled.
        archiveFailed.catch(() => undefined);
        // Create a file to stream archive data to.
        const output = fs.createWriteStream(fileName);
        // A write error (missing directory, full disk) fails the export instead of crashing the process,
        // and the zip is read only once the file is fully written and closed.
        const outputFailed = new Promise<never>((_resolve, reject) => {
          output.on('error', err => {
            this.logger.error('Error while writing pod export ', err);
            reject(err);
          });
        });
        outputFailed.catch(() => undefined);
        const outputClosed = new Promise<void>(resolve => {
          output.once('close', () => resolve());
        });
        archive.pipe(output);

        // Add everything rdf into a joined file.
        archive.append(serializedQuads, { name: 'rdf.nq' });

        // No backup files: they are raw dumps of the dataset and would bring back the private keys left out above.

        // Add non-rdf files.
        const uploadsPath = path.join('./uploads/', username, 'data');
        (await this.getFilesInDir(uploadsPath)).forEach(relativeFileName => {
          // Reconstruct the URI of the file
          const fileUri = urlJoin(storageUrl, relativeFileName);
          // Add file to archive under /non-rdf/<encoded-uri>
          archive.file(path.join(uploadsPath, relativeFileName), { name: `non-rdf/${encodeURIComponent(fileUri)}` });
        });

        // Finish archive creation (closes file).
        try {
          await Promise.race([Promise.all([archive.finalize(), outputClosed]), archiveFailed, outputFailed]);
        } catch (err) {
          archive.abort();
          // Leave no partial zip behind for findRecentExport to serve.
          if (!output.closed) await new Promise<void>(resolve => output.destroy().once('close', () => resolve()));
          await fs.promises.rm(fileName, { force: true });
          throw500(String((err as Error | null | undefined)?.message || 'Error while exporting pod data'));
        }

        // Schedule cleanup of temporary export file
        if (this.createJob) {
          this.createJob('cleanUpExports', username, { offsetMs: 1000 * 60 * 5 }, { delay: 1000 * 60 * 5 });
        } else {
          setTimeout(() => this.deleteOutdatedExports(5 * 60 * 1000));
        }

        // Return file by reading it from fs.
        ctx.meta.$responseType = 'application/zip';
        return fs.promises.readFile(fileName);
      }
    }
  },
  methods: {
    /**
     * Finds the most recent export for a given dataset, if it is within the `offsetMs` range. Otherwise returns `undefined`.
     * @param {string} dataset Dataset name
     * @param {string} offsetMs Offset in milliseconds
     * @returns {string} The most recent export filename, if within offset.
     */
    async findRecentExport(
      this: ManagementServiceThis,
      dataset: string,
      offsetMs: number = this.settings.retainTmpExportsMs
    ) {
      const files = fs.readdirSync(this.settings.exportDir);
      files.sort();
      // Regex to grab the date and time part of a file name (colons replaced by hyphens). It is anchored and
      // the dataset name is matched literally, so one user is never served another user's export (an export
      // of "jacobob" must not match "bob").
      const literalDataset = dataset.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const regex = new RegExp(`^${literalDataset}_([\\d\\-]+)T([\\d\\-.]+)Z?\\.zip$`);
      const recentExportFilename = files
        .map((file): [string, RegExpExecArray | null] => [file, regex.exec(file)])
        .filter(([, matches]) => matches)
        // Reconstruct date objects from file name (hyphens are replaced back to colon in time string)
        .map(([file, matches]): [string, Date] => [
          file,
          new Date(`${matches![1]}T${matches![2]!.replace(/-/g, ':')}Z`)
        ])
        // Only look for exports younger than offset
        .filter(([, created]) => Date.now() - (created as unknown as number) < offsetMs)
        .map(([file]) => file)
        .at(-1);

      return recentExportFilename && path.join(this.settings.exportDir, recentExportFilename);
    },
    /**
     * Delete all exports in the export directory that are older than the given ms offset.
     * @param {number} offsetMs Offset in milliseconds
     */
    async deleteOutdatedExports(this: ManagementServiceThis, offsetMs: number) {
      const files = fs.readdirSync(this.settings.exportDir);
      files.sort();
      const regex = /_([\d-]+)T([\d\-.]+)Z?\.zip/;
      files
        .map((file): [string, RegExpExecArray | null] => [file, regex.exec(file)])
        .filter(([, matches]) => matches)
        .map(([file, matches]): [string, Date] => [
          file,
          new Date(`${matches![1]}T${matches![2]!.replace(/-/g, ':')}Z`)
        ])
        .filter(([, created]) => Date.now() - (created as unknown as number) > offsetMs)
        .forEach(([file]) => fs.rmSync(path.join(this.settings.exportDir, file), { force: true }));
    },
    /**
     * Get all filenames of a directory and its subdirectories.
     * @param {string} originalDirPath The path to query
     * @param {string} dirPath For recursion only, current query path
     * @param {string[]} filesArr For recursion only, accumulator for files already found
     * @returns {string[]} Filenames relative to the queried directory
     */
    async getFilesInDir(
      this: ManagementServiceThis,
      originalDirPath: string,
      dirPath: string = originalDirPath,
      filesArr: string[] = []
    ) {
      if (!fs.existsSync(dirPath)) return [];
      const files = fs.readdirSync(dirPath);

      for (const file of files) {
        const filePath = path.join(dirPath, file);
        const stat = fs.statSync(filePath);

        if (stat.isDirectory()) {
          await this.getFilesInDir(originalDirPath, filePath, filesArr);
        } else {
          filesArr.push(path.relative(originalDirPath, filePath));
        }
      }

      return filesArr;
    },
    async deleteDataset(this: ManagementServiceThis, dataset: string) {
      // Delete dataset.
      await this.broker.call('triplestore.dataset.delete', { dataset, iKnowWhatImDoing: true });
    },
    /**
     * Create n-quad string from array of rdf-js quads or triples.
     * @param {object[]} quads Array of quads to serialize
     * @returns {string} Serialized n-quads string
     */
    async serializeQuads(quads: unknown[]) {
      const quadStrings: string[] = [];
      const serializer = new NTriplesSerializer();
      const nQuadStream = serializer.import(Readable.from(quads));
      nQuadStream.on('data', (quadString: string) => {
        quadStrings.push(quadString);
      });
      // Wait until reading stream finished
      await new Promise<void>(resolve => {
        nQuadStream.on('end', () => {
          resolve();
        });
      });
      return quadStrings.join('');
    },
    /**
     * Create n-quads string from dataset and settings dataset of webId.
     * @param {string} dataset Name of db dataset
     * @param {string} webId WebId as registered in the settings
     * @param withSettings
     * @returns {string} n-quads serialized dump of dataset and settings records.
     */
    async createRdfDump(this: ManagementServiceThis, dataset: string, webId: string, withSettings = false) {
      /** @type {object[]} */
      const datasetDump = await this.broker.call<SparqlRow[]>('triplestore.query', {
        query: `SELECT * { { { ?s ?p ?o } UNION { GRAPH ?g { ?s ?p ?o } } } ${EXPORT_SECRET_FILTERS} }`,
        webId: 'system',
        dataset,
        accept: MIME_TYPES.JSON
      });
      const settingsDump = !withSettings
        ? []
        : await this.broker.call<SparqlRow[]>('triplestore.query', {
            dataset: this.settings.settingsDataset,
            query: sanitizeSparqlQuery`
              SELECT * WHERE {
                ?s ?p ?o .
                FILTER EXISTS { ?s <http://semapps.org/ns/core#webId> "${webId}" }
                ${EXPORT_SECRET_FILTERS}
              }
            `,
            accept: MIME_TYPES.JSON
          });
      // Each stub of a post whose body is in the provider's shared store gets that body back (shared-remote-store).
      const filledDump = await fillSharedBodies((action, params) => this.broker.call(action, params), datasetDump);
      // Add settings graph to settings triples
      const settingsGraphNode = namedNode('http://semapps.org/ns/core#settings');
      settingsDump.forEach(record => {
        record.g = settingsGraphNode;
      });
      // Add settings triples to export dataset.
      for (const record of settingsDump) filledDump.push(record);
      // Convert to rdf-js quads.
      const allQuads = filledDump.map(q => quad(q.s, q.p, q.o, q.g));
      const serializedRdf = await this.serializeQuads(allQuads);
      return serializedRdf;
    }
  },
  queues: {
    deleteDataset: {
      name: '*',
      async process(this: ManagementServiceThis, job: Job<{ dataset: string }>) {
        const { dataset } = job.data;
        job.progress(0);
        await this.deleteDataset(dataset);
        job.progress(100);
      }
    },
    deleteAccountInfo: {
      name: '*',
      async process(this: ManagementServiceThis, job: Job<{ webId: string }>) {
        const { webId } = job.data;
        job.progress(0);
        await this.broker.call('auth.account.deleteByWebId', { webId });
        job.progress(100);
      }
    },
    cleanUpExports: {
      name: '*',
      async process(this: ManagementServiceThis, job: Job<{ offsetMs?: number }>) {
        const { offsetMs } = job.data;
        await this.deleteOutdatedExports(offsetMs ?? this.settings.retainTmpExportsMs);
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default ManagementService;
