/**
 * Measures how much room the Pods take on this server's disk, in the triplestore and on the CDN's storage, for the
 * provider's Storage card (utils/pod-storage.mts): soon after the start, then every six hours. When a part can't be
 * read, the rest is kept, and all of it is tried again ten minutes later.
 *
 * In distributed mode only the process that holds the files can measure them: POD_STORAGE_NODE_ID names it, and
 * without it nothing is measured. ATProto repositories held by dedicated shard processes are on other disks: the
 * reading then says that they aren't in it, and so does the card. PROVIDER_STORAGE_USAGE=false turns it off.
 */
import { createRequire } from 'node:module';
import path from 'node:path';
import { measureStorage, saveStorageReading } from '../utils/pod-storage.mts';
import { readDatabaseSizes, readStoredMedia } from '../utils/usage-sources.mts';
import { REPO_SERVICE_NAME } from '../lib/atproto-repo/repo-router.mts';

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as {
  SPARQL_ENDPOINT?: string;
  JENA_USER?: string;
  JENA_PASSWORD?: string;
};

const FIRST_AFTER_MS = 60_000;
const EVERY_MS = 6 * 3_600_000;
const RETRY_MS = 10 * 60_000;

interface PodStorageServiceThis {
  timer: NodeJS.Timeout | null;
  stopping: boolean;
  broker: { nodeID: string; getLocalService: (name: string) => unknown };
  logger: { info: (message: string) => void; warn: (message: string) => void };
  measure: () => Promise<boolean>;
  schedule: (delay: number) => void;
}

export function measuresHere(nodeID: string, env: NodeJS.ProcessEnv = process.env): boolean {
  if (env.PROVIDER_STORAGE_USAGE?.trim() === 'false') return false;
  if ((env.SEMAPPS_MOLECULER_MODE || '').trim() !== 'distributed') return true;
  return env.POD_STORAGE_NODE_ID?.trim() === nodeID;
}

export const PodStorageService = {
  name: 'pod-storage',

  created(this: PodStorageServiceThis) {
    this.timer = null;
    this.stopping = false;
  },

  started(this: PodStorageServiceThis) {
    if (measuresHere(this.broker.nodeID)) this.schedule(FIRST_AFTER_MS);
    else this.logger.info('[pod-storage] storage use is not measured by this process');
  },

  stopped(this: PodStorageServiceThis) {
    this.stopping = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  },

  methods: {
    schedule(this: PodStorageServiceThis, delay: number) {
      if (this.stopping) return;
      this.timer = setTimeout(() => {
        void this.measure().then(complete => this.schedule(complete ? EVERY_MS : RETRY_MS));
      }, delay);
      this.timer.unref();
    },

    /** Whether every part was read. */
    async measure(this: PodStorageServiceThis) {
      let complete = true;
      const failed =
        (what: string) =>
        (error: unknown): null => {
          complete = false;
          this.logger.warn(`[pod-storage] ${what} not measured: ${(error as Error)?.message}`);
          return null;
        };
      try {
        const repositories = this.broker.getLocalService(REPO_SERVICE_NAME) as
          { store?: { dir: string } | null } | undefined;
        const disk = await measureStorage({
          uploadsDir: process.env.POD_UPLOADS_DIR?.trim() || path.resolve(process.cwd(), 'uploads'),
          repositoriesDir: repositories?.store?.dir ?? null
        });
        const [database, media] = await Promise.all([
          readDatabaseSizes({
            url: CONFIG.SPARQL_ENDPOINT,
            user: CONFIG.JENA_USER,
            password: CONFIG.JENA_PASSWORD
          }).catch(failed('database size')),
          readStoredMedia().catch(failed('stored media'))
        ]);
        await saveStorageReading({ ...disk, database, media });
      } catch (error) {
        failed('storage use')(error);
      }
      return complete;
    }
  }
};

// Moleculer's service loader reads the default export.
export default PodStorageService;
