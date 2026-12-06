import fs from 'fs';
import path from 'path';

/** What the scheduler keeps in its state file. */
interface SchedulerState {
  lastRunPeriod: string | null;
  lastRunAt: string | null;
  deliveredCount: number;
  skippedCount: number;
  failedCount: number;
}
/** The parts of the service the lifecycle handlers, the actions and the methods use. */
interface ModerationSummarySchedulerServiceThis {
  settings: {
    enabled: boolean;
    checkIntervalMs: number;
    scheduleDayOfMonthUtc: number;
    scheduleHourUtc: number;
    stateDir: string;
    stateFileName: string;
  };
  broker: { call: <T = unknown>(action: string, params?: Record<string, unknown>) => Promise<T> };
  logger: {
    info: (message: string, detail?: Record<string, unknown>) => void;
    warn: (message: string, detail: Record<string, unknown>) => void;
  };
  _timer: ReturnType<typeof setInterval> | null;
  _running: boolean;
  _state: SchedulerState;
  stateFilePath: () => string;
  currentPeriodKey: (now?: Date) => string;
  isInScheduleWindow: (now?: Date) => boolean;
  loadState: () => Promise<SchedulerState>;
  saveState: () => Promise<void>;
  runScheduledDispatch: (options?: { force?: boolean }) => Promise<Record<string, unknown>>;
}

export const ModerationSummarySchedulerService = {
  name: 'moderation-summary-scheduler',
  dependencies: ['user-settings-api', 'auth.account'],

  settings: {
    enabled: String(process.env.MODERATION_MONTHLY_SUMMARY_ENABLED || 'true').toLowerCase() !== 'false',
    checkIntervalMs: Number(process.env.MODERATION_MONTHLY_SUMMARY_CHECK_INTERVAL_MS) || 10 * 60 * 1000,
    scheduleDayOfMonthUtc: Number(process.env.MODERATION_MONTHLY_SUMMARY_DAY_UTC) || 1,
    scheduleHourUtc: Number(process.env.MODERATION_MONTHLY_SUMMARY_HOUR_UTC) || 9,
    stateDir: process.env.PROVIDER_DATA_DIR || path.resolve('./data/provider'),
    stateFileName: 'moderation-summary-schedule-state.json'
  },

  created(this: ModerationSummarySchedulerServiceThis) {
    this._timer = null;
    this._running = false;
    this._state = {
      lastRunPeriod: null,
      lastRunAt: null,
      deliveredCount: 0,
      skippedCount: 0,
      failedCount: 0
    };
  },

  async started(this: ModerationSummarySchedulerServiceThis) {
    if (!this.settings.enabled) {
      this.logger.info('[ModerationSummaryScheduler] Disabled by configuration');
      return;
    }

    this._state = await this.loadState();

    this._timer = setInterval(
      () => {
        this.runScheduledDispatch().catch((error: Error | undefined) => {
          this.logger.warn('[ModerationSummaryScheduler] Scheduled dispatch failed', {
            error: error?.message
          });
        });
      },
      Math.max(60 * 1000, this.settings.checkIntervalMs)
    );

    this.runScheduledDispatch().catch((error: Error | undefined) => {
      this.logger.warn('[ModerationSummaryScheduler] Initial dispatch check failed', {
        error: error?.message
      });
    });
  },

  async stopped(this: ModerationSummarySchedulerServiceThis) {
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
  },

  actions: {
    async runNow(this: ModerationSummarySchedulerServiceThis, ctx: { params?: { force?: unknown } }) {
      const force = Boolean(ctx.params?.force);
      return this.runScheduledDispatch({ force });
    },

    async status(this: ModerationSummarySchedulerServiceThis) {
      return {
        enabled: this.settings.enabled,
        running: this._running,
        schedule: {
          dayOfMonthUtc: this.settings.scheduleDayOfMonthUtc,
          hourUtc: this.settings.scheduleHourUtc
        },
        state: this._state
      };
    }
  },

  methods: {
    stateFilePath(this: ModerationSummarySchedulerServiceThis) {
      return path.join(this.settings.stateDir, this.settings.stateFileName);
    },

    currentPeriodKey(now = new Date()) {
      const year = now.getUTCFullYear();
      const month = String(now.getUTCMonth() + 1).padStart(2, '0');
      return `${year}-${month}`;
    },

    isInScheduleWindow(this: ModerationSummarySchedulerServiceThis, now = new Date()) {
      return (
        now.getUTCDate() === this.settings.scheduleDayOfMonthUtc && now.getUTCHours() === this.settings.scheduleHourUtc
      );
    },

    async loadState(this: ModerationSummarySchedulerServiceThis) {
      try {
        const content = await fs.promises.readFile(this.stateFilePath(), 'utf8');
        const parsed = JSON.parse(content);
        if (parsed && typeof parsed === 'object') {
          return {
            ...this._state,
            ...parsed
          };
        }
      } catch {
        // Ignore missing state and start fresh.
      }

      return { ...this._state };
    },

    async saveState(this: ModerationSummarySchedulerServiceThis) {
      await fs.promises.mkdir(this.settings.stateDir, { recursive: true });
      await fs.promises.writeFile(this.stateFilePath(), JSON.stringify(this._state, null, 2), 'utf8');
    },

    async runScheduledDispatch(this: ModerationSummarySchedulerServiceThis, { force = false } = {}) {
      if (!this.settings.enabled) {
        return { skipped: true, reason: 'disabled' };
      }

      if (this._running) {
        return { skipped: true, reason: 'already_running' };
      }

      const now = new Date();
      const periodKey = this.currentPeriodKey(now);
      const inWindow = this.isInScheduleWindow(now);

      if (!force && !inWindow) {
        return { skipped: true, reason: 'outside_schedule_window' };
      }

      if (!force && this._state.lastRunPeriod === periodKey) {
        return { skipped: true, reason: 'already_dispatched_for_period' };
      }

      this._running = true;
      let deliveredCount = 0;
      let skippedCount = 0;
      let failedCount = 0;

      try {
        const accounts = await this.broker.call<({ webId?: string } | null | undefined)[]>('auth.account.find');

        for (const account of accounts) {
          const webId = account?.webId;
          if (!webId) continue;

          try {
            const result = await this.broker.call<{ delivered?: unknown; skipped?: unknown } | null | undefined>(
              'user-settings-api.dispatchMonthlyModerationSummary',
              {
                webId,
                force,
                reason: force ? 'manual-scheduler' : 'scheduled'
              }
            );

            if (result?.delivered) deliveredCount += 1;
            else if (result?.skipped) skippedCount += 1;
            else failedCount += 1;
          } catch (error) {
            failedCount += 1;
            this.logger.warn('[ModerationSummaryScheduler] Per-user delivery failed', {
              webId,
              error: (error as Error | undefined)?.message
            });
          }
        }

        this._state = {
          ...this._state,
          lastRunPeriod: periodKey,
          lastRunAt: new Date().toISOString(),
          deliveredCount,
          skippedCount,
          failedCount
        };

        await this.saveState();

        this.logger.info('[ModerationSummaryScheduler] Monthly moderation summary dispatch complete', {
          periodKey,
          deliveredCount,
          skippedCount,
          failedCount
        });

        return {
          skipped: false,
          periodKey,
          deliveredCount,
          skippedCount,
          failedCount
        };
      } finally {
        this._running = false;
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default ModerationSummarySchedulerService;
