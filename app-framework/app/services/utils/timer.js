module.exports = {
  name: 'timer',
  actions: {
    async get(ctx) {
      const { key } = ctx.params;

      const job = await this.getJob(key);

      if (job) {
        return job.data;
      } else {
        return false;
      }
    },
    async set(ctx) {
      const { key, time, actionName, params, repeat } = ctx.params;

      // Delete any existing timer with the same key
      await this.actions.delete({ key }, { parentCtx: ctx });

      // Bull runs a job with a NaN delay immediately (upstream 0a29c402)
      const delay = new Date(time).getTime() - Date.now();
      if (Number.isNaN(delay)) {
        this.logger.warn(`Invalid time ${time} for timer ${this.serializeKey(key)}, ignoring it`);
        return;
      }

      this.createJob(
        'timeout',
        this.serializeKey(key),
        { actionName, params, time },
        {
          delay,
          // Try again after 3 minutes and until 12 hours later
          attempts: 8,
          backoff: { type: 'exponential', delay: '180000' },
          // Finished timers are never looked up again (getJob only reads delayed
          // jobs), so keep a bounded history instead of every job forever.
          removeOnComplete: 10000,
          removeOnFail: 10000,
          repeat: repeat && { every: repeat }
        }
      );
    },
    async delete(ctx) {
      const { key } = ctx.params;

      const job = await this.getJob(key);

      if (job) {
        this.logger.info(`Removing job ${job.name}...`);
        try {
          await job.remove();
        } catch (e) {
          this.logger.warn(`Failed removing job ${job.name}...`);
        }
      }
    }
  },
  methods: {
    async getJob(key) {
      key = this.serializeKey(key);

      const jobs = await this.getQueue('timeout').getJobs('delayed');

      for (const job of jobs) {
        if (job.name === key) {
          return job;
        }
      }

      // No matching job found
      return false;
    },
    serializeKey(key) {
      if (Array.isArray(key)) {
        return key.join('|');
      } else {
        return key;
      }
    }
  },
  queues: {
    timeout: {
      name: '*',
      async process(job) {
        const { actionName, params } = job.data;
        job.progress(0);
        const result = await this.broker.call(actionName, params);
        job.progress(100);
        return result;
      }
    }
  }
};
