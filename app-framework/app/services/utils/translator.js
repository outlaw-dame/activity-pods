const Handlebars = require('handlebars');
const { isObject } = require('@semapps/ldp');

module.exports = {
  name: 'translator',
  settings: {
    frontUrl: null,
    handlebars: {
      helpers: {
        encodeUri: uri => encodeURIComponent(uri)
      }
    }
  },
  async started() {
    for (const [name, fn] of Object.entries(this.settings.handlebars.helpers)) {
      this.logger.info(`Registering handlebars helper ${name}`);
      Handlebars.registerHelper(name, fn);
    }
  },
  actions: {
    async translate(ctx) {
      const { template, templateParams, actorUri } = ctx.params;

      // Get the locale of the actor
      const actor = await ctx.call('activitypub.actor.get', { actorUri });
      const locale = actor['schema:knowsLanguage'] || 'en';

      return this.parseTemplate(template, templateParams, locale);
    }
  },
  methods: {
    parseTemplate(template, params, locale) {
      return (
        template &&
        Object.fromEntries(
          Object.entries(template).map(([key, value]) => {
            if (typeof value === 'string') {
              const compiledValue = Handlebars.compile(value);
              return [key, compiledValue(params)];
            } else if (isObject(value)) {
              // If we have an object with locales mapping, look for the right locale
              // The person's language may have no text here: another one is used then, not an error
              const text =
                value[locale] ||
                value[String(locale).toLowerCase().split(/[-_]/)[0]] ||
                value.en ||
                Object.values(value).find(Boolean);
              if (!text) throw new Error(`No text found for key ${key}`);
              return [key, Handlebars.compile(text)(params)];
            } else if (Array.isArray(value)) {
              return [key, value.map(v => this.parseTemplate(v, params, locale))];
            }
          })
        )
      );
    }
  }
};
