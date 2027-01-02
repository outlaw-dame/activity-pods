'use strict';

const {
  EXPECTED_VERSION,
  PATCH_MARKER,
  PATCHED_CACHE_DECLARATION,
  PATCHED_CACHE_LINE,
  ACTION_CONTRACTS,
  UNCACHED_ACTION_CONTRACTS,
  matchesActionContract,
  patchOntologyActionSource,
  verifyUncachedActionSource
} = require('../scripts/patch-semapps-ontologies-distributed-cache.ts');

// Same shape as @semapps/ontologies 1.3.6 dist/actions/*.js (ESM).
const fixtures = {
  'ontologies.list': `const Schema = {
    visibility: 'public',
    cache: true,
    handler() {
        return Object.values(this.ontologies);
    }
};
export default Schema;`,
  'ontologies.get': `const Schema = {
    visibility: 'public',
    params: {
        prefix: { type: 'string', optional: true },
        uri: { type: 'string', optional: true }
    },
    cache: true,
    async handler(ctx) {
        let { prefix, namespace, uri } = ctx.params;
        let ontology;
        if (prefix) {
            ontology = this.ontologies[prefix] || false;
        }
        else if (uri) {
            // @ts-expect-error TS(18046): 'o' is of type 'unknown'.
            ontology = Object.values(this.ontologies).find(o => uri.startsWith(o.namespace));
        }
        if (ontology === undefined)
            ontology = null;
        return ontology;
    }
};
export default Schema;`,
  'ontologies.getPrefixes': `const Schema = {
    visibility: 'public',
    cache: true,
    async handler(ctx) {
        const ontologies = await this.actions.list({}, { parentCtx: ctx });
        return Object.fromEntries(ontologies
            .map((ontology) => [ontology.prefix, ontology.namespace]));
    }
};
export default Schema;`,
  'ontologies.getRdfPrefixes': `const Schema = {
    visibility: 'public',
    cache: true,
    async handler(ctx) {
        const ontologies = await this.actions.list({}, { parentCtx: ctx });
        return ontologies
            .map((ontology) => \`PREFIX \${ontology.prefix}: <\${ontology.namespace}>\`)
            .join('\\n');
    }
};
export default Schema;`,
  'ontologies.prefixToUri': `import { isURL } from "../utils.js";
const Schema = {
    visibility: 'public',
    params: {
        value: 'string'
    },
    cache: true,
    async handler(ctx) {
        const { value } = ctx.params;
        if (isURL(value))
            return value;
        const prefix = value.split(':')[0];
        const ontology = await this.actions.get({ prefix });
        if (!ontology)
            throw new Error(\`No ontology found with prefix \${prefix}\`);
        return value.replace(\`\${ontology.prefix}:\`, ontology.namespace);
    }
};
export default Schema;`,
  'ontologies.findNamespace': `import fetch from 'node-fetch';
const Schema = {
    visibility: 'public',
    params: {
        prefix: 'string'
    },
    async handler(ctx) {
        const { prefix } = ctx.params;
        const response = await fetch(\`http://prefix.cc/\${prefix}.file.json\`);
        return response.ok ? (await response.json())[prefix] : null;
    }
};
export default Schema;`,
  'ontologies.findPrefix': `import fetch from 'node-fetch';
const Schema = {
    visibility: 'public',
    params: {
        uri: 'string'
    },
    async handler(ctx) {
        const { uri } = ctx.params;
        const response = await fetch(\`http://prefix.cc/?q=\${encodeURIComponent(uri)}\`, { redirect: 'manual' });
        return response.status === 302 ? response.headers.get('Location') : null;
    }
};
export default Schema;`
};

// The part of an action contract (ACTION_CONTRACTS, UNCACHED_ACTION_CONTRACTS) these tests read.
interface ActionContract {
  name: keyof typeof fixtures;
  relativePath: string;
}

describe('ADSP P2 distributed ontology cache patch', () => {
  test('is pinned to SemApps 1.3.6 dist artifacts', () => {
    expect(EXPECTED_VERSION).toBe('1.3.6');
    expect(ACTION_CONTRACTS.every((contract: ActionContract) => contract.relativePath.startsWith('actions/'))).toBe(
      true
    );
  });

  test.each<ActionContract>(ACTION_CONTRACTS)(
    'recognizes the pinned $name artifact contract',
    (contract: ActionContract) => {
      expect(matchesActionContract(fixtures[contract.name], contract)).toBe(true);
    }
  );

  test.each<ActionContract>(ACTION_CONTRACTS)(
    'disables $name cache only in distributed mode',
    (contract: ActionContract) => {
      const result = patchOntologyActionSource(fixtures[contract.name], contract);
      expect(result.changed).toBe(true);
      expect(result.source).toContain(PATCHED_CACHE_DECLARATION);
      expect(result.source).toContain(PATCHED_CACHE_LINE);
      expect(result.source).toContain(PATCH_MARKER);
      expect(result.source).not.toContain('cache: true');
    }
  );

  test.each<ActionContract>(ACTION_CONTRACTS)('is idempotent for $name', (contract: ActionContract) => {
    const first = patchOntologyActionSource(fixtures[contract.name], contract);
    const second = patchOntologyActionSource(first.source, contract);
    expect(second.changed).toBe(false);
    expect(second.source).toBe(first.source);
  });

  test('fails closed on structural drift', () => {
    expect(() => patchOntologyActionSource('const Schema = { cache: true };', ACTION_CONTRACTS[0])).toThrow(
      /no longer matches the pinned SemApps ontology-action contract/u
    );
  });

  test('fails closed on duplicated cache declarations', () => {
    const source = `${fixtures['ontologies.list']}\nconst other = { cache: true };`;
    expect(() => patchOntologyActionSource(source, ACTION_CONTRACTS[0])).toThrow(
      /Expected exactly one cache: true declaration/u
    );
  });

  test('fails closed when the marker is present without the patched declaration', () => {
    const first = patchOntologyActionSource(fixtures['ontologies.list'], ACTION_CONTRACTS[0]);
    const drifted = first.source.replace(PATCHED_CACHE_DECLARATION, 'cache: true');
    expect(() => patchOntologyActionSource(drifted, ACTION_CONTRACTS[0])).toThrow(
      /patch marker without the expected cache declaration/u
    );
  });

  test.each<ActionContract>(UNCACHED_ACTION_CONTRACTS)(
    'verifies $name stays uncached and is left untouched',
    (contract: ActionContract) => {
      const source = fixtures[contract.name];
      expect(verifyUncachedActionSource(source, contract)).toEqual({ source, changed: false });
    }
  );

  test.each<ActionContract>(UNCACHED_ACTION_CONTRACTS)(
    'refuses when $name starts declaring a cache',
    (contract: ActionContract) => {
      const source = fixtures[contract.name].replace(
        "visibility: 'public',",
        "visibility: 'public',\n    cache: true,"
      );
      expect(() => verifyUncachedActionSource(source, contract)).toThrow(/now declares a cache/u);
    }
  );
});
