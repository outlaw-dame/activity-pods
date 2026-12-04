'use strict';

const fs = require('fs');
const path = require('path');

describe('APDM Phase 10 rollout configuration', () => {
  test('dataset-existence memoization is on by default with an explicit kill switch', () => {
    const configSource = fs.readFileSync(path.join(__dirname, '..', 'config', 'config.js'), 'utf8');

    expect(configSource).toContain(
      "process.env.APDM_LOCAL_DELIVERY_DATASET_EXIST_MEMO_ENABLED !== 'false'"
    );
    expect(configSource).not.toContain(
      "process.env.APDM_LOCAL_DELIVERY_DATASET_EXIST_MEMO_ENABLED === 'true'"
    );
  });
});
