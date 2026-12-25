#!/bin/sh
set -eu
cd /app/frontend

# Substitute only the expected script tag. Parse and escape the configured URL
# rather than interpolating arbitrary environment text into a sed expression.
node <<'NODE'
const fs = require('node:fs');
const raw = process.env.REACT_APP_CONFIG_URL;
let url;
try {
  url = new URL(raw);
} catch {
  throw new Error('REACT_APP_CONFIG_URL must be an absolute HTTP(S) URL');
}
if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password) {
  throw new Error('REACT_APP_CONFIG_URL must be HTTP(S) without credentials');
}
const escaped = url.href.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const file = 'build/index.html';
const html = fs.readFileSync(file, 'utf8');
const pattern = /<script id="config-script" src="[^"]*"><\/script>/g;
if ([...html.matchAll(pattern)].length !== 1) {
  throw new Error('Expected exactly one runtime config script tag');
}
fs.writeFileSync(file, html.replace(pattern, () => '<script id="config-script" src="' + escaped + '"></script>'));
NODE

exec "$@"
