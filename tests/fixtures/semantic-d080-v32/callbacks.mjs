import { randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync, renameSync } from 'node:fs';
import { createServer } from 'node:https';
import { issuer } from './fixture.mjs';

// A separate listener counts every request, including token acquisition and failed TLS.
const endpoint = new URL(issuer);
endpoint.port = '9444';
const file = '/state/row-callbacks.json';
const state = {requests: 0, events: []};
const publish = () => {
  writeFileSync(file + '.tmp', JSON.stringify(state));
  renameSync(file + '.tmp', file);
};
const token = randomBytes(32).toString('hex');
const scope = 'ouf.onboarding.row-model.invalidate';
const server = createServer({
  key: readFileSync('/private/tls.key'), cert: readFileSync('/private/tls.crt'),
  ca: readFileSync('/state/client.crt'), requestCert: true, rejectUnauthorized: true,
}, async (req, res) => {
  state.requests++;
  publish();
  let body = '';
  for await (const chunk of req) body += chunk;
  if (req.method === 'POST' && req.url === '/token') {
    const form = new URLSearchParams(body);
    if (form.get('client_id') === 'semantic-ci' && form.get('scope') === scope &&
        form.get('grant_type') === 'client_credentials' &&
        form.get('client_secret') === readFileSync('/fixture/provider', 'utf8').trim()) {
      res.writeHead(200, {'content-type': 'application/json'});
      return res.end(JSON.stringify({access_token: token, token_type: 'Bearer', expires_in: 300, scope}));
    }
  }
  if (req.method === 'POST' && req.url === '/api/internal/v2/onboarding/row-model/catalog-changed' &&
      req.headers.authorization === 'Bearer ' + token) {
    state.events.push(JSON.parse(body).eventId);
    publish();
    // Keep an eligible, unacknowledged event for the return. Never fake an ACK.
    res.writeHead(503, {'retry-after': '10'});
    return res.end();
  }
  res.writeHead(403);
  res.end();
});
server.on('tlsClientError', () => { state.requests++; publish(); });
server.listen(Number(endpoint.port), endpoint.hostname, () => {
  writeFileSync('/state/row-pid', String(process.pid));
  writeFileSync('/state/row-endpoint', endpoint.origin);
  publish();
});
