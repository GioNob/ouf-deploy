import assert from 'node:assert/strict';
import {setTimeout as sleep} from 'node:timers/promises';
import {issuer, reviewerToken} from './fixture.mjs';

// Same private loopback as the fixture's HTTP scenario. No host port or external issuer.
const [state, generation, urgent, seconds] = process.argv.slice(2);
const url = new URL('/api/semantic/v1/operations/discovery/drain', issuer);
url.protocol = 'http:';
url.port = '8080';
const end = Date.now() + Number(seconds) * 1000;
for (;;) {
  const response = await fetch(url, {redirect:'error', signal:AbortSignal.timeout(5000),
    headers:{Authorization:'Bearer ' + reviewerToken(), 'Cache-Control':'no-cache', Accept:'application/json'}});
  assert.equal(response.status, 200);
  assert.match(response.headers.get('cache-control') ?? '', /\bno-store\b/);
  assert.match(response.headers.get('content-type') ?? '', /^application\/json\b/);
  const row = await response.json();
  assert.equal(row.generation, Number(generation));
  assert.equal(row.urgent, urgent === 'true');
  assert.match(row.configurationDigest, /^[a-f0-9]{64}$/);
  if (state === 'ACTIVE') assert.equal(row.deadline ?? null, null);
  else {
    const value = row.deadline;
    row.deadline = typeof value === 'string' ? Date.parse(value)
      : Math.floor(value < 1e11 ? value * 1000 : value);
    assert.ok(Number.isSafeInteger(row.deadline) && row.deadline > 0);
  }
  if (row.state === state) {
    console.log(JSON.stringify(row));
    break;
  }
  assert.equal(row.state, row.urgent ? 'DRAIN_FAILED' : 'DRAINING');
  assert.ok(Date.now() < end, 'Drain state not confirmed');
  await sleep(350);
}
