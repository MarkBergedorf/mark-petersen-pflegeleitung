import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, randomBytes } from 'node:crypto';
import worker, { ApplicationGrants } from './worker.mjs';

const origin = 'https://markbergedorf.github.io';
const storage = new Map();
const backing = {
  get: async key => storage.get(key),
  put: async (key, value) => storage.set(key, value),
  delete: async key => storage.delete(key),
  list: async ({ prefix }) => new Map([...storage].filter(([key]) => key.startsWith(prefix))),
};
const object = new ApplicationGrants({ storage: backing });
const key = randomBytes(32);
const env = {
  APPLICATION_ADMIN_SECRET: 'administrator-test-secret',
  APPLICATION_DOCUMENT_KEY: key.toString('base64url'),
  APPLICATION_GRANTS: { idFromName: name => name, get: () => ({ fetch: (input, init) => object.fetch(new Request(input, init)) }) },
};

async function call(action, extra = {}) {
  const response = await worker.fetch(new Request('https://worker.example/', {
    method: 'POST', headers: { Origin: origin, 'Content-Type': 'application/json' },
    body: JSON.stringify({ action, ...extra }),
  }), env);
  return response;
}

test('independent passwords follow roles, expire after 14 days, and decrypt authorized PDFs', async () => {
  const adminSecret = env.APPLICATION_ADMIN_SECRET;
  assert.equal((await call('create', { adminSecret, role: '__proto__' })).status, 400);
  const teamResponse = await call('create', { adminSecret, role: 'teamleitung' });
  assert.equal(teamResponse.status, 201, await teamResponse.clone().text());
  const team = await teamResponse.json();
  const pdlResponse = await call('create', { adminSecret, role: 'pflegedienstleitung' });
  assert.equal(pdlResponse.status, 201, await pdlResponse.clone().text());
  const pdl = await pdlResponse.json();
  assert.notEqual(team.password, pdl.password);
  assert.equal((await (await call('list', { adminSecret })).json()).active.length, 2);
  assert.deepEqual((await (await call('access', { password: team.password })).json()).documents.map(x => x.id), ['examen', 'basis']);
  assert.deepEqual((await (await call('access', { password: pdl.password })).json()).documents.map(x => x.id), ['examen', 'basis', 'aufbau', 'arbeitszeugnis']);
  assert.equal((await call('download', { password: team.password, file: 'arbeitszeugnis' })).status, 403);

  const plain = Buffer.from('%PDF-1.7\nfixture document for the encrypted download test');
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
  const encrypted = Buffer.concat([Buffer.from('MPDOC2'), nonce, cipher.getAuthTag(), ciphertext]);
  // The format stores the authentication tag before the ciphertext.
  encrypted.set(cipher.getAuthTag(), 18);
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(encrypted);
  try {
    const response = await call('download', { password: pdl.password, file: 'arbeitszeugnis' });
    assert.equal(response.status, 200);
    assert.deepEqual(Buffer.from(await response.arrayBuffer()), plain);
  } finally { globalThis.fetch = originalFetch; }

  const id = (await (await call('list', { adminSecret })).json()).active.find(x => x.role === 'teamleitung').id;
  const tokenKey = 'token/' + id;
  const expiredAt = Date.now() - 1;
  storage.set(tokenKey, { ...storage.get(tokenKey), createdAt: expiredAt - 14 * 86400000, expiresAt: expiredAt });
  assert.equal((await call('access', { password: team.password })).status, 401);
  assert.equal((await call('access', { password: pdl.password })).status, 200);
});
