import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { SecretsClient, secretName, verifyCallback } from '../index.mjs';

const require = createRequire(import.meta.url);
const { fakeSecrets } = require('./fakeSecrets.js');

function setup() {
  const server = fakeSecrets();
  const client = new SecretsClient({ url: 'https://secrets.example', key: server.key, vault: server.vault, fetch: server.fetch, env: {} });
  return { client, server };
}

test('secretName: account and bot or plugin, nothing it would have to guess at', () => {
  assert.equal(secretName({ account_id: 'acme_co', bot_id: 'google_1a' }), 'acme_co.google_1a');
  assert.equal(secretName({ account_id: 'acme', bot_id: '5f0c1e2d3a4b5c6d7e8f9a0b' }), 'acme.5f0c1e2d3a4b5c6d7e8f9a0b');
  assert.equal(secretName({ account_id: 'acme', plugin_id: 'ABCDEF01-2345-6789-abcd-ef0123456789' }), 'acme.plugin-abcdef01-2345-6789-abcd-ef0123456789');
  assert.throws(() => secretName({ account_id: 'Acme', bot_id: 'x' }), /account_id/);
  assert.throws(() => secretName({ account_id: 'acme', bot_id: 'a/b' }), /bot_id/);
  assert.throws(() => secretName({ account_id: 'acme' }), /required/);
});

test('the CommonJS entry is the same module', () => {
  assert.equal(require('../index.cjs').secretName({ account_id: 'a1', bot_id: 'b' }), 'a1.b');
  assert.equal(require('../index.cjs').SecretsClient, SecretsClient);
});

test('configuration comes from E9SECRETS_URL, E9SECRETS_KEY and E9SECRETS_VAULT', () => {
  const c = new SecretsClient({ env: { E9SECRETS_URL: 'https://s.example/', E9SECRETS_KEY: 'k', E9SECRETS_VAULT: 'v' } });
  assert.equal(c.url, 'https://s.example');
  assert.equal(c.configured, true);
  assert.equal(new SecretsClient({ env: {} }).url, 'https://secrets.engine9.ai');
  assert.equal(new SecretsClient({ env: {} }).configured, false);
});

test('set, reveal (cached in memory), describe, remove', async () => {
  const { client, server } = setup();
  const name = secretName({ account_id: 'acme', bot_id: 'huntr_1' });
  assert.equal(await client.reveal(name), null);
  assert.equal(await client.describe(name), null);
  await client.set(name, { api_key: 'k1', refresh_token: 'r' }, { definition_source: 'builtin:api-key' });
  assert.deepEqual(await client.reveal(name), { api_key: 'k1', refresh_token: 'r' });
  const before = server.calls();
  await client.reveal(name);
  assert.equal(server.calls(), before, 'second reveal is served from memory');
  await client.set(name, { refresh_token: null });
  assert.deepEqual(await client.reveal(name), { api_key: 'k1' }, 'a write forgets the cached reveal; null removes a field');
  assert.deepEqual((await client.describe(name)).secret_fields_set, ['api_key']);
  assert.deepEqual(await client.list(), [{ name }]);
  await client.remove(name);
  assert.equal(await client.reveal(name), null);
  assert.deepEqual(await client.remove(name), { deleted: false });
});

test('a secret keeps its definition; update_definition changes it', async () => {
  const { client } = setup();
  await client.set('acme.huntr_1', { api_key: 'k1' }, { definition_source: 'builtin:api-key' });
  await client.set('acme.huntr_1', { api_key: 'k2' }, { definition_source: 'builtin:api-key' });
  await assert.rejects(() => client.set('acme.huntr_1', { api_key: 'k3' }, { definition_source: 'builtin:login' }), { status: 409, code: 'definition_mismatch' });
  await client.set('acme.huntr_1', { api_key: 'k3' }, { definition_source: 'builtin:login', update_definition: true });
  assert.equal((await client.describe('acme.huntr_1')).definition_source, 'builtin:login');
  const sent = [];
  const spy = new SecretsClient({ url: 'https://secrets.example', key: 'e9key_' + '0'.repeat(40), vault: 'v', env: {}, fetch: async (url, init) => (sent.push(JSON.parse(init.body)), new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } })) });
  await spy.set('x', {}, { update_definition: true });
  await spy.set('y', {});
  await spy.request('z', { definition_source: 'builtin:login', update_definition: true });
  assert.equal(sent[0].update_definition, true);
  assert.equal('update_definition' in sent[1], false);
  assert.equal(sent[2].update_definition, true);
});

test('a revealed value handed out is a copy', async () => {
  const { client } = setup();
  await client.set('acme.x', { a: 1 }, { definition_source: 'builtin:api-key' });
  const v = await client.reveal('acme.x');
  v.a = 2;
  assert.deepEqual(await client.reveal('acme.x'), { a: 1 });
});

test('batch forgets cached reveals for the names it writes', async () => {
  const { client } = setup();
  await client.set('acme.a', { k: 1 }, { definition_source: 'builtin:api-key' });
  await client.reveal('acme.a');
  const results = await client.batch([{ name: 'acme.a', value: { k: 2 } }, { name: 'Bad Name!', value: {} }]);
  assert.deepEqual(results.map((r) => r.ok), [true, false]);
  assert.deepEqual(await client.reveal('acme.a'), { k: 2 });
});

test('withLease: one runner; a second caller waits and reads what the first cached', async () => {
  const { client } = setup();
  const name = 'acme.google_1a';
  await client.set(name, { refresh_token: 'r' }, { definition_source: 'builtin:api-key' });
  let runs = 0;
  const first = client.withLease(name, async (lease_token) => {
    runs++;
    await new Promise((r) => setTimeout(r, 50));
    await client.cachePut(name, { access_token: 'fresh' }, 3600, { lease_token });
    return 'refreshed';
  });
  await new Promise((r) => setTimeout(r, 5));
  const second = client.withLease(name, async () => {
    runs++;
  }, { pollMs: 10 });
  const [a, b] = await Promise.all([first, second]);
  assert.equal(runs, 1);
  assert.equal(a.result, 'refreshed');
  assert.equal(b.waited, true);
  assert.equal(b.cache.value.access_token, 'fresh');
});

test('cache: a missing secret reads as an empty cache; clear empties it', async () => {
  const { client } = setup();
  assert.deepEqual(await client.cacheGet('acme.none'), { value: null, lease: { held: false } });
  await client.set('acme.c', { r: 1 }, { definition_source: 'builtin:api-key' });
  await client.cachePut('acme.c', { access_token: 't' }, 60);
  assert.equal((await client.cacheGet('acme.c')).value.access_token, 't');
  await client.cacheClear('acme.c');
  assert.equal((await client.cacheGet('acme.c')).value, null);
});

test('request returns the fill-in link', async () => {
  const { client } = setup();
  const r = await client.request('acme.new', { definition_source: 'builtin:api-key', fill_scope: 'secret' });
  assert.match(r.url, /^https:\/\//);
});

test('errors carry status and code, never a value; a missing key fails before any call', async () => {
  const { client, server } = setup();
  await assert.rejects(() => client.set('acme.x', { password: 'hunter2' }), (e) => {
    assert.equal(e.name, 'SecretsError');
    assert.equal(e.status, 400);
    assert.equal(e.code, 'invalid_input');
    assert.ok(!e.message.includes('hunter2'));
    return true;
  });
  const before = server.calls();
  await assert.rejects(() => new SecretsClient({ env: {}, vault: 'v', fetch: server.fetch }).reveal('a.b'), { code: 'not_configured' });
  assert.equal(server.calls(), before);
  const wrongKey = new SecretsClient({ url: 'https://secrets.example', key: 'e9key_' + '1'.repeat(40), vault: server.vault, fetch: server.fetch, env: {} });
  await assert.rejects(() => wrongKey.list(), { status: 401, code: 'unauthorized' });
  const down = new SecretsClient({ key: 'k', vault: 'v', env: {}, fetch: async () => { throw new Error('ECONNREFUSED'); } });
  await assert.rejects(() => down.list(), { code: 'unavailable' });
});

test('verifyCallback', () => {
  const body = '{"event":"request.fulfilled"}';
  const ts = String(Math.floor(Date.now() / 1000));
  const sig = 'sha256=' + crypto.createHmac('sha256', 's3cret').update(`${ts}.${body}`).digest('hex');
  assert.equal(verifyCallback({ secret: 's3cret', timestamp: ts, signature: sig, body }), true);
  assert.equal(verifyCallback({ secret: 'other', timestamp: ts, signature: sig, body }), false);
  assert.equal(verifyCallback({ secret: 's3cret', timestamp: String(Number(ts) - 3600), signature: sig, body }), false);
});
