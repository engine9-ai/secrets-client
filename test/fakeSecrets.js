'use strict';
/**
 * An in-memory stand-in for the secrets /v1 API, enough to test the client. It follows the responses in
 * secrets' docs/public/guide.md; secrets/test/v1-contract.test.js checks the real service against them.
 */
const crypto = require('node:crypto');

function fakeSecrets({ key = 'e9key_' + '0'.repeat(40), vault = 'test-vault' } = {}) {
  const secrets = new Map(); // name -> { value, version, definition_source }
  const cache = new Map(); // name -> { value, expires_at, lease_token, lease_until }
  let calls = 0;

  const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  const missing = () => reply(404, { error: 'not_found', message: 'No such secret' });

  function write(name, { value, merge = true, loose = true, definition_source, update_definition }) {
    if (!/^[a-z0-9][a-z0-9._-]{0,99}$/.test(name)) return { status: 400, body: { error: 'invalid_input', message: 'Invalid secret name' } };
    const current = secrets.get(name);
    if (!current && !definition_source) return { status: 400, body: { error: 'invalid_input', message: 'definition_source is required to create a secret' } };
    // An existing secret keeps its definition: a different one needs update_definition: true.
    if (current && definition_source && definition_source !== current.definition_source && update_definition !== true) {
      return { status: 409, body: { error: 'definition_mismatch', message: `${name} was saved with a different definition (${current.definition_source}). It keeps that one; to change it, send update_definition: true.` } };
    }
    const next = merge && current ? { ...current.value } : {};
    for (const [k, v] of Object.entries(value || {})) {
      if (v === null && loose) delete next[k];
      else next[k] = v;
    }
    const version = (current?.version || 0) + 1;
    secrets.set(name, { value: next, version, definition_source: definition_source || current.definition_source });
    return { status: 200, body: { version, created: !current } };
  }

  async function fetch(url, init = {}) {
    calls++;
    const { pathname } = new URL(url);
    const method = init.method || 'GET';
    const body = init.body ? JSON.parse(init.body) : {};
    if (init.headers?.Authorization !== `Bearer ${key}`) return reply(401, { error: 'unauthorized', message: 'A valid vault key is required' });
    const parts = pathname.split('/').slice(2).map(decodeURIComponent);
    if (parts[0] === 'definitions' && parts[1] === 'refresh') return reply(200, { source: body.source, changed: false });
    if (parts[0] !== 'vaults' || parts[1] !== vault) return reply(404, { error: 'not_found', message: 'No such vault' });
    if (parts[2] === 'batch') {
      const results = body.items.map((i) => {
        const r = write(i.name, i);
        return r.status === 200 ? { ok: true, name: i.name, version: r.body.version } : { ok: false, name: i.name, error: r.body.error };
      });
      return reply(200, { results });
    }
    if (parts[2] === 'requests') return reply(201, { url: 'https://secrets.example/r/abc', expires_at: '2030-01-01T00:00:00.000Z' });
    if (parts.length === 3 && parts[2] === 'secrets') return reply(200, { secrets: [...secrets.keys()].map((name) => ({ name })) });

    const name = parts[3];
    const rest = parts.slice(4).join('/');
    const secret = secrets.get(name);
    if (rest === '' && method === 'PUT') {
      const r = write(name, body);
      return reply(r.status, r.body);
    }
    if (!secret) return missing();
    if (rest === '' && method === 'GET') return reply(200, { name, version: secret.version, definition_source: secret.definition_source, secret_fields_set: Object.keys(secret.value).sort() });
    if (rest === '' && method === 'DELETE') {
      secrets.delete(name);
      cache.delete(name);
      return reply(200, { deleted: true });
    }
    if (rest === 'reveal') {
      const value = body.fields ? Object.fromEntries(body.fields.filter((f) => f in secret.value).map((f) => [f, secret.value[f]])) : secret.value;
      return reply(200, { name, version: secret.version, value });
    }
    const entry = cache.get(name) || {};
    const held = Boolean(entry.lease_token && entry.lease_until > Date.now());
    if (rest === 'cache' && method === 'GET') {
      const live = entry.value && entry.expires_at > Date.now();
      return reply(200, { value: live ? entry.value : null, ...(live ? { expires_at: new Date(entry.expires_at).toISOString() } : {}), lease: { held } });
    }
    if (rest === 'cache' && method === 'PUT') {
      const next = { ...entry, value: body.value, expires_at: Date.now() + body.ttl_seconds * 1000 };
      if (body.lease_token && body.lease_token === entry.lease_token) delete next.lease_token;
      cache.set(name, next);
      return reply(200, { expires_at: new Date(next.expires_at).toISOString() });
    }
    if (rest === 'cache' && method === 'DELETE') {
      cache.set(name, { ...entry, value: null });
      return reply(200, { cleared: true });
    }
    if (rest === 'lease') {
      if (held) return reply(200, { acquired: false, expires_at: new Date(entry.lease_until).toISOString() });
      const lease_token = crypto.randomBytes(16).toString('hex');
      const lease_until = Date.now() + (body.ttl_seconds || 60) * 1000;
      cache.set(name, { ...entry, lease_token, lease_until });
      return reply(200, { acquired: true, lease_token, expires_at: new Date(lease_until).toISOString() });
    }
    if (rest === 'lease/release') {
      const released = Boolean(held && body.lease_token === entry.lease_token);
      if (released) cache.set(name, { ...entry, lease_token: null });
      return reply(200, { released });
    }
    return reply(404, { error: 'not_found', message: 'Unknown endpoint' });
  }

  return { fetch, key, vault, calls: () => calls };
}

module.exports = { fakeSecrets };
