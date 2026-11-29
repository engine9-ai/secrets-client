'use strict';
/**
 * @engine9/secrets-client: the secrets.engine9.ai /v1 API for Node 18+ (global fetch), no dependencies.
 * Authenticates with a vault key (e9key_…). See https://secrets.engine9.ai/docs#applications.
 *
 * Revealed values are kept in memory only, for `revealCacheMs` (default 60 s), and never logged. Errors carry the
 * status and code the service returned, never a value.
 */
const crypto = require('node:crypto');

const DEFAULT_URL = 'https://secrets.engine9.ai';
const SECRET_NAME = /^[a-z0-9][a-z0-9._-]{0,99}$/;
const ID = /^[a-z0-9][a-z0-9_-]*$/;
const MAX_CACHE_SECONDS = 90 * 86400;

class SecretsError extends Error {
  constructor(message, { status, code, fields } = {}) {
    super(message);
    this.name = 'SecretsError';
    this.status = status;
    this.code = code;
    if (fields) this.fields = fields;
  }
}

/**
 * The secret name for a plugin's credentials in an environment vault:
 *   Frakture bot:          <account_id>.<bot_id>            acme.google_1a
 *   engine9 native plugin: <account_id>.plugin-<plugin_id>  acme.plugin-5b5c48c6-…
 * Throws when an id cannot be part of a secret name, rather than guessing.
 */
function secretName({ account_id, bot_id, plugin_id } = {}) {
  const account = String(account_id ?? '').trim();
  if (!ID.test(account)) throw new SecretsError(`account_id ${JSON.stringify(account_id)} cannot be part of a secret name`, { code: 'invalid_input' });
  let name;
  if (bot_id != null && bot_id !== '') {
    const bot = String(bot_id).trim();
    if (!ID.test(bot)) throw new SecretsError(`bot_id ${JSON.stringify(bot_id)} cannot be part of a secret name`, { code: 'invalid_input' });
    name = `${account}.${bot}`;
  } else if (plugin_id != null && plugin_id !== '') {
    const plugin = String(plugin_id).trim().toLowerCase();
    if (!ID.test(plugin)) throw new SecretsError(`plugin_id ${JSON.stringify(plugin_id)} cannot be part of a secret name`, { code: 'invalid_input' });
    name = `${account}.plugin-${plugin}`;
  } else {
    throw new SecretsError('bot_id or plugin_id is required', { code: 'invalid_input' });
  }
  if (!SECRET_NAME.test(name)) throw new SecretsError(`${name} is not a valid secret name (lower case, max 100 characters)`, { code: 'invalid_input' });
  return name;
}

/** Check a request callback: X-Secrets-Signature is sha256=<hex HMAC-SHA256 of `${timestamp}.${body}`>. */
function verifyCallback({ secret, timestamp, signature, body, toleranceSeconds = 300, now = Date.now() }) {
  if (!secret || !timestamp || !signature || typeof body !== 'string') return false;
  if (Math.abs(now / 1000 - Number(timestamp)) > toleranceSeconds) return false;
  const expected = 'sha256=' + crypto.createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex');
  const a = Buffer.from(expected);
  const b = Buffer.from(String(signature));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const seg = (s) => encodeURIComponent(String(s));

class SecretsClient {
  constructor({ url, key, vault, fetch: fetcher, revealCacheMs = 60_000, timeoutMs = 15_000, env = process.env } = {}) {
    this.url = String(url || env.E9SECRETS_URL || DEFAULT_URL).replace(/\/+$/, '');
    this.key = key || env.E9SECRETS_KEY;
    this.vault = vault || env.E9SECRETS_VAULT;
    this.fetch = fetcher || globalThis.fetch;
    this.revealCacheMs = revealCacheMs;
    this.timeoutMs = timeoutMs;
    this.revealed = new Map();
  }

  /** True when a key and vault are configured. */
  get configured() {
    return Boolean(this.key && this.vault);
  }

  async call(method, path, body) {
    if (!this.key) throw new SecretsError('E9SECRETS_KEY is not set', { code: 'not_configured' });
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.timeoutMs);
    let res;
    try {
      res = await this.fetch(this.url + path, {
        method,
        signal: ctrl.signal,
        headers: { Authorization: `Bearer ${this.key}`, ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
    } catch (e) {
      throw new SecretsError(`Could not reach ${this.url}: ${e?.name === 'AbortError' ? 'timed out' : e?.message || 'network error'}`, { code: 'unavailable' });
    } finally {
      clearTimeout(timer);
    }
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }
    if (!res.ok) throw new SecretsError(data?.message || `secrets answered ${res.status}`, { status: res.status, code: data?.error, fields: data?.fields });
    return data;
  }

  vaultPath(rest = '') {
    if (!this.vault) throw new SecretsError('E9SECRETS_VAULT is not set', { code: 'not_configured' });
    return `/v1/vaults/${seg(this.vault)}${rest}`;
  }

  path(name, rest = '') {
    return this.vaultPath(`/secrets/${seg(name)}${rest}`);
  }

  forget(name) {
    for (const k of this.revealed.keys()) if (k === name || k.startsWith(`${name}|`)) this.revealed.delete(k);
  }

  /** Name, label, non-secret fields, which secret fields are set, version, definition. null when there is none. */
  async describe(name) {
    try {
      return await this.call('GET', this.path(name));
    } catch (e) {
      if (e.status === 404) return null;
      throw e;
    }
  }

  async list() {
    return (await this.call('GET', this.vaultPath('/secrets'))).secrets;
  }

  /** The whole value (or some fields). null when the secret does not exist or has no value. */
  async reveal(name, { fields, fresh = false } = {}) {
    const ck = `${name}|${(fields || []).join(',')}`;
    const hit = this.revealed.get(ck);
    if (!fresh && hit && hit.until > Date.now()) return { ...hit.value };
    let r;
    try {
      r = await this.call('POST', this.path(name, '/reveal'), fields ? { fields } : {});
    } catch (e) {
      if (e.status === 404) return null;
      throw e;
    }
    if (this.revealCacheMs > 0) this.revealed.set(ck, { value: r.value, until: Date.now() + this.revealCacheMs });
    return { ...r.value };
  }

  /**
   * Write a value. Defaults suit programs: merge with what is there, loose (undeclared fields kept, null removes).
   * `definition_source` is needed only when the secret is created. After that the secret keeps the definition it
   * was saved with (naming the same source again changes nothing); `update_definition: true` changes it, to the
   * `definition_source` given or, with none, to the newest copy at its source.
   */
  async set(name, value, { definition_source, update_definition, merge = true, loose = true, expected_version, description } = {}) {
    this.forget(name);
    const body = { value, merge, loose };
    if (definition_source) body.definition_source = definition_source;
    if (update_definition) body.update_definition = true;
    if (expected_version != null) body.expected_version = expected_version;
    if (description != null) body.description = description;
    return this.call('PUT', this.path(name), body);
  }

  async remove(name) {
    this.forget(name);
    try {
      return await this.call('DELETE', this.path(name));
    } catch (e) {
      if (e.status === 404) return { deleted: false };
      throw e;
    }
  }

  /** Up to 100 writes; each item is { name, value, definition_source?, update_definition?, merge?, loose?, expected_version? }. */
  async batch(items) {
    for (const i of items) this.forget(i.name);
    return (await this.call('POST', this.vaultPath('/batch'), { items })).results;
  }

  /** Ask a person to fill in a secret. Returns { url, expires_at, callback_secret? }. */
  async request(name, { definition_source, definition, update_definition, message, description, fill_scope, return_url, callback_url } = {}) {
    return this.call('POST', this.vaultPath('/requests'), { name, definition_source, definition, ...(update_definition ? { update_definition: true } : {}), message, description, fill_scope, return_url, callback_url });
  }

  /** Check an https definition for a newer copy. The service records it and offers it; no secret changes. */
  async refreshDefinition(source) {
    return this.call('POST', '/v1/definitions/refresh', { source });
  }

  // ---- cache and lease ----
  /** { value: object | null, expires_at?, lease: { held } }. A missing secret reads as an empty cache. */
  async cacheGet(name) {
    try {
      return await this.call('GET', this.path(name, '/cache'));
    } catch (e) {
      if (e.status === 404) return { value: null, lease: { held: false } };
      throw e;
    }
  }

  async cachePut(name, value, ttl_seconds, { lease_token } = {}) {
    return this.call('PUT', this.path(name, '/cache'), { value, ttl_seconds: Math.max(1, Math.min(MAX_CACHE_SECONDS, Math.floor(ttl_seconds))), ...(lease_token ? { lease_token } : {}) });
  }

  async cacheClear(name) {
    try {
      return await this.call('DELETE', this.path(name, '/cache'));
    } catch (e) {
      if (e.status === 404) return { cleared: false };
      throw e;
    }
  }

  async lease(name, ttl_seconds = 60) {
    return this.call('POST', this.path(name, '/lease'), { ttl_seconds });
  }

  async releaseLease(name, lease_token) {
    return this.call('POST', this.path(name, '/lease/release'), { lease_token });
  }

  /**
   * Run `fn(lease_token)` while holding the secret's refresh lease, so only one worker anywhere refreshes.
   * When another worker holds it, wait for it to finish and return { waited: true, cache } with what it cached
   * (cache.value may still be null if it gave up). The lease is released when fn returns or throws, unless fn
   * already released it by writing the cache with the token.
   */
  async withLease(name, fn, { ttl_seconds = 60, waitMs = 30_000, pollMs = 500 } = {}) {
    const started = Date.now();
    for (;;) {
      const l = await this.lease(name, ttl_seconds);
      if (l.acquired) {
        try {
          return { waited: false, result: await fn(l.lease_token) };
        } finally {
          await this.releaseLease(name, l.lease_token).catch(() => {});
        }
      }
      await sleep(pollMs);
      const cache = await this.cacheGet(name);
      if (cache.value && !cache.lease?.held) return { waited: true, cache };
      if (Date.now() - started > waitMs) return { waited: true, cache };
    }
  }
}

module.exports = { SecretsClient, SecretsError, secretName, verifyCallback, DEFAULT_URL };
