# @engine9/secrets-client

The [secrets.engine9.ai](https://secrets.engine9.ai/docs) `/v1` API for Node 18+. No dependencies. MIT.

```bash
npm install @engine9/secrets-client
```

It authenticates with a vault key. A vault admin makes one on the vault page, under **Vault keys**; the key can
do no more than its maker's role allows. See [Applications](https://secrets.engine9.ai/docs#applications).

```js
const { SecretsClient, secretName } = require('@engine9/secrets-client');

// E9SECRETS_URL (default https://secrets.engine9.ai), E9SECRETS_KEY (e9key_…), E9SECRETS_VAULT
const secrets = new SecretsClient();
const name = secretName({ account_id: 'acme', bot_id: 'google_1a' }); // acme.google_1a

await secrets.set(name, { refresh_token: 'r' }, { definition_source: 'https://market.engine9.ai/definitions/@frakture-com/channelbots/GoogleBot.json' });
const auth = await secrets.reveal(name); // null when there is none; cached in memory for 60 s

// Share a short-lived access token across workers; only one refreshes at a time.
const cached = await secrets.cacheGet(name);
if (!cached.value) {
  await secrets.withLease(name, async (lease_token) => {
    const token = await refresh(auth.refresh_token);
    await secrets.cachePut(name, { access_token: token.access_token }, token.expires_in - 60, { lease_token });
  });
}
```

`set` defaults to `merge: true, loose: true`: fields you leave out are kept, undeclared fields are kept (and
are secret), and `null` removes a field.

| Method | |
| --- | --- |
| `describe(name)` | Non-secret fields, `secret_fields_set`, `version`, `definition`; `null` if missing |
| `reveal(name, { fields?, fresh? })` | The value; `null` if missing |
| `set(name, value, { definition_source?, update_definition?, merge?, loose?, expected_version? })` | `definition_source` only when creating; then the secret keeps its saved definition (409 `definition_mismatch` for a different one) unless `update_definition: true` |
| `remove(name)`, `list()`, `batch(items)` | |
| `cacheGet`, `cachePut(name, value, ttl_seconds, { lease_token? })`, `cacheClear` | Short-lived shared values |
| `lease(name, ttl)`, `releaseLease(name, token)`, `withLease(name, fn)` | One refresher at a time |
| `request(name, { definition_source, update_definition?, fill_scope?, return_url?, callback_url?, message? })` | A link for a person |
| `refreshDefinition(source)` | Check a definition URL for a newer copy (offered by the service, never applied) |
| `verifyCallback({ secret, timestamp, signature, body })` | Check a request callback |

Never log what `reveal` or `cacheGet` return.
