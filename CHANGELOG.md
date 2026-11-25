# Changelog

## 0.1.1

- Docs: vault keys are now `e9key_…` (core API keys). No code changes; the client sends whatever key it is given.

## 0.1.0

- `SecretsClient` for the secrets.engine9.ai `/v1` API: `describe`, `list`, `reveal` (kept in memory for 60
  seconds), `set`, `remove`, `batch`, `request`, `refreshDefinition`.
- A shared short-lived cache with a refresh lease: `cacheGet`, `cachePut`, `cacheClear`, `lease`,
  `releaseLease`, `withLease`.
- `secretName` for engine9 plugin and Frakture bot credentials, and `verifyCallback` for request callbacks.
- ESM and CommonJS.
