# Changelog

## 1.2.0

- `set`, `batch` items and `request` take `update_definition: true`. The service now keeps an existing secret's
  saved definition: naming the same `definition_source` again changes nothing, and a different one is refused
  (409 `definition_mismatch`) unless `update_definition: true` is sent. With no `definition_source`, it updates
  to the newest copy at the secret's source.
- `refreshDefinition` checks a definition URL for a newer copy; the service offers it and changes no secret.

## 0.1.1

- Docs: vault keys are now `e9key_…` (core API keys). No code changes; the client sends whatever key it is given.

## 0.1.0

- `SecretsClient` for the secrets.engine9.ai `/v1` API: `describe`, `list`, `reveal` (kept in memory for 60
  seconds), `set`, `remove`, `batch`, `request`, `refreshDefinition`.
- A shared short-lived cache with a refresh lease: `cacheGet`, `cachePut`, `cacheClear`, `lease`,
  `releaseLease`, `withLease`.
- `secretName` for engine9 plugin and Frakture bot credentials, and `verifyCallback` for request callbacks.
- ESM and CommonJS.
