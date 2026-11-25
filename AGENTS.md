# Agent guide: secrets-client

`@engine9/secrets-client` is MIT licensed. See [LICENSE](LICENSE). It is the Node client for the
[secrets.engine9.ai](https://secrets.engine9.ai/docs) `/v1` API, for any service, inside engine9 or not.

The service lives in the private `secrets` repository. Its `/v1` API and `docs/public/guide.md` are the
contract; `secrets/test/v1-contract.test.js` checks the parts this client relies on. Do not copy code from
`secrets` or `server` into this repository.

## Layout

| File | |
| --- | --- |
| `index.cjs` | The client. |
| `index.mjs` | ESM re-export of `index.cjs`. |
| `test/fakeSecrets.js` | An in-memory stand-in for `/v1`, for tests only. |

## Rules

- No dependencies. Node 18+ global `fetch`.
- Never log a value, and never put a value or any part of one into an error message. Errors carry the status,
  `code`, and field names the service returned.
- Revealed values stay in memory only, for `revealCacheMs`. Every write to a secret forgets its cached reveal.
- `set` defaults to `merge: true, loose: true`. People's forms are strict on the service; this client is for
  programs.
- Authentication is a vault key (`Authorization: Bearer e9key_…`). This client does not issue or refresh
  credentials and does not do OAuth.
- Vocabulary as in secrets: User, Domain, Agent, Connection, Agent Credential, Resource. Never "Account" for a
  person.

## Commands

```bash
npm test # node:test, no npm install
```

Do not git commit unless the user asks.
