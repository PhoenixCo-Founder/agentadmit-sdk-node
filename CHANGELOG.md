# Changelog

## 2.2.0 (2026-12)

### Added

- `actionMoney` option on `requireScope` and `requireScopeIfAgent`: the amount, currency and payee of a confirm-each-time action, sent as `action_amount`, `action_currency` and `action_payee` on the verify call exactly as given. The hosted page shows them and the passkey signs them. A function that throws, or a value that is not an object, fails the call (`ActionMoneyOptionError`, HTTP 500) instead of sending it without the money.
- `ActionFieldsRejectedError`: the hosted HTTP 400 answer (`error: invalid_request` with an `invalid_fields` list) for a value in the wrong form; `requireScope` answers it with HTTP 500 `server_error` (before: 401 `invalid_token`). Any other 400 keeps the earlier path.
- `amount`, `currency` and `payee` on the typed `confirmation` and `declined` blocks, only when the hosted block has them as strings; an action without money gets the same block as before.
- `ActionMoney` type export.
- `callerConsent({ reportOutcome: true })`: the consent gate can report the outcome of a permitted agent call, per route, off by default.
- `app_user_id` on `req.agentAdmit`: the data owner's id as the hosted service knows it, whatever your storage returns as `user`.
- README: every example of a route that serves a user's data uses the consent gate, and there is a Configuration section.

### Changed

- **Automatic outcome reports: a response status of 500 to 599 is reported as `unknown`** (before: `failed`); 400 to 499 stays `failed`. A server error does not say whether the change was stored. Rows written from this version on differ from earlier ones.
- **`callerConsent` with a `scopeGroup` asks the Consent Ledger for that group** after a verify answer that permits external agents as a whole (one more hosted call, counted like any consent check). Before, a group the user had switched off could be served.
- A scope or presence gate behind `callerConsent` on the same route uses its verify answer when it would ask the same; before, the call was verified and counted twice.
- A gate behind `callerConsent` that verifies for itself keeps the `caller_class` and the consent decision of `callerConsent` on `req.agentAdmit`; before, it replaced them. When its own verify answer refuses consent the call ends with 403 `consent_not_granted`, and when it names another user with 401; before, the call went on.
- A call that two gates share has one outcome report.
- Verify calls, consent checks and outcome reports follow no redirect. A configured API address has to be the final one.
- `reportOutcome` rejects when a success answer does not name the stored row and repeat the outcome; the report may have been stored.
- A consent check answer without a true or false `granted` is refused with 503 `consent_unavailable`.
- `classifyNonAgent` returning a value that is no caller class is still treated as a person, now with one error line that does not print the value. An error thrown by it or by `resolveDataOwnerId` goes to `next(err)`.
- The action summary is cut at 200 UTF-16 code units and never splits a UTF-16 surrogate pair.

### Fixed

- `Authorization: bearer ag_at_...` with a lower-case scheme was treated as a request without an agent.

### Security

- `js-yaml` 4.3.3 (before: 4.3.2), which fixes GHSA-2xrw-5p2q-h55j (high; a crafted YAML file of about 1 MB could use up the process's memory). The SDK reads only your app's own config file with it.

## 2.1.0 (2026-12-15)

### Added

- The router's `DELETE /connections/:id` now passes `revocation_receipt` (a signed record of when the app revoked the agent's access) and `revocation_receipt_unavailable` through from the hosted answer, when the hosted service returns them. The receipt can be checked with the public verifier in `PhoenixCo-Founder/agentadmit-verifiers` (`verify-revocation-receipt.mjs`). It is not proof the agent stopped: a call already past verification when the revoke lands still finishes. Nothing else in the answer changes.

## 2.0.0 (2026-12-09)

Security release. Upgrade from any 1.x version.

### Breaking changes

- **The MongoDB driver is no longer a dependency of this package.** `mongodb` moved from `dependencies` (pinned to 6.0.0) to an optional peer dependency (`>=7.9.1`). Apps that use the MongoDB storage backend install the driver themselves: `npm install mongodb@^7.10.0`. Apps on the `memory` backend or their own `StorageBackend` install nothing extra.
- **Node.js 22 or newer** (`engines.node >=22.0.0`). Node.js 20 reached end of life on April 30, 2026; driver 7 itself needs 20.19 or newer.

### Security

- 1.x installed `mongodb@6.0.0`, which is affected by GHSA-qmhq-mh7j-xr7c (critical; a crafted SRV record could pass the same-domain check and send the driver to a host outside your domain; fixed in driver 7.8.0). The SDK now refuses to start the MongoDB backend with a driver older than 7.9.1, which also fixes CVE-2026-129929 (a NUL character in PLAIN credentials could change the authenticated identity) and CVE-2026-129930 (credentials from the connection string could appear in cleartext in errors and logs).
- If you cannot upgrade yet: write the connection string as a plain `mongodb://` host list instead of `mongodb+srv://`, so the driver does not resolve SRV records.

### Added

- `MongoDBStorage.close()` closes the driver's connection.
- `MIN_MONGODB_DRIVER_VERSION` export (`'7.9.1'`).
- Clear errors when the driver is missing (names the install line) or too old (names the advisory).
- Tests: `MemoryStorage` behavior and the driver loader (jest); every `StorageBackend` method against a real MongoDB server (`npm run test:mongodb`); CI runs Node 22, 24 and 26 and three clean-install shapes of the packed package.

### Changed

- The published package no longer includes the `tests/` and `integration/` folders.
