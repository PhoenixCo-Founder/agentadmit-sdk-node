# @agentadmit/sdk - Node.js

User-mediated AI agent authorization. Plug-and-play for Express and Next.js.

> **Get started:** Sign up at [agentadmit.com](https://agentadmit.com) → Get your test keys → Install the SDK → Build.
> Test keys are available immediately after signup. Live keys become available when you subscribe an app.

> **Where the consent step runs (live keys).** The agent grant is approved on the AgentAdmit **hosted consent page**, opened on your app's behalf: your backend creates a consent session (`POST /api/v1/apps/{app_id}/consent-sessions`) with your live key and sends the signed-in user to the returned `session_url`. Scope selection, duration, intent, existing-grant review, the passkey ceremony, and the one-time token all happen there. **Direct token issuance (`POST /api/v1/apps/{app_id}/token`, and this SDK's issue-token helpers and any SDK-mounted `generate-token` route) is a sandbox facility for `aa_test_` keys only; a live key receives `403 hosted_consent_required`.** Verification (`/verify`) is unchanged and is the core of this SDK. Full walkthrough: [App Owner Guide, Step 4](https://agentadmit.com/docs/app-owner-guide).

## Quick Start

```bash
npm install @agentadmit/sdk
```

Requires Node.js 22 or newer. If you use the MongoDB storage backend (the default in `agentadmit.yaml`), install the MongoDB driver yourself as well: `npm install mongodb@^7.10.0` (see Storage below).

Create an `agentadmit.yaml` file with your keys and scopes (see [Configuration](#configuration) below), then add to your Express app:

```javascript
const express = require('express');
const {
  loadConfig, createStorage, setStorage, createAgentAdmitRouter, callerConsent,
} = require('@agentadmit/sdk');

const app = express();
app.use(express.json());

// Initialize AgentAdmit
const config = loadConfig('agentadmit.yaml');
const storage = createStorage(config);
setStorage(storage);

// Create and mount AgentAdmit routes
const { wellknownRouter, agentadmitRouter } = createAgentAdmitRouter({
  storage,
  getCurrentUser: async (req) => getUserFromSession(req), // your session logic
});
app.use(wellknownRouter);
app.use('/agentadmit', agentadmitRouter);

// Whose records: the user in the agent's token, or your own signed-in user.
async function ownerId(req) {
  if (req.agentAdmit.auth_type === 'agent') return req.agentAdmit.app_user_id;
  const user = await getUserFromSession(req); // null if not signed in
  return user ? user.user_id : null;
}

// Agents: the data owner's consent for external agents, then the scope.
// People: passed through, so your own sign-in check decides.
app.get('/api/orders', callerConsent({ requiredScope: 'read:orders' }), async (req, res, next) => {
  try {
    const owner = await ownerId(req);
    if (!owner) return res.status(401).json({ error: 'not_signed_in' });
    res.json({ orders: await getOrdersFor(owner) });
  } catch (err) { next(err); }
});

// A route that changes something: also report how an agent's call ended.
app.post(
  '/api/orders',
  callerConsent({ requiredScope: 'create:orders', reportOutcome: true }),
  async (req, res, next) => {
    try {
      const owner = await ownerId(req);
      if (!owner) return res.status(401).json({ error: 'not_signed_in' });
      res.status(201).json(await createOrderFor(owner, req.body));
    } catch (err) { next(err); }
  },
);
```

`callerConsent` is the gate for a route an agent may call. `requireScope` and `requireScopeIfAgent` check the scope only: they do not read whether the data owner allows external agents, so do not use one of them alone on a route that serves a user's data. The gate does not sign people in; your handler does. `reportOutcome` on the gate is new in 2.2.0 (see [Outcome Reporting](#outcome-reporting)), and so is `app_user_id` on `req.agentAdmit`.

## Configuration

`loadConfig` reads `agentadmit.yaml`. The smallest file for a first run on your own machine:

```yaml
app_id: app_yourappid
api_key: aa_test_yourkey
storage:
  backend: memory     # the default is mongodb, which needs its driver and a database
scopes:
  - name: read:orders
    description: View your orders
    category: Orders
    role: user
  - name: create:orders
    description: Place orders for you
    category: Orders
    role: user
```

- **`app_id`** and **`api_key`** come from your AgentAdmit dashboard. The key starts with `aa_test_` or `aa_live_`; a key with another beginning stops the start. Keep the file with a live key out of version control.
- **`storage`**: `mongodb` when you leave it out (see [Storage](#storage)). `memory` is for tests and local development.
- **`scopes`**: the actions an agent can be granted in your app, with the names you registered for the app.
- **`api_base_url`**: your app's own address, `http://localhost:3000` when left out.
- The addresses of the hosted service have defaults; leave them out. If you do set `agentadmit_api_url` or `agentadmit_verify_url`, give the final `https://` address: since 2.2.0 the SDK follows no redirect on a verify call, a consent check or an outcome report.
- `loadConfig()` without a path reads `agentadmit.yaml` in the working directory. When the file at the path is missing, the one named in the `AGENTADMIT_CONFIG` environment variable is read.

## Storage

The SDK keeps its local state (connections, audit log, tokens) in a storage backend you choose in `agentadmit.yaml`:

```yaml
storage:
  backend: mongodb        # or: memory
  uri: mongodb://localhost:27017
  database: agentadmit
```

- **`mongodb`** (the default): the MongoDB driver is a peer dependency that your app installs, not a dependency of this package. Install it with `npm install mongodb@^7.10.0`. The SDK accepts driver 7.9.1 or newer and refuses to start the backend with an older one, because older drivers carry known security flaws (GHSA-qmhq-mh7j-xr7c, fixed in 7.8.0; CVE-2026-129929 and CVE-2026-129930, fixed in 7.9.1). If the driver is missing or too old, `createStorage` throws an error that names the install line. `MongoDBStorage` has a `close()` method; call it on shutdown to close the driver's connection.
- **`memory`**: keeps everything in the process. For tests and local development only; state is lost on restart.
- **Your own backend**: implement the exported `StorageBackend` interface and pass the instance to `setStorage` and `createAgentAdmitRouter`.

### Upgrading from 1.x

Version 2.0.0 no longer installs the MongoDB driver for you. 1.x shipped driver 6.0.0, which is affected by GHSA-qmhq-mh7j-xr7c. To upgrade:

1. Use Node.js 22 or newer.
2. `npm install @agentadmit/sdk@^2.0.0`
3. If your `agentadmit.yaml` uses `backend: mongodb` (or leaves `storage` out, since `mongodb` is the default): `npm install mongodb@^7.10.0`.

Nothing else in the SDK's API changed. If you cannot upgrade right away, write your MongoDB connection string as a plain `mongodb://` host list instead of `mongodb+srv://`, so the driver does not resolve SRV records; then upgrade as soon as you can.

## Next.js API Routes

```typescript
// pages/api/orders.ts
import {
  loadConfig, createStorage, setStorage, validateAgentToken, checkConsent, getConfig, VerifyRefusedError,
} from '@agentadmit/sdk';

setStorage(createStorage(loadConfig('agentadmit.yaml'))); // once, when the module loads

export default async function handler(req, res) {
  const token = req.headers.authorization?.match(/^bearer\s+(.*)$/i)?.[1].trim();

  if (token?.startsWith(getConfig().token_prefix_access)) {
    let owner: string | undefined;
    try {
      // Declares the scope this call exercises, and has consent decided first.
      const ctx = await validateAgentToken(token, {
        scope_used: 'read:orders', endpoint: '/api/orders', method: req.method, consent_first: true,
      });
      owner = ctx.app_user_id;
      if (!owner) throw new Error('verify named no user');
      // The data owner's consent for external agents. Without a clear verdict,
      // ask the Consent Ledger; when it cannot answer, the agent may try again.
      const consent = ctx.consent
        ?? await checkConsent({ appUserId: owner, callerClass: 'external_agent' }).catch(() => null);
      if (!consent) return res.status(503).json({ error: 'consent_unavailable' });
      if (consent.granted !== true) {
        return res.status(403).json({ error: 'consent_not_granted' });
      }
      if (!ctx.scopes.includes('read:orders')) {
        return res.status(403).json({ error: 'insufficient_scope' });
      }
    } catch (err) {
      // The token is valid but this call is refused: the agent gets the reason.
      if (err instanceof VerifyRefusedError) return res.status(403).json(err.payload);
      return res.status(401).json({ error: 'invalid_token' });
    }
    // Agent path
    return res.json({ orders: await getOrders(owner) });
  }

  // Regular user path
  // ... your existing auth
}
```

This is a Pages Router handler. In the App Router, export a function per method (`export async function GET(request)`), read the header with `request.headers.get('authorization')` and answer with `Response.json(body, { status })`; the checks stay the same.

This example does not carry a confirmation: a call whose scope is confirm-each-time stays refused. Use the Express middleware for such a route, or send the fields named in [Confirm Each Time](#confirm-each-time-exercise-time-human-confirmation) yourself.

## MCP Server Integration

Building an MCP server in TypeScript/Node? AgentAdmit is the auth layer. MCP servers are app owners. Same SDK, same pricing.

For **STDIO transport** (most MCP servers), the agent includes the token in tool arguments:

```javascript
const { validateAgentToken, checkConsent } = require('@agentadmit/sdk');

async function handleToolCall(name, args) {
  // 1. Extract token from tool arguments
  const token = args.agentadmit_token;
  delete args.agentadmit_token;
  if (!token) throw new Error('agentadmit_token required');
  
  // 2. The scope of this tool; a tool without one is refused
  const required = SCOPE_MAP[name];
  if (!required) throw new Error(`Unknown tool '${name}'`);

  // 3. Verify, declaring that scope; the hosted service decides consent first.
  //    A refused call throws, a confirm-each-time scope included.
  const ctx = await validateAgentToken(token, { scope_used: required, consent_first: true });
  if (!ctx.app_user_id) throw new Error('verify named no user');

  // 4. The data owner's consent for external agents, then the scope. Without a
  //    clear verdict, ask the Consent Ledger; an error there ends the call.
  const consent = ctx.consent
    ?? await checkConsent({ appUserId: ctx.app_user_id, callerClass: 'external_agent' });
  if (consent.granted !== true) throw new Error('consent_not_granted');
  if (!ctx.scopes.includes(required)) throw new Error(`Missing scope '${required}'`);

  // 5. Run the tool
  return TOOL_HANDLERS[name](args, ctx);
}
```

This example does not carry a confirmation: a tool whose scope is confirm-each-time stays refused. To offer one, also send `request_digest` and `action_summary`, give the agent the `confirmation` block of the refusal (`err.payload` of the `VerifyRefusedError`) without running the tool, and send its `action_session_id` back as `action_attestation_id` on the retry (see [Confirm Each Time](#confirm-each-time-exercise-time-human-confirmation)).

For **HTTP transport** (Express-based MCP servers), use the full SDK middleware. The agent sends the token via `Authorization: Bearer` header, same as any HTTP API.

Full MCP integration guide with complete before/after examples: `agentadmit.com/docs/mcp-guide`

**MCP operators:** You also get the embeddable admin panel for monitoring connections and usage, full audit trail for billing, and user-initiated revocation. See the Embeddable Admin Panel section below.

## How It Works

1. User clicks "AgentAdmit" in your app
2. Selects scopes and connection duration
3. Gets a token to give to their AI agent
4. Agent exchanges the token for scoped API access
5. User revokes anytime

The token is shown to the user, who gives it to the agent. It does not travel through an automated channel such as a redirect or a webhook, where an injected prompt could intercept it.

## Important

**Mandatory introspection.** All token validation goes through api.agentadmit.com. There is no self-hosted mode. No local JWT validation. No bypass. This is required for security, audit logging, and scope enforcement.

**User revocation.** Users revoke connections via `DELETE /agentadmit/connections/{connection_id}`. The SDK route verifies the requesting user owns the connection before forwarding the revocation to the hosted service; local storage is updated only after the hosted revoke succeeds. Since 2.1.0 the route's answer also carries `revocation_receipt` when the hosted service returned one: a signed record of when the app revoked the agent's access (a JWS signed with your app's key, pointing at the revoke's row on the consent trail). Give it to the person who revoked; anyone can check it with `verify-revocation-receipt.mjs` from [agentadmit-verifiers](https://github.com/PhoenixCo-Founder/agentadmit-verifiers) and the keys at `GET /api/v1/apps/{app_id}/signing-keys`. It does not prove the agent stopped: a call already past verification when the revoke lands still finishes. When none came back, `revocation_receipt_unavailable` says why; the connection is revoked either way.

**Embeddable admin panel.** Drop the `<AgentAdmitAdminPanel>` React component into your admin section to view all agent connections, usage metrics, billing status, and revoke any connection without leaving your app. See the React SDK for details.

**In-app AI scopes.** If your app has built-in AI features (analysis, plan generation, photo recognition), do not expose those as agent scopes. The user's AI agent can read the raw data and do the analysis itself. Exposing in-app AI endpoints to agents creates double cost.

## Per-Call Audit Telemetry

Since 1.10.0, every verification call reports what the call actually did, so the
app's tamper-evident audit log on the AgentAdmit hosted service records per-call
usage instead of just token validity:

- `scope_used` - the scope the route enforces, sent automatically by
  `requireScope` and `requireScopeIfAgent`.
- `endpoint` - the inbound request path (path only; the query string is never
  sent).
- `method` - the HTTP method.

No integration changes are needed: the middlewares you already use collect
these automatically. Calls verified without a scope-enforcing middleware
(`resolveAuth`, `requirePresence`, or a bare `validateAgentToken`) still send
endpoint and method, and the hosted audit log honestly records that no
exercised scope was declared. Direct `validateAgentToken(token, telemetry)`
callers can pass a `VerifyTelemetry` object themselves.

`callerConsent({ requiredScope })` reports the same three fields and sets the
hosted `consent_first` guard automatically, so a denied caller class cannot
learn scope state before the middleware returns its consent 403.

The SDK also fails closed on per-call refusals: when the hosted service answers
that the token is valid but THIS call is refused (`insufficient_scope`,
`bound_exceeded` when a user-set usage ceiling is reached, or any future
refusal class), the middleware returns 403 (`VerifyRefusedError` for direct
callers) and never invokes your route handler.

## Confirm Each Time (Exercise-Time Human Confirmation)

Some actions should never run on a standing grant alone: moving money, sending
or publishing on the user's behalf, deleting data, touching production. Mark
those scopes `confirm_each_time: true` when you register them, and the hosted
service requires a fresh human confirmation for every call that exercises
them, even inside a valid connection.

In `agentadmit.yaml`:

```yaml
scopes:
  - name: write:payments
    description: Move money
    category: Payments
    role: user
    confirm_each_time: true
```

The flag is typed on `ScopeDefinition` and round-trips unchanged to the
`/scopes` endpoint the hosted service reads, so the registration your app
publishes is the policy the hosted service enforces.

How a call flows:

1. The agent calls your route. The SDK verifies the token as usual, carrying
   the exercised scope, a `sha256:` digest of the request body, and the
   plain-language `actionSummary` you provide.
2. The hosted service refuses the first call with `confirmation_required` and
   stages a one-time ceremony for exactly that action. Your route returns 403
   with a `confirmation` block; the agent gives `confirmation.action_session_url`
   to the user.
3. The user confirms on AgentAdmit's hosted page with their passkey. The
   signature commits to the scope, method, endpoint, request digest, and the
   summary as sent. Only a signature from a passkey already on file for that
   user produces an attestation; the link alone confirms nothing.
4. The agent retries the same request with the header
   `X-AgentAdmit-Action-Attestation: <action_session_id>`. The SDK forwards it,
   the hosted service consumes the attestation once (exact action only), and
   the call proceeds. The audit row names the confirmation.

```ts
import { callerConsent, requireScope } from '@agentadmit/sdk';

app.post(
  '/api/payments',
  callerConsent(), // the data owner's consent; names no scope here
  requireScope('write:payments', {
    actionSummary: (req) => `Pay ${req.body.trainer} $${req.body.amount}`,
  }),
  handler,
);
```

`requireScope` does not read the data owner's consent, so `callerConsent()`
stands in front. Give the scope to `requireScope` only: the consent gate sends
no summary, and a confirmation asked for by its own scoped verify call would not
cover it. The two gates verify the call separately, and each successful verify
counts toward the daily limit on calls the user set.

The 403 body an agent receives on the first call:

```json
{
  "error": "confirmation_required",
  "error_description": "Scope \"write:payments\" requires a fresh human confirmation for each call. ...",
  "confirmation": {
    "action_session_id": "asess_...",
    "action_session_url": "https://agentadmit.com/confirm/action/asess_...",
    "expires_at": "2026-09-02T18:30:00.000Z",
    "scope": "write:payments",
    "method": "POST",
    "endpoint": "/api/payments",
    "request_digest": "sha256:...",
    "summary": "Pay Alex $50"
  }
}
```

Notes:

- The summary is yours. AgentAdmit shows it as the headline of the confirmation
  page and the signature commits to it as sent; it does not verify the description
  against the request.
- A confirmation covers exactly one call. A retry whose route, method, summary
  or body digest differs, as sent, is refused again with
  `attestation_status: "action_mismatch"`.
- The body is covered only when the call sent a digest of it. The middleware
  sends one when `req.body` is a Buffer, or an object or array that can be
  written as JSON (what `express.json()` leaves). It sends none when `req.body`
  is a string (`express.text()`) or undefined: the confirmation then covers the
  call without its body. The digest covers `req.body` only. Where the body has
  to be covered, accept only the content type your parser reads (Express 4
  leaves any other body as `{}`, and the digest is then that of `{}`) and refuse
  a request whose `requestDigest(req)` is undefined, both before the scope gate.
  A gate of your own passes scope, summary and digest to `validateAgentToken` on
  both calls: `requestTelemetry(req, scope, { actionSummary })`.
- `validateAgentToken` throws `ConfirmationRequiredError` (a `VerifyRefusedError`)
  with the typed `confirmation` block when you build your own middleware.
- Confirmation only applies when the call declares the exercised scope, which
  `requireScope` always does.
- **The user can decline.** If the user taps Decline on the hosted page, the
  hosted service answers the agent's retry with `confirmation_declined` and
  holds that answer until `declined.hold_until`; no new ceremony is staged and
  the user is not notified again. Your route returns 403 with the `declined`
  block; `validateAgentToken` throws `ConfirmationDeclinedError` (a
  `VerifyRefusedError`) with the typed `declined` block. Agents should relay
  the decline to the user and not retry unless the user asks. Only the user can
  lift a decline; after the hold ends, a retry stages a fresh confirmation.

```json
{
  "error": "confirmation_declined",
  "error_description": "The user declined this action on the hosted confirmation page. Do not retry it unless the user asks you to; no new confirmation can be staged for this action until 2026-09-22T21:50:42.000Z.",
  "declined": {
    "action_session_id": "asess_...",
    "declined_at": "2026-09-22T21:35:42.000Z",
    "hold_until": "2026-09-22T21:50:42.000Z",
    "scope": "write:payments",
    "method": "POST",
    "endpoint": "/api/payments",
    "request_digest": "sha256:...",
    "summary": "Pay Alex $50"
  },
  "renewal": "Only the user can lift a decline. After the hold ends, a retry stages a fresh confirmation for them to approve or decline again."
}
```

### Confirm each time: amount, currency and payee

Since 2.2.0. When a confirm-each-time call moves money, give the SDK the amount,
its currency and the payee with `actionMoney`, next to `actionSummary`. The SDK
sends them as `action_amount`, `action_currency` and `action_payee` on the
verify call. The hosted page shows them in a block of their own above your
summary, under the caption "Amount and payee as reported by {your app}.", and
the amount, currency and payee the person approved are part of what their
passkey signs. A call that is not a payment gives no `actionMoney`, and
nothing about it changes.

```ts
import { callerConsent, requireScope } from '@agentadmit/sdk';

app.post(
  '/api/payments',
  callerConsent(), // the data owner's consent; names no scope here
  requireScope('write:payments', {
    actionSummary: (req) => `Pay invoice ${req.body.invoice_id}`,
    actionMoney: (req) => ({
      amount: req.body.amount_text, // "50.00"
      currency: req.body.currency,  // "USD"
      payee: req.body.payee_name,   // "Alex Rivera" (optional)
    }),
  }),
  handler,
);
```

In these notes "verify" is this middleware's own verify call. The consent gate in
front has verified the token once before it, without the scope.

- Each value is a string in one accepted form, and the SDK sends it exactly
  as you give it: nothing is trimmed, re-cased, rounded or converted. The
  currency is a capital ISO 4217 code (`USD`, `JPY`, `KWD`); the amount has
  exactly the currency's number of decimals (`"50.00"` USD, `"5000"` JPY,
  `"1.250"` KWD) and is greater than zero; the payee is 1 to 140 characters.
  The App Owner Guide ("Amount, currency and payee") has the full rules.
- A value in another form is refused by the hosted service with HTTP 400, `error`
  `invalid_request` and an `invalid_fields` list. `validateAgentToken` throws `ActionFieldsRejectedError`
  (`invalidFields`, `description`), and `requireScope` answers the agent with
  HTTP 500 `server_error` naming the field: it is your app's value, not the
  agent's token. When the values come from the agent's request, check them
  in a middleware in front of the gate and answer your own 400 there: the gate
  runs before your handler's validation, so a badly written amount would otherwise
  end as that 500.
- Return `undefined` for an action without money. Anything else that is not
  an object with an amount and a currency fails the call with
  `ActionMoneyOptionError` (HTTP 500 from `requireScope`), and the call is not
  sent: a function that throws (also from a getter), an `async` function (the
  SDK does not wait for it), `null`, an object without `amount` or
  `currency`, or a value JSON would drop or change (a function, for example). Unlike a
  summary, the money is not left out silently. The answer to the agent is a
  fixed sentence; the exception from your function is on the error's `cause`.
- On the retry, give the same three values: a retry whose values differ is
  refused with `attestation_status: "action_mismatch"`.
- The `confirmation` and `declined` blocks carry `amount`, `currency` and
  `payee` when the action has them, and are unchanged when it has none.
- **The amount is the one you report.** AgentAdmit does not see the request
  itself, and the fields decide nothing: whether a call needs a confirmation
  is still the mark on the scope, and AgentAdmit sets no limit on the amount.
  Build the values from the same payload you are about to charge.

### Confirm each time: when the user has no passkey yet

A confirmation needs a passkey the user already has for your app. A user who
granted before you marked the scope `confirm_each_time`, or whose passkeys you
removed, has none, and the link the agent holds cannot be used alone. The
hosted service says so on the refusal: `confirmation.enrollment_required` is
`true`, and the SDK tells the agent to ask the user to open the request from
inside your app. `false` means a passkey is on file. The key is left out when
the hosted service did not state it; any value other than `true` or `false` is
treated the same way.

The 403 body in that case:

```json
{
  "error": "confirmation_required",
  "error_description": "This action requires a fresh human confirmation, and this user has no passkey on file for the app yet, so the confirmation link alone cannot be used. Ask the user to open the request from inside the app. After they confirm, retry with the X-AgentAdmit-Action-Attestation header.",
  "confirmation": {
    "action_session_id": "asess_...",
    "action_session_url": "https://agentadmit.com/confirm/action/asess_...",
    "enrollment_required": true,
    "expires_at": "2026-11-20T18:30:00.000Z",
    "scope": "write:payments",
    "method": "POST",
    "endpoint": "/api/payments",
    "request_digest": "sha256:...",
    "summary": "Pay Alex $50"
  }
}
```

Your app then opens the confirmation for its own signed-in user with
`createOwnerLink(actionSessionId, appUserId)` and sends that user to
`owner_session_url`. On that page the user creates a passkey and confirms the
action; on a computer the page can show a QR code to continue on the user's
phone. When a passkey is already on file the result has
`enrollment_required: false` and the URL is the ordinary confirmation page.

```ts
import { createOwnerLink } from '@agentadmit/sdk';

// A route your signed-in user uses (your own session auth), not an agent route.
app.post('/account/pending-confirmations/:id/open', requireUserSession, async (req, res) => {
  const link = await createOwnerLink(req.params.id, req.user.id);
  res.redirect(303, link.owner_session_url);
});
```

Two rules:

- Call `createOwnerLink` only from a route your signed-in human uses, and pass
  that user's id. The hosted service answers `404 not_found` when the
  confirmation belongs to another user, another app, or the other environment.
- Do not return `owner_session_url` to an agent, and do not log it. Whoever opens
  it can create the passkey that confirms the action.

The SDK does not mount this on its router. Errors carry `status` and the hosted
`error` code (`invalid_api_key`, `api_key_not_app_linked`, `not_found`,
`already_consumed`, `already_verified`, `session_expired`); the call does not
retry on a 4xx. Calling it again is safe: a new link replaces the previous
one.

Webhook: when your app removes a user's passkeys through the API, AgentAdmit
sends a signed `agentadmit.passkey_removed` event to your webhook URL, and
`verifyWebhookSignature` verifies it the same way as every other delivery. The
event carries `removal_id` and, under `data`, `app_user_id`, `credential_ids`,
`removed`, `remaining`, `wait_sec`, `removed_at`, `reenrollment_not_before` and
`removed_by`.

## Rate Limiting

The AgentAdmit introspection endpoint enforces rate limits. The Node.js SDK handles HTTP 429 responses **automatically** with exponential backoff and jitter - no changes needed in your middleware code.

### Retry behavior

| Parameter | Default | Description |
|-----------|---------|-------------|
| Initial delay | 1 second | First retry wait |
| Backoff multiplier | 2× | Doubles each retry |
| Cap | 30 seconds | Maximum wait per retry |
| Jitter | 0–500 ms | Random addition to each delay |
| Max retries | **3** | Configurable |

The SDK also respects the `Retry-After` response header - if present, it overrides the computed backoff delay.

### Configuring max retries

In `agentadmit.yaml`:

```yaml
max_retries: 5  # default: 3. Set to 0 to disable retries.
```

### Handling exhausted retries

When all retries are exhausted, `validateAgentToken` throws `RateLimitError`:

```typescript
import { requireScope, RateLimitError } from '@agentadmit/sdk';

app.use((err: any, req, res, next) => {
  if (err instanceof RateLimitError) {
    res.set('Retry-After', String(err.retryAfter ?? 60));
    return res.status(429).json({
      error: 'rate_limited',
      retry_after: err.retryAfter,
      limit: err.limit,
      remaining: err.remaining,
      reset: err.reset,
    });
  }
  next(err);
});
```

`RateLimitError` properties:
- `retryAfter` - seconds from `Retry-After` header (or `null`)
- `limit` - `X-RateLimit-Limit` header value (or `null`)
- `remaining` - `X-RateLimit-Remaining` header value (or `null`)
- `reset` - `X-RateLimit-Reset` Unix timestamp (or `null`)

## Documentation

Full integration guide: https://agentadmit.com/docs/app-owner-guide


## Data Collection & Privacy

The AgentAdmit Node.js SDK runs server-side and does not interact with app stores or end-user devices directly.

### What the SDK does
- Validates AgentAdmit tokens by calling AgentAdmit's hosted introspection endpoint (`https://api.agentadmit.com/api/v1/verify`) on every agent request - this is mandatory introspection; there is no local or offline validation mode
- Enforces scope-based access control on your API routes
- Manages connection lifecycle (create, revoke, audit) using your configured storage backend

### What the SDK does NOT do
- Does not collect end-user PII (such as name, email, or device identifiers) on its own - each introspection request sends the opaque access token and your API key, plus what the SDK reads from the request (endpoint path, method, a digest of the body) and the values your app chooses to give it: the `actionSummary` text (trimmed and cut to at most 200 UTF-16 code units, the unit the hosted limit is counted in; many emoji count as two) and the `actionMoney` amount, currency and payee (sent unchanged), both of which can name a person
- Does not perform passive background telemetry or analytics - network calls occur only when an agent's token is validated, a consent switch is checked, an outcome is reported, or your own code calls one of the SDK's clients
- Does not maintain its own persistent storage - local state (connections, audit log) lives in the storage backend you configure

### What the AgentAdmit hosted service records
On every token validation, AgentAdmit's `/api/v1/verify` endpoint receives the access token and API key, resolves the token to its `user_id`, `connection_id`, granted `scopes`, and `agent_label`, and records per-call metadata (including the endpoint and timestamp) for billing, audit logging, the security alerts engine, and usage metering. This is integral to how AgentAdmit works and applies to both test and live keys. See the "Mandatory introspection" notes above and the [compliance guide](https://agentadmit.com/docs/compliance) for the full data-handling description.

### Privacy impact
Since this SDK runs on your server, it has no direct App Store or Play Store compliance surface. Your client-side integration (e.g., the AgentAdmit React SDK) handles privacy manifest and data safety requirements.

For complete compliance guidance, see our [compliance guide](https://agentadmit.com/docs/compliance).

## License

All rights reserved. Patent pending.

## Consent Ledger (Caller-Identity Consent)

AgentAdmit can host per-user consent switches for three independent caller classes: `human_session`, `in_app_ai`, and `external_agent`. No class's setting implies another's.

**External agents:** the verify response already includes the verdict; it rides into your middleware context as `req.agentAdmit.consent`. The hosted service deliberately omits the verdict when its consent store is unreadable (degraded mode), so treat an absent verdict as *unresolved*, never as a grant — resolve it with `checkConsent`:

```typescript
app.get('/api/workouts', requireScope('read:workouts'), async (req, res) => {
  let { consent, app_user_id } = (req as any).agentAdmit;
  if (!consent || typeof consent.granted !== 'boolean') {
    consent = await checkConsent({ appUserId: app_user_id, callerClass: 'external_agent' }); // fail closed on error
  }
  if (consent.granted !== true) {
    return res.status(403).json({ error: 'consent_not_granted' });
  }
  // serve the data
});
```

The `callerConsent()` middleware does all of this for you, so a route needs no check of its own:

```typescript
app.get('/api/records/:ownerId',
  callerConsent({
    // from your own credential structure, never a value the caller can set
    classifyNonAgent: (req) =>
      req.headers['x-internal-ai'] === INTERNAL_AI_SECRET ? 'in_app_ai' : 'human_session',
    resolveDataOwnerId: (req) => req.params.ownerId, // for in-app AI
    requiredScope: 'read:records',
  }),
  handler, // req.agentAdmit.caller_class: external_agent | in_app_ai | human_session
);
```

For an agent the data owner is the user in its token (`req.agentAdmit.app_user_id`), not the id in the address: check in your handler that the two agree.

What the gate does with an agent's call:

- **Consent first, then scope.** When the data owner has switched external agents off, the agent gets 403 `consent_not_granted` and learns nothing about scopes. When the verify answer carries no clear verdict, the Consent Ledger is asked; when that gives no clear answer either, the call is refused with 503 `consent_unavailable`.
- **One verify call.** Since 2.2.0, `requireScope`, `requireScopeIfAgent` or `requirePresence` behind this gate on the same route uses its answer when it would ask the hosted service nothing new. It verifies again when it enforces another scope, or a scope this gate did not name, and when it sends a summary or money. Each successful verify counts toward the daily limit on calls the user set.
- **Scope groups.** The verdict in a verify answer covers external agents as a whole, not a single group. With `scopeGroup` set, since 2.2.0 a permitted agent call also asks the Consent Ledger for that group: one more hosted call, counted like any consent check. Earlier versions did not ask when verify had answered, so a group the user had switched off could still be served.
- **A scope group on a confirm-each-time route.** Give the group to this gate and the scope to a scope gate behind it. The group can only be asked for after the verify call, which names the owner. With both on this gate, the user can be asked to confirm, or a confirmation can be used up, for a call the group then refuses. The refused call never reaches your handler.
- **Your own classifier.** `classifyNonAgent` answers `human_session` or `in_app_ai`, from the credential, never from a value the caller can set. `external_agent` for a request without an AgentAdmit token is refused with 401. A value that is none of the three is treated as a person's call, and since 2.2.0 logged once as an error, without the value.
- **Errors in your own callbacks.** When `classifyNonAgent` or `resolveDataOwnerId` throws or rejects, the error goes to `next(err)` and the route does not run.
- **A response that is over.** Since 2.2.0 the gate stops when the response has already ended or the client has left while it was waiting.

**Human sessions and in-app AI** never hold AgentAdmit tokens, so ask directly:

```typescript
import { checkConsent } from '@agentadmit/sdk';

const verdict = await checkConsent({ appUserId: 'user_8842', callerClass: 'in_app_ai' });
if (!verdict.granted) {
  // do not run AI over this user's data
}
```

Consent is orthogonal to revocation: a denied verdict means your app returns its own 403; the connection and token stay valid so the user can flip consent back on without re-connecting. Write the switches through `PUT /api/v1/consent/settings` from your backend, and export the full audit trail with `GET /api/v1/consent/export` (every plan).

## Presence Verification (Human Presence)

Connections authorized on the AgentAdmit hosted consent page run a WebAuthn ceremony (Touch ID, Windows Hello, a security key) before the token is generated. This step is on by default; the app owner can turn it off, and that change is on the record. The verify response reports the fact on every introspection as `presence`, and it rides into your middleware context as `req.agentAdmit.presence`:

```typescript
import { callerConsent, requirePresence, requireScope, presenceVerified } from '@agentadmit/sdk';

// Gate a sensitive route on a presence-verified connection (403 otherwise):
app.post('/api/transfers', callerConsent({ requiredScope: 'write:transfers' }), requirePresence(), transferHandler);

// Or branch on it yourself:
app.get('/api/workouts', callerConsent({ requiredScope: 'read:workouts' }), requireScope('read:workouts'), (req, res) => {
  const ctx = (req as any).agentAdmit;
  if (!presenceVerified(ctx)) {
    // no verified presence ceremony is on record for this connection
  }
});
```

While your app's "Passkey step at grant" setting is Required (the default), every consent session asks for the ceremony, whatever you send. If you set it to "Chosen per consent session", create the session with `"presence": "required"` where you want it. Token generation then fails closed until a user-verified passkey ceremony is completed. `requirePresence()` is strict: a connection is rejected unless the verify response reports `verified: true`.

### Presence gate for embedded token minting

If you mount the SDK's user-authenticated `/agentadmit/connections/generate-token`
route inside your own app, gate that route with your app's own human-presence
ceremony. A browser-driving agent can ride a logged-in user session, so scoped
token minting should require a fresh passkey, WebAuthn, or equivalent
out-of-band confirmation before the hosted token call is made.

```typescript
const { wellknownRouter, agentadmitRouter } = createAgentAdmitRouter({
  storage,
  getCurrentUser: async (req) => req.user ?? null,
  requireTokenMintPresence: async (req, currentUser) => {
    const ok = await verifyAndConsumePasskeyAttestation({
      userId: currentUser.user_id,
      attestationId: req.body?.presence_attestation_id,
      purpose: 'token_mint',
    });
    if (!ok) {
      const err: any = new Error('Confirm human presence before generating a connection token');
      err.statusCode = 403;
      err.detail = { error: 'presence_attestation_required' };
      throw err;
    }
  },
});
```

The hook runs after user authentication and local request validation, and before
AgentAdmit's hosted token mint or any local connection record is written. If no
hook is configured, existing apps keep the previous behavior.

**Throw to deny.** The hook must `throw` to deny (attach `statusCode`/`detail`
for a custom response), and must *verify and consume* the attestation
single-use (checking alone lets it be replayed). Returning nothing allows the
mint; returning an `AppAttestedPresence` allows the mint and forwards the
ceremony fact (below); returning any other value fails closed with a `500` so
a misconfigured hook that returns a denial object instead of throwing can
never let the mint proceed.

### App-Attested Presence (forward the ceremony fact)

Your ceremony is origin-bound, so AgentAdmit never witnesses it: by default
the hosted service reports `presence.verified: false` for connections your
hook gated, even though a real passkey ceremony happened. To close that gap,
return an `AppAttestedPresence` from the hook after verifying and consuming
your attestation:

```typescript
import { AppAttestedPresence } from '@agentadmit/sdk';

requireTokenMintPresence: async (req, currentUser) => {
  const attestation = await verifyAndConsumePasskeyAttestation({
    userId: currentUser.user_id,
    attestationId: req.body?.presence_attestation_id,
    purpose: 'token_mint',
  });
  if (!attestation) {
    const err: any = new Error('Confirm human presence before generating a connection token');
    err.statusCode = 403;
    err.detail = { error: 'presence_attestation_required' };
    throw err;
  }
  return new AppAttestedPresence({
    method: 'my_webauthn',              // lowercase alphanumeric/underscore
    verifiedAt: attestation.createdAt,  // Date, or ISO string WITH offset
  });
},
```

The SDK forwards it to the hosted mint as
`presence: {verified: true, uv: true, method, verified_at}`. The hosted
service validates freshness (10-minute window, 60 s future clock-skew slack)
and stores the method provenance-marked `app:<method>` so app-attested facts
stay distinct from ceremonies AgentAdmit witnessed itself. Introspection, the
grant-event ledger, and the evidence API then carry `presence.verified: true`
for the connection, and the local record behind `GET /connections` carries
the same `presence` object.

Honesty ceiling: this is *your app's attestation*, recorded and
provenance-marked. It is not witnessed by AgentAdmit and not independently
verifiable. Only construct one for a ceremony that verified the user with UV
(biometric or PIN user verification); `verified`/`uv` are literal `true`. A
ceremony without UV carries no presence fact, so return nothing instead.
Pass `verifiedAt` as a `Date` (serialized safely) or an ISO-8601 string with
an explicit offset; offset-less strings are rejected at construction because
the hosted mint rejects them.

## Declared Purpose

Declared purpose: the user-facing reason recorded on the grant at the consent moment. Review-time record only, never an enforcement input; authorization decisions ride scopes, connection status, and consent.

Pass an optional `purpose` (1–300 characters) when generating a connection token; the SDK forwards it to the hosted mint, which records it on the grant:

```typescript
// POST /agentadmit/connections/generate-token
{ "scopes": ["read:things"], "purpose": "Reconcile July invoices" }
```

The verify response reports it back on every introspection, and it rides into your middleware context as `req.agentAdmit.purpose` — `undefined` when no purpose was declared:

```typescript
app.get('/api/invoices', callerConsent({ requiredScope: 'read:invoices' }), requireScope('read:invoices'), (req, res) => {
  const ctx = (req as any).agentAdmit;
  // Show it in your own audit views or connection lists:
  console.log(`Access under declared purpose: ${ctx.purpose ?? '(none declared)'}`);
});
```

Do not branch authorization on `purpose` — it is a record for humans reviewing a grant, not a gate. Scope checks, connection status, and consent verdicts remain the only decision inputs.

## User-Declared Intent

User-declared intent: the user's own words for what they want the agent to do, typed at the consent moment. Where `purpose` records the app's words — the app's declared reason for the grant — `user_intent` records the user's own words. Review-time record only, never an enforcement input; authorization decisions ride scopes, connection status, and consent.

Pass an optional `user_intent` (1–300 characters) when generating a connection token; the SDK forwards it to the hosted mint, which records it on the grant:

```typescript
// POST /agentadmit/connections/generate-token
{ "scopes": ["read:things"], "user_intent": "Find me the cheapest flight to Lisbon in October" }
```

It flows identically to `purpose`: recorded on the grant, reported back on verify, carried on audit rows and ledger events. When the hosted presence ceremony runs, the intent is included in the verifiable-consent-evidence commitment, so the user's authenticator signs their own words alongside the rest of the consent evidence.

The verify response reports it back on every introspection, and it rides into your middleware context as `req.agentAdmit.user_intent` — `undefined` when no intent was declared:

```typescript
app.get('/api/flights', callerConsent({ requiredScope: 'read:flights' }), requireScope('read:flights'), (req, res) => {
  const ctx = (req as any).agentAdmit;
  // Show it in your own audit views or connection lists:
  console.log(`Access under user-declared intent: ${ctx.user_intent ?? '(none declared)'}`);
});
```

Do not branch authorization on `user_intent` — it is a record for humans reviewing a grant, not a gate. Scope checks, connection status, and consent verdicts remain the only decision inputs.

## Agent Designation

On AgentAdmit's consent page the user says which agent app a connection is for and, optionally, which AI model family it mainly uses. That is the user's statement, recorded with the grant; it is not a verified identity of the agent. Separately, an agent may report its own platform and model when it redeems the connection token; that is unverified too.

The verify response reports both on every introspection, and they ride into your middleware context as `req.agentAdmit.designated_agent` and `req.agentAdmit.agent_reported` (`undefined` when the connection carries none):

```typescript
app.get('/api/flights', callerConsent({ requiredScope: 'read:flights' }), requireScope('read:flights'), (req, res) => {
  const ctx = (req as any).agentAdmit;
  // { agent_id, name, source: 'user_declared', model: { model_id, name } | null }
  const named = ctx.designated_agent;
  // { platform, model: { id, version } | null }
  const reported = ctx.agent_reported;
  console.log(`Named by the user: ${named?.name ?? '(not named)'}; model: ${named?.model?.name ?? '(not named)'}`);
  console.log(`Reported by the agent: ${reported?.model?.id ?? '(nothing)'}`);
});
```

Use `designated_agent.name` when you tell a user which of their connections did something: it is the name they chose. `agent_id` and `model.model_id` are the ids of your list entries, or `null` when the user typed a name that is not on your list.

If agents redeem connection tokens through your app's `/token` route, the route passes `agent_platform` and `agent_model` along to the hosted exchange when the agent sends them (since 1.14.1).

Do not branch authorization on either field. They are records for people reviewing a connection, not a gate. Scope checks, connection status, and consent verdicts remain the only decision inputs. To act on a designation, use the hosted revoke API (`designated_agent_id`, `designated_model_id`) or your list's block setting in the dashboard.

## Outcome Reporting

Report the calls that change something: a payment, a write, a delete. A read needs no report. The report says what your app says happened; it is not proof that the action happened.

- `executed`: the change is stored.
- `failed`: the change did not happen.
- `unknown`: your app cannot tell, for example because a service you called did not answer in time.

**Let the SDK report.** Off unless you ask for it, per route:

```typescript
app.post('/api/orders', callerConsent({ requiredScope: 'create:orders', reportOutcome: true }), handler);
```

The option is on `callerConsent` since 2.2.0, and on `requireScope` and `requireScopeIfAgent`. The report goes out after the response has finished and never changes it. By the HTTP status: below 400 is `executed`, 400 to 499 is `failed`, and since 2.2.0 500 to 599 is `unknown`, because a server error does not say whether the change was stored (before, it was `failed`, so rows written from 2.2.0 on differ). Nothing is reported for a person, for in-app AI, or for a response that was cut off. A failed report is logged with `console.error`.

A report belongs to one verify call. A gate reports nothing for a call it refuses itself. Gates that share a verify call (see [Consent Ledger](#consent-ledger-caller-identity-consent)) send one report. When a gate behind the reporting gate refuses the call, the reporting gate's row is reported by the status of that refusal: `failed` for a 403, `unknown` for a 503. On a route where two gates verify for themselves, turn the option on at the last gate only.

**Report by hand** with the audit row id of the verified call:

```typescript
import { reportOutcome } from '@agentadmit/sdk';

// A failed report must not change the answer your app gives.
async function report(auditRowId, outcome, statusClass) {
  if (!auditRowId) return;
  try {
    await reportOutcome(auditRowId, outcome, statusClass);
  } catch (err) {
    console.error('Outcome report failed:', err);
  }
}

// In a handler behind a gate; the job ends after the response.
const auditRowId = req.agentAdmit.audit_row_id;
res.status(202).json({ status: 'accepted' });
runJob(req.body).then(
  () => report(auditRowId, 'executed', '2xx'),
  () => report(auditRowId, 'unknown', null),
);
```

`outcome` is `executed`, `failed` or `unknown`; the status class is optional, `1xx` through `5xx`. The request has no timeout of its own, so do not make a response wait for it.

Report by hand, and leave the option off, in these cases:

- **Queued and slow work.** If the route only accepts the job, answer the agent "accepted" and keep the audit row id with the job. Report when the job ends. Never report `executed` for work that is only queued: the first report stands, and a different one for the same call is refused with 409.
- **A route that can fail after its write is stored.** The option can only say `unknown` for a server error. Your app may know that the change is stored: then report `executed` yourself.
- **A gate of your own.** If your code calls `validateAgentToken` itself, as in a Next.js route handler, report with the `audit_row_id` it returns.

`reportOutcome` rejects when the report fails, so catch it as above: an uncaught one would turn a stored change into an error answer. Since 2.2.0 a report also fails when the hosted service answers with a success status but does not name the stored row: the report may have been stored then. Sending the same outcome and status class again is safe, because it returns the row that is already there. The SDK sends a report once and does not retry it.

A hosted `already_consumed` replay diagnostic is exposed as `consumed_receipt`; it is review data, not authorization to run the action again.

## Security Alerts

Monitor suspicious agent activity. Six alert types:
- `volume_spike`, `failed_scope_attempts`, `burst_pattern`,
- `stale_reactivation`, `new_scope_usage`, `revoked_connection_attempt`

The hosted service has a seventh, `boundary_deviation` (use that drifts from the connection's own pattern; for review only, no kill switch): set it in the dashboard.

### Configure Alert Thresholds

```typescript
import { configureAlerts } from '@agentadmit/sdk';

await configureAlerts({
  app_id: 'app_abc123',
  alert_type: 'volume_spike',
  enabled: true,
  threshold_value: 3,
  threshold_window_minutes: 60,
  kill_switch_enabled: true,
  kill_switch_threshold_value: 10,
});
```

For `volume_spike` the two thresholds are multiples of the connection's own average over the last 7 days: 3 alerts at three times the average (and at least 10 calls in the window), 10 revokes at ten times. A kill switch without `kill_switch_threshold_value` revokes nothing. With an API key you can only tighten: a value looser than the current one is refused with 403 `weakening_requires_human`. Settings for the whole app, like this example, take the live key or the dashboard; a test key sets those of one of its test connections (give its connection id).

### List Alert Events

```typescript
import { listAlerts } from '@agentadmit/sdk';
const { events, total } = await listAlerts({ app_id: 'app_abc123', alert_type: 'volume_spike' });
```

### Get Current Config

```typescript
import { getAlertConfig } from '@agentadmit/sdk';
const config = await getAlertConfig({ app_id: 'app_abc123' });
```


### Notifying Your Users

AgentAdmit detects anomalies, fires alerts, and (with kill switch) auto-revokes connections. **How you notify your own users is up to you.** AgentAdmit provides the data - you deliver it through your own system (in-app notifications, email, push, etc.).

- **Poll alerts** - Use the SDK methods above from your backend to check for new events, then notify users through your existing system.
- **Webhook delivery** - Configure a webhook URL in your AgentAdmit dashboard. When an alert fires, AgentAdmit POSTs the payload to your server, signed with your `whsec_…` secret. The payload carries `alert_id`, `alert_type`, `severity`, the connection's `agent_label`, and the grant's declared `purpose`; the full shape is documented in the Webhook Delivery section of the MCP guide at https://agentadmit.com/docs/mcp-guide. Always verify the signature against the **raw** request body before trusting the payload:

  ```ts
  import express from 'express';
  import { verifyWebhookSignature, WebhookSignatureError } from '@agentadmit/sdk';

  app.post('/agentadmit/alerts', express.raw({ type: 'application/json' }), (req, res) => {
    try {
      verifyWebhookSignature(
        req.body, // raw Buffer
        req.header('X-AgentAdmit-Signature') ?? '',
        process.env.AGENTADMIT_WEBHOOK_SECRET!, // whsec_…
      );
    } catch (err) {
      if (err instanceof WebhookSignatureError) {
        return res.status(400).json({ error: 'invalid_signature' });
      }
      throw err;
    }
    const event = JSON.parse(req.body.toString('utf-8'));
    // ...
    res.sendStatus(200);
  });
  ```

  The header format is `t=<unix_ts>,v1=<hex>` - an HMAC-SHA256 of `${t}.${rawBody}` keyed with your signing secret. The helper compares in constant time and rejects timestamps more than 5 minutes off (replay protection).
- **React SDK** - Embed the `<AlertsPanel>` component so users can view their own alert history and tighten thresholds.
