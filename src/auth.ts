/**
 * agentadmit/auth.ts
 * Token validation, scope enforcement, and audit logging for Express.
 */

import { types as utilTypes } from 'util';
import type { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';
import { getConfig } from './config';
import { loadPublicKey } from './keys';
import { StorageBackend } from './storage';
import { createHash } from 'crypto';
import { RateLimitError, VerifyRefusedError, ConfirmationRequiredError, ConfirmationDeclinedError, ActionFieldsRejectedError, ActionMoneyOptionError, type ActionConfirmation, type ActionDecline } from './errors';
import type { ConsentVerdict } from './consent';

let _storage: StorageBackend | null = null;
let _verifyUserToken: ((token: string) => string | Promise<string>) | null = null;

export function setStorage(storage: StorageBackend) {
  _storage = storage;
}

export function setUserVerifier(fn: (token: string) => string | Promise<string>) {
  _verifyUserToken = fn;
}

function getStorage(): StorageBackend {
  if (!_storage) throw new Error('AgentAdmit storage not initialized');
  return _storage;
}

/**
 * The token of an `Authorization: Bearer` header, or null. The scheme name is
 * case-insensitive (RFC 7235 section 2.1): reading only "Bearer" would let an
 * agent's `bearer ag_at_...` pass a gate as if no agent were calling (2.2.0).
 */
export function getBearerToken(req: Request): string | null {
  const header = (req.headers.authorization || '').trim();
  if (header.slice(0, 7).toLowerCase() !== 'bearer ') return null;
  return header.slice(7).trim() || null;
}

export interface AgentContext {
  /** The hosted service's identifier for the data owner (2.2.0), whatever `user` looks like. */
  app_user_id?: string;
  auth_type: 'agent' | 'user';
  user: Record<string, any>;
  connection: Record<string, any> | null;
  scopes: string[];
  /** Consent Ledger verdict for the external-agent path, when present. */
  consent?: ConsentVerdict;
  /** Human-presence fact for the connection, when the platform returns it. */
  presence?: PresenceInfo;
  /**
   * Declared purpose: the user-facing reason recorded on the grant at the
   * consent moment. Review-time record only, never an enforcement input;
   * authorization decisions ride scopes, connection status, and consent.
   * Absent when no purpose was declared.
   */
  purpose?: string;
  /**
   * User-declared intent: the user's own words for what they want the agent
   * to do, typed at the consent moment. Distinct from `purpose` (the app's
   * declared reason). Review-time record only, never an enforcement input;
   * authorization decisions ride scopes, connection status, and consent.
   * Absent when no intent was declared.
   */
  user_intent?: string;
  /**
   * Confirm-each-time (1.11.0): present only when THIS call was accepted
   * because the hosted service consumed a human confirmation for exactly
   * this action. Apps that run their own transaction step-up can treat this
   * as that confirmation instead of asking the human twice.
   */
  action_confirmation?: ActionConfirmationConsumed;
  /**
   * Audit row id for this successful verify call. Use it to report what the
   * app observed after the handler ran via reportOutcome().
   */
  audit_row_id?: string;
  /**
   * Replay diagnostic for an already-consumed action attestation. This is
   * not a fresh authorization and must not be treated as permission to run.
   */
  consumed_receipt?: ConsumedReceipt | null;
  /**
   * The agent app (and, when the user named one, the AI model family) the
   * USER said this connection is for on the consent page. Declared by the
   * user; not a verified identity of the agent. Review-time record only,
   * never an enforcement input. Absent on connections granted before agent
   * designation existed and on direct-API (test) grants.
   */
  designated_agent?: DesignatedAgent;
  /**
   * What the AGENT reported about itself when it redeemed the connection
   * token (its platform and model). Unverified and optional: absent when the
   * agent reported neither. Review-time record only, never an enforcement
   * input. Compare it with `designated_agent` in your own audit views.
   */
  agent_reported?: AgentReported;
}

/**
 * The agent the user named for a connection (1.14.0). `agent_id` /
 * `model.model_id` are the app owner's list entry ids, or null when the
 * user typed a name that is not on the list.
 */
export interface DesignatedAgent {
  agent_id: string | null;
  name: string;
  source: 'user_declared';
  model: { model_id: string | null; name: string } | null;
}

/** What the agent reported it runs on at exchange (1.14.0). Unverified. */
export interface AgentReported {
  platform: string | null;
  model: { id: string; version: string | null } | null;
}

/** The consumed confirmation reported on an accepted verify response. */
export interface ActionConfirmationConsumed {
  action_session_id: string;
  consumed: true;
}

export interface ConsumedReceipt {
  consumed_at: string;
  connection_id: string;
  chain_seq: number | null;
  row_hash: string | null;
}

export type Outcome = 'executed' | 'failed' | 'unknown';
export type StatusClass = '1xx' | '2xx' | '3xx' | '4xx' | '5xx';

export interface OutcomeReport {
  outcome_row_id: string;
  outcome: Outcome;
  status_class: StatusClass | null;
  chain_seq: number | null;
  row_hash: string | null;
  reported_at: string;
}

/**
 * Human-presence fact from the WebAuthn step-up: whether the human who
 * authorized this connection completed a presence ceremony on the consent
 * page. Additive — absent on older servers, and `verified: false` for
 * connections minted without a ceremony (direct-API tokens, presence-off
 * sessions, pre-presence connections).
 */
export interface PresenceInfo {
  verified: boolean;
  /** Ceremony type, e.g. 'webauthn'. null when never verified. */
  method: string | null;
  /** Authenticator user-verification flag reported by the ceremony. */
  uv: boolean | null;
  /** ISO-8601 timestamp of the ceremony. null when never verified. */
  verified_at: string | null;
}

/**
 * Error codes the hosted /api/v1/verify endpoint returns with HTTP 200 and
 * `active: false`. Unknown codes pass through as plain strings.
 */
export const VERIFY_ERROR_CODES = [
  'invalid_token',
  'token_expired',
  'token_revoked',
  'connection_revoked',
  'connection_expired',
  'environment_mismatch',
  'insufficient_scope',
] as const;

export type VerifyErrorCode = (typeof VERIFY_ERROR_CODES)[number];

/** Successful introspection result from /api/v1/verify. */
export interface VerifyActive {
  active: true;
  sub?: string;
  user_id?: string;
  connection_id?: string;
  scopes?: string[];
  role?: string;
  app_id?: string;
  jti?: string;
  exp?: number;
  audit_row_id?: string;
  /** Consent Ledger verdict (external-agent path). Additive; may be absent. */
  consent?: ConsentVerdict;
  /** Human-presence fact for the connection. Additive; may be absent. */
  presence?: PresenceInfo;
  /**
   * Declared purpose: the user-facing reason recorded on the grant at the
   * consent moment. Review-time record only, never an enforcement input;
   * authorization decisions ride scopes, connection status, and consent.
   * Nullable on the wire — `null` when no purpose was declared. Additive;
   * absent on older servers.
   */
  purpose?: string | null;
  /**
   * User-declared intent: the user's own words for what they want the agent
   * to do, typed at the consent moment. Distinct from `purpose` (the app's
   * declared reason). Review-time record only, never an enforcement input;
   * authorization decisions ride scopes, connection status, and consent.
   * Nullable on the wire — `null` when no intent was declared. Additive;
   * absent on older servers.
   */
  user_intent?: string | null;
  /**
   * The agent the USER named for this connection (declared, not verified).
   * `null` when the connection carries no designation. Additive; absent on
   * older servers.
   */
  designated_agent?: DesignatedAgent | null;
  /**
   * What the agent reported about itself at exchange (unverified). `null`
   * when it reported neither a platform nor a model. Additive; absent on
   * older servers.
   */
  agent_reported?: AgentReported | null;
}

/** Failed (but non-fatal) introspection result — HTTP 200, active: false. */
export interface VerifyInactive {
  active: false;
  error?: VerifyErrorCode | (string & {});
}

// ---------------------------------------------------------------------------
// Rate-limit retry helpers
// ---------------------------------------------------------------------------

/** Parse an integer from an HTTP response header. Returns null if missing or invalid. */
function parseIntHeader(headers: Headers, name: string): number | null {
  const val = headers.get(name);
  if (val === null) return null;
  const n = parseInt(val, 10);
  return Number.isFinite(n) ? n : null;
}

/** Parse a float from an HTTP response header. Returns null if missing or invalid. */
function parseFloatHeader(headers: Headers, name: string): number | null {
  const val = headers.get(name);
  if (val === null) return null;
  const n = parseFloat(val);
  return Number.isFinite(n) ? n : null;
}

/** sleep for `ms` milliseconds */
function sleep(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}

/** Hard cap on any single retry wait — including a server-supplied Retry-After. */
const MAX_RETRY_WAIT_MS = 30_000;
/** Hard cap on cumulative wait across all retries of a single verify call. */
const MAX_RETRY_BUDGET_MS = 120_000;

/**
 * POST to the AgentAdmit introspection endpoint with automatic 429 retry.
 *
 * Retry policy:
 *   - Initial delay: 1 second
 *   - Each retry doubles the delay, capped at 30 seconds
 *   - Each delay adds 0–500 ms of random jitter
 *   - Honors Retry-After header if present, capped at 30 seconds
 *     (Retry-After is untrusted server input and must not pin the caller)
 *   - Cumulative wait across retries is capped at 120 seconds
 *   - After maxRetries or the wait budget is exhausted, throws RateLimitError
 */
async function introspectWithRetry(
  verifyUrl: string,
  token: string,
  appId: string,
  apiKey: string,
  maxRetries: number,
  telemetry?: VerifyTelemetry,
  isOver?: () => boolean,
): Promise<globalThis.Response> {
  let delay = 1000; // ms
  let waitedMs = 0; // cumulative wait across retries

  // Per-call audit telemetry (1.10.0): the exercised scope and the inbound
  // endpoint/method ride the verify call so the hosted audit log records
  // what THIS call did — omitted entirely when unknown, never null.
  const body: Record<string, unknown> = { token };
  if (telemetry?.scope_used) body.scope_used = telemetry.scope_used;
  if (telemetry?.endpoint) body.endpoint = telemetry.endpoint;
  if (telemetry?.method) body.method = telemetry.method;
  if (telemetry?.consent_first) body.consent_first = true;
  if (telemetry?.action_attestation_id) body.action_attestation_id = telemetry.action_attestation_id;
  if (telemetry?.request_digest) body.request_digest = telemetry.request_digest;
  if (telemetry?.action_summary) body.action_summary = telemetry.action_summary;
  // Amount, currency and payee (2.2.0): sent exactly as the app gave them;
  // the hosted service judges the form and answers 400 invalid_fields.
  // Each read once: a getter on a caller-built telemetry object cannot give
  // one value to the check and another to the body.
  // A real Promise gets its rejection handler as it is read, so a getter that
  // throws after it cannot leave it unhandled.
  const actionAmount = settleRejection(telemetry?.action_amount);
  const actionCurrency = settleRejection(telemetry?.action_currency);
  const actionPayee = settleRejection(telemetry?.action_payee);
  // The shared wire boundary (also for callers that build telemetry
  // themselves): a value JSON would drop or change is refused before any
  // request, never sent as an action without money. null = not sent.
  for (const v of [actionAmount, actionCurrency, actionPayee]) {
    if (v !== undefined && v !== null && !jsonKeepsValue(v)) throw new ActionMoneyOptionError('bad_value');
  }
  if (actionAmount !== undefined && actionAmount !== null) body.action_amount = actionAmount;
  if (actionCurrency !== undefined && actionCurrency !== null) body.action_currency = actionCurrency;
  if (actionPayee !== undefined && actionPayee !== null) body.action_payee = actionPayee;

  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    let response: globalThis.Response;
    try {
      response = await fetch(verifyUrl, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${apiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(body),
        redirect: 'manual', // the agent's token goes to no other address, and no other page answers for it
      });
    } catch (err: any) {
      throw new Error(`AgentAdmit introspection failed (network): ${err.message}`);
    }

    if (response.status !== 429) {
      return response;
    }

    // --- 429 handling ---
    const retryAfter = parseFloatHeader(response.headers, 'Retry-After');
    const limit = parseIntHeader(response.headers, 'X-RateLimit-Limit');
    const remaining = parseIntHeader(response.headers, 'X-RateLimit-Remaining');
    const reset = parseIntHeader(response.headers, 'X-RateLimit-Reset');

    if (attempt >= maxRetries) {
      throw new RateLimitError({
        message: `AgentAdmit rate limit exceeded. Max retries (${maxRetries}) exhausted.`,
        retryAfter,
        limit,
        remaining,
        reset,
      });
    }

    const requestedMs = retryAfter !== null ? retryAfter * 1000 : delay;
    const waitMs = Math.min(Math.max(0, requestedMs), MAX_RETRY_WAIT_MS);
    const jitterMs = Math.random() * 500; // 0–500 ms
    const totalWaitMs = waitMs + jitterMs;

    if (waitedMs + totalWaitMs > MAX_RETRY_BUDGET_MS) {
      throw new RateLimitError({
        message: `AgentAdmit rate limit retry budget (${MAX_RETRY_BUDGET_MS / 1000}s) exhausted.`,
        retryAfter,
        limit,
        remaining,
        reset,
      });
    }
    waitedMs += totalWaitMs;

    console.warn(
      `[AgentAdmit] Rate-limited (attempt ${attempt + 1}/${maxRetries}). ` +
      `Retrying in ${(totalWaitMs / 1000).toFixed(2)}s.`,
    );

    await sleep(totalWaitMs);
    // Nobody waits for the answer any more: another verify could consume a
    // confirmation for a handler that will not run.
    if (isOver?.()) throw new Error('The response ended before the call was verified');
    delay = Math.min(delay * 2, 30_000);
  }

  // Should never be reached
  throw new Error('Unexpected exit from retry loop');
}

// ---------------------------------------------------------------------------

/** Per-call audit telemetry riding the verify request body (1.10.0). */
export interface VerifyTelemetry {
  /** The single scope the integration point enforces for this call. */
  scope_used?: string;
  /** Inbound request path — path only, query string never included. */
  endpoint?: string;
  /** Uppercase HTTP method. */
  method?: string;
  /** Resolve caller-class consent before hosted scope evaluation. */
  consent_first?: boolean;
  /**
   * Confirm-each-time (1.11.0): the single-use attestation id from a
   * completed hosted action ceremony, presented on the agent's retry via
   * the `X-AgentAdmit-Action-Attestation` header.
   */
  action_attestation_id?: string;
  /** `sha256:<hex>` over the request body, so the confirmation covers the
   * exact payload, not just the route. */
  request_digest?: string;
  /** App-supplied plain-language description of the action shown to the
   * human on the hosted page and committed into the signature. */
  action_summary?: string;
  /**
   * Amount, currency and payee of THIS action (2.2.0), as the app gave
   * them. Sent unchanged as `action_amount` / `action_currency` /
   * `action_payee`; the hosted service shows them on the confirmation page
   * and commits them into the passkey signature.
   */
  action_amount?: string;
  action_currency?: string;
  action_payee?: string;
}

/**
 * The money of one confirm-each-time action (2.2.0). `amount` is a decimal
 * string with exactly the currency's number of decimals (`"50.00"` USD,
 * `"5000"` JPY, `"1.250"` KWD), greater than zero; `currency` is the ISO
 * 4217 capital code; `payee` (optional, only with the other two) is the
 * name the app gives the recipient, 1 to 140 characters. Nothing is
 * trimmed, re-cased, rounded or converted, here or by the hosted service:
 * a value in another form is refused with HTTP 400 `invalid_fields`.
 */
export interface ActionMoney {
  amount: string;
  currency: string;
  payee?: string | null;
}

function statusClassFor(statusCode: number | undefined): StatusClass | null {
  if (typeof statusCode !== 'number' || !Number.isInteger(statusCode) || statusCode < 100 || statusCode > 599) {
    return null;
  }
  return `${Math.floor(statusCode / 100)}xx` as StatusClass;
}

function outcomeForStatus(statusCode: number | undefined): Outcome | null {
  const klass = statusClassFor(statusCode);
  if (!klass) return null;
  // A server error does not say whether the change was stored (2.2.0).
  if (statusCode! >= 500) return 'unknown';
  return statusCode! < 400 ? 'executed' : 'failed';
}

export async function reportOutcome(
  auditRowId: string,
  outcome: Outcome,
  statusClass?: StatusClass | null,
): Promise<OutcomeReport> {
  if (!auditRowId || typeof auditRowId !== 'string') {
    throw new Error('auditRowId is required');
  }
  if (!['executed', 'failed', 'unknown'].includes(outcome)) {
    throw new Error('outcome must be executed, failed, or unknown');
  }
  if (statusClass !== undefined && statusClass !== null && !['1xx', '2xx', '3xx', '4xx', '5xx'].includes(statusClass)) {
    throw new Error('statusClass must be 1xx, 2xx, 3xx, 4xx, 5xx, or null');
  }
  const config = getConfig();
  const apiBase = ((config as any).agentadmit_api_url || 'https://api.agentadmit.com').replace(/\/+$/, '');
  const response = await fetch(`${apiBase}/api/v1/audit/${encodeURIComponent(auditRowId)}/outcome`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${(config as any).api_key || ''}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ outcome, status_class: statusClass ?? null }),
    redirect: 'manual', // a followed redirect's page is no receipt
  });
  let data: any = null;
  try {
    data = await response.json();
  } catch {}
  if (!response.ok) {
    throw new Error(data?.error_description || data?.error || `Outcome report failed with HTTP ${response.status}`);
  }
  // The hosted service names the row it stored and repeats the outcome.
  if (typeof data?.outcome_row_id !== 'string' || !data.outcome_row_id.trim() || data.outcome !== outcome) {
    throw new Error(`Outcome report answered HTTP ${response.status} with an unreadable receipt; it may have been stored`);
  }
  return {
    outcome_row_id: data.outcome_row_id,
    outcome: data.outcome as Outcome,
    status_class: (data.status_class ?? null) as StatusClass | null,
    chain_seq: typeof data.chain_seq === 'number' ? data.chain_seq : null,
    row_hash: typeof data.row_hash === 'string' ? data.row_hash : null,
    reported_at: String(data.reported_at),
  };
}

// Hosted BodySchema caps (verify route): endpoint ≤500, method ≤20,
// action_attestation_id ≤120, request_digest ≤128, action_summary ≤200.
const ENDPOINT_MAX = 500;
const METHOD_MAX = 20;
const ATTESTATION_MAX = 120;
const DIGEST_MAX = 128;
const SUMMARY_MAX = 200;
/**
 * The names the hosted verify route can list in `invalid_fields` for an
 * action field: its own three, and the action-sessions names it refuses on
 * verify. They reach the agent, so a 400 naming anything else keeps the
 * earlier path.
 */
const ACTION_FIELD_NAMES: ReadonlySet<unknown> = new Set(['action_amount', 'action_currency', 'action_payee', 'amount', 'currency', 'payee']);

/** Request header an agent sets on its retry after the human confirmed. */
export const ACTION_ATTESTATION_HEADER = 'x-agentadmit-action-attestation';

/** Options for scope enforcement on a confirm-each-time route. */
export interface ScopeOptions {
  /**
   * Plain-language description of THIS action for the human ("Pay Alex $50").
   * A string, or a function of the request (return undefined to omit).
   * Shown as the headline of the hosted confirmation page and committed
   * into the passkey signature. AgentAdmit does not verify it against the
   * request; the signature commits to the text as sent: trimmed, at most
   * 200 UTF-16 code units, and left out when your function throws.
   */
  actionSummary?: string | ((req: Request) => string | undefined);
  /**
   * Amount, currency and payee of THIS action (2.2.0): a value, or a
   * function of the request (return undefined for an action without
   * money). Shown on the hosted confirmation page as reported by the app
   * and covered by the passkey signature; AgentAdmit does not check them
   * against the request or the payment. Sent exactly as given. Unlike a
   * summary, a function that throws fails the call (HTTP 500): the call is
   * never sent without the money the app meant to have signed.
   */
  actionMoney?: ActionMoney | ((req: Request) => ActionMoney | undefined);
  /**
   * Opt-in post-handler outcome reporting. When true, the middleware reports
   * only after Express emits `finish` with a real HTTP status. If the response
   * closes before finishing, no outcome is guessed.
   */
  reportOutcome?: boolean;
}

/**
 * `sha256:<hex>` over the parsed JSON body. Deterministic for the same
 * parsed body, which is what the agent's retry re-sends. Undefined when
 * there is no object body (GET, empty, non-JSON).
 */
export function requestDigest(req: Request): string | undefined {
  const body = (req as any).body;
  if (body === undefined || body === null || typeof body !== 'object') return undefined;
  if (Buffer.isBuffer(body)) {
    return `sha256:${createHash('sha256').update(body).digest('hex')}`;
  }
  let serialized: string;
  try {
    serialized = JSON.stringify(body);
  } catch {
    return undefined;
  }
  if (serialized === undefined) return undefined;
  return `sha256:${createHash('sha256').update(serialized, 'utf8').digest('hex')}`;
}

/** A value JSON sends unchanged: a string, a finite number or a boolean (2.2.0). */
function jsonKeepsValue(v: unknown): boolean {
  return typeof v === 'string' || typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v));
}

/** Has a callable `then`, read without calling it. */
function isThenable(v: unknown): boolean {
  return v !== null && (typeof v === 'object' || typeof v === 'function') && typeof (v as any).then === 'function';
}

/** The value unchanged; a real Promise gets a rejection handler, because it is refused and never awaited. */
function settleRejection<T>(v: T): T {
  if (isThenable(v) && utilTypes.isPromise(v)) (v as Promise<unknown>).catch(() => undefined);
  return v;
}

type ActionMoneyFailure = 'threw' | 'async' | 'not_object' | 'missing' | 'no_request' | 'bad_value';

/**
 * Read the `actionMoney` option once, inside one protected step (2.2.0).
 * Every read of app code (the option itself, the function call, each
 * member, getters included) happens inside the try, so an app exception
 * becomes the fixed `ActionMoneyOptionError` with the exception on `cause`.
 * A member value is kept only if JSON sends it unchanged (a string, a
 * finite number or a boolean; the hosted service refuses all but the
 * string with 400 invalid_fields); anything JSON would drop or change fails
 * the call before verify is called.
 */
function applyActionMoney(telemetry: VerifyTelemetry, req: Request | undefined, options: ScopeOptions | undefined): void {
  let amount: unknown;
  let currency: unknown;
  let payee: unknown;
  let failure: ActionMoneyFailure | null = null;
  try {
    const option = options?.actionMoney;
    if (option === undefined) return;
    let money: unknown;
    if (typeof option === 'function') {
      if (!req) {
        failure = 'no_request';
      } else {
        money = option(req);
      }
    } else {
      money = option;
    }
    if (failure === null) {
      // Only undefined means "this action has no money".
      if (money === undefined) return;
      if (isThenable(money)) {
        // Refused without calling its `then`; a real Promise gets a
        // rejection handler so it cannot go unhandled.
        if (utilTypes.isPromise(money)) (money as Promise<unknown>).catch(() => undefined);
        failure = 'async';
      } else if (money === null || typeof money !== 'object' || Array.isArray(money)) {
        failure = 'not_object';
      } else {
        const m = money as Record<string, unknown>;
        // Each member read once; a Promise member gets a rejection handler
        // at once (it fails below as bad_value) so it cannot go unhandled.
        amount = settleRejection(m.amount);
        currency = settleRejection(m.currency);
        payee = settleRejection(m.payee);
      }
    }
  } catch (err) {
    throw new ActionMoneyOptionError('threw', err);
  }
  if (failure !== null) throw new ActionMoneyOptionError(failure);
  if (amount === undefined || amount === null || currency === undefined || currency === null) {
    throw new ActionMoneyOptionError('missing');
  }
  if (!jsonKeepsValue(amount) || !jsonKeepsValue(currency) || (payee !== undefined && payee !== null && !jsonKeepsValue(payee))) {
    throw new ActionMoneyOptionError('bad_value');
  }
  // Passed as given (no trim, no slice, no conversion); the hosted service
  // judges the form. A payee that is undefined or null is left out.
  telemetry.action_amount = amount as string;
  telemetry.action_currency = currency as string;
  if (payee !== undefined && payee !== null) telemetry.action_payee = payee as string;
}

/**
 * The summary as it is sent: trimmed and cut to the hosted limit, which
 * counts UTF-16 code units as JavaScript does, never inside a surrogate pair
 * (2.2.0), and trimmed again at the cut.
 */
function capSummary(summary: string): string {
  const text = summary.trim();
  if (text.length <= SUMMARY_MAX) return text;
  const splitsPair = /^[\uD800-\uDBFF][\uDC00-\uDFFF]$/.test(text.slice(SUMMARY_MAX - 1, SUMMARY_MAX + 1));
  return text.slice(0, splitsPair ? SUMMARY_MAX - 1 : SUMMARY_MAX).trimEnd();
}

/** Build telemetry from an Express request (+ optional enforced scope). */
export function requestTelemetry(
  req: Request | undefined,
  scope?: string,
  options?: ScopeOptions,
): VerifyTelemetry | undefined {
  const telemetry: VerifyTelemetry = {};
  if (scope) telemetry.scope_used = scope;
  if (req) {
    // Express req.path excludes the query string by contract — the audit
    // log must never receive query params (they can carry PII).
    const path = typeof req.path === 'string' && req.path ? req.path : undefined;
    if (path) telemetry.endpoint = path.slice(0, ENDPOINT_MAX);
    const method = typeof req.method === 'string' && req.method ? req.method.toUpperCase() : undefined;
    if (method) telemetry.method = method.slice(0, METHOD_MAX);
    // Confirm-each-time retry: the agent presents the attestation id it got
    // from the confirmation_required refusal, after the human confirmed.
    const rawAttestation = req.headers?.[ACTION_ATTESTATION_HEADER];
    const attestation = Array.isArray(rawAttestation) ? rawAttestation[0] : rawAttestation;
    if (typeof attestation === 'string' && attestation.trim()) {
      telemetry.action_attestation_id = attestation.trim().slice(0, ATTESTATION_MAX);
    }
    const digest = requestDigest(req);
    if (digest) telemetry.request_digest = digest.slice(0, DIGEST_MAX);
    if (options?.actionSummary !== undefined) {
      let summary: string | undefined;
      try {
        summary = typeof options.actionSummary === 'function' ? options.actionSummary(req) : options.actionSummary;
      } catch {
        summary = undefined;
      }
      if (typeof summary === 'string' && summary.trim()) {
        telemetry.action_summary = capSummary(summary);
      }
    }
  }
  // Outside `if (req)`: a plain value applies without a request too (2.2.0).
  applyActionMoney(telemetry, req, options);
  if (!req && !scope && telemetry.action_amount === undefined) return undefined;
  return telemetry;
}

/**
 * 403 payload for an active-but-refused introspection response, else null.
 *
 * An `error` field on an `active: true` response is a per-call DENIAL
 * (insufficient_scope, bound_exceeded, or a future refusal class) —
 * never a pass-through.
 */
function activeRefusalPayload(
  data: Record<string, any>,
  scopeUsed?: string,
): Record<string, unknown> | null {
  const error = data.error;
  if (typeof error !== 'string' || !error) return null;
  if (error === 'insufficient_scope') {
    return {
      error: 'insufficient_scope',
      required_scope: scopeUsed ?? null,
      granted_scopes: data.granted_scopes ?? data.scopes ?? [],
    };
  }
  if (error === 'bound_exceeded') {
    const payload: Record<string, unknown> = {
      error: 'bound_exceeded',
      error_description:
        data.error_description ??
        'A usage ceiling the user set for this connection has been reached.',
    };
    if (data.bound && typeof data.bound === 'object') payload.bound = data.bound;
    if (typeof data.renewal === 'string') payload.renewal = data.renewal;
    return payload;
  }
  if (error === 'confirmation_required') {
    // Confirm-each-time (1.11.0): the scope is granted but THIS call needs a
    // fresh human confirmation. Pass the staged ceremony through so the
    // agent can hand the link to the human; nothing else from the wire.
    const confirmation = parseActionConfirmation(data.confirmation);
    const payload: Record<string, unknown> = {
      error: 'confirmation_required',
      // 1.15.0: when the user has no passkey yet, the link alone cannot be
      // used; the agent is told to send the user into the app instead.
      error_description: confirmation?.enrollment_required === true
        ? ENROLLMENT_REQUIRED_DESCRIPTION
        : data.error_description ??
          'This action requires a fresh human confirmation. Give the confirmation link to the user, then retry with the X-AgentAdmit-Action-Attestation header.',
    };
    if (confirmation) payload.confirmation = confirmation;
    if (typeof data.attestation_status === 'string') payload.attestation_status = data.attestation_status;
    if (typeof data.attestation_description === 'string') payload.attestation_description = data.attestation_description;
    if (typeof data.renewal === 'string') payload.renewal = data.renewal;
    return payload;
  }
  if (error === 'confirmation_declined') {
    // Confirm-each-time (1.12.0): the user declined exactly this action on
    // the hosted page and the hold still runs. Relay the decline so the agent
    // can tell the user instead of nagging with a link; nothing else from the
    // wire.
    const declined = parseActionDecline(data.declined);
    const payload: Record<string, unknown> = {
      error: 'confirmation_declined',
      error_description:
        data.error_description ??
        'The user declined this action on the hosted confirmation page. Do not retry it unless the user asks you to.',
    };
    if (declined) payload.declined = declined;
    if (typeof data.attestation_status === 'string') payload.attestation_status = data.attestation_status;
    if (typeof data.attestation_description === 'string') payload.attestation_description = data.attestation_description;
    if (typeof data.renewal === 'string') payload.renewal = data.renewal;
    return payload;
  }
  // Unknown refusal class: fail closed (forward-compatible).
  return { error, error_description: 'Call refused by the authorization service.' };
}

/** Strictly typed copy of the wire `declined` block, or null. */
/**
 * Strict reader for the verify response's `designated_agent`. Only a block
 * with a non-empty string name and source 'user_declared' is accepted;
 * anything else is treated as absent, never coerced.
 */
export function parseDesignatedAgent(raw: unknown): DesignatedAgent | null {
  if (!raw || typeof raw !== 'object') return null;
  const d = raw as Record<string, unknown>;
  if (typeof d.name !== 'string' || d.name.length === 0 || d.source !== 'user_declared') return null;
  const m = d.model && typeof d.model === 'object' ? (d.model as Record<string, unknown>) : null;
  return {
    agent_id: typeof d.agent_id === 'string' ? d.agent_id : null,
    name: d.name,
    source: 'user_declared',
    model: m && typeof m.name === 'string' && m.name.length > 0
      ? { model_id: typeof m.model_id === 'string' ? m.model_id : null, name: m.name }
      : null,
  };
}

/**
 * Strict reader for the verify response's `agent_reported`. Returns null
 * when the block carries neither a string platform nor a model with a
 * string id.
 */
export function parseAgentReported(raw: unknown): AgentReported | null {
  if (!raw || typeof raw !== 'object') return null;
  const r = raw as Record<string, unknown>;
  const m = r.model && typeof r.model === 'object' ? (r.model as Record<string, unknown>) : null;
  const platform = typeof r.platform === 'string' && r.platform.length > 0 ? r.platform : null;
  const model = m && typeof m.id === 'string' && m.id.length > 0
    ? { id: m.id, version: typeof m.version === 'string' ? m.version : null }
    : null;
  if (platform === null && model === null) return null;
  return { platform, model };
}

/** The amount, currency and payee members of a wire block, strings only (2.2.0). */
function moneyMembers(raw: Record<string, unknown>): { amount?: string; currency?: string; payee?: string } {
  const out: { amount?: string; currency?: string; payee?: string } = {};
  if (typeof raw.amount === 'string') out.amount = raw.amount;
  if (typeof raw.currency === 'string') out.currency = raw.currency;
  if (typeof raw.payee === 'string') out.payee = raw.payee;
  return out;
}

export function parseActionDecline(raw: unknown): ActionDecline | null {
  if (!raw || typeof raw !== 'object') return null;
  const d = raw as Record<string, unknown>;
  if (typeof d.action_session_id !== 'string' || typeof d.declined_at !== 'string' || typeof d.hold_until !== 'string' || typeof d.scope !== 'string') {
    return null;
  }
  const nullableString = (value: unknown): string | null => (typeof value === 'string' ? value : null);
  return {
    action_session_id: d.action_session_id,
    declined_at: d.declined_at,
    hold_until: d.hold_until,
    scope: d.scope,
    method: nullableString(d.method),
    endpoint: nullableString(d.endpoint),
    request_digest: nullableString(d.request_digest),
    summary: nullableString(d.summary),
    // 2.2.0: only when the action has them (only a JSON string is kept), as
    // the hosted service sends them; an action without money is unchanged.
    ...moneyMembers(d),
  };
}

/**
 * What the agent is told when the confirmation needs a passkey the user has
 * not created yet (1.15.0): the confirmation link alone cannot be used.
 */
export const ENROLLMENT_REQUIRED_DESCRIPTION =
  'This action requires a fresh human confirmation, and this user has no passkey on file for the app yet, so the confirmation link alone cannot be used. Ask the user to open the request from inside the app. After they confirm, retry with the X-AgentAdmit-Action-Attestation header.';

/**
 * Strictly typed copy of the wire `confirmation` block, or null.
 * `enrollment_required` (1.15.0) is kept only when the wire value is a
 * boolean; any other value is treated as if the key were missing.
 */
export function parseActionConfirmation(raw: unknown): ActionConfirmation | null {
  if (!raw || typeof raw !== 'object') return null;
  const c = raw as Record<string, unknown>;
  if (typeof c.action_session_id !== 'string' || typeof c.action_session_url !== 'string' || typeof c.expires_at !== 'string' || typeof c.scope !== 'string') {
    return null;
  }
  const nullableString = (value: unknown): string | null => (typeof value === 'string' ? value : null);
  return {
    action_session_id: c.action_session_id,
    action_session_url: c.action_session_url,
    ...(typeof c.enrollment_required === 'boolean' ? { enrollment_required: c.enrollment_required } : {}),
    expires_at: c.expires_at,
    scope: c.scope,
    method: nullableString(c.method),
    endpoint: nullableString(c.endpoint),
    request_digest: nullableString(c.request_digest),
    summary: nullableString(c.summary),
    // 2.2.0: only when the action has them (only a JSON string is kept), as
    // the hosted service sends them; an action without money is unchanged.
    ...moneyMembers(c),
  };
}

/**
 * Validate an ag_at_ token and return the agent context.
 *
 * `telemetry` (1.10.0) rides the verify call so the hosted audit log
 * records the exercised scope, endpoint, and method for THIS call.
 *
 * `isOver` (2.2.0) is asked before a rate-limited verify is sent again; when
 * it says true, nothing more is sent and the call fails.
 */
export async function validateAgentToken(
  token: string,
  telemetry?: VerifyTelemetry,
  isOver?: () => boolean,
): Promise<Omit<AgentContext, 'auth_type'>> {
  const config = getConfig();

  if (!token.startsWith(config.token_prefix_access)) {
    throw new Error('Not an AgentAdmit access token');
  }

  // MANDATORY INTROSPECTION — validate via AgentAdmit hosted service
  // No local JWT decode. Every verification call goes through AgentAdmit.
  const verifyUrl = (config as any).agentadmit_verify_url || 'https://api.agentadmit.com/api/v1/verify';
  const appId = config.app_id;
  const apiKey = (config as any).api_key || '';
  const maxRetries = (config as any).max_retries ?? 3;

  // introspectWithRetry handles 429 with exponential backoff + jitter.
  // RateLimitError propagates to the caller when retries are exhausted.
  const response = await introspectWithRetry(verifyUrl, token, appId, apiKey, maxRetries, telemetry, isOver);

  // Non-2xx response: treat token as invalid regardless of body content.
  // 401 gets a more descriptive message if the body cooperates.
  if (!response.ok) {
    if (response.status === 401) {
      const errData = (await response.json().catch(() => ({}))) as Record<string, string>;
      throw new Error(errData.error_description || 'Token validation failed');
    }
    if (response.status === 400) {
      // 2.2.0: a 400 naming invalid_fields is the app's action field in the
      // wrong form (the token was not looked at). Any other 400 keeps the
      // earlier path.
      const errData = ((await response.json().catch(() => null)) ?? {}) as Record<string, unknown>;
      const fields = typeof errData === 'object' ? errData?.invalid_fields : undefined;
      if (errData?.error === 'invalid_request' && Array.isArray(fields) && fields.length > 0 && fields.every((f) => ACTION_FIELD_NAMES.has(f))) {
        throw new ActionFieldsRejectedError(
          fields as string[],
          typeof errData.error_description === 'string' ? errData.error_description : null,
        );
      }
    }
    throw new Error(`Verification service returned ${response.status}`);
  }

  // Parse the response body; a parse failure is treated as invalid.
  let data: Record<string, any>;
  try {
    data = (await response.json()) as Record<string, any>;
  } catch {
    throw new Error('Token is not active: invalid_token');
  }

  // Check active flag (RFC 7662 introspection pattern).
  // `active` must be strictly boolean true — coercion (e.g. string "true",
  // truthy object) is rejected to prevent bypass via type confusion.
  if (data.active !== true) {
    const reason = (typeof data.error === 'string' ? data.error : null) || 'invalid_token';
    throw new Error(`Token is not active: ${reason}`);
  }

  // Active-but-refused (1.10.0, fail-closed): an error field on an active
  // response means the hosted service refused THIS call (insufficient_scope,
  // bound_exceeded, or a future refusal class). The token stays valid; the
  // call is denied 403. Checked before field validation — refusal responses
  // deliberately omit identity fields.
  const refusal = activeRefusalPayload(data, telemetry?.scope_used);
  if (refusal !== null) {
    if (refusal.error === 'confirmation_required' && refusal.confirmation) {
      throw new ConfirmationRequiredError(
        refusal,
        refusal.confirmation as ActionConfirmation,
        typeof refusal.attestation_status === 'string' ? refusal.attestation_status : null,
      );
    }
    if (refusal.error === 'confirmation_declined' && refusal.declined) {
      throw new ConfirmationDeclinedError(
        refusal,
        refusal.declined as ActionDecline,
        typeof refusal.attestation_status === 'string' ? refusal.attestation_status : null,
      );
    }
    throw new VerifyRefusedError(refusal.error as string, refusal);
  }

  // Validate identity fields — wrong types are treated as invalid rather than
  // thrown raw, to avoid leaking internal state through unhandled errors.
  const scopesRaw = data.scopes;
  if (
    scopesRaw !== undefined &&
    (
      !Array.isArray(scopesRaw) ||
      scopesRaw.some((s: unknown) => typeof s !== 'string')
    )
  ) {
    throw new Error('Token is not active: invalid_token');
  }

  const scopes: string[] = Array.isArray(scopesRaw) ? scopesRaw : [];

  // Optional string identity fields: if present they must be strings. The
  // hosted service sends `null` for an identity it does not have (for
  // example agent_id on hosted-consent and sandbox connections); null means
  // absent, exactly like the other five SDKs treat it. Before 1.11.1 a null
  // here was rejected as invalid_token, which refused every such connection.
  const stringFields = ['user_id', 'agent_id', 'connection_id', 'sub', 'role', 'app_id', 'jti'] as const;
  for (const field of stringFields) {
    if (data[field] === null) data[field] = undefined;
    if (data[field] !== undefined && typeof data[field] !== 'string') {
      throw new Error('Token is not active: invalid_token');
    }
  }

  const userId: string = data.user_id;
  const connectionId: string = data.connection_id;

  if (!userId) {
    throw new Error('Introspection returned no user');
  }

  // User lookup from app's local database (if storage is configured)
  let user: Record<string, any> = { [config.user_lookup_field]: userId };
  sdkMadeUsers.add(user);
  try {
    const storage = getStorage();
    const localUser = await storage.getUser(userId, config.user_lookup_field);
    if (localUser) user = localUser;
  } catch {}

  const connection = {
    connection_id: connectionId,
    scopes,
    agent_label: data.agent_label || 'Unknown Agent',
  };

  // Consent Ledger verdict rides along when the platform returns it.
  const consent =
    data.consent && typeof data.consent === 'object' && typeof data.consent.granted === 'boolean'
      ? (data.consent as ConsentVerdict)
      : undefined;

  // Human-presence fact rides along when the platform returns it. Same
  // strictness as `active`: verified must be boolean true/false, never coerced.
  const presence =
    data.presence && typeof data.presence === 'object' && typeof data.presence.verified === 'boolean'
      ? (data.presence as PresenceInfo)
      : undefined;

  // Declared purpose rides along when the grant carries one. Wire value is
  // nullable (null = none declared); only a real string reaches the context.
  // Review-time record only — never consulted for any decision in this SDK.
  const purpose = typeof data.purpose === 'string' ? data.purpose : undefined;

  // User-declared intent rides along the same way: the wire value is
  // nullable (null = none declared); only a real string reaches the context.
  // Review-time record only — never consulted for any decision in this SDK.
  const userIntent = typeof data.user_intent === 'string' ? data.user_intent : undefined;

  // Consumed confirm-each-time attestation (1.11.0). Strict: only a block
  // with a string session id and consumed === true reaches the context.
  const actionConfirmation: ActionConfirmationConsumed | undefined =
    data.action_confirmation && typeof data.action_confirmation === 'object' &&
    typeof data.action_confirmation.action_session_id === 'string' &&
    data.action_confirmation.consumed === true
      ? { action_session_id: data.action_confirmation.action_session_id, consumed: true }
      : undefined;

  const consumedReceipt: ConsumedReceipt | null | undefined =
    data.consumed_receipt && typeof data.consumed_receipt === 'object' &&
    typeof data.consumed_receipt.consumed_at === 'string' &&
    typeof data.consumed_receipt.connection_id === 'string'
      ? {
          consumed_at: data.consumed_receipt.consumed_at,
          connection_id: data.consumed_receipt.connection_id,
          chain_seq: typeof data.consumed_receipt.chain_seq === 'number' ? data.consumed_receipt.chain_seq : null,
          row_hash: typeof data.consumed_receipt.row_hash === 'string' ? data.consumed_receipt.row_hash : null,
        }
      : (data.consumed_receipt === null ? null : undefined);

  const auditRowId = typeof data.audit_row_id === 'string' ? data.audit_row_id : undefined;

  // Agent designation (1.14.0): who the USER said this connection is for,
  // and what the agent reported about itself. Records for review, never
  // consulted for any decision in this SDK.
  const designatedAgent = parseDesignatedAgent(data.designated_agent) ?? undefined;
  const agentReported = parseAgentReported(data.agent_reported) ?? undefined;

  return {
    user,
    // The identifier the hosted service knows the data owner by (2.2.0),
    // whatever the app's own user record looks like.
    app_user_id: userId,
    connection,
    scopes,
    ...(consent !== undefined ? { consent } : {}),
    ...(presence !== undefined ? { presence } : {}),
    ...(purpose !== undefined ? { purpose } : {}),
    ...(userIntent !== undefined ? { user_intent: userIntent } : {}),
    ...(actionConfirmation !== undefined ? { action_confirmation: actionConfirmation } : {}),
    ...(auditRowId !== undefined ? { audit_row_id: auditRowId } : {}),
    ...(consumedReceipt !== undefined ? { consumed_receipt: consumedReceipt } : {}),
    ...(designatedAgent !== undefined ? { designated_agent: designatedAgent } : {}),
    ...(agentReported !== undefined ? { agent_reported: agentReported } : {}),
  };
}

/** User objects the SDK made because the app's storage had no record. */
const sdkMadeUsers = new WeakSet<object>();

type AgentAdmitContextLike = Awaited<ReturnType<typeof validateAgentToken>>;

/** Who the access log names: read once, when the call was verified. */
type LoggedCaller = { connectionId?: string; userId?: string; agentLabel?: string };

type VerifiedCall = { res: Response; token: string; telemetry: string; request: string; ctx: AgentAdmitContextLike; caller: LoggedCaller };

const verifiedCalls = new WeakMap<Request, VerifiedCall>();

/** Behind a consent gate, the last verified call a gate let through. */
const latestCalls = new WeakMap<Request, VerifiedCall>();

/**
 * The response is still to be sent and its client is there. Anything that
 * cannot say so (a hand-made response object) counts as over.
 */
function callIsLive(res: Response): boolean {
  return res.writableEnded === false && res.destroyed === false;
}

/**
 * Somebody else answered this request, or its client left, while a gate was
 * waiting for the hosted service. The gate then neither answers nor goes on:
 * the caller may already be trying again.
 */
export function responseIsOver(res: Response): boolean {
  return res.writableEnded === true || res.destroyed === true;
}

/** Everything a verify call declares, except that it asked for consent first. */
function telemetryKey(telemetry: VerifyTelemetry | undefined): string {
  const { consent_first: _consentFirst, ...declared } = telemetry ?? {};
  return JSON.stringify(declared, Object.keys(declared).sort());
}

/** What a verify call says about the request alone: no scope, no action. */
function requestKey(telemetry: VerifyTelemetry | undefined): string {
  const { endpoint, method, action_attestation_id, request_digest } = telemetry ?? {};
  return JSON.stringify([endpoint, method, action_attestation_id, request_digest]);
}

function loggedCaller(ctx: AgentAdmitContextLike): LoggedCaller {
  return {
    connectionId: ctx.connection?.connection_id,
    userId: ctx.app_user_id,
    agentLabel: ctx.connection?.agent_label,
  };
}

/**
 * A copy of everything the SDK wrote, with `scopes` and `connection.scopes`
 * one list as in a fresh context. `user` is the app's own record and stays it,
 * unless the app has none and the SDK made one.
 */
function copyContext(ctx: AgentAdmitContextLike): AgentAdmitContextLike {
  const { user, ...own } = ctx;
  if (!sdkMadeUsers.has(user)) return { user, ...structuredClone(own) };
  const made = { ...user };
  sdkMadeUsers.add(made);
  return { user: made, ...structuredClone(own) };
}

/**
 * Keep the answer of a call the consent gate verified and permitted, for a
 * scope gate behind it on the same request (2.2.0). It answers only while the
 * response is still to be sent, so never for a later call.
 */
export function rememberVerifiedCall(
  req: Request,
  res: Response,
  token: string,
  telemetry: VerifyTelemetry,
  ctx: AgentAdmitContextLike,
): void {
  if (!callIsLive(res)) return;
  const call: VerifiedCall = {
    res, token, telemetry: telemetryKey(telemetry), request: requestKey(telemetry), ctx: copyContext(ctx), caller: loggedCaller(ctx),
  };
  verifiedCalls.set(req, call);
  latestCalls.set(req, call);
  const forget = () => {
    if (verifiedCalls.get(req) === call) {
      verifiedCalls.delete(req);
      latestCalls.delete(req);
    }
  };
  res.once('finish', forget);
  res.once('close', forget);
}

/**
 * A scope gate behind the consent gate let this call through: a presence gate
 * further in goes by its answer, so the audit row and a spent confirmation on
 * `req.agentAdmit` stay those of the last verify call.
 */
function followVerifiedCall(
  req: Request, res: Response, token: string, telemetry: VerifyTelemetry | undefined, ctx: AgentAdmitContextLike, caller: LoggedCaller,
): void {
  const outer = verifiedCalls.get(req);
  if (!outer || outer.res !== res || outer.token !== token || !callIsLive(res)) return;
  latestCalls.set(req, {
    res, token, telemetry: telemetryKey(telemetry), request: requestKey(telemetry), ctx: copyContext(ctx), caller,
  });
}

/**
 * A verify call of a gate's own. Behind a consent gate that let the same token
 * through, the context keeps what that gate settled: the caller class and its
 * consent decision, which may be a scope group's from the Ledger. It asks for
 * consent before the scope, as that gate did. The call ends
 * when the new answer refuses consent or names another owner, whose consent
 * nobody asked for.
 */
async function verifyBehindGate(
  req: Request, res: Response, token: string, telemetry: VerifyTelemetry | undefined,
): Promise<AgentAdmitContextLike> {
  const outer = verifiedCalls.get(req);
  const behind = outer && outer.res === res && outer.token === token && callIsLive(res);
  const ctx = await validateAgentToken(
    token, behind ? { ...telemetry, consent_first: true } : telemetry, () => responseIsOver(res),
  );
  if (!behind) return ctx;
  if (outer.ctx.app_user_id !== ctx.app_user_id) throw new Error('Two verify answers for this call name different users');
  if (ctx.consent?.granted === false) {
    throw new VerifyRefusedError('consent_not_granted', {
      error: 'consent_not_granted', caller_class: 'external_agent', source: ctx.consent.source,
    });
  }
  const settled = { caller_class: 'external_agent', consent: structuredClone(outer.ctx.consent) };
  return { ...ctx, ...settled };
}

/** The consent gate's answer when it declared exactly this call, else a new verify. */
async function verifiedContext(
  req: Request,
  res: Response,
  token: string,
  telemetry: VerifyTelemetry | undefined,
): Promise<{ ctx: AgentAdmitContextLike; caller: LoggedCaller }> {
  const call = verifiedCalls.get(req);
  if (call && callIsLive(call.res) && call.token === token && call.telemetry === telemetryKey(telemetry)) {
    return { ctx: copyContext(call.ctx), caller: call.caller };
  }
  const ctx = await verifyBehindGate(req, res, token, telemetry);
  return { ctx, caller: loggedCaller(ctx) };
}

/** For a gate that enforces no scope: the last call a gate let through, whatever scope it named. */
async function latestContext(req: Request, res: Response, token: string): Promise<AgentAdmitContextLike> {
  const telemetry = requestTelemetry(req);
  const call = latestCalls.get(req);
  if (call && callIsLive(call.res) && call.token === token && call.request === requestKey(telemetry)) {
    return copyContext(call.ctx);
  }
  return verifyBehindGate(req, res, token, telemetry);
}

const reportedRows = new WeakMap<Response, Set<string>>();

/** Report one verified call once, after its response has finished. */
export function attachOutcomeReporter(res: Response, auditRowId?: string): void {
  if (!auditRowId) return;
  const rows = reportedRows.get(res) ?? new Set<string>();
  if (rows.has(auditRowId)) return;
  reportedRows.set(res, rows.add(auditRowId));
  let finished = false;
  res.once('finish', () => {
    finished = true;
    const statusClass = statusClassFor(res.statusCode);
    const outcome = outcomeForStatus(res.statusCode);
    if (!statusClass || !outcome) return;
    reportOutcome(auditRowId, outcome, statusClass).catch(err => {
      console.error('[AgentAdmit] Outcome report failed:', err);
    });
  });
  res.once('close', () => {
    if (!finished) {
      // The app response did not finish, so the SDK does not guess an outcome.
    }
  });
}

/**
 * True when the connection behind this context was authorized by a human who
 * completed a presence ceremony (WebAuthn) on the consent page. Strict:
 * absent or malformed presence data is NOT verified.
 */
export function presenceVerified(ctx: { presence?: PresenceInfo }): boolean {
  return ctx.presence?.verified === true;
}

/**
 * Express middleware: require a presence-verified connection (agent-only).
 * 403 `presence_required` when the connection was minted without a completed
 * WebAuthn ceremony — including all connections from servers that predate
 * the presence feature (fail closed, mirroring requireScope's posture).
 */
export function requirePresence() {
  return async (req: Request, res: Response, next: NextFunction) => {
    const token = getBearerToken(req);
    const config = getConfig();

    if (!token || !token.startsWith(config.token_prefix_access)) {
      return res.status(401).json({ error: 'invalid_token', error_description: 'AgentAdmit token required' });
    }

    try {
      const ctx = await latestContext(req, res, token);
      if (responseIsOver(res)) return;
      if (!presenceVerified(ctx)) {
        return res.status(403).json({
          error: 'presence_required',
          error_description: 'This action requires a connection authorized with human presence verification.',
        });
      }

      (req as any).agentAdmit = { auth_type: 'agent', ...ctx };
      next();
    } catch (err: any) {
      if (responseIsOver(res)) return;
      if (err instanceof VerifyRefusedError) {
        return res.status(403).json(err.payload);
      }
      return res.status(401).json({ error: 'invalid_token', error_description: err.message });
    }
  };
}

/**
 * Express middleware: require a specific scope (agent-only).
 *
 * `options.actionSummary` (1.11.0) describes THIS action for the human when
 * the scope is confirm-each-time; the hosted service refuses the first call
 * with `confirmation_required` (403 to the agent, with the confirmation
 * link) and accepts the retry that carries the attestation header.
 */
export function requireScope(scope: string, options?: ScopeOptions) {
  return async (req: Request, res: Response, next: NextFunction) => {
    const token = getBearerToken(req);
    const config = getConfig();

    if (!token || !token.startsWith(config.token_prefix_access)) {
      return res.status(401).json({ error: 'invalid_token', error_description: 'AgentAdmit token required' });
    }

    try {
      // The verify call carries scope_used (1.10.0 telemetry) — the hosted
      // service records the exercised scope and refuses ungranted ones
      // itself; the local check below stays as defense in depth.
      const telemetry = requestTelemetry(req, scope, options);
      const { ctx, caller } = await verifiedContext(req, res, token, telemetry);
      if (responseIsOver(res)) return;
      if (!ctx.scopes.includes(scope)) {
        return res.status(403).json({
          error: 'insufficient_scope',
          required_scope: scope,
          granted_scopes: ctx.scopes,
        });
      }

      await logAccess(caller, scope, req);
      if (responseIsOver(res)) return;
      (req as any).agentAdmit = { auth_type: 'agent', ...ctx };
      followVerifiedCall(req, res, token, telemetry, ctx, caller);
      if (options?.reportOutcome) attachOutcomeReporter(res, ctx.audit_row_id);
      next();
    } catch (err: any) {
      if (responseIsOver(res)) return;
      if (err instanceof VerifyRefusedError) {
        return res.status(403).json(err.payload);
      }
      if (err instanceof ActionFieldsRejectedError || err instanceof ActionMoneyOptionError) {
        // The app's own action fields, not the agent's token (2.2.0).
        return res.status(500).json({ error: 'server_error', error_description: err.message });
      }
      return res.status(401).json({ error: 'invalid_token', error_description: err.message });
    }
  };
}

/**
 * Express middleware: enforce scope only if caller is an agent.
 */
export function requireScopeIfAgent(scope: string, options?: ScopeOptions) {
  return async (req: Request, res: Response, next: NextFunction) => {
    const token = getBearerToken(req);
    const config = getConfig();

    if (!token || !token.startsWith(config.token_prefix_access)) {
      return next(); // Not an agent — pass through
    }

    try {
      const telemetry = requestTelemetry(req, scope, options);
      const { ctx, caller } = await verifiedContext(req, res, token, telemetry);
      if (responseIsOver(res)) return;
      if (!ctx.scopes.includes(scope)) {
        return res.status(403).json({
          error: 'insufficient_scope',
          required_scope: scope,
          granted_scopes: ctx.scopes,
        });
      }

      await logAccess(caller, scope, req);
      if (responseIsOver(res)) return;
      (req as any).agentAdmit = { auth_type: 'agent', ...ctx };
      followVerifiedCall(req, res, token, telemetry, ctx, caller);
      if (options?.reportOutcome) attachOutcomeReporter(res, ctx.audit_row_id);
      next();
    } catch (err: any) {
      if (responseIsOver(res)) return;
      if (err instanceof VerifyRefusedError) {
        return res.status(403).json(err.payload);
      }
      if (err instanceof ActionFieldsRejectedError || err instanceof ActionMoneyOptionError) {
        // The app's own action fields, not the agent's token (2.2.0).
        return res.status(500).json({ error: 'server_error', error_description: err.message });
      }
      return res.status(401).json({ error: 'invalid_token', error_description: err.message });
    }
  };
}

/**
 * Express middleware: resolve user or agent from token.
 */
export function resolveAuth() {
  return async (req: Request, res: Response, next: NextFunction) => {
    const token = getBearerToken(req);
    const config = getConfig();

    if (!token) {
      return res.status(401).json({ error: 'not_authenticated' });
    }

    if (token.startsWith(config.token_prefix_access)) {
      try {
        const ctx = await verifyBehindGate(req, res, token, requestTelemetry(req));
        if (responseIsOver(res)) return;
        (req as any).agentAdmit = { auth_type: 'agent', ...ctx };
        return next();
      } catch (err: any) {
        if (responseIsOver(res)) return;
        if (err instanceof VerifyRefusedError) {
          return res.status(403).json(err.payload);
        }
        return res.status(401).json({ error: 'invalid_token', error_description: err.message });
      }
    }

    // Regular user token
    if (!_verifyUserToken) {
      return res.status(500).json({ error: 'server_error', error_description: 'User token verifier not configured' });
    }

    try {
      const userId = await _verifyUserToken(token);
      if (responseIsOver(res)) return;
      const storage = getStorage();
      const user = await storage.getUser(userId, config.user_lookup_field);
      if (responseIsOver(res)) return;
      if (!user) {
        return res.status(404).json({ error: 'user_not_found' });
      }
      (req as any).agentAdmit = { auth_type: 'user', user, scopes: ['*'], connection: null };
      next();
    } catch {
      if (responseIsOver(res)) return;
      return res.status(401).json({ error: 'invalid_token' });
    }
  };
}

/**
 * Write audit log entry.
 */
async function logAccess(
  caller: LoggedCaller,
  scope: string,
  req: Request,
): Promise<void> {
  try {
    const storage = getStorage();
    await storage.logAccess({
      timestamp: new Date(),
      connection_id: caller.connectionId || 'unknown',
      user_id: caller.userId || 'unknown',
      scope_used: scope,
      resource: req.path,
      method: req.method,
      agent_label: caller.agentLabel || 'Unknown Agent',
    });
  } catch (err) {
    console.error('[AgentAdmit] Audit log failed:', err);
  }
}

/**
 * Check connection cap for tier enforcement.
 */
export async function checkConnectionCap(userId: string, tier: string): Promise<void> {
  const { getTierLimits } = require('./config');
  const limits = getTierLimits(tier);
  if (!limits?.hard_cap) return;

  const storage = getStorage();
  const count = await storage.countActiveConnections(userId);

  if (count >= limits.connections_limit) {
    const err: any = new Error(`Connection limit reached (${count}/${limits.connections_limit})`);
    err.statusCode = 429;
    err.detail = {
      error: 'connection_limit_reached',
      connections_used: count,
      connections_limit: limits.connections_limit,
      tier,
    };
    throw err;
  }
}
