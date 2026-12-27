/**
 * agentadmit/errors.ts
 * Custom error types for the AgentAdmit Node.js SDK.
 */

/**
 * Thrown when the AgentAdmit introspection endpoint returns HTTP 429
 * and all retry attempts (with exponential backoff) have been exhausted.
 *
 * @example
 * ```ts
 * import { validateAgentToken, RateLimitError } from '@agentadmit/sdk';
 *
 * try {
 *   await validateAgentToken(token);
 * } catch (err) {
 *   if (err instanceof RateLimitError) {
 *     res.status(429).json({
 *       error: 'rate_limited',
 *       retry_after: err.retryAfter,
 *     });
 *   }
 * }
 * ```
 */
export class RateLimitError extends Error {
  /** Seconds to wait before retrying (from Retry-After header), or null. */
  readonly retryAfter: number | null;
  /** Total request limit for the current window (X-RateLimit-Limit), or null. */
  readonly limit: number | null;
  /** Requests remaining in the current window (X-RateLimit-Remaining), or null. */
  readonly remaining: number | null;
  /** Unix timestamp when the rate limit window resets (X-RateLimit-Reset), or null. */
  readonly reset: number | null;

  constructor(options: {
    message?: string;
    retryAfter?: number | null;
    limit?: number | null;
    remaining?: number | null;
    reset?: number | null;
  } = {}) {
    super(options.message ?? 'AgentAdmit rate limit exceeded. Max retries exhausted.');
    this.name = 'RateLimitError';
    this.retryAfter = options.retryAfter ?? null;
    this.limit = options.limit ?? null;
    this.remaining = options.remaining ?? null;
    this.reset = options.reset ?? null;
  }
}

/**
 * The hosted service answered active=true but refused THIS call.
 *
 * Thrown when an introspection response carries an `error` field on an
 * active token (`insufficient_scope`, `bound_exceeded`, or a future
 * refusal class). The token is valid; this specific call must be denied
 * with HTTP 403 and `payload` as the response body. Never a 401
 * invalid-token condition.
 */
export class VerifyRefusedError extends Error {
  /** The refusal code from the hosted response (e.g. "bound_exceeded"). */
  readonly code: string;
  /** The 403 response body to surface to the caller. */
  readonly payload: Record<string, unknown>;

  constructor(code: string, payload: Record<string, unknown>) {
    super(`Call refused by the authorization service: ${code}`);
    this.name = 'VerifyRefusedError';
    this.code = code;
    this.payload = payload;
  }
}

/**
 * The hosted confirm-each-time ceremony staged for one exact action
 * (`confirmation_required`, 1.11.0). The agent hands `action_session_url`
 * to the human; only a user-verified passkey on that page produces an
 * attestation. The agent then retries the same request with the
 * `X-AgentAdmit-Action-Attestation: <action_session_id>` header.
 */
export interface ActionConfirmation {
  action_session_id: string;
  action_session_url: string;
  /**
   * Whether the user still has to create a passkey before this action can be
   * confirmed (1.15.0). `true`: no passkey is on file for the app yet, so the
   * link the agent holds cannot be used alone; send the user to the page
   * `createOwnerLink()` returns from a route your signed-in user uses.
   * Absent when the hosted service did not state it (never coerced).
   */
  enrollment_required?: boolean;
  expires_at: string;
  scope: string;
  method: string | null;
  endpoint: string | null;
  request_digest: string | null;
  summary: string | null;
  /**
   * The money of this action as the app sent it (2.2.0): the amount, its
   * ISO 4217 currency code and the payee, exactly as stored and shown on the
   * hosted page and covered by the passkey signature. Absent when the action
   * carries none (payee: when none was sent). The amount is the one the app
   * reports.
   */
  amount?: string;
  currency?: string;
  payee?: string;
}

/**
 * A `VerifyRefusedError` whose refusal is `confirmation_required`: the
 * scope is granted, but this call needs a fresh human confirmation. The
 * 403 payload (`payload`) already carries the `confirmation` block for the
 * agent; `confirmation` is the same block, typed.
 */
export class ConfirmationRequiredError extends VerifyRefusedError {
  readonly confirmation: ActionConfirmation;
  /** Why a presented attestation was not accepted, when one was presented. */
  readonly attestationStatus: string | null;

  constructor(payload: Record<string, unknown>, confirmation: ActionConfirmation, attestationStatus: string | null) {
    super('confirmation_required', payload);
    this.name = 'ConfirmationRequiredError';
    this.confirmation = confirmation;
    this.attestationStatus = attestationStatus;
  }
}

/**
 * The human's explicit no (`confirmation_declined`, 1.12.0): the user
 * declined exactly this action on the hosted confirmation page, and the
 * hosted service holds that answer until `hold_until`. No new ceremony is
 * staged and no notification is sent while the hold runs. Only the user can
 * lift a decline; after the hold ends, a retry stages a fresh confirmation.
 */
export interface ActionDecline {
  action_session_id: string;
  declined_at: string;
  hold_until: string;
  scope: string;
  method: string | null;
  endpoint: string | null;
  request_digest: string | null;
  summary: string | null;
  /** The declined action's amount, currency and payee (2.2.0), when it has them. */
  amount?: string;
  currency?: string;
  payee?: string;
}

/**
 * A `VerifyRefusedError` whose refusal is `confirmation_declined`: the
 * user said no to this exact action and the hold is still running. The 403
 * payload (`payload`) carries the `declined` block for the agent to relay;
 * `declined` is the same block, typed. Agents should not retry unless the
 * user asks them to.
 */
export class ConfirmationDeclinedError extends VerifyRefusedError {
  readonly declined: ActionDecline;
  /** Why a presented attestation was not accepted, when one was presented. */
  readonly attestationStatus: string | null;

  constructor(payload: Record<string, unknown>, declined: ActionDecline, attestationStatus: string | null) {
    super('confirmation_declined', payload);
    this.name = 'ConfirmationDeclinedError';
    this.declined = declined;
    this.attestationStatus = attestationStatus;
  }
}

/**
 * The hosted service refused the form of an action field the app sent on
 * the verify call (2.2.0): HTTP 400 `invalid_request` with an
 * `invalid_fields` list, for example an amount with the wrong number of
 * decimals for its currency. The fields are stored and shown exactly as
 * sent, so nothing is corrected; fix the value in the app. The agent's
 * token was never looked at, so this is not an invalid-token condition.
 * `requireScope` answers it with HTTP 500 `server_error`.
 */
export class ActionFieldsRejectedError extends Error {
  /** The refused field names as the hosted service named them. */
  readonly invalidFields: string[];
  /** The hosted service's description of the accepted form, or null. */
  readonly description: string | null;

  constructor(invalidFields: string[], description: string | null) {
    // Fixed words and the field names only: `requireScope` answers the agent
    // with this message, and the hosted description stays on `description`.
    super(`The authorization service refused action field(s) ${invalidFields.join(', ')}`);
    this.name = 'ActionFieldsRejectedError';
    this.invalidFields = invalidFields;
    this.description = description;
  }
}

/**
 * The app's `actionMoney` option failed (2.2.0): the function threw, or it
 * returned something other than an object. The call is not sent without
 * the money, because a money field the app meant to sign must never vanish.
 * `requireScope` answers it with HTTP 500 `server_error`.
 */
export class ActionMoneyOptionError extends Error {
  /** Why: 'threw', 'async', 'not_object', 'missing' (amount or currency), 'no_request' (a function with no request to call it on) or 'bad_value' (a value JSON would drop or change). */
  readonly reason: 'threw' | 'async' | 'not_object' | 'missing' | 'no_request' | 'bad_value';
  /** The app's own exception when `reason` is 'threw'. */
  readonly cause?: unknown;

  /**
   * The message is fixed text, so an exception from the app's own function
   * (which can hold invoice or customer details) never reaches the agent;
   * that exception is kept on `cause` for the app's own logs.
   */
  constructor(reason: 'threw' | 'async' | 'not_object' | 'missing' | 'no_request' | 'bad_value', cause?: unknown) {
    super(ACTION_MONEY_OPTION_MESSAGES[reason]);
    this.name = 'ActionMoneyOptionError';
    this.reason = reason;
    if (cause !== undefined) this.cause = cause;
  }
}

const ACTION_MONEY_OPTION_MESSAGES = {
  threw: 'The app could not give the amount for this action, so the call was not sent.',
  async: 'The app gave the amount for this action from an async function, which the SDK does not wait for, so the call was not sent.',
  not_object: 'The app gave the amount for this action in a shape the SDK does not accept, so the call was not sent.',
  missing: 'The app gave the money of this action without an amount or a currency, so the call was not sent.',
  no_request: 'The app gave the amount for this action as a function, but there was no request to call it on, so the call was not sent.',
  bad_value: 'The app gave an amount, currency or payee of a kind that cannot be sent unchanged, so the call was not sent.',
} as const;
