/**
 * Amount, currency and payee on a confirm-each-time action (2.2.0).
 * The SDK must (1) send the app's three values as action_amount /
 * action_currency / action_payee exactly as given, (2) fail the call when
 * the actionMoney option fails, never send it without the money,
 * (3) surface the hosted 400 invalid_fields answer as a typed error that
 * the middleware answers with 500 (not 401 invalid_token), and (4) keep
 * the three members on the typed confirmation and declined blocks.
 */

import { mkdtempSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

import { loadConfig } from '../src/config';
import {
  validateAgentToken,
  requireScope,
  requireScopeIfAgent,
  requestTelemetry,
  parseActionConfirmation,
  parseActionDecline,
} from '../src/auth';
import { ActionFieldsRejectedError, ActionMoneyOptionError, ConfirmationRequiredError, ConfirmationDeclinedError } from '../src/errors';

function writeTestConfig(): string {
  const dir = mkdtempSync(join(tmpdir(), 'aa-money-test-'));
  const cfgPath = join(dir, 'agentadmit.yaml');
  writeFileSync(cfgPath, [
    'app_id: app_test',
    'app_name: Test App',
    'api_key: aa_test_dummy',
    'agentadmit_api_url: https://api.agentadmit.test',
    'agentadmit_verify_url: https://api.agentadmit.test/api/v1/verify',
    'api_base_url: http://localhost',
    'max_retries: 0',
    'storage:',
    '  backend: memory',
    'scopes:',
    '  - name: write:payments',
    '    description: Move money',
    '    category: Payments',
    '    role: user',
    '    confirm_each_time: true',
  ].join('\n'));
  return cfgPath;
}

function mockFetch(body: any, status = 200) {
  const fn = jest.fn().mockImplementation(() => Promise.resolve(
    new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }),
  ));
  global.fetch = fn as any;
  return fn;
}

function fakeReq(overrides: Record<string, any> = {}): any {
  return {
    path: '/api/payments',
    method: 'post',
    headers: { authorization: 'Bearer ag_at_x' },
    body: { trainer: 'alex', amount: '50.00' },
    ...overrides,
  };
}

function fakeRes() {
  const res: any = { statusCode: 0, body: undefined };
  res.status = (code: number) => { res.statusCode = code; return res; };
  res.json = (body: any) => { res.body = body; return res; };
  return res;
}

const sentBody = (fetchMock: jest.Mock) => JSON.parse((fetchMock.mock.calls[0][1] as any).body);

const BASE = {
  action_session_id: 'asess_abc',
  scope: 'write:payments',
  method: 'POST',
  endpoint: '/api/payments',
  request_digest: 'sha256:deadbeef',
  summary: 'Pay Alex',
};

beforeAll(() => { loadConfig(writeTestConfig()); });

describe('sending the three fields', () => {
  it('sends amount, currency and payee exactly as given, under the verify names', async () => {
    const fetchMock = mockFetch({ active: true, user_id: 'u1', connection_id: 'c1', scopes: ['write:payments'] });
    const telemetry = requestTelemetry(fakeReq(), 'write:payments', {
      actionMoney: (r) => ({ amount: r.body.amount, currency: 'USD', payee: ' Alex Rivera ' }),
    });
    await validateAgentToken('ag_at_x', telemetry);
    const sent = sentBody(fetchMock);
    expect(sent.action_amount).toBe('50.00');
    expect(sent.action_currency).toBe('USD');
    // Not trimmed: the hosted service judges the form.
    expect(sent.action_payee).toBe(' Alex Rivera ');
    expect(sent.amount).toBeUndefined();
    expect(sent.currency).toBeUndefined();
    expect(sent.payee).toBeUndefined();
  });

  it('accepts a plain value and leaves an absent or null payee out', () => {
    const t1 = requestTelemetry(fakeReq(), 'write:payments', { actionMoney: { amount: '5000', currency: 'JPY' } });
    expect(t1?.action_amount).toBe('5000');
    expect(t1?.action_currency).toBe('JPY');
    expect('action_payee' in (t1 as object)).toBe(false);
    const t2 = requestTelemetry(fakeReq(), 'write:payments', { actionMoney: { amount: '1.250', currency: 'KWD', payee: null } });
    expect('action_payee' in (t2 as object)).toBe(false);
  });

  it('does not convert a number: it is sent as a number for the hosted service to refuse', async () => {
    const fetchMock = mockFetch({ active: true, user_id: 'u1', connection_id: 'c1', scopes: ['write:payments'] });
    const telemetry = requestTelemetry(fakeReq(), 'write:payments', { actionMoney: { amount: 50 as any, currency: 'usd' } });
    await validateAgentToken('ag_at_x', telemetry);
    const sent = sentBody(fetchMock);
    expect(sent.action_amount).toBe(50);
    expect(sent.action_currency).toBe('usd');
  });

  it('a function returning undefined is an action without money', () => {
    const t = requestTelemetry(fakeReq(), 'write:payments', { actionMoney: () => undefined });
    expect(t).toEqual(expect.not.objectContaining({ action_amount: expect.anything() }));
    expect('action_amount' in (t as object)).toBe(false);
  });

  it('nothing is sent when the option is not given', async () => {
    const fetchMock = mockFetch({ active: true, user_id: 'u1', connection_id: 'c1', scopes: ['write:payments'] });
    await validateAgentToken('ag_at_x', requestTelemetry(fakeReq(), 'write:payments'));
    const sent = sentBody(fetchMock);
    expect(Object.keys(sent).filter((k) => k.startsWith('action_amount') || k.startsWith('action_currency') || k.startsWith('action_payee'))).toEqual([]);
  });
});

describe('a failing option fails the call', () => {
  it('a function that throws is an ActionMoneyOptionError, and requireScope answers 500 without calling verify', async () => {
    const fetchMock = mockFetch({ active: true, user_id: 'u1', connection_id: 'c1', scopes: ['write:payments'] });
    expect(() => requestTelemetry(fakeReq(), 'write:payments', { actionMoney: () => { throw new Error('boom'); } }))
      .toThrow(ActionMoneyOptionError);
    const res = fakeRes();
    const next = jest.fn();
    await requireScope('write:payments', { actionMoney: () => { throw new Error('boom'); } })(fakeReq(), res, next);
    expect(res.statusCode).toBe(500);
    expect(res.body.error).toBe('server_error');
    expect(next).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('the app exception text never reaches the agent', async () => {
    const res = fakeRes();
    await requireScope('write:payments', { actionMoney: () => { throw new Error('SECRET invoice 4471 for Jane Doe'); } })(fakeReq(), res, jest.fn());
    expect(res.statusCode).toBe(500);
    expect(JSON.stringify(res.body)).not.toContain('SECRET');
    const res2 = fakeRes();
    await requireScopeIfAgent('write:payments', { actionMoney: () => { throw new Error('SECRET'); } })(fakeReq(), res2, jest.fn());
    expect(res2.statusCode).toBe(500);
    expect(JSON.stringify(res2.body)).not.toContain('SECRET');
    let caught: any;
    try { requestTelemetry(fakeReq(), 'write:payments', { actionMoney: () => { throw new Error('SECRET'); } }); } catch (e) { caught = e; }
    expect(caught.reason).toBe('threw');
    expect(caught.cause.message).toBe('SECRET');
  });

  it.each([
    ['null', () => null],
    ['an async function', async () => ({ amount: '50.00', currency: 'USD' })],
    ['a rejected Promise', () => Promise.reject(new Error('SECRET'))],
    ['an object with nothing in it', () => ({})],
    ['missing amount (empty request body)', (r: any) => ({ amount: r.body.amount_text, currency: 'USD' })],
    ['missing currency', () => ({ amount: '50.00' })],
    ['null currency', () => ({ amount: '50.00', currency: null })],
  ])('%s fails the call in both middlewares: 500, verify not called, next not called', async (_label, fn) => {
    for (const mw of [requireScope, requireScopeIfAgent]) {
      const fetchMock = mockFetch({ active: true, user_id: 'u1', connection_id: 'c1', scopes: ['write:payments'] });
      const res = fakeRes();
      const next = jest.fn();
      await mw('write:payments', { actionMoney: fn as any })(fakeReq({ body: {} }), res, next);
      expect(res.statusCode).toBe(500);
      expect(res.body.error).toBe('server_error');
      expect(JSON.stringify(res.body)).not.toContain('SECRET');
      expect(fetchMock).not.toHaveBeenCalled();
      expect(next).not.toHaveBeenCalled();
    }
  });

  it('a plain value applies without a request, and reaches the verify body', async () => {
    const t = requestTelemetry(undefined, 'write:payments', { actionMoney: { amount: '50.00', currency: 'USD', payee: 'Alex' } });
    expect(t).toEqual({ scope_used: 'write:payments', action_amount: '50.00', action_currency: 'USD', action_payee: 'Alex' });
    const fetchMock = mockFetch({ active: true, user_id: 'u1', connection_id: 'c1', scopes: ['write:payments'] });
    await validateAgentToken('ag_at_x', t);
    const sent = sentBody(fetchMock);
    expect([sent.action_amount, sent.action_currency, sent.action_payee]).toEqual(['50.00', 'USD', 'Alex']);
    expect(requestTelemetry(undefined, undefined, { actionMoney: { amount: '1', currency: 'X' } })?.action_amount).toBe('1');
  });

  it('a one-shot actionMoney getter with neither request nor scope keeps its value', () => {
    let reads = 0;
    const opts: any = { get actionMoney() { reads += 1; return reads === 1 ? { amount: '50.00', currency: 'USD' } : undefined; } };
    const t = requestTelemetry(undefined, undefined, opts);
    expect(t).toEqual({ action_amount: '50.00', action_currency: 'USD' });
    expect(reads).toBe(1);
    const throwing: any = { get actionMoney() { throw new Error('SECRET'); } };
    let caught: any;
    try { requestTelemetry(undefined, undefined, throwing); } catch (e) { caught = e; }
    expect(caught).toBeInstanceOf(ActionMoneyOptionError);
    expect(caught.message).not.toContain('SECRET');
    expect(requestTelemetry(undefined, undefined, {})).toBeUndefined();
  });

  it('one-shot money getters on direct telemetry are read once, the same body on every attempt', async () => {
    const oneShot = (v: string) => { let n = 0; return () => { n += 1; return n === 1 ? v : undefined; }; };
    const a = oneShot('50.00'); const c = oneShot('USD'); const p = oneShot('Alex');
    const telemetry: any = { scope_used: 'write:payments' };
    Object.defineProperty(telemetry, 'action_amount', { get: a, enumerable: true });
    Object.defineProperty(telemetry, 'action_currency', { get: c, enumerable: true });
    Object.defineProperty(telemetry, 'action_payee', { get: p, enumerable: true });
    const limited = { status: 429, body: { error: 'rate_limited' } };
    const ok = { status: 200, body: { active: true, user_id: 'u1', connection_id: 'c1', scopes: ['write:payments'] } };
    const replies = [limited, ok];
    const fn = jest.fn().mockImplementation(() => {
      const r = replies.shift()!;
      return Promise.resolve(new Response(JSON.stringify(r.body), { status: r.status, headers: { 'Content-Type': 'application/json', 'Retry-After': '0' } }));
    });
    global.fetch = fn as any;
    const realRandom = Math.random; Math.random = () => 0;
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      const { getConfig } = require('../src/config');
      const cfg = getConfig(); const before = cfg.max_retries; cfg.max_retries = 1;
      try { await validateAgentToken('ag_at_x', telemetry); } finally { cfg.max_retries = before; }
    } finally { Math.random = realRandom; warn.mockRestore(); }
    expect(fn).toHaveBeenCalledTimes(2);
    const bodies = fn.mock.calls.map((call: any[]) => JSON.parse(call[1].body));
    for (const b of bodies) {
      expect([b.action_amount, b.action_currency, b.action_payee]).toEqual(['50.00', 'USD', 'Alex']);
    }
  });

  it.each(['amount', 'currency', 'payee'])('a rejected Promise in %s fails as bad_value and is handled', async (member) => {
    const unhandled: unknown[] = [];
    const onUnhandled = (r: unknown) => { unhandled.push(r); };
    process.on('unhandledRejection', onUnhandled);
    try {
      const money: any = { amount: '50.00', currency: 'USD' };
      money[member] = Promise.reject(new Error('SECRET'));
      for (const mw of [requireScope, requireScopeIfAgent]) {
        const fetchMock = mockFetch({ active: true, user_id: 'u1', connection_id: 'c1', scopes: ['write:payments'] });
        const res = fakeRes();
        const next = jest.fn();
        await mw('write:payments', { actionMoney: () => ({ ...money }) })(fakeReq(), res, next);
        expect(res.statusCode).toBe(500);
        expect(fetchMock).not.toHaveBeenCalled();
        expect(next).not.toHaveBeenCalled();
      }
      await new Promise((r) => setImmediate(r));
      await new Promise((r) => setImmediate(r));
      expect(unhandled).toEqual([]);
    } finally {
      process.off('unhandledRejection', onUnhandled);
    }
  });

  it.each([
    ['method references for amount and currency', { action_amount: () => '50.00', action_currency: () => 'USD' }],
    ['a function payee', { action_amount: '50.00', action_currency: 'USD', action_payee: () => 'Alex' }],
    ['a NaN amount', { action_amount: Number.NaN, action_currency: 'USD' }],
  ])('direct telemetry with %s is refused before any request', async (_label, extra) => {
    const fetchMock = mockFetch({ active: true, user_id: 'u1', connection_id: 'c1', scopes: ['write:payments'] });
    const err = await validateAgentToken('ag_at_x', { scope_used: 'write:payments', ...(extra as any) }).catch((e) => e);
    expect(err).toBeInstanceOf(ActionMoneyOptionError);
    expect(err.reason).toBe('bad_value');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each(['action_amount', 'action_currency', 'action_payee'])('a rejected Promise as direct %s is refused and handled', async (field) => {
    const unhandled: unknown[] = [];
    const onUnhandled = (r: unknown) => { unhandled.push(r); };
    process.on('unhandledRejection', onUnhandled);
    try {
      const fetchMock = mockFetch({ active: true, user_id: 'u1', connection_id: 'c1', scopes: ['write:payments'] });
      const telemetry: any = { scope_used: 'write:payments', action_amount: '50.00', action_currency: 'USD' };
      telemetry[field] = Promise.reject(new Error('SECRET'));
      const err = await validateAgentToken('ag_at_x', telemetry).catch((e) => e);
      expect(err.reason).toBe('bad_value');
      expect(fetchMock).not.toHaveBeenCalled();
      await new Promise((r) => setImmediate(r));
      await new Promise((r) => setImmediate(r));
      expect(unhandled).toEqual([]);
    } finally {
      process.off('unhandledRejection', onUnhandled);
    }
  });

  it('a lazy thenable is refused without calling its then', async () => {
    let calls = 0;
    const lazy = { then: () => { calls += 1; } };
    for (const money of [lazy, { amount: '50.00', currency: 'USD', payee: lazy }]) {
      const fetchMock = mockFetch({ active: true, user_id: 'u1', connection_id: 'c1', scopes: ['write:payments'] });
      const res = fakeRes();
      await requireScope('write:payments', { actionMoney: () => money as any })(fakeReq(), res, jest.fn());
      expect(res.statusCode).toBe(500);
      expect(fetchMock).not.toHaveBeenCalled();
    }
    await new Promise((r) => setImmediate(r));
    expect(calls).toBe(0);
  });

  it('both middlewares send the money with the digest, scope and retry header in one request', async () => {
    for (const mw of [requireScope, requireScopeIfAgent]) {
      const fetchMock = mockFetch({ active: true, user_id: 'u1', connection_id: 'c1', scopes: ['write:payments'] });
      const req = fakeReq({ headers: { authorization: 'Bearer ag_at_x', 'x-agentadmit-action-attestation': 'asess_abc' } });
      const next = jest.fn();
      await mw('write:payments', { actionMoney: (r) => ({ amount: r.body.amount, currency: 'USD', payee: 'Alex Rivera' }) })(req, fakeRes(), next);
      expect(next).toHaveBeenCalled();
      const sent = sentBody(fetchMock);
      expect(sent).toEqual(expect.objectContaining({
        scope_used: 'write:payments',
        action_attestation_id: 'asess_abc',
        request_digest: expect.stringMatching(/^sha256:[0-9a-f]{64}$/),
        action_amount: '50.00',
        action_currency: 'USD',
        action_payee: 'Alex Rivera',
      }));
    }
  });

  it('a function with no request fails, never drops the money', () => {
    let caught: any;
    try { requestTelemetry(undefined, 'write:payments', { actionMoney: () => ({ amount: '50.00', currency: 'USD' }) }); } catch (e) { caught = e; }
    expect(caught).toBeInstanceOf(ActionMoneyOptionError);
    expect(caught.reason).toBe('no_request');
  });

  it.each([
    ['a throwing amount getter', () => ({ get amount() { throw new Error('SECRET invoice'); }, currency: 'USD' })],
    ['a throwing payee getter', () => ({ amount: '50.00', currency: 'USD', get payee() { throw new Error('SECRET'); } })],
  ])('%s is the fixed 500 in both middlewares', async (_label, fn) => {
    for (const mw of [requireScope, requireScopeIfAgent]) {
      const fetchMock = mockFetch({ active: true, user_id: 'u1', connection_id: 'c1', scopes: ['write:payments'] });
      const res = fakeRes();
      const next = jest.fn();
      await mw('write:payments', { actionMoney: fn as any })(fakeReq(), res, next);
      expect(res.statusCode).toBe(500);
      expect(JSON.stringify(res.body)).not.toContain('SECRET');
      expect(fetchMock).not.toHaveBeenCalled();
      expect(next).not.toHaveBeenCalled();
    }
  });

  it('a throwing actionMoney getter on the options object is the fixed 500', async () => {
    const opts: any = { get actionMoney() { throw new Error('SECRET'); } };
    const res = fakeRes();
    await requireScope('write:payments', opts)(fakeReq(), res, jest.fn());
    expect(res.statusCode).toBe(500);
    expect(JSON.stringify(res.body)).not.toContain('SECRET');
  });

  it.each([
    ['method references for amount and currency', { amount: () => '50.00', currency: () => 'USD' }],
    ['a function payee', { amount: '50.00', currency: 'USD', payee: () => 'Alex' }],
    ['a non-finite amount', { amount: Number.NaN, currency: 'USD' }],
    ['a bigint amount', { amount: BigInt(50), currency: 'USD' }],
    ['an object currency', { amount: '50.00', currency: { code: 'USD' } }],
  ])('%s fails before verify (bad_value)', async (_label, money) => {
    for (const mw of [requireScope, requireScopeIfAgent]) {
      const fetchMock = mockFetch({ active: true, user_id: 'u1', connection_id: 'c1', scopes: ['write:payments'] });
      const res = fakeRes();
      const next = jest.fn();
      await mw('write:payments', { actionMoney: money as any })(fakeReq(), res, next);
      expect(res.statusCode).toBe(500);
      expect(fetchMock).not.toHaveBeenCalled();
      expect(next).not.toHaveBeenCalled();
    }
    let caught: any;
    try { requestTelemetry(fakeReq(), 'write:payments', { actionMoney: money as any }); } catch (e) { caught = e; }
    expect(caught.reason).toBe('bad_value');
  });

  it('a value that is not an object fails the call', async () => {
    expect(() => requestTelemetry(fakeReq(), 'write:payments', { actionMoney: (() => '50.00 USD') as any }))
      .toThrow(ActionMoneyOptionError);
    const res = fakeRes();
    await requireScopeIfAgent('write:payments', { actionMoney: (() => ['50.00', 'USD']) as any })(fakeReq(), res, jest.fn());
    expect(res.statusCode).toBe(500);
  });
});

describe('failures that name their reason', () => {
  it.each([{ currency: 'USD' }, { amount: '50.00' }, { amount: null, currency: 'USD' }])('money without an amount or a currency is missing: %j', (money) => {
    let err: any;
    try {
      requestTelemetry(fakeReq(), 'write:payments', { actionMoney: money as any });
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(ActionMoneyOptionError);
    expect(err.reason).toBe('missing');
  });

  it('direct telemetry: a rejected Promise before a throwing getter does not go unhandled', async () => {
    const fetchMock = mockFetch({ active: true });
    const unhandled = jest.fn();
    process.on('unhandledRejection', unhandled);
    try {
      const telemetry: any = {
        scope_used: 'write:payments',
        action_amount: Promise.reject(new Error('late')),
        get action_currency() { throw new Error('getter'); },
      };
      await expect(validateAgentToken('ag_at_x', telemetry)).rejects.toThrow('getter');
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(unhandled).not.toHaveBeenCalled();
      expect(fetchMock).not.toHaveBeenCalled();
    } finally {
      process.off('unhandledRejection', unhandled);
    }
  });
});

describe('the summary is cut between characters, in UTF-16 units', () => {
  const a = 'a'.repeat(199);
  it.each([
    ['an emoji across the boundary', `${a}\u{1F600}z`, a],
    ['an emoji that ends at the boundary', `${a.slice(1)}\u{1F600}z`, `${a.slice(1)}\u{1F600}`],
    ['plain text', 'a'.repeat(300), 'a'.repeat(200)],
    ['a space at the cut', `${a} next`, a],
    ['short text', '  Pay invoice 1042  ', 'Pay invoice 1042'],
  ])('%s', (_name, given, expected) => {
    expect(requestTelemetry(fakeReq(), 'write:payments', { actionSummary: given })?.action_summary).toBe(expected);
  });
});

describe('the hosted 400 invalid_fields answer', () => {
  const REFUSAL = {
    error: 'invalid_request',
    invalid_fields: ['action_amount'],
    error_description: 'action_amount must have exactly 2 digits after the point for USD. Fields are stored and shown exactly as sent; nothing is corrected for you.',
  };

  it('validateAgentToken throws ActionFieldsRejectedError with the fields and description', async () => {
    mockFetch(REFUSAL, 400);
    const telemetry = requestTelemetry(fakeReq(), 'write:payments', { actionMoney: { amount: '50', currency: 'USD' } });
    const err = await validateAgentToken('ag_at_x', telemetry).catch((e) => e);
    expect(err).toBeInstanceOf(ActionFieldsRejectedError);
    expect(err).toBeInstanceOf(Error);
    expect(err.invalidFields).toEqual(['action_amount']);
    expect(err.description).toBe(REFUSAL.error_description);
  });

  it('requireScope answers 500 server_error naming the field, not 401 invalid_token', async () => {
    mockFetch(REFUSAL, 400);
    const res = fakeRes();
    const next = jest.fn();
    await requireScope('write:payments', { actionMoney: { amount: '50', currency: 'USD' } })(fakeReq(), res, next);
    expect(res.statusCode).toBe(500);
    expect(res.body.error).toBe('server_error');
    // Fixed words and the field name; the hosted free text stays with the app.
    expect(res.body.error_description).toBe('The authorization service refused action field(s) action_amount');
    expect(next).not.toHaveBeenCalled();
  });

  it.each([
    { error: 'invalid_request', invalid_fields: ['token'] },
    { error: 'invalid_request', invalid_fields: ['action_amount', 'free text'] },
    { error: 'other', invalid_fields: ['action_amount'] },
  ])('a list that names anything but action fields keeps the earlier path: %j', async (answer) => {
    mockFetch(answer, 400);
    const err = await validateAgentToken('ag_at_x', { scope_used: 'write:payments' }).catch((e) => e);
    expect(err).not.toBeInstanceOf(ActionFieldsRejectedError);
    expect(err.message).toBe('Verification service returned 400');
  });

  it('a 400 without invalid_fields keeps the earlier path', async () => {
    mockFetch({ error: 'invalid_request' }, 400);
    const err = await validateAgentToken('ag_at_x', { scope_used: 'write:payments' }).catch((e) => e);
    expect(err).not.toBeInstanceOf(ActionFieldsRejectedError);
    expect(err.message).toBe('Verification service returned 400');
    const res = fakeRes();
    mockFetch({ error: 'invalid_request' }, 400);
    await requireScope('write:payments')(fakeReq(), res, jest.fn());
    expect(res.statusCode).toBe(401);
  });

  it('a 400 whose body is JSON null keeps the earlier path', async () => {
    mockFetch(null, 400);
    const err = await validateAgentToken('ag_at_x', { scope_used: 'write:payments' }).catch((e) => e);
    expect(err).not.toBeInstanceOf(ActionFieldsRejectedError);
    expect(err.message).toBe('Verification service returned 400');
  });

  it('an invalid_fields list with a non-string member keeps the earlier path', async () => {
    mockFetch({ error: 'invalid_request', invalid_fields: [1] }, 400);
    const err = await validateAgentToken('ag_at_x', { scope_used: 'write:payments' }).catch((e) => e);
    expect(err).not.toBeInstanceOf(ActionFieldsRejectedError);
  });
});

describe('the three members on the typed blocks', () => {
  it('confirmation_required carries amount, currency and payee', async () => {
    mockFetch({
      active: true,
      error: 'confirmation_required',
      confirmation: { ...BASE, action_session_url: 'https://agentadmit.com/confirm/action/asess_abc', expires_at: '2026-12-20T20:00:00.000Z', amount: '50.00', currency: 'USD', payee: 'Alex Rivera' },
    });
    const err = await validateAgentToken('ag_at_x', { scope_used: 'write:payments' }).catch((e) => e);
    expect(err).toBeInstanceOf(ConfirmationRequiredError);
    expect(err.confirmation.amount).toBe('50.00');
    expect(err.confirmation.currency).toBe('USD');
    expect(err.confirmation.payee).toBe('Alex Rivera');
    expect((err.payload.confirmation as any).payee).toBe('Alex Rivera');
  });

  it('confirmation_declined carries them too', async () => {
    mockFetch({
      active: true,
      error: 'confirmation_declined',
      declined: { ...BASE, declined_at: '2026-12-20T19:00:00.000Z', hold_until: '2026-12-20T19:15:00.000Z', amount: '5000', currency: 'JPY' },
    });
    const err = await validateAgentToken('ag_at_x', { scope_used: 'write:payments' }).catch((e) => e);
    expect(err).toBeInstanceOf(ConfirmationDeclinedError);
    expect(err.declined.amount).toBe('5000');
    expect(err.declined.currency).toBe('JPY');
    expect('payee' in err.declined).toBe(false);
  });

  it('absent or non-string members are left out, never coerced', () => {
    const c = parseActionConfirmation({ ...BASE, action_session_url: 'u', expires_at: 'e', amount: 50, currency: null });
    expect(c && ('amount' in c || 'currency' in c || 'payee' in c)).toBe(false);
    const d = parseActionDecline({ ...BASE, declined_at: 'a', hold_until: 'b', payee: { name: 'x' } });
    expect(d && 'payee' in d).toBe(false);
  });

  it('an action without money keeps the block exactly as before', () => {
    const c = parseActionConfirmation({ ...BASE, action_session_url: 'u', expires_at: 'e' });
    expect(Object.keys(c as object).sort()).toEqual(['action_session_id', 'action_session_url', 'endpoint', 'expires_at', 'method', 'request_digest', 'scope', 'summary']);
  });
});
