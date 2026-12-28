/**
 * The consent gate's outcome option, on a real Express server against a
 * stand-in hosted service that counts verify and outcome requests.
 */

import { mkdtempSync, writeFileSync } from 'fs';
import { request as httpRequest, Server } from 'http';
import { AddressInfo } from 'net';
import { tmpdir } from 'os';
import { join } from 'path';
import express, { RequestHandler } from 'express';

import { loadConfig } from '../src/config';
import { checkConsent } from '../src/consent';
import { callerConsent } from '../src/callerConsent';
import {
  requirePresence, requireScope, requireScopeIfAgent, resolveAuth, setStorage, setUserVerifier,
} from '../src/auth';
import { MemoryStorage } from '../src/storage';

const SCOPE = 'write:x';
const realFetch = global.fetch;

let verifies: any[];
let outcomes: any[];
let consent: any;
let checks: any[];
let storage: MemoryStorage;
let group: any;
let outcomeStatus: number;
let verdict: any; // fields laid over the verify answer

beforeEach(() => {
  const path = join(mkdtempSync(join(tmpdir(), 'aa-node-gate-outcome-')), 'agentadmit.yaml');
  writeFileSync(path, [
    'app_id: app_test', 'app_name: Test App', 'api_key: aa_test_dummy', 'api_base_url: http://localhost',
    'storage:', '  backend: memory', 'scopes:', `  - name: ${SCOPE}`, '    description: Write x',
    '    category: X', '    role: user',
  ].join('\n'));
  loadConfig(path);
  setStorage(storage = new MemoryStorage());
  verifies = [];
  outcomes = [];
  checks = [];
  group = { granted: true, source: 'setting' };
  consent = { caller_class: 'external_agent', granted: true, source: 'setting', evaluated_at: 'x' };
  outcomeStatus = 201;
  verdict = {};
  global.fetch = (async (url: any, init: any) => {
    const body = JSON.parse(init.body);
    const answer = (data: unknown, status = 200) =>
      new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } });
    if (body.token) {
      verifies.push(body);
      return answer({
        active: true, user_id: 'u1', connection_id: 'c1', scopes: consent?.granted !== false ? [SCOPE, 'delete:x'] : [],
        ...(consent ? { consent } : {}), ...(consent?.granted !== false ? { audit_row_id: `row-${verifies.length}` } : {}),
        ...verdict,
      });
    }
    if (body.app_user_id) {
      checks.push(body);
      return group === 'down' ? answer({ error: 'consent_unavailable' }, 503) : answer(group);
    }
    outcomes.push([String(url).split('/').slice(-2)[0], body.outcome, body.status_class]);
    return answer(outcomeStatus === 201 ? { outcome_row_id: 'o1', outcome: body.outcome } : { error: 'refused' }, outcomeStatus);
  }) as any;
});
afterEach(() => { global.fetch = realFetch; jest.restoreAllMocks(); });

async function call(
  gates: RequestHandler[],
  handler: RequestHandler = (_req, res) => { res.status(200).json({ ok: true }); },
  authorization: string | undefined = 'Bearer ag_at_x',
  abortAfterFirstByte = false,
  headers: Record<string, string> = {},
): Promise<number> {
  const app = express();
  app.use(express.json());
  app.post('/x', ...gates, handler);
  app.use(((_err, _req, res, _next) => { res.status(500).json({ error: 'app' }); }) as express.ErrorRequestHandler);
  const server: Server = await new Promise((resolve) => { const s = app.listen(0, () => resolve(s)); });
  try {
    return await new Promise<number>((resolve, reject) => {
      const req = httpRequest({
        port: (server.address() as AddressInfo).port, path: '/x', method: 'POST',
        headers: { 'Content-Type': 'application/json', ...(authorization ? { Authorization: authorization } : {}), ...headers },
      }, (res) => {
        if (abortAfterFirstByte) { res.destroy(); resolve(res.statusCode!); return; }
        res.resume();
        res.on('end', () => resolve(res.statusCode!));
      });
      req.on('error', reject);
      req.end('{"n":1}');
    });
  } finally {
    await new Promise((resolve) => setTimeout(resolve, 30));
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

const gate = (more = {}) => callerConsent({ requiredScope: SCOPE, reportOutcome: true, ...more });
const answer = (status: number): RequestHandler => (_req, res) => { res.status(status).json({}); };

describe('callerConsent({ reportOutcome: true })', () => {
  it.each([
    [200, 'executed', '2xx'], [302, 'executed', '3xx'], [409, 'failed', '4xx'], [499, 'failed', '4xx'],
    [500, 'unknown', '5xx'], [503, 'unknown', '5xx'],
  ])('reports %i as %s once', async (status, outcome, klass) => {
    expect(await call([gate()], answer(status))).toBe(status);
    expect(verifies).toHaveLength(1);
    expect(outcomes).toEqual([['row-1', outcome, klass]]);
  });

  it('is off unless asked for', async () => {
    await call([callerConsent({ requiredScope: SCOPE })]);
    expect(outcomes).toEqual([]);
  });

  it('reports a thrown handler error as unknown, by the status sent', async () => {
    expect(await call([gate()], () => { throw new Error('after the write'); })).toBe(500);
    expect(outcomes).toEqual([['row-1', 'unknown', '5xx']]);
  });

  it('sends nothing for a person, a refused agent or a missing scope', async () => {
    expect(await call([gate()], undefined, 'Bearer session')).toBe(200);
    expect(await call([gate()], undefined, '')).toBe(200);
    expect(verifies).toEqual([]);
    expect(await call([gate({ requiredScope: 'other:x' })])).toBe(403);
    consent = { ...consent, granted: false };
    expect(await call([gate()])).toBe(403);
    expect(outcomes).toEqual([]);
  });

  it('sends nothing for a response that did not finish', async () => {
    await call([gate()], (_req, res) => { res.write('a'); }, undefined, true);
    expect(verifies).toHaveLength(1);
    expect(outcomes).toEqual([]);
  });

  it('takes no redirect for a verify answer', async () => {
    const hosted = global.fetch;
    const redirects: any[] = [];
    let status = 302;
    global.fetch = (async (url: any, init: any) => {
      const answered = await hosted(url, init);
      if (!JSON.parse(init.body).token) return answered;
      redirects.push(init.redirect);
      return new Response(await answered.text(), { status });
    }) as any;
    let ran = 0;
    const handler: RequestHandler = (_req, res) => { ran += 1; res.status(200).json({}); };
    expect(await call([gate()], handler)).toBeGreaterThanOrEqual(400);
    expect([ran, redirects]).toEqual([0, ['manual']]);
    status = 200;
    expect(await call([gate()], handler)).toBe(200);
    expect(ran).toBe(1);
  });

  it('asks for the group before the scoped verify of a retry behind it', async () => {
    const seen: any[] = [];
    const hosted = global.fetch;
    global.fetch = (async (url: any, init: any) => {
      const body = JSON.parse(init.body);
      if (body.token) seen.push(['verify', body.scope_used, body.action_attestation_id]);
      else if (body.app_user_id) seen.push(['group', body.scope_group]);
      return hosted(url, init);
    }) as any;
    const gates = [callerConsent({ scopeGroup: 'money' }), requireScope(SCOPE)];
    const retry = () => call(gates, undefined, undefined, false, { 'X-AgentAdmit-Action-Attestation': 'asess_1' });
    expect(await retry()).toBe(200);
    expect(seen).toEqual([['verify', undefined, 'asess_1'], ['group', 'money'], ['verify', SCOPE, 'asess_1']]);
    seen.length = 0;
    group = { granted: false, source: 'setting' };
    expect(await retry()).toBe(403);
    expect(seen).toEqual([['verify', undefined, 'asess_1'], ['group', 'money']]);
  });

  it('takes no redirect for a receipt', async () => {
    const hosted = global.fetch;
    let redirect: any;
    global.fetch = (async (url: any, init: any) => {
      if (String(url).endsWith('/outcome')) redirect = init.redirect;
      return hosted(url, init);
    }) as any;
    const log = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    outcomeStatus = 302;
    expect(await call([gate()])).toBe(200);
    expect([redirect, log.mock.calls.length]).toEqual(['manual', 1]);
  });

  it('keeps the answer and logs when a report is refused', async () => {
    const log = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    outcomeStatus = 409;
    expect(await call([gate()])).toBe(200);
    expect(log).toHaveBeenCalledWith('[AgentAdmit] Outcome report failed:', expect.any(Error));
  });
});

describe('a scope gate behind the consent gate', () => {
  it('uses the same verification and reports once', async () => {
    let seen: any;
    await call([gate(), requireScope(SCOPE, { reportOutcome: true })], (req, res) => {
      seen = (req as any).agentAdmit;
      res.json({});
    });
    expect(verifies).toHaveLength(1);
    expect(verifies[0]).toMatchObject({ consent_first: true, scope_used: SCOPE });
    expect(seen).toMatchObject({ caller_class: 'external_agent', audit_row_id: 'row-1' });
    expect(outcomes).toEqual([['row-1', 'executed', '2xx']]);
  });

  it.each([['with a scope', gate()], ['without one', callerConsent({ reportOutcome: true })]])(
    'answers a presence gate behind it %s, on the same row', async (_name, outer) => {
      let seen: any;
      verdict = { presence: { verified: true, method: 'webauthn' } };
      expect(await call([outer, requirePresence()], (req, res) => { seen = (req as any).agentAdmit; res.json({}); })).toBe(200);
      expect(verifies).toHaveLength(1);
      expect(seen.audit_row_id).toBe('row-1');
      verdict = {};
      expect(await call([outer, requirePresence()])).toBe(403);
      expect(verifies).toHaveLength(2);
    });

  it.each([['without a scope', callerConsent()], ['with one', gate()]])(
    'a presence gate last keeps the row and the confirmation of the scope gate (consent gate %s)', async (_name, outer) => {
      let seen: any;
      const plain = global.fetch;
      global.fetch = (async (url: any, init: any) => {
        const summary = JSON.parse(init.body).action_summary;
        verdict = { presence: { verified: true }, ...(summary ? { action_confirmation: { action_session_id: 'asess_1', consumed: true } } : {}) };
        return plain(url, init);
      }) as any;
      const pay = requireScope(SCOPE, { actionSummary: 'Pay Alex $50' });
      expect(await call([outer, pay, requirePresence()], (req, res) => { seen = (req as any).agentAdmit; res.json({}); })).toBe(200);
      expect(verifies).toHaveLength(2);
      expect(seen).toMatchObject({ audit_row_id: 'row-2', action_confirmation: { action_session_id: 'asess_1' } });
    });

  describe.each([['requireScope', requireScope], ['requireScopeIfAgent', requireScopeIfAgent]] as const)('%s with a call of its own', (_n, scopeGate) => {
    const pay = scopeGate(SCOPE, { actionSummary: 'Pay Alex $50' });
    const facts = { presence: { verified: true }, action_confirmation: { action_session_id: 'asess_1', consumed: true } };
    let seen: any;
    const keep: RequestHandler = (req, res) => { seen = (req as any).agentAdmit; res.json({}); };

    it.each([['last', []], ['before a presence gate', [requirePresence()]]])(
      '%s keeps the class and the group decision of the consent gate', async (_where, further) => {
        verdict = facts;
        group = { granted: true, source: 'group_setting' };
        expect(await call([callerConsent({ scopeGroup: 'money' }), pay, ...further], keep)).toBe(200);
        expect(verifies).toHaveLength(2);
        expect(checks).toHaveLength(1);
        expect(seen).toMatchObject({
          auth_type: 'agent', caller_class: 'external_agent', consent: { granted: true, source: 'group_setting' },
          audit_row_id: 'row-2', action_confirmation: { action_session_id: 'asess_1' },
        });
      });

    it.each([
      ['another owner', { user_id: 'u2' }, [401, 'invalid_token']],
      ['another owner without the scope', { user_id: 'u2', scopes: [] }, [401, 'invalid_token']],
      ['a refusal of its own', { consent: { granted: false, source: 'late' } }, [403, 'consent_not_granted']],
      ['a refusal without the scope', { consent: { granted: false, source: 'late' }, scopes: [] }, [403, 'consent_not_granted']],
    ])('ends the call for %s, before a scope answer', async (_what, changed, expected) => {
      const plain = global.fetch;
      global.fetch = (async (url: any, init: any) => {
        verdict = JSON.parse(init.body).action_summary ? { scopes: [SCOPE], ...changed } : {};
        return plain(url, init);
      }) as any;
      group = { granted: true, source: 'group_setting' };
      seen = undefined;
      let said: any;
      const listen: RequestHandler = (_req, res, next) => {
        const json = res.json.bind(res);
        res.json = (body: any) => { said = body; return json(body); };
        next();
      };
      expect([await call([listen, callerConsent({ scopeGroup: 'money' }), pay], keep), said.error]).toEqual(expected);
      expect(said).not.toHaveProperty('granted_scopes');
      expect(verifies.map((v) => v.consent_first)).toEqual([true, true]);
      expect(seen).toBeUndefined();
    });

    it('takes nothing over for another token of the same owner', async () => {
      group = { granted: true, source: 'group_setting' };
      const swap: RequestHandler = (req, _res, next) => { req.headers.authorization = 'Bearer ag_at_y'; next(); };
      expect(await call([callerConsent({ scopeGroup: 'money' }), swap, pay], keep)).toBe(200);
      expect(verifies.map((v) => v.token)).toEqual(['ag_at_x', 'ag_at_y']);
      expect(seen.caller_class).toBeUndefined();
      expect(seen.consent).toMatchObject({ source: 'setting' });
    });

    it('adds no class without a consent gate in front', async () => {
      expect(await call([pay], keep)).toBe(200);
      expect(seen).not.toHaveProperty('caller_class');
      expect(verifies[0]).not.toHaveProperty('consent_first');
    });
  });

  it.each([['resolveAuth', () => resolveAuth()], ['requirePresence', () => requirePresence()]])(
    '%s behind a consent gate keeps the class and the group decision', async (_name, make) => {
      let seen: any;
      verdict = { presence: { verified: true } };
      group = { granted: true, source: 'group_setting' };
      const digest = { 'X-AgentAdmit-Action-Attestation': 'asess_1' };
      const change: RequestHandler = (req, _res, next) => { delete req.headers['x-agentadmit-action-attestation']; next(); };
      expect(await call([callerConsent({ scopeGroup: 'money' }), change, make()], (req, res) => {
        seen = (req as any).agentAdmit; res.json({});
      }, undefined, false, digest)).toBe(200);
      expect(verifies).toHaveLength(2);
      expect(seen).toMatchObject({ caller_class: 'external_agent', consent: { source: 'group_setting' }, audit_row_id: 'row-2' });
    });

  it.each([['resolveAuth', () => resolveAuth()], ['requirePresence', () => requirePresence()]])(
    '%s behind a consent gate ends the call when its own answer refuses consent or names another owner', async (_name, make) => {
      for (const [changed, expected] of [[{ consent: { granted: false, source: 'late' } }, 403], [{ user_id: 'u2' }, 401]] as const) {
        verdict = { presence: { verified: true } };
        const change: RequestHandler = (req, _res, next) => {
          delete req.headers['x-agentadmit-action-attestation'];
          verdict = { ...verdict, ...changed };
          next();
        };
        const ran = jest.fn();
        expect(await call([callerConsent(), change, make()], (_req, res) => { ran(); res.json({}); },
          undefined, false, { 'X-AgentAdmit-Action-Attestation': 'asess_1' })).toBe(expected);
        expect(ran).not.toHaveBeenCalled();
      }
    });

  it('a scope gate without a consent gate in front goes by the scope alone, as before', async () => {
    verdict = { consent: { granted: false, source: 'setting' } };
    expect(await call([requireScope(SCOPE)])).toBe(200);
  });

  it('an agent-only scope gate behind the consent gate refuses a caller without a token', async () => {
    for (const authorization of ['', 'Bearer session']) {
      expect(await call([callerConsent({ requiredScope: SCOPE }), requireScope(SCOPE)], undefined, authorization)).toBe(401);
    }
    expect(verifies).toEqual([]);
  });

  it('reports its own row by the status of a refusal behind it, here a 503', async () => {
    const down: RequestHandler = (_req, res) => { res.status(503).json({}); };
    expect(await call([gate(), down])).toBe(503);
    expect(outcomes).toEqual([['row-1', 'unknown', '5xx']]);
  });

  it('reports its own row as failed when a gate behind it refuses, and only a refusing gate reports nothing', async () => {
    verdict = { scopes: [SCOPE] };
    expect(await call([gate(), requireScope('delete:x', { reportOutcome: true })])).toBe(403);
    expect(verifies).toHaveLength(2);
    expect(outcomes).toEqual([['row-1', 'failed', '4xx']]);
  });

  it.each([
    ['another scope', [gate(), requireScope('delete:x')]],
    ['a scope the gate did not name', [callerConsent(), requireScope('delete:x')]],
    ['an action summary', [gate(), requireScope(SCOPE, { actionSummary: 'Pay Alex $50' })]],
  ])('verifies itself when it declares %s', async (_name, gates) => {
    await call(gates);
    expect(verifies).toHaveLength(2);
  });

  it('verifies again for a changed token, and after the response ended', async () => {
    let kept: any;
    const swap: RequestHandler = (req, _res, next) => { req.headers.authorization = 'Bearer ag_at_other'; next(); };
    await call([gate(), swap, requireScope(SCOPE)], (req, res) => { kept = { req, res }; res.json({}); });
    expect(verifies.map((v) => v.token)).toEqual(['ag_at_x', 'ag_at_other']);

    verifies = [];
    await call([gate()], (req, res) => { kept = { req, res }; res.json({}); });
    const next = jest.fn();
    await requireScope(SCOPE)(kept.req, kept.res, next);
    expect(verifies).toHaveLength(2);
    expect(next).not.toHaveBeenCalled();
  });
});

describe('a call that ended while a gate was waiting', () => {
  const ways: [string, (res: any) => void][] = [
    ['the client left', (res) => { res.destroy(); }],
    ['a timeout answered', (res) => { res.status(504).end(); }],
  ];
  const denied = () => { consent = { ...consent, granted: false }; group = { granted: false }; };
  const refused = () => { verdict = { error: 'insufficient_scope' }; };
  const lacking = () => { verdict = { scopes: ['read:x'] }; };
  const unproven = () => { verdict = { presence: { verified: false } }; };
  const gates: [string, () => RequestHandler, string, () => void][] = [
    ['callerConsent', () => gate(), 'token', denied],
    ['callerConsent, at the group check', () => gate({ scopeGroup: 'g' }), 'app_user_id', denied],
    ['callerConsent for in-app AI', () => callerConsent({
      classifyNonAgent: () => 'in_app_ai', resolveDataOwnerId: () => 'u1',
    }), 'app_user_id', denied],
    ['callerConsent for a person', () => callerConsent({ gateHuman: true, resolveDataOwnerId: () => 'u1' }), 'app_user_id', denied],
    ['requireScope', () => requireScope(SCOPE, { reportOutcome: true }), 'token', refused],
    ['requireScopeIfAgent', () => requireScopeIfAgent(SCOPE), 'token', refused],
    ['requireScope, not granted', () => requireScope(SCOPE), 'token', lacking],
    ['requireScopeIfAgent, not granted', () => requireScopeIfAgent(SCOPE), 'token', lacking],
    ['requirePresence', () => requirePresence(), 'token', unproven],
    ['resolveAuth', () => resolveAuth(), 'token', refused],
  ];
  const cases = ways.flatMap(([way, end]) => gates.flatMap(([name, make, at, refuse]) =>
    ['allowed', 'refused', 'failed'].map((then) => [name, way, then, end, make, at, refuse] as const)));

  it.each(cases)('%s: %s, then the hosted answer is %s', async (name, _way, then, end, make, at, refuse) => {
    verdict = { presence: { verified: true } };
    const hosted = global.fetch;
    let current: any;
    let waited = false;
    let threw: unknown;
    let ran = false;
    let sentAfter = 0;
    let settle: () => void;
    const settled = new Promise<void>((resolve) => { settle = resolve; });
    global.fetch = (async (url: any, init: any) => {
      if (at in JSON.parse(init.body)) {
        end(current.res);
        await new Promise((resolve) => setTimeout(resolve, 20)); // finish and close have fired
        waited = true;
        current.res.json = () => { sentAfter += 1; };
        if (then === 'failed') throw new Error('hosted is down');
        if (then === 'refused') refuse();
      }
      return hosted(url, init);
    }) as any;
    const watched: RequestHandler = async (req, res, next) => {
      current = { req, res };
      try { await (make() as any)(req, res, next); } catch (err) { threw = err; } finally { settle(); }
    };
    const person = name.endsWith('AI') || name.endsWith('person');
    await call([watched], () => { ran = true; }, person ? 'Bearer session' : undefined).catch(() => undefined);
    await settled;
    expect({ waited, ran, sentAfter, threw }).toEqual({ waited: true, ran: false, sentAfter: 0, threw: undefined });
    expect(outcomes).toEqual([]);
  });
});

it.each([[{}], [{ writableEnded: false }], [{ destroyed: false }]])(
  'keeps no record for a response that cannot say it is live: %j', async (res: any) => {
    const req: any = { headers: { authorization: 'Bearer ag_at_x' }, path: '/x', method: 'POST' };
    let passed = 0;
    await gate({ reportOutcome: false })(req, res, () => { passed += 1; });
    await requireScope(SCOPE)(req, res, () => { passed += 1; });
    expect([passed, verifies.length]).toEqual([2, 2]);
  });

it.each(['finish', 'close'])('lets go of the record at %s', async (event) => {
  const deleted = jest.spyOn(WeakMap.prototype, 'delete');
  const { EventEmitter } = await import('events');
  const res: any = Object.assign(new EventEmitter(), { writableEnded: false, destroyed: false });
  const req: any = { headers: { authorization: 'Bearer ag_at_x' }, path: '/x', method: 'POST' };
  await gate({ reportOutcome: false })(req, res, () => undefined);
  res.emit(event);
  expect(deleted).toHaveBeenCalledWith(req);
  await requireScope(SCOPE)(req, res, () => undefined); // the flags still say live
  expect(verifies).toHaveLength(2);
});

/** A response whose flags the test sets; no event fires unless the test emits it. */
async function handMade() {
  const { EventEmitter } = await import('events');
  const res: any = Object.assign(new EventEmitter(), { writableEnded: false, destroyed: false, json: jest.fn() });
  res.status = () => res;
  const req: any = { headers: { authorization: 'Bearer ag_at_x' }, path: '/x', method: 'POST' };
  return { req, res, next: jest.fn() };
}

it.each(['writableEnded', 'destroyed'])('%s alone ends the record and stops the chain', async (flag) => {
  const { req, res, next } = await handMade();
  await gate()(req, res, next);
  expect(next).toHaveBeenCalledTimes(1);
  res[flag] = true; // no event has fired yet
  await requireScope(SCOPE)(req, res, next);
  await gate()(req, res, next);
  expect(next).toHaveBeenCalledTimes(1);
  expect(res.json).not.toHaveBeenCalled();
  verifies = [];
  await requireScope(SCOPE)(req, (await handMade()).res, next); // a live response is another call
  expect(verifies).toHaveLength(1);
});

it.each([['requireScope', requireScope], ['requireScopeIfAgent', requireScopeIfAgent]])(
  '%s stops when the response ended while the access log was written', async (_name, make) => {
    const { req, res, next } = await handMade();
    jest.spyOn(storage, 'logAccess').mockImplementation(async () => { res.writableEnded = true; });
    await make(SCOPE)(req, res, next);
    expect(next).not.toHaveBeenCalled();
    expect(res.json).not.toHaveBeenCalled();
  });

describe('a wait on the app\'s own code that outlives the response', () => {
  const person = async () => {
    const made = await handMade();
    made.req.headers.authorization = 'Bearer session';
    return made;
  };
  const during = <T>(res: any, then: () => T) => async () => {
    await new Promise((resolve) => setTimeout(resolve, 1));
    res.writableEnded = true;
    return then();
  };
  const boom = (): any => { throw new Error('lookup'); };
  const quiet = (made: any) => {
    expect(made.next).not.toHaveBeenCalled();
    expect(made.res.json).not.toHaveBeenCalled();
    expect(checks).toEqual([]);
  };

  it.each([['success', () => 'u1'], ['rejection', boom]])('resolveAuth at the token verifier: %s', async (_n, then) => {
    const made = await person();
    const lookup = jest.spyOn(storage, 'getUser').mockResolvedValue({ user_id: 'u1' } as any);
    setUserVerifier(during(made.res, then) as any);
    await resolveAuth()(made.req, made.res, made.next);
    quiet(made);
    expect(lookup).not.toHaveBeenCalled();
  });

  it.each([['a user', () => ({ user_id: 'u1' })], ['no user', () => null], ['rejection', boom]])(
    'resolveAuth at the user lookup: %s', async (_n, then) => {
      const made = await person();
      setUserVerifier(() => 'u1');
      jest.spyOn(storage, 'getUser').mockImplementation(during(made.res, then) as any);
      await resolveAuth()(made.req, made.res, made.next);
      quiet(made);
    });

  const paths: [string, any][] = [['in-app AI', { classifyNonAgent: () => 'in_app_ai' }], ['a person', { gateHuman: true }]];
  it.each(paths.flatMap(([name, more]) => ([['an owner', () => 'u1'], ['no owner', () => ''], ['rejection', boom]] as const)
    .map(([what, then]) => [name, what, more, then] as const)))('callerConsent for %s at the owner lookup: %s', async (_a, _b, more, then) => {
    const made = await person();
    await callerConsent({ ...more, resolveDataOwnerId: during(made.res, then) as any })(made.req, made.res, made.next);
    quiet(made);
  });

  it.each(paths.flatMap(([name, more]) => [new Error('db'), undefined, 'route', 'router', Object.create(null)].map((thrown, i) => [name, i, more, thrown] as const)))(
    'callerConsent for %s hands a rejected owner lookup (%i) to the error handler', async (_n, _i, more, thrown) => {
      let ran = false;
      const resolveDataOwnerId = () => Promise.reject(thrown);
      expect(await call([callerConsent({ ...more, resolveDataOwnerId })], () => { ran = true; }, 'Bearer session')).toBe(500);
      expect([ran, checks]).toEqual([false, []]);
    });

  it('does not verify again when the response ended during a rate-limit wait', async () => {
    const waits = jest.spyOn(global, 'setTimeout');
    jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    jest.spyOn(Math, 'random').mockReturnValue(0);
    for (const make of [() => gate(), () => requireScope(SCOPE), () => requireScopeIfAgent(SCOPE), () => requirePresence(), () => resolveAuth()]) {
      const made = await handMade();
      let sent = 0;
      global.fetch = (async () => {
        sent += 1;
        setTimeout(() => { made.res.writableEnded = true; }, 1);
        return new Response('{}', { status: 429, headers: { 'Retry-After': '0.03' } });
      }) as any;
      await make()(made.req, made.res, made.next);
      expect(sent).toBe(1);
      quiet(made);
    }
    expect(waits).toHaveBeenCalled();
  });
});

describe('an answer of classifyNonAgent that is no class', () => {
  it.each([[undefined], ['robot'], [Promise.resolve('robot')]])('%s passes as a person and is logged once', async (value) => {
    const log = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    const one = callerConsent({ classifyNonAgent: () => value as any });
    let seen: any;
    for (let i = 0; i < 2; i += 1) {
      expect(await call([one], (req, res) => { seen = (req as any).agentAdmit; res.json({}); }, 'Bearer session')).toBe(200);
    }
    expect(seen).toEqual({ auth_type: 'user', caller_class: 'human_session' });
    expect(log).toHaveBeenCalledTimes(1);
    expect(log.mock.calls[0][0]).toContain('classifyNonAgent');
    expect(log.mock.calls[0][0]).not.toContain('robot');
  });

  it('says nothing for the two classes', async () => {
    const log = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    await call([callerConsent({ classifyNonAgent: () => 'human_session' })], undefined, 'Bearer session');
    await call([callerConsent({ classifyNonAgent: () => 'in_app_ai', resolveDataOwnerId: () => 'u1' })], undefined, 'Bearer session');
    expect(log).not.toHaveBeenCalled();
  });

  it('never makes a person of a caller it calls an external agent', async () => {
    expect(await call([callerConsent({ classifyNonAgent: () => 'external_agent' as any })], undefined, 'Bearer session')).toBe(401);
  });

  it.each([[new Error('x')], [undefined], ['route'], [Object.create(null)]].flatMap(([thrown]) =>
    [() => { throw thrown; }, () => Promise.reject(thrown)]).map((fn, i) => [i, fn] as const),
  )('hands a thrown or rejected reason (%i) to the error handler', async (_i, classifyNonAgent) => {
    let ran = false;
    expect(await call([callerConsent({ classifyNonAgent: classifyNonAgent as any })], () => { ran = true; }, 'Bearer session')).toBe(500);
    expect(ran).toBe(false);
  });

  it('keeps what the app threw as the cause', async () => {
    const { req, res, next } = await handMade();
    req.headers = {};
    const thrown = { code: 7 };
    await callerConsent({ classifyNonAgent: () => { throw thrown; } })(req, res, next);
    expect(next.mock.calls[0][0]).toMatchObject({ message: 'classifyNonAgent failed', cause: thrown });
    expect(JSON.stringify(next.mock.calls[0][0])).toBe('{}');
  });

  it('hands over a reason that cannot even be looked at', async () => {
    const { req, res, next } = await handMade();
    req.headers = {};
    const { proxy, revoke } = Proxy.revocable({}, {});
    revoke();
    await callerConsent({ classifyNonAgent: () => { throw proxy; } })(req, res, next);
    expect(next).toHaveBeenCalledTimes(1);
    expect(next.mock.calls[0][0].message).toBe('classifyNonAgent failed');
  });

  it.each([[true, 200], [false, 403]])('waits for an async classifier: in-app AI, granted %s', async (granted, status) => {
    group = { granted };
    const classifyNonAgent = (async () => 'in_app_ai') as any;
    let seen: any;
    expect(await call([callerConsent({ classifyNonAgent, resolveDataOwnerId: () => 'u1' })], (req, res) => {
      seen = (req as any).agentAdmit.caller_class;
      res.json({});
    }, 'Bearer session')).toBe(status);
    expect(seen).toBe(granted ? 'in_app_ai' : undefined);
    expect(checks).toHaveLength(1);
  });

  it.each([['an answer', async () => 'human_session'], ['a rejection', async () => { throw new Error('x'); }]])(
    'stops when the response ended during an async classifier: %s', async (_n, then) => {
      const { req, res, next } = await handMade();
      req.headers = {};
      await callerConsent({ classifyNonAgent: (() => { res.writableEnded = true; return then(); }) as any })(req, res, next);
      expect(next).not.toHaveBeenCalled();
    });
});

it.each([[false], [true]])('is not steered by an app that edits req.agentAdmit, at any gate (own user record: %s)', async (own) => {
  if (own) jest.spyOn(storage, 'getUser').mockImplementation(async () => ({ user_id: 'u1' }) as any);
  const seen: any[] = [];
  const logged = jest.spyOn(storage, 'logAccess');
  const edit: RequestHandler = (req, _res, next) => {
    const aa = (req as any).agentAdmit;
    seen.push(JSON.parse(JSON.stringify({ scopes: aa.scopes, connection: aa.connection, row: aa.audit_row_id, consent: aa.consent, ...(own ? {} : { user: aa.user }) })));
    aa.audit_row_id = 'another-row';
    aa.scopes.length = 0;
    aa.connection.connection_id = 'another-connection';
    aa.connection.agent_label = 'Another';
    aa.consent.granted = false;
    aa.user.user_id = 'another-user';
    next();
  };
  const scope = () => requireScope(SCOPE, { reportOutcome: true });
  await call([gate(), edit, scope(), edit, scope(), edit]);
  expect(verifies).toHaveLength(1);
  expect(seen).toHaveLength(3);
  for (const view of seen) {
    expect(view).toEqual({
      scopes: [SCOPE, 'delete:x'], row: 'row-1', consent: expect.objectContaining({ granted: true }), ...(own ? {} : { user: { user_id: 'u1' } }),
      connection: { connection_id: 'c1', scopes: [SCOPE, 'delete:x'], agent_label: 'Unknown Agent' },
    });
  }
  expect(logged.mock.calls.map(([row]: any) => [row.connection_id, row.user_id, row.agent_label]))
    .toEqual([['c1', 'u1', 'Unknown Agent'], ['c1', 'u1', 'Unknown Agent']]);
  expect(outcomes).toEqual([['row-1', 'executed', '2xx']]);
});

it('hands every gate the app\'s own user record, not a copy', async () => {
  class User { user_id = 'u1'; greet() { return 'hi'; } }
  const user = new User();
  jest.spyOn(storage, 'getUser').mockResolvedValue(user as any);
  let seen: any;
  await call([gate(), requireScope(SCOPE)], (req, res) => { seen = (req as any).agentAdmit.user; res.json({}); });
  expect(seen).toBe(user);
});

describe('a gate with a scope group', () => {
  it.each([
    // inline verdict, the group's own answer, status, groups asked
    [true, { granted: true }, 200, ['g']],
    [true, { granted: false }, 403, ['g']],
    ...[{ granted: 'true' }, { granted: 'false' }, {}, null, [], 'yes', 'down'].map((bad) => [true, bad, 503, ['g']] as any),
    [false, { granted: true }, 403, []],
    [undefined, { granted: true }, 200, ['g']],
    [undefined, { granted: false }, 403, ['g']],
  ])('inline %s, group %j: %i', async (inline, own, status, asked) => {
    consent = inline === undefined ? undefined : { ...consent, granted: inline };
    group = own;
    expect(await call([gate({ scopeGroup: 'g' })])).toBe(status);
    expect(checks.map((c) => [c.app_user_id, c.caller_class, c.scope_group])).toEqual(asked.map((g: string) => ['u1', 'external_agent', g]));
  });

  it('asks nothing more without a group', async () => {
    expect(await call([gate()])).toBe(200);
    expect(checks).toEqual([]);
  });

  it('asks for the hosted owner, whatever the app\'s user record holds', async () => {
    jest.spyOn(storage, 'getUser').mockResolvedValue({ _id: 7 } as any);
    expect(await call([gate({ scopeGroup: 'g' })])).toBe(200);
    expect(checks[0].app_user_id).toBe('u1');
  });

  it.each([
    ['in-app AI', { classifyNonAgent: () => 'in_app_ai' as const }], ['a person', { gateHuman: true }],
  ])('takes no answer without a verdict for %s either', async (_name, more) => {
    for (const bad of [{ granted: 'false' }, {}, null]) {
      group = bad;
      expect(await call([callerConsent({ ...more, resolveDataOwnerId: () => 'u1' })], undefined, 'Bearer session')).toBe(503);
    }
  });
});

it.each([
  ['has only its own id', () => ({ _id: 7 })],
  ['throws at the lookup field', () => Object.defineProperty({}, 'user_id', { enumerable: true, get() { throw new Error('lazy'); } })],
])('logs the verified owner when the app\'s user record %s', async (_name, record) => {
  jest.spyOn(storage, 'getUser').mockResolvedValue(record() as any);
  const logged = jest.spyOn(storage, 'logAccess');
  expect(await call([gate(), requireScope(SCOPE)])).toBe(200);
  expect(await call([requireScope(SCOPE)])).toBe(200);
  expect(logged.mock.calls.map(([row]: any) => row.user_id)).toEqual(['u1', 'u1']);
});

it('checkConsent itself gives only a verdict', async () => {
  for (const bad of [{ granted: 'false' }, { granted: 1 }, {}, null, 'yes']) {
    group = bad;
    await expect(checkConsent({ appUserId: 'u1', callerClass: 'in_app_ai' })).rejects.toThrow('without a verdict');
  }
});

describe('the bearer scheme name', () => {
  it.each(['bearer ag_at_x', 'BEARER ag_at_x', 'Bearer  ag_at_x'])('%s is an agent', async (authorization) => {
    consent = { ...consent, granted: false };
    expect(await call([gate()], undefined, authorization)).toBe(403);
    expect(verifies).toHaveLength(1);
  });
});
