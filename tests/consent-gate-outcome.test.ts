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
import { callerConsent } from '../src/callerConsent';
import { requireScope } from '../src/auth';

const SCOPE = 'write:x';
const realFetch = global.fetch;

let verifies: any[];
let outcomes: any[];
let consent: any;
let outcomeStatus: number;

beforeEach(() => {
  const path = join(mkdtempSync(join(tmpdir(), 'aa-node-gate-outcome-')), 'agentadmit.yaml');
  writeFileSync(path, [
    'app_id: app_test', 'app_name: Test App', 'api_key: aa_test_dummy', 'api_base_url: http://localhost',
    'storage:', '  backend: memory', 'scopes:', `  - name: ${SCOPE}`, '    description: Write x',
    '    category: X', '    role: user',
  ].join('\n'));
  loadConfig(path);
  verifies = [];
  outcomes = [];
  consent = { caller_class: 'external_agent', granted: true, source: 'setting', evaluated_at: 'x' };
  outcomeStatus = 201;
  global.fetch = (async (url: any, init: any) => {
    const body = JSON.parse(init.body);
    const answer = (data: unknown, status = 200) =>
      new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } });
    if (body.token) {
      verifies.push(body);
      return answer({
        active: true, user_id: 'u1', connection_id: 'c1', scopes: consent.granted ? [SCOPE, 'delete:x'] : [],
        consent, ...(consent.granted ? { audit_row_id: `row-${verifies.length}` } : {}),
      });
    }
    outcomes.push([String(url).split('/').slice(-2)[0], body.outcome, body.status_class]);
    return answer({ error: 'refused' }, outcomeStatus);
  }) as any;
});
afterEach(() => { global.fetch = realFetch; jest.restoreAllMocks(); });

async function call(
  gates: RequestHandler[],
  handler: RequestHandler = (_req, res) => { res.status(200).json({ ok: true }); },
  authorization: string | undefined = 'Bearer ag_at_x',
  abortAfterFirstByte = false,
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
        headers: { 'Content-Type': 'application/json', ...(authorization ? { Authorization: authorization } : {}) },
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

  it.each([
    ['another scope', requireScope('delete:x')],
    ['an action summary', requireScope(SCOPE, { actionSummary: 'Pay Alex $50' })],
  ])('verifies itself when it declares %s', async (_name, inner) => {
    await call([gate(), inner]);
    expect(verifies).toHaveLength(2);
  });

  it('verifies again for a changed token, and after the response ended', async () => {
    let kept: any;
    const swap: RequestHandler = (req, _res, next) => { req.headers.authorization = 'Bearer ag_at_other'; next(); };
    await call([gate(), swap, requireScope(SCOPE)], (req, res) => { kept = { req, res }; res.json({}); });
    expect(verifies.map((v) => v.token)).toEqual(['ag_at_x', 'ag_at_other']);

    verifies = [];
    await call([gate()], (req, res) => { kept = { req, res }; res.json({}); });
    await new Promise<void>((resolve) => { void requireScope(SCOPE)(kept.req, kept.res, () => resolve()); });
    expect(verifies).toHaveLength(2);
  });
});

describe('a call that ended while it was being verified', () => {
  it.each([
    ['the client left', (res: any) => { res.destroy(); }],
    ['a timeout answered', (res: any) => { res.status(504).end(); }],
  ])('keeps no record when %s', async (_name, end) => {
    let after = -1;
    const hosted = global.fetch;
    let current: any;
    global.fetch = (async (url: any, init: any) => {
      if (verifies.length === 0 && JSON.parse(init.body).token) {
        end(current.res);
        await new Promise((resolve) => setTimeout(resolve, 20)); // finish and close have fired
      }
      return hosted(url, init);
    }) as any;
    const done = new Promise<void>((resolve) => {
      void call([
        (req, res, next) => { current = { req, res }; next(); },
        gate({ reportOutcome: false }),
        requireScope(SCOPE),
      ], () => { after = verifies.length; resolve(); }).catch(() => undefined);
    });
    await done;
    expect(after).toBe(2);
    await new Promise((resolve) => setTimeout(resolve, 60));
  });
});

it('keeps no record it cannot see the end of (a hand-made response object)', async () => {
  const req: any = { headers: { authorization: 'Bearer ag_at_x' }, path: '/x', method: 'POST' };
  const res: any = {};
  await gate({ reportOutcome: false })(req, res, () => undefined);
  await requireScope(SCOPE)(req, res, () => undefined);
  expect(verifies).toHaveLength(2);
});

it('is not steered by an app that edits req.agentAdmit', async () => {
  let seen: any;
  const edit: RequestHandler = (req, _res, next) => {
    const aa = (req as any).agentAdmit;
    aa.audit_row_id = 'another-row';
    aa.scopes.length = 0;
    next();
  };
  await call([gate(), edit, requireScope(SCOPE, { reportOutcome: true })], (req, res) => {
    seen = (req as any).agentAdmit;
    res.json({});
  });
  expect(seen.scopes).toContain(SCOPE);
  expect(verifies).toHaveLength(1);
  expect(outcomes).toEqual([['row-1', 'executed', '2xx']]);
});

describe('the bearer scheme name', () => {
  it.each(['bearer ag_at_x', 'BEARER ag_at_x', 'Bearer  ag_at_x'])('%s is an agent', async (authorization) => {
    consent = { ...consent, granted: false };
    expect(await call([gate()], undefined, authorization)).toBe(403);
    expect(verifies).toHaveLength(1);
  });
});
