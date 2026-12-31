/** The Quick Start example and configuration file of the README, run as printed. */

import { mkdtempSync, readFileSync, writeFileSync } from 'fs';
import { request, Server } from 'http';
import { AddressInfo } from 'net';
import { tmpdir } from 'os';
import { join } from 'path';

const README = readFileSync(join(__dirname, '..', 'README.md'), 'utf-8');
const block = (heading: string, language: string): string =>
  README.split(`\n## ${heading}\n`)[1].split('\n## ')[0].split('```' + language + '\n')[1].split('```')[0];

const realFetch = global.fetch;
const cwd = process.cwd();
let verifies: any[];
let outcomes: any[];
let granted: boolean;
let inline: boolean; // the verify answer carries the consent verdict
let ledger: number; // the status of the Consent Ledger
let scopes: string[];

beforeEach(() => {
  process.chdir(mkdtempSync(join(tmpdir(), 'aa-readme-')));
  writeFileSync('agentadmit.yaml', block('Configuration', 'yaml'));
  verifies = [];
  outcomes = [];
  granted = true;
  inline = true;
  ledger = 200;
  scopes = ['read:orders', 'create:orders'];
  global.fetch = (async (_url: any, init: any) => {
    const body = JSON.parse(init.body);
    if (body.app_user_id) return new Response(JSON.stringify({ granted, source: 'user' }), { status: ledger });
    if (!body.token) {
      outcomes.push([body.outcome, body.status_class]);
      return new Response(JSON.stringify({ outcome_row_id: 'o1', outcome: body.outcome }), { status: 201 });
    }
    verifies.push(body);
    return new Response(JSON.stringify({
      active: true, user_id: 'u1', connection_id: 'c1', scopes,
      ...(inline ? { consent: { caller_class: 'external_agent', granted, source: 'user' } } : {}), audit_row_id: `row-${verifies.length}`,
    }));
  }) as any;
});
afterEach(() => { global.fetch = realFetch; process.chdir(cwd); });

async function call(method: string, agent: boolean, signedIn: any = null): Promise<[number, string]> {
  const load = (name: string) => (name === '@agentadmit/sdk' ? require('../src/index') : require(name));
  const app = new Function(
    'require', 'getUserFromSession', 'getOrdersFor', 'createOrderFor',
    `${block('Quick Start', 'javascript')}\nreturn app;`,
  )(load, async () => signedIn, async (owner: string) => [owner], async (owner: string, order: any) => ({ owner, order }));
  const server: Server = await new Promise((resolve) => { const s = app.listen(0, () => resolve(s)); });
  try {
    return await new Promise((resolve, reject) => {
      const req = request({
        port: (server.address() as AddressInfo).port, path: '/api/orders', method,
        headers: { 'Content-Type': 'application/json', ...(agent ? { Authorization: 'Bearer ag_at_x' } : {}) },
      }, (res) => {
        let text = '';
        res.on('data', (part) => { text += part; });
        res.on('end', () => setImmediate(() => resolve([res.statusCode!, text])));
      });
      req.on('error', reject);
      req.end(method === 'POST' ? '{"item":"x"}' : undefined);
    });
  } finally {
    server.close();
  }
}

test('an agent reads and writes as the user in its token, and only the write is reported', async () => {
  expect(await call('GET', true)).toEqual([200, '{"orders":["u1"]}']);
  expect(outcomes).toEqual([]);
  expect(await call('POST', true)).toEqual([201, '{"owner":"u1","order":{"item":"x"}}']);
  expect(verifies.map((v) => v.scope_used)).toEqual(['read:orders', 'create:orders']);
  expect(outcomes).toEqual([['executed', '2xx']]);
});

test('an agent whose data owner switched external agents off is refused', async () => {
  granted = false;
  for (const method of ['GET', 'POST']) {
    const [status, body] = await call(method, true);
    expect([status, JSON.parse(body).error]).toEqual([403, 'consent_not_granted']);
  }
  expect(verifies.map((v) => v.consent_first)).toEqual([true, true]);
  expect(outcomes).toEqual([]);
});

test("a person goes by the app's own sign-in", async () => {
  expect((await call('GET', false))[0]).toBe(401);
  expect(await call('GET', false, { user_id: 'p1' })).toEqual([200, '{"orders":["p1"]}']);
  expect(verifies).toEqual([]);
});

test('the Next.js example answers an agent by consent, then scope, and says when the ledger is down', async () => {
  const { transpileModule, ModuleKind, ScriptTarget } = require('typescript');
  const { outputText } = transpileModule(block('Next.js API Routes', 'typescript'), {
    compilerOptions: { module: ModuleKind.CommonJS, target: ScriptTarget.ES2022 },
  });
  const module = { exports: {} as any };
  jest.resetModules(); // the example sets the SDK up itself
  const setup = jest.spyOn(require('../src/index'), 'setStorage');
  new Function('require', 'exports', 'getOrders', outputText)(() => require('../src/index'), module.exports, async (owner: string) => [owner]);
  expect(setup).toHaveBeenCalledTimes(1);
  expect(require('../src/index').getConfig().app_id).toBeTruthy();
  const ask = async (authorization?: string) => {
    let said: any = 'the regular user path';
    const res = { status: (code: number) => ({ json: (body: any) => { said = [code, body.error]; } }), json: (body: any) => { said = body; } };
    await module.exports.default({ method: 'GET', headers: { authorization } }, res);
    return said;
  };
  for (const scheme of ['Bearer ', 'bearer ', 'Bearer  ']) expect(await ask(`${scheme}ag_at_x`)).toEqual({ orders: ['u1'] });
  expect(verifies[0]).toMatchObject({ scope_used: 'read:orders', consent_first: true });
  for (const other of [undefined, 'Bearer session']) expect(await ask(other)).toBe('the regular user path');
  scopes = ['create:orders'];
  expect(await ask('Bearer ag_at_x')).toEqual([403, 'insufficient_scope']);
  scopes = ['read:orders'];
  inline = false;
  expect(await ask('Bearer ag_at_x')).toEqual({ orders: ['u1'] });
  ledger = 503;
  expect(await ask('Bearer ag_at_x')).toEqual([503, 'consent_unavailable']);
  ledger = 200;
  granted = false;
  for (inline of [false, true]) expect(await ask('Bearer ag_at_x')).toEqual([403, 'consent_not_granted']);
});

test('the MCP example declares the scope, asks for consent first and runs only a permitted call', async () => {
  const ran: string[] = [];
  const handleToolCall = new Function(
    'require', 'SCOPE_MAP', 'TOOL_HANDLERS', `${block('MCP Server Integration', 'javascript')}\nreturn handleToolCall;`,
  )(() => require('../src/index'), { list: 'read:orders', wipe: 'delete:orders' }, { list: (_a: any, ctx: any) => ran.push(ctx.app_user_id) });
  require('../src/index').loadConfig('agentadmit.yaml');
  require('../src/index').setStorage(new (require('../src/index').MemoryStorage)());
  await handleToolCall('list', { agentadmit_token: 'ag_at_x' });
  expect(verifies[0]).toMatchObject({ scope_used: 'read:orders', consent_first: true });
  await expect(handleToolCall('wipe', { agentadmit_token: 'ag_at_x' })).rejects.toThrow("Missing scope 'delete:orders'");
  await expect(handleToolCall('other', { agentadmit_token: 'ag_at_x' })).rejects.toThrow('Unknown tool');
  granted = false;
  for (const tool of ['list', 'wipe']) {
    await expect(handleToolCall(tool, { agentadmit_token: 'ag_at_x' })).rejects.toThrow('consent_not_granted');
  }
  expect(ran).toEqual(['u1']);
});
