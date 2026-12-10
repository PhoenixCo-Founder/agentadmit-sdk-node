// MongoDBStorage against a real MongoDB, on the BUILT package (dist/), in plain Node.
// Run: npm run build && MONGODB_TEST_URI=mongodb://127.0.0.1:27017 npm run test:mongodb
// CI starts MongoDB as a service. Without MONGODB_TEST_URI this file fails, so a
// missing database can never pass as green.
'use strict';
const { test, describe, after } = require('node:test');
const assert = require('node:assert/strict');
const { MongoDBStorage, createStorage } = require('../dist/storage');

const URI = process.env.MONGODB_TEST_URI;
if (!URI) throw new Error('MONGODB_TEST_URI is not set');

const dbName = `agentadmit_sdk_it_${process.pid}_${Date.now()}`;
let n = 0;
const opened = [];
const make = () => {
  n += 1;
  const s = new MongoDBStorage(URI, dbName, `conn_${n}`, `audit_${n}`, `tok_${n}`);
  opened.push(s);
  return s;
};
const conn = (id, userId, extra = {}) => ({ connection_id: id, user_id: userId, status: 'active', created_at: new Date(), ...extra });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

after(async () => {
  const { MongoClient } = require('mongodb');
  const c = new MongoClient(URI);
  await c.db(dbName).dropDatabase();
  await c.close();
  for (const s of opened) await s.close();
});

describe('MongoDBStorage (real MongoDB)', () => {
  test('storeConnection + getConnection; unknown id is null', async () => {
    const s = make();
    await s.storeConnection(conn('c1', 'u1', { scopes: ['read:orders'] }));
    const got = await s.getConnection('c1');
    assert.equal(got.connection_id, 'c1');
    assert.deepEqual(got.scopes, ['read:orders']);
    assert.equal(await s.getConnection('nope'), null);
  });

  test('getActiveConnection returns only active connections', async () => {
    const s = make();
    await s.storeConnection(conn('c1', 'u1'));
    await s.storeConnection(conn('c2', 'u1', { status: 'revoked' }));
    assert.equal((await s.getActiveConnection('c1')).connection_id, 'c1');
    assert.equal(await s.getActiveConnection('c2'), null);
  });

  test('updateConnection: changed record true, unknown id false', async () => {
    const s = make();
    await s.storeConnection(conn('c1', 'u1'));
    assert.equal(await s.updateConnection('c1', { label: 'new' }), true);
    assert.equal((await s.getConnection('c1')).label, 'new');
    assert.equal(await s.updateConnection('nope', { label: 'x' }), false);
  });

  test('revokeConnection revokes once, then false', async () => {
    const s = make();
    await s.storeConnection(conn('c1', 'u1'));
    assert.equal(await s.revokeConnection('c1'), true);
    const got = await s.getConnection('c1');
    assert.equal(got.status, 'revoked');
    assert.ok(got.revoked_at instanceof Date);
    assert.equal(await s.revokeConnection('c1'), false);
    assert.equal(await s.revokeConnection('nope'), false);
  });

  test('listConnections newest first without _id; countActiveConnections per user', async () => {
    const s = make();
    await s.storeConnection(conn('old', 'u1', { created_at: new Date('2026-01-01') }));
    await s.storeConnection(conn('new', 'u1', { created_at: new Date('2026-06-01'), status: 'revoked' }));
    await s.storeConnection(conn('other', 'u2'));
    const list = await s.listConnections('u1');
    assert.deepEqual(list.map((c) => c.connection_id), ['new', 'old']);
    assert.equal('_id' in list[0], false);
    assert.equal(await s.countActiveConnections('u1'), 1);
    assert.equal(await s.countActiveConnections('u3'), 0);
  });

  test('tokens: store, get, mark used exactly once', async () => {
    const s = make();
    await s.storeToken({ token_hash: 'h1', connection_id: 'c1', used: false });
    assert.equal((await s.getToken('h1')).connection_id, 'c1');
    assert.equal(await s.getToken('nope'), null);
    assert.equal(await s.markTokenUsed('h1'), true);
    const t = await s.getToken('h1');
    assert.equal(t.used, true);
    assert.ok(t.used_at instanceof Date);
    assert.equal(await s.markTokenUsed('h1'), false);
  });

  test('logAccess + countAuditCalls inside [start, end)', async () => {
    const s = make();
    const start = new Date('2026-12-01T00:00:00Z');
    const end = new Date('2027-01-01T00:00:00Z');
    await s.logAccess({ user_id: 'u1', timestamp: new Date('2026-12-05T00:00:00Z') });
    await s.logAccess({ user_id: 'u1', timestamp: start });
    await s.logAccess({ user_id: 'u1', timestamp: end });
    await s.logAccess({ user_id: 'u2', timestamp: new Date('2026-12-05T00:00:00Z') });
    assert.equal(await s.countAuditCalls('u1', start, end), 2);
    assert.equal(await s.countAuditCalls('u2', start, end), 1);
  });

  test('connection_id and token_hash indexes are unique', async () => {
    const s = make();
    await sleep(500); // the constructor builds indexes without waiting
    await s.storeConnection(conn('dup', 'u1'));
    await assert.rejects(s.storeConnection(conn('dup', 'u1')), /duplicate key/);
    await s.storeToken({ token_hash: 'dup', used: false });
    await assert.rejects(s.storeToken({ token_hash: 'dup', used: false }), /duplicate key/);
  });

  test('getUser: null until a users collection is set, then by the given field', async () => {
    const s = make();
    assert.equal(await s.getUser('u1', 'user_id'), null);
    const { MongoClient } = require('mongodb');
    const c = new MongoClient(URI);
    await c.db(dbName).collection(`users_${n}`).insertOne({ user_id: 'u1', email: 'a@example.com' });
    await c.close();
    s.setUsersCollection(`users_${n}`);
    assert.equal((await s.getUser('u1', 'user_id')).email, 'a@example.com');
    assert.equal((await s.getUser('a@example.com', 'email')).user_id, 'u1');
  });

  test('createStorage builds the MongoDB backend from config', async () => {
    const s = createStorage({ storage: { backend: 'mongodb', uri: URI, database: dbName } });
    assert.ok(s instanceof MongoDBStorage);
    opened.push(s);
    assert.equal(await s.getConnection('nope'), null);
  });
});
