/**
 * StorageBackend tests.
 *
 * The behavior suite runs here against MemoryStorage. The same behaviors run
 * against MongoDBStorage and a real MongoDB in integration/mongodb-storage.test.js
 * (plain node:test on the built dist; under jest's sandbox driver 7.10.0 sends
 * an empty handshake document and the server refuses it). The driver loader's
 * fail-closed paths are tested here with an injected loader.
 */

import {
  StorageBackend,
  MemoryStorage,
  createStorage,
  loadMongoDriver,
  isSupportedMongoDriverVersion,
  MIN_MONGODB_DRIVER_VERSION,
} from '../src/storage';

function conn(id: string, userId: string, extra: Record<string, any> = {}) {
  return { connection_id: id, user_id: userId, status: 'active', created_at: new Date(), ...extra };
}

function behaviorSuite(name: string, make: () => Promise<StorageBackend>, done: (s: StorageBackend) => Promise<void>) {
  describe(`${name}: StorageBackend behavior`, () => {
    let s: StorageBackend;
    beforeEach(async () => { s = await make(); });
    afterEach(async () => { await done(s); });

    test('storeConnection + getConnection round trip; unknown id is null', async () => {
      await s.storeConnection(conn('c1', 'u1', { scopes: ['read:orders'] }));
      const got = await s.getConnection('c1');
      expect(got?.connection_id).toBe('c1');
      expect(got?.scopes).toEqual(['read:orders']);
      expect(await s.getConnection('nope')).toBeNull();
    });

    test('getActiveConnection returns only active connections', async () => {
      await s.storeConnection(conn('c1', 'u1'));
      await s.storeConnection(conn('c2', 'u1', { status: 'revoked' }));
      expect((await s.getActiveConnection('c1'))?.connection_id).toBe('c1');
      expect(await s.getActiveConnection('c2')).toBeNull();
      expect(await s.getActiveConnection('nope')).toBeNull();
    });

    test('updateConnection changes the record; unknown id is false', async () => {
      await s.storeConnection(conn('c1', 'u1'));
      expect(await s.updateConnection('c1', { label: 'new' })).toBe(true);
      expect((await s.getConnection('c1'))?.label).toBe('new');
      expect(await s.updateConnection('nope', { label: 'x' })).toBe(false);
    });

    test('revokeConnection revokes once, then reports false', async () => {
      await s.storeConnection(conn('c1', 'u1'));
      expect(await s.revokeConnection('c1')).toBe(true);
      const got = await s.getConnection('c1');
      expect(got?.status).toBe('revoked');
      expect(got?.revoked_at).toBeInstanceOf(Date);
      expect(await s.revokeConnection('c1')).toBe(false);
      expect(await s.revokeConnection('nope')).toBe(false);
    });

    test('listConnections and countActiveConnections are per user', async () => {
      await s.storeConnection(conn('c1', 'u1'));
      await s.storeConnection(conn('c2', 'u1', { status: 'revoked' }));
      await s.storeConnection(conn('c3', 'u2'));
      const ids = (await s.listConnections('u1')).map((c) => c.connection_id).sort();
      expect(ids).toEqual(['c1', 'c2']);
      expect(await s.countActiveConnections('u1')).toBe(1);
      expect(await s.countActiveConnections('u2')).toBe(1);
      expect(await s.countActiveConnections('u3')).toBe(0);
    });

    test('tokens: store, get, mark used exactly once', async () => {
      await s.storeToken({ token_hash: 'h1', connection_id: 'c1', used: false });
      expect((await s.getToken('h1'))?.connection_id).toBe('c1');
      expect(await s.getToken('nope')).toBeNull();
      expect(await s.markTokenUsed('h1')).toBe(true);
      const t = await s.getToken('h1');
      expect(t?.used).toBe(true);
      expect(t?.used_at).toBeInstanceOf(Date);
      expect(await s.markTokenUsed('h1')).toBe(false);
      expect(await s.markTokenUsed('nope')).toBe(false);
    });

    test('logAccess + countAuditCalls count per user inside [start, end)', async () => {
      const start = new Date('2026-12-01T00:00:00Z');
      const end = new Date('2027-01-01T00:00:00Z');
      await s.logAccess({ user_id: 'u1', timestamp: new Date('2026-12-05T00:00:00Z') });
      await s.logAccess({ user_id: 'u1', timestamp: start });
      await s.logAccess({ user_id: 'u1', timestamp: end });
      await s.logAccess({ user_id: 'u2', timestamp: new Date('2026-12-05T00:00:00Z') });
      expect(await s.countAuditCalls('u1', start, end)).toBe(2);
      expect(await s.countAuditCalls('u2', start, end)).toBe(1);
    });
  });
}

behaviorSuite('MemoryStorage', async () => new MemoryStorage(), async () => {});

describe('MemoryStorage specifics', () => {
  test('getUser returns a test user, null otherwise', async () => {
    const s = new MemoryStorage();
    s.addTestUser('u1', { user_id: 'u1', email: 'a@example.com' });
    expect((await s.getUser('u1', 'user_id'))?.email).toBe('a@example.com');
    expect(await s.getUser('u2', 'user_id')).toBeNull();
  });

  test('createStorage builds the memory backend without loading any driver', () => {
    expect(createStorage({ storage: { backend: 'memory' } })).toBeInstanceOf(MemoryStorage);
  });

  test('createStorage rejects an unknown backend', () => {
    expect(() => createStorage({ storage: { backend: 'redis' } })).toThrow('Unsupported storage backend: redis');
  });
});

describe('MongoDB driver loader (fails closed)', () => {
  const notFound = (id: string) => Object.assign(new Error(`Cannot find module '${id}'\nRequire stack:\n- x`), { code: 'MODULE_NOT_FOUND' });
  const fakeLoader = (version: string | undefined) => (id: string) => {
    if (id === 'mongodb') return { MongoClient: class {} };
    if (id === 'mongodb/package.json') return { version };
    throw new Error(`unexpected ${id}`);
  };

  test('minimum is 7.9.1', () => {
    expect(MIN_MONGODB_DRIVER_VERSION).toBe('7.9.1');
  });

  test.each([
    ['7.9.1', true], ['7.10.0', true], ['8.0.0', true], ['7.10.0-dev.20261210.sha.dfbc28d2', true],
    ['7.9.0', false], ['7.8.0', false], ['6.22.0', false], ['6.0.0', false], ['garbage', false],
  ])('version %s supported = %s', (v, ok) => {
    expect(isSupportedMongoDriverVersion(v)).toBe(ok);
  });

  test('non-string version is not supported', () => {
    expect(isSupportedMongoDriverVersion(undefined)).toBe(false);
    expect(isSupportedMongoDriverVersion(7)).toBe(false);
  });

  test('driver not installed: plain error naming the install line', () => {
    const load = (id: string) => { throw notFound(id); };
    expect(() => loadMongoDriver(load)).toThrow(/needs the MongoDB driver.*npm install mongodb@\^7\.10\.0/);
  });

  test('a missing dependency OF the driver is not reported as a missing driver', () => {
    const load = (id: string) => { if (id === 'mongodb') throw notFound('bson'); return {}; };
    expect(() => loadMongoDriver(load)).toThrow("Cannot find module 'bson'");
  });

  test('driver older than 7.9.1: refused, naming the advisory', () => {
    expect(() => loadMongoDriver(fakeLoader('6.0.0'))).toThrow(/\(6\.0\.0\) is older than 7\.9\.1.*GHSA-qmhq-mh7j-xr7c/);
    expect(() => loadMongoDriver(fakeLoader('7.8.0'))).toThrow(/older than 7\.9\.1/);
  });

  test('driver with no readable version: refused', () => {
    expect(() => loadMongoDriver(fakeLoader(undefined))).toThrow(/\(unknown version\) is older than/);
  });

  test('supported driver loads', () => {
    expect(loadMongoDriver(fakeLoader('7.10.0')).version).toBe('7.10.0');
  });

  test('the real installed dev driver passes the check', () => {
    expect(isSupportedMongoDriverVersion(loadMongoDriver().version)).toBe(true);
  });
});

// MongoDBStorage against a real database runs in plain Node, not under jest:
// see integration/mongodb-storage.test.js (npm run test:mongodb).
