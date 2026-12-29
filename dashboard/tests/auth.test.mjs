// Run with node --experimental-strip-types --test dashboard/tests/auth.test.mjs
import assert from 'node:assert/strict';
import test from 'node:test';

test('only the session sync timestamp is stored and only API key exchange sends authorization', async () => {
  const writes = [];
  class Storage {
    getItem(key) { return this[key] ?? null; }
    setItem(key, value) {
      writes.push([key, value]);
      this[key] = value;
    }
    removeItem(key) { delete this[key]; }
  }
  const legacy = {
    relayx_token: 'old-token', relayx_basic: 'old-key', relayx_user: 'old-user', relayx_role: 'old-role',
    rust_emqx_token: 'legacy-token', rust_emqx_basic: 'legacy-key', rust_emqx_user: 'user', rust_emqx_role: 'role',
  };
  globalThis.localStorage = Object.assign(new Storage(), legacy);
  globalThis.sessionStorage = new Storage();
  const { api, login, logout, signInWithApiKey, exchangeSsoCode, getAuthState, hydrateAuthSession } =
    await import('../src/lib/api.ts');
  assert.deepEqual(Object.keys(localStorage), []);

  const user = { username: 'admin', role: 'administrator', token: 'private-token' };
  const key = { username: 'apikey:reader', role: 'viewer', mode: 'api_key' };
  let signedIn = true;
  globalThis.fetch = async (path, { credentials, headers, method }) => {
    assert.equal(credentials, 'same-origin');
    if (path === '/api/v5/login/api_key') {
      assert.equal(method, 'POST');
      assert.equal(headers.get('authorization'), 'Basic ' + btoa('reader:private-key'));
      return Response.json(key);
    }
    assert.equal(headers.has('authorization'), false);
    if (path === '/api/v5/session') {
      return Response.json({ auth_enforced: true, authenticated: signedIn, ...key });
    }
    if (path === '/api/v5/logout') {
      assert.equal(method, 'POST');
      signedIn = false;
      return new Response(null, { status: 204 });
    }
    return Response.json(user);
  };

  await login('admin', 'password');
  assert.deepEqual(getAuthState(), { mode: 'jwt', label: 'admin', role: 'administrator' });
  await api('/api/v5/clients');
  await login('admin', 'password', true);
  await exchangeSsoCode('one-use-code', new AbortController().signal);
  await signInWithApiKey('reader', 'private-key');
  const expected = { mode: 'api_key', label: 'apikey:reader', role: 'viewer' };
  assert.deepEqual(getAuthState(), expected);
  await api('/api/v5/clients');
  await hydrateAuthSession();
  assert.deepEqual(getAuthState(), expected);
  Object.assign(localStorage, legacy);
  await logout();
  assert.equal(getAuthState().mode, 'none');
  await hydrateAuthSession();
  assert.equal(getAuthState().mode, 'none');
  assert.deepEqual(Object.keys(localStorage), ['relayx_auth_sync']);
  assert.equal(writes.length, 5);
  for (const [name, value] of writes) {
    assert.equal(name, 'relayx_auth_sync');
    assert.match(value, /^\d+$/);
  }
});
