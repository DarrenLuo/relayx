import assert from 'node:assert/strict';
import test from 'node:test';
import { CHAIN_BACKENDS, canonicalChainId } from '../src/lib/authChains.ts';

test('authentication options use the IDs evaluated by the broker', () => {
  assert.deepEqual(CHAIN_BACKENDS.authn.map((backend) => canonicalChainId('authn', backend, 'custom')), [
    'password_based:built_in_database', 'jwt', 'password_based:http', 'password_based:redis',
    'password_based:postgresql', 'password_based:mysql', 'password_based:mongodb',
    'password_based:ldap', 'cinfo', 'grpc_plugin:custom',
  ]);
});

test('authorization uses backend names including jwt_acl and excludes AuthN-only options', () => {
  assert.deepEqual(CHAIN_BACKENDS.authz.map((backend) => canonicalChainId('authz', backend, 'custom')), [
    'built_in_database', 'jwt_acl', 'http', 'postgresql', 'mysql', 'mongodb', 'ldap', 'grpc_plugin:custom',
  ]);
});

test('gRPC chain sources require a nonempty plugin name', () => {
  assert.equal(canonicalChainId('authn', 'grpc_plugin', '  '), null);
  assert.equal(canonicalChainId('authz', 'grpc_plugin', '  device-acl  '), 'grpc_plugin:device-acl');
});
