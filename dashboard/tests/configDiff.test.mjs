import assert from 'node:assert/strict';
import test from 'node:test';
import { buildConfigPatch, editableConfig, parseConfigModel } from '../src/lib/configDiff.ts';

const startup = {
  sys_interval_secs: 0,
  proxy_protocol: true,
  tcp_backlog: 2048,
  ws_path: '/edge',
};

test('startup settings are parsed for display but never counted or sent in a hot update', () => {
  const base = parseConfigModel({});
  const draft = parseConfigModel(startup);
  assert.deepEqual(draft, { ...base, ...startup });
  assert.deepEqual(buildConfigPatch(base, draft), { patch: {}, changeCount: 0 });
});

test('mixed edits keep hot settings including TCP_NODELAY and omit startup overrides', () => {
  const base = parseConfigModel({ tcp_nodelay: true, max_inflight: 32 });
  const draft = parseConfigModel({
    ...startup,
    tcp_nodelay: false,
    max_inflight: 64,
    cluster_config: { ...startup, custom: 'value' },
  });
  assert.deepEqual(buildConfigPatch(base, draft), {
    patch: { tcp_nodelay: false, max_inflight: 64, cluster_config: { custom: 'value' } },
    changeCount: 3,
  });
});

test('raw JSON omits startup settings without changing the server snapshot or hiding advanced hot keys', () => {
  const raw = {
    ...startup,
    listen_addr: '0.0.0.0:1883',
    write_timeout_secs: 15,
    cluster_config: { ...startup, custom: 'value' },
  };
  assert.deepEqual(editableConfig(raw), { write_timeout_secs: 15, cluster_config: { custom: 'value' } });
  assert.equal(raw.ws_path, '/edge');
  assert.equal(raw.cluster_config.ws_path, '/edge');
});
