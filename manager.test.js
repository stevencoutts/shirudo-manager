import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { createApp } from './server.js';
import { loadHosts, redact, remoteCommand, unloadBuildScript } from './lib.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const keysDir = '/srv/operator/bpf-keys';

function hosts() {
  return loadHosts({
    operator: {
      host: 'shirudo-op',
      user: 'steven',
      shirudo: '/usr/bin/shirudo',
      keysDir
    },
    targets: [{
      name: 'kore',
      host: '10.100.100.90',
      user: 'root',
      shirudo: '/run/shirudo/runtime/usr/bin/shirudo'
    }]
  });
}

test('hosts file rejects a relative keys directory and hides it from redacted errors', () => {
  assert.throws(() => loadHosts({
    operator: { host: 'op', user: 'steven', shirudo: '/usr/bin/shirudo', keysDir: 'keys' },
    targets: [{ name: 'kore', host: 'kore', user: 'root', shirudo: '/usr/bin/shirudo' }]
  }));
  assert.equal(redact(`cannot read ${keysDir}/key.pem`, [keysDir]), 'cannot read [redacted]/key.pem');
});

test('unload script carries the payload hash and not the keys directory', () => {
  const sha = 'ab'.repeat(32);
  const script = unloadBuildScript({
    bin: '/usr/bin/shirudo',
    name: 'basic',
    sha,
    keysB64: Buffer.from(keysDir).toString('base64')
  });
  assert.equal(script.includes(keysDir), false);
  assert.match(script, new RegExp(sha));
  const command = remoteCommand(script);
  assert.equal(command.includes(keysDir), false);
});

function listen(handler) {
  const server = http.createServer((req, res) => {
    handler(req, res).catch((err) => {
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: err.message }));
    });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

async function call(server, method, urlPath, { token = 'test-token-value-1', body, contentType } = {}) {
  const { port } = server.address();
  const response = await fetch(`http://127.0.0.1:${port}${urlPath}`, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      ...(contentType ? { 'content-type': contentType } : {})
    },
    body
  });
  const text = await response.text();
  return { status: response.status, body: text ? JSON.parse(text) : {} };
}

test('status, load, and unload round-trip through a fake ssh', async () => {
  const log = path.join(os.tmpdir(), `shirudo-mgr-${process.pid}.log`);
  fs.writeFileSync(log, '');
  const app = createApp({
    hosts: hosts(),
    token: 'test-token-value-1',
    identity: '/tmp/not-a-real-key',
    sshBin: process.execPath,
    run: undefined
  });
  const original = process.env.SHIRUDO_FAKE_LOG;
  process.env.SHIRUDO_FAKE_LOG = log;
  const sshArgsPrefix = [process.execPath, path.join(here, 'tests', 'fake-ssh.js')];
  const { runRemote } = await import('./ssh.js');
  const wrapped = (options) => runRemote({ ...options, sshBin: process.execPath, identity: sshArgsPrefix[1] });
  // ssh.js puts identity after -i and the bin as argv0. Point SSH at a wrapper by using fake-ssh as sshBin
  // and a dummy identity. fake-ssh ignores ssh options and reads the last argument.
  const serverApp = createApp({
    hosts: hosts(),
    token: 'test-token-value-1',
    identity: path.join(here, 'tests', 'fake-ssh.js'),
    sshBin: process.execPath,
    run: (options) => runRemote({
      ...options,
      sshBin: process.execPath,
      identity: path.join(here, 'tests', 'fake-ssh.js')
    })
  });
  // The identity file is passed as -i and also needs to be the script. spawn(sshBin) with sshBin=node
  // would run `node -T -o ... -i fake-ssh.js user@host command`, and node would try to execute -T.
  // Call fake-ssh by replacing runRemote's spawn path: set sshBin to a shell wrapper.
  void app;
  void wrapped;
  void sshArgsPrefix;
  const wrapper = path.join(os.tmpdir(), `shirudo-ssh-${process.pid}.sh`);
  fs.writeFileSync(wrapper, `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} ${JSON.stringify(path.join(here, 'tests', 'fake-ssh.js'))} "$@"\n`, { mode: 0o755 });
  const live = createApp({
    hosts: hosts(),
    token: 'test-token-value-1',
    identity: wrapper,
    sshBin: wrapper,
    run: (options) => runRemote({ ...options, sshBin: wrapper })
  });
  const server = await listen(live);
  try {
    const denied = await call(server, 'GET', '/api/hosts', { token: 'nope-nope-nope-no' });
    assert.equal(denied.status, 401);

    const state = await call(server, 'GET', '/api/hosts/kore/state');
    assert.equal(state.status, 200);
    assert.equal(state.body.status, 'ok');
    assert.equal(state.body.unloadable[0].name, 'basic');
    assert.equal(JSON.stringify(state.body).includes(keysDir), false);

    const loaded = await call(server, 'POST', '/api/hosts/kore/load', {
      contentType: 'application/octet-stream',
      body: Buffer.from('signed-load')
    });
    assert.equal(loaded.status, 200);
    assert.match(loaded.body.report, /loaded/);

    const unloaded = await call(server, 'POST', '/api/hosts/kore/unload', {
      contentType: 'application/json',
      body: JSON.stringify({ name: 'basic', payloadSha256: 'ab'.repeat(32) })
    });
    assert.equal(unloaded.status, 200, JSON.stringify(unloaded.body));
    assert.match(unloaded.body.report, /ok/);
    assert.equal(JSON.stringify(unloaded.body).includes(keysDir), false);

    const badName = await call(server, 'POST', '/api/hosts/kore/unload', {
      contentType: 'application/json',
      body: JSON.stringify({ name: 'basic;rm', payloadSha256: 'ab'.repeat(32) })
    });
    assert.equal(badName.status, 400);
  } finally {
    server.close();
    if (original === undefined) delete process.env.SHIRUDO_FAKE_LOG;
    else process.env.SHIRUDO_FAKE_LOG = original;
    fs.rmSync(wrapper, { force: true });
    fs.rmSync(log, { force: true });
  }
});
