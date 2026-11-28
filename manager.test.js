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

test('refuses a short manager token before writing users', () => {
  const usersFile = path.join(os.tmpdir(), `shirudo-short-${process.pid}.json`);
  assert.throws(() => createApp({
    hosts: hosts(),
    token: 'too-short',
    identity: '/tmp/not-a-real-key',
    sshBin: 'ssh',
    usersFile
  }), /MANAGER_TOKEN/);
  assert.equal(fs.existsSync(usersFile), false);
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
  const usersFile = path.join(os.tmpdir(), `shirudo-users-${process.pid}-ssh.json`);
  fs.writeFileSync(log, '');
  const app = createApp({
    hosts: hosts(),
    token: 'test-token-value-1',
    identity: '/tmp/not-a-real-key',
    sshBin: process.execPath,
    run: undefined,
    usersFile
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
    usersFile,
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
    usersFile,
    run: (options) => runRemote({ ...options, sshBin: wrapper })
  });
  const server = await listen(live);
  try {
    const session = await call(server, 'POST', '/api/login', {
      contentType: 'application/json',
      body: JSON.stringify({ username: 'admin', password: 'test-token-value-1' })
    });
    assert.equal(session.status, 200);
    assert.equal(session.body.username, 'admin');
    assert.equal(session.body.role, 'admin');
    const token = session.body.token;

    const denied = await call(server, 'GET', '/api/hosts', { token: 'nope-nope-nope-no' });
    assert.equal(denied.status, 401);

    const state = await call(server, 'GET', '/api/hosts/kore/state', { token });
    assert.equal(state.status, 200);
    assert.equal(state.body.status, 'ok');
    assert.equal(state.body.unloadable[0].name, 'basic');
    assert.equal(JSON.stringify(state.body).includes(keysDir), false);

    const loaded = await call(server, 'POST', '/api/hosts/kore/load', {
      token,
      contentType: 'application/octet-stream',
      body: Buffer.from('signed-load')
    });
    assert.equal(loaded.status, 200);
    assert.match(loaded.body.report, /loaded/);

    const unloaded = await call(server, 'POST', '/api/hosts/kore/unload', {
      token,
      contentType: 'application/json',
      body: JSON.stringify({ name: 'basic', payloadSha256: 'ab'.repeat(32) })
    });
    assert.equal(unloaded.status, 200, JSON.stringify(unloaded.body));
    assert.match(unloaded.body.report, /ok/);
    assert.equal(JSON.stringify(unloaded.body).includes(keysDir), false);

    const badName = await call(server, 'POST', '/api/hosts/kore/unload', {
      token,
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
    fs.rmSync(usersFile, { force: true });
  }
});

test('login failure, viewer load, admin users, and last admin', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shirudo-auth-'));
  const usersFile = path.join(dir, 'users.json');
  const password = 'test-token-value-1';
  const server = await listen(createApp({
    hosts: hosts(),
    token: password,
    identity: '/tmp/not-a-real-key',
    sshBin: 'ssh',
    usersFile
  }));
  try {
    const home = await fetch(`http://127.0.0.1:${server.address().port}/`);
    const html = await home.text();
    assert.equal(home.status, 200);
    assert.match(html, /id="username"/);
    assert.match(html, /id="password"/);
    assert.equal(html.includes('Manager token'), false);

    const wrong = await call(server, 'POST', '/api/login', {
      contentType: 'application/json',
      body: JSON.stringify({ username: 'admin', password: 'not-the-admin-password' })
    });
    const unknown = await call(server, 'POST', '/api/login', {
      contentType: 'application/json',
      body: JSON.stringify({ username: 'nobody', password: 'not-the-admin-password' })
    });
    assert.equal(wrong.status, 401);
    assert.equal(unknown.status, 401);
    assert.deepEqual(wrong.body, { error: 'unauthorized' });
    assert.deepEqual(unknown.body, wrong.body);

    const session = await call(server, 'POST', '/api/login', {
      contentType: 'application/json',
      body: JSON.stringify({ username: 'admin', password })
    });
    assert.equal(session.status, 200);
    assert.equal(session.body.username, 'admin');
    assert.equal(session.body.role, 'admin');
    assert.match(session.body.token, /^[0-9a-f]{64}$/);
    assert.equal(Object.hasOwn(session.body, 'hash'), false);
    const token = session.body.token;

    const me = await call(server, 'GET', '/api/me', { token });
    assert.deepEqual(me.body, { username: 'admin', role: 'admin' });

    const created = await call(server, 'POST', '/api/users', {
      token,
      contentType: 'application/json',
      body: JSON.stringify({ username: 'viewer1', password: 'viewer-password-1', role: 'viewer' })
    });
    assert.equal(created.status, 200);
    assert.deepEqual(created.body, { username: 'viewer1', role: 'viewer', disabled: false });

    const duplicate = await call(server, 'POST', '/api/users', {
      token,
      contentType: 'application/json',
      body: JSON.stringify({ username: 'viewer1', password: 'viewer-password-1', role: 'viewer' })
    });
    assert.equal(duplicate.status, 409);

    const listed = await call(server, 'GET', '/api/users', { token });
    assert.equal(listed.status, 200);
    for (const user of listed.body) {
      assert.deepEqual(Object.keys(user).sort(), ['disabled', 'role', 'username']);
    }

    const viewerLogin = await call(server, 'POST', '/api/login', {
      contentType: 'application/json',
      body: JSON.stringify({ username: 'viewer1', password: 'viewer-password-1' })
    });
    assert.equal(viewerLogin.status, 200);
    const viewerToken = viewerLogin.body.token;
    const viewerHosts = await call(server, 'GET', '/api/hosts', { token: viewerToken });
    assert.equal(viewerHosts.status, 200);
    const forbiddenLoad = await call(server, 'POST', '/api/hosts/kore/load', {
      token: viewerToken,
      contentType: 'application/octet-stream',
      body: Buffer.from('signed-load')
    });
    assert.equal(forbiddenLoad.status, 403);
    assert.deepEqual(forbiddenLoad.body, { error: 'forbidden' });
    const viewerUsers = await call(server, 'GET', '/api/users', { token: viewerToken });
    assert.equal(viewerUsers.status, 403);
    assert.deepEqual(viewerUsers.body, { error: 'forbidden' });

    await call(server, 'PATCH', '/api/users/viewer1', {
      token,
      contentType: 'application/json',
      body: JSON.stringify({ disabled: true })
    });
    const disabledLogin = await call(server, 'POST', '/api/login', {
      contentType: 'application/json',
      body: JSON.stringify({ username: 'viewer1', password: 'viewer-password-1' })
    });
    assert.equal(disabledLogin.status, 401);
    assert.deepEqual(disabledLogin.body, { error: 'unauthorized' });

    const demote = await call(server, 'PATCH', '/api/users/admin', {
      token,
      contentType: 'application/json',
      body: JSON.stringify({ role: 'viewer' })
    });
    assert.equal(demote.status, 400);
    assert.equal(demote.body.error, 'cannot change the last enabled admin');
    const disable = await call(server, 'PATCH', '/api/users/admin', {
      token,
      contentType: 'application/json',
      body: JSON.stringify({ disabled: true })
    });
    assert.equal(disable.status, 400);
    const remove = await call(server, 'DELETE', '/api/users/admin', { token });
    assert.equal(remove.status, 400);
    assert.equal(remove.body.error, 'cannot change the last enabled admin');

    const second = await call(server, 'POST', '/api/users', {
      token,
      contentType: 'application/json',
      body: JSON.stringify({ username: 'root2', password: 'second-admin-password', role: 'admin' })
    });
    assert.equal(second.status, 200);
    const demoted = await call(server, 'PATCH', '/api/users/admin', {
      token,
      contentType: 'application/json',
      body: JSON.stringify({ role: 'viewer' })
    });
    assert.equal(demoted.status, 200);
    assert.equal(demoted.body.role, 'viewer');
    const rootLogin = await call(server, 'POST', '/api/login', {
      contentType: 'application/json',
      body: JSON.stringify({ username: 'root2', password: 'second-admin-password' })
    });
    assert.equal(rootLogin.status, 200);
    const keepLast = await call(server, 'DELETE', '/api/users/root2', { token: rootLogin.body.token });
    assert.equal(keepLast.status, 400);

    const loggedOut = await call(server, 'DELETE', '/api/logout', { token });
    assert.equal(loggedOut.status, 200);
    const after = await call(server, 'GET', '/api/me', { token });
    assert.equal(after.status, 401);
  } finally {
    server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('restart does not rewrite an existing admin password', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shirudo-keep-'));
  const usersFile = path.join(dir, 'users.json');
  const first = 'test-token-value-1';
  const second = 'another-token-value-2';
  createApp({
    hosts: hosts(),
    token: first,
    identity: '/tmp/not-a-real-key',
    sshBin: 'ssh',
    usersFile
  });
  const snapshot = fs.readFileSync(usersFile);
  const server = await listen(createApp({
    hosts: hosts(),
    token: second,
    identity: '/tmp/not-a-real-key',
    sshBin: 'ssh',
    usersFile
  }));
  try {
    assert.equal(fs.readFileSync(usersFile).equals(snapshot), true);
    const kept = await call(server, 'POST', '/api/login', {
      contentType: 'application/json',
      body: JSON.stringify({ username: 'admin', password: first })
    });
    assert.equal(kept.status, 200);
    const replaced = await call(server, 'POST', '/api/login', {
      contentType: 'application/json',
      body: JSON.stringify({ username: 'admin', password: second })
    });
    assert.equal(replaced.status, 401);
  } finally {
    server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
