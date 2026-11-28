import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { createApp } from './server.js';
import { runRemote } from './ssh.js';
import { btfScript, loadHosts, redact, remoteCommand, resolveBuildName, sourceBuildScript, unloadBuildScript } from './lib.js';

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

test('a remote exit before stdin is read does not crash the process', async () => {
  const bin = path.join(os.tmpdir(), `shirudo-exit1-${process.pid}.sh`);
  fs.writeFileSync(bin, '#!/bin/sh\nexit 1\n', { mode: 0o755 });
  await assert.rejects(
    runRemote({
      sshBin: bin,
      identity: 'unused',
      user: 'u',
      host: 'h',
      script: 'true',
      input: Buffer.alloc(256 * 1024),
      timeoutMs: 5000
    }),
    /exited 1/
  );
});

test('build name defaults from a .bpf.c stem and the script hides the keys directory', () => {
  assert.equal(resolveBuildName('block-8080'), 'block-8080');
  assert.equal(resolveBuildName('block-8080.bpf.c'), 'block-8080');
  assert.throws(() => resolveBuildName(''), /upatch name is required/);
  assert.throws(() => resolveBuildName(null), /upatch name is required/);
  assert.throws(() => resolveBuildName('.bpf.c'), /upatch name is required/);
  assert.throws(() => resolveBuildName('bad name'), /upatch name is invalid/);
  const script = sourceBuildScript({
    bin: '/usr/bin/shirudo',
    name: 'block-8080',
    keysB64: Buffer.from(keysDir).toString('base64'),
    sourceLength: 12,
    btfLength: 34
  });
  assert.equal(script.includes(keysDir), false);
  assert.equal(script.includes('bpftool'), false);
  assert.match(script, /gen-vmlinux-h/);
  assert.match(script, /umask 077/);
  assert.match(script, /mktemp -d/);
  assert.match(script, /upatch info --json/);
  assert.match(script, /--keys-dir "\$keys"/);
  const command = remoteCommand(script);
  assert.equal(command.includes(keysDir), false);
  const btf = btfScript();
  assert.match(btf, /cat \/sys\/kernel\/btf\/vmlinux/);
  assert.equal(btf.includes('bpftool'), false);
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

test('build is operator-only and a fake ssh returns info and base64', async () => {
  const log = path.join(os.tmpdir(), `shirudo-build-${process.pid}.log`);
  const usersFile = path.join(os.tmpdir(), `shirudo-users-${process.pid}-build.json`);
  const wrapper = path.join(os.tmpdir(), `shirudo-ssh-build-${process.pid}.sh`);
  fs.writeFileSync(log, '');
  fs.writeFileSync(wrapper, `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} ${JSON.stringify(path.join(here, 'tests', 'fake-ssh.js'))} "$@"\n`, { mode: 0o755 });
  const previousLog = process.env.SHIRUDO_FAKE_LOG;
  const previousKeys = process.env.SHIRUDO_FAKE_KEYS;
  process.env.SHIRUDO_FAKE_LOG = log;
  process.env.SHIRUDO_FAKE_KEYS = keysDir;
  const server = await listen(createApp({
    hosts: hosts(),
    token: 'test-token-value-1',
    identity: wrapper,
    sshBin: wrapper,
    usersFile,
    run: (options) => runRemote({ ...options, sshBin: wrapper })
  }));
  const source = 'int BPF_PROG(demo) { return 0; }\n/* SHIRUDO_SRC_MARKER */\n';
  try {
    const session = await call(server, 'POST', '/api/login', {
      contentType: 'application/json',
      body: JSON.stringify({ username: 'admin', password: 'test-token-value-1' })
    });
    assert.equal(session.status, 200);
    const token = session.body.token;
    const created = await call(server, 'POST', '/api/users', {
      token,
      contentType: 'application/json',
      body: JSON.stringify({ username: 'viewer1', password: 'viewer-password-1', role: 'viewer' })
    });
    assert.equal(created.status, 200);
    const viewerLogin = await call(server, 'POST', '/api/login', {
      contentType: 'application/json',
      body: JSON.stringify({ username: 'viewer1', password: 'viewer-password-1' })
    });
    assert.equal(viewerLogin.status, 200);
    const forbidden = await call(server, 'POST', '/api/hosts/kore/build?name=demo', {
      token: viewerLogin.body.token,
      contentType: 'text/plain',
      body: source
    });
    assert.equal(forbidden.status, 403);
    assert.deepEqual(forbidden.body, { error: 'forbidden' });

    const empty = await call(server, 'POST', '/api/hosts/kore/build?name=demo', {
      token,
      contentType: 'text/plain',
      body: ''
    });
    assert.equal(empty.status, 400);
    const nul = await call(server, 'POST', '/api/hosts/kore/build?name=demo', {
      token,
      contentType: 'text/plain',
      body: Buffer.from('int x;\0', 'utf8')
    });
    assert.equal(nul.status, 400);
    assert.equal(nul.body.error, 'source contains NUL');
    const missing = await call(server, 'POST', '/api/hosts/kore/build', {
      token,
      contentType: 'text/plain',
      body: source
    });
    assert.equal(missing.status, 400);
    assert.equal(missing.body.error, 'upatch name is required');

    const built = await call(server, 'POST', '/api/hosts/kore/build?name=demo', {
      token,
      contentType: 'text/plain',
      body: source
    });
    assert.equal(built.status, 200, JSON.stringify(built.body));
    assert.deepEqual(Object.keys(built.body).sort(), ['info', 'upatchBase64']);
    assert.equal(built.body.info.name, 'demo');
    assert.equal(built.body.info.payload_sha256, 'cd'.repeat(32));
    assert.equal(Buffer.from(built.body.upatchBase64, 'base64').equals(Buffer.from('signed-build-bytes')), true);
    assert.equal(JSON.stringify(built.body).includes(keysDir), false);

    const entries = fs.readFileSync(log, 'utf8').trim().split('\n').filter(Boolean).map((line) => JSON.parse(line));
    const decoded = entries.map((entry) => {
      const match = entry.remote.match(/printf %s ([A-Za-z0-9+/=]+) \| base64 -d/);
      const script = match ? Buffer.from(match[1], 'base64').toString('utf8') : entry.remote;
      return { ...entry, script };
    });
    assert.equal(decoded.some((entry) => entry.script.includes('upatch load')), false);
    const builds = decoded.filter((entry) => entry.script.includes('gen-vmlinux-h'));
    assert.equal(builds.length, 1);
    assert.equal(builds[0].script.includes(keysDir), false);
    assert.equal(builds[0].remote.includes(keysDir), false);
    assert.equal(builds[0].remote.includes('SHIRUDO_SRC_MARKER'), false);
    assert.equal(builds[0].script.includes('SHIRUDO_SRC_MARKER'), false);
    assert.equal(builds[0].bytes, Buffer.byteLength(source) + Buffer.byteLength('fake-btf'));
    const btfs = decoded.filter((entry) => entry.script.includes('/sys/kernel/btf/vmlinux'));
    assert.equal(btfs.length, 1);
    assert.equal(btfs[0].script.includes('bpftool'), false);
  } finally {
    server.close();
    if (previousLog === undefined) delete process.env.SHIRUDO_FAKE_LOG;
    else process.env.SHIRUDO_FAKE_LOG = previousLog;
    if (previousKeys === undefined) delete process.env.SHIRUDO_FAKE_KEYS;
    else process.env.SHIRUDO_FAKE_KEYS = previousKeys;
    fs.rmSync(wrapper, { force: true });
    fs.rmSync(log, { force: true });
    fs.rmSync(usersFile, { force: true });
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

test('admin can read and replace hosts; other roles cannot see keysDir', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shirudo-hosts-'));
  const hostsFile = path.join(dir, 'hosts.json');
  const usersFile = path.join(dir, 'users.json');
  const liveHosts = path.join(here, 'config', 'hosts.json');
  const liveBefore = fs.existsSync(liveHosts) ? fs.statSync(liveHosts).mtimeMs : null;
  assert.equal(path.resolve(hostsFile) === path.resolve(liveHosts), false);
  const nextKeys = '/srv/operator/new-keys';
  const calls = [];
  let explode = '';
  const server = await listen(createApp({
    hosts: hosts(),
    hostsFile,
    token: 'test-token-value-1',
    identity: '/tmp/not-a-real-key',
    sshBin: 'ssh',
    usersFile,
    run: async (options) => {
      calls.push({ host: options.host, user: options.user, script: options.script });
      if (explode) {
        const error = new Error(explode);
        error.status = 502;
        throw error;
      }
      if (options.script.includes('/sys/kernel/btf/vmlinux')) {
        return { stdout: Buffer.from('btf-bytes'), stderr: '' };
      }
      if (options.script.includes('gen-vmlinux-h')) {
        const info = JSON.stringify({ name: 'demo', payload_sha256: 'ab'.repeat(32) });
        return {
          stdout: Buffer.concat([
            Buffer.from(`${Buffer.byteLength(info)}\n`),
            Buffer.from(info),
            Buffer.from('signed-build-bytes')
          ]),
          stderr: ''
        };
      }
      if (options.script.includes('upatch load')) {
        return { stdout: Buffer.from('loaded\n'), stderr: '' };
      }
      return {
        stdout: Buffer.from('{"status":"ok","conditions":[],"tamper_attempts":{"total":0},"upatches":[]}'),
        stderr: ''
      };
    }
  }));
  const operatorBody = {
    host: '10.2.2.2',
    user: 'builder',
    shirudo: '/usr/local/bin/shirudo',
    keysDir: nextKeys
  };
  const targets = [
    {
      name: 'kore',
      host: '10.100.100.90',
      user: 'root',
      shirudo: '/run/shirudo/runtime/usr/bin/shirudo'
    },
    {
      name: 'spare',
      host: '10.9.9.9',
      user: 'root',
      shirudo: '/usr/bin/shirudo'
    }
  ];
  try {
    const page = await fetch(`http://127.0.0.1:${server.address().port}/`);
    const html = await page.text();
    assert.match(html, /data-view="settings" hidden/);

    const anon = await call(server, 'GET', '/api/settings', { token: 'nope-nope-nope-no' });
    assert.equal(anon.status, 401);
    assert.equal(JSON.stringify(anon.body).includes(keysDir), false);

    const session = await call(server, 'POST', '/api/login', {
      contentType: 'application/json',
      body: JSON.stringify({ username: 'admin', password: 'test-token-value-1' })
    });
    assert.equal(session.status, 200);
    const token = session.body.token;
    await call(server, 'POST', '/api/users', {
      token,
      contentType: 'application/json',
      body: JSON.stringify({ username: 'viewer1', password: 'viewer-password-1', role: 'viewer' })
    });
    await call(server, 'POST', '/api/users', {
      token,
      contentType: 'application/json',
      body: JSON.stringify({ username: 'operator1', password: 'operator-password-1', role: 'operator' })
    });
    const viewerLogin = await call(server, 'POST', '/api/login', {
      contentType: 'application/json',
      body: JSON.stringify({ username: 'viewer1', password: 'viewer-password-1' })
    });
    const operatorLogin = await call(server, 'POST', '/api/login', {
      contentType: 'application/json',
      body: JSON.stringify({ username: 'operator1', password: 'operator-password-1' })
    });
    const viewerToken = viewerLogin.body.token;
    const operatorToken = operatorLogin.body.token;

    const denied = await Promise.all([
      call(server, 'GET', '/api/settings', { token: viewerToken }),
      call(server, 'GET', '/api/settings', { token: operatorToken }),
      call(server, 'PUT', '/api/settings', {
        token: viewerToken,
        contentType: 'application/json',
        body: JSON.stringify({ operator: operatorBody, targets })
      }),
      call(server, 'PATCH', '/api/settings', {
        token: operatorToken,
        contentType: 'application/json',
        body: JSON.stringify({ operator: operatorBody, targets })
      })
    ]);
    for (const response of denied) {
      assert.equal(response.status, 403);
      assert.deepEqual(response.body, { error: 'forbidden' });
      assert.equal(JSON.stringify(response.body).includes(keysDir), false);
      assert.equal(JSON.stringify(response.body).includes(nextKeys), false);
    }

    const viewerHosts = await call(server, 'GET', '/api/hosts', { token: viewerToken });
    const operatorHosts = await call(server, 'GET', '/api/hosts', { token: operatorToken });
    assert.equal(JSON.stringify(viewerHosts.body).includes(keysDir), false);
    assert.equal(JSON.stringify(operatorHosts.body).includes(keysDir), false);
    assert.deepEqual(viewerHosts.body.targets, [{ name: 'kore', host: '10.100.100.90' }]);

    const current = await call(server, 'GET', '/api/settings', { token });
    assert.equal(current.status, 200);
    assert.equal(current.body.operator.keysDir, keysDir);
    assert.deepEqual(Object.keys(current.body.operator).sort(), ['host', 'keysDir', 'shirudo', 'user']);
    assert.equal(JSON.stringify(await call(server, 'GET', '/api/hosts', { token })).includes(keysDir), false);

    const invalid = [
      [{ operator: { ...operatorBody, keysDir: 'keys' }, targets }, 'operator keysDir must be an absolute path'],
      [{ operator: { ...operatorBody, keysDir: '/tmp/../secret-keys' }, targets }, 'operator keysDir must be an absolute path'],
      [{ operator: { ...operatorBody, host: '' }, targets }, 'operator host is invalid'],
      [{ operator: operatorBody, targets: [] }, 'hosts file has no targets'],
      [{ operator: operatorBody, targets: [{ ...targets[0], name: 'bad name' }] }, 'target name is invalid'],
      [{ operator: operatorBody, targets: [{ ...targets[0], name: 'kore/../x' }] }, 'target name is invalid'],
      [{ operator: operatorBody, targets: [targets[0], { ...targets[1], name: 'kore' }] }, 'duplicate target kore'],
      [{ operator: { ...operatorBody, port: 22 }, targets }, 'operator is invalid'],
      [{ operator: operatorBody, targets: [{ ...targets[0], identity: '/tmp/id' }] }, 'target is invalid'],
      [{ operator: operatorBody, targets, ProxyCommand: 'evil' }, 'hosts body is invalid']
    ];
    for (const [body, message] of invalid) {
      const response = await call(server, 'PUT', '/api/settings', {
        token,
        contentType: 'application/json',
        body: JSON.stringify(body)
      });
      assert.equal(response.status, 400, JSON.stringify(response.body));
      assert.equal(response.body.error, message);
      assert.equal(JSON.stringify(response.body).includes(keysDir), false);
      assert.equal(JSON.stringify(response.body).includes(nextKeys), false);
      assert.equal(JSON.stringify(response.body).includes('secret-keys'), false);
    }
    const junk = await call(server, 'PATCH', '/api/settings', {
      token,
      contentType: 'application/json',
      body: `{"keysDir":"${keysDir}"`
    });
    assert.equal(junk.status, 400);
    assert.equal(junk.body.error, 'json body is invalid');
    assert.equal(JSON.stringify(junk.body).includes(keysDir), false);
    assert.equal(fs.existsSync(hostsFile), false);

    const saved = await call(server, 'PUT', '/api/settings', {
      token,
      contentType: 'application/json',
      body: JSON.stringify({ operator: operatorBody, targets })
    });
    assert.equal(saved.status, 200);
    assert.deepEqual(saved.body, { operator: operatorBody, targets });
    assert.deepEqual(loadHosts(fs.readFileSync(hostsFile, 'utf8')), { operator: operatorBody, targets });
    assert.equal(fs.statSync(hostsFile).mode & 0o777, 0o600);
    assert.deepEqual(fs.readdirSync(dir).filter((name) => name.includes('.tmp')), []);

    const listed = await call(server, 'GET', '/api/hosts', { token: viewerToken });
    assert.deepEqual(listed.body.targets.map((item) => item.name), ['kore', 'spare']);
    assert.equal(JSON.stringify(listed.body).includes(nextKeys), false);

    const patchedOperator = { ...operatorBody, host: '10.3.3.3' };
    const patched = await call(server, 'PATCH', '/api/settings', {
      token,
      contentType: 'application/json',
      body: JSON.stringify({ operator: patchedOperator, targets })
    });
    assert.equal(patched.status, 200);
    assert.deepEqual(patched.body.targets.map((item) => item.name), ['kore', 'spare']);
    assert.equal(patched.body.operator.host, '10.3.3.3');
    assert.deepEqual(loadHosts(fs.readFileSync(hostsFile, 'utf8')).targets, targets);

    calls.length = 0;
    const state = await call(server, 'GET', '/api/hosts/spare/state', { token });
    assert.equal(state.status, 200, JSON.stringify(state.body));
    assert.equal(state.body.host, '10.9.9.9');
    assert.equal(JSON.stringify(state.body).includes(nextKeys), false);
    assert.equal(calls.some((item) => item.host === '10.9.9.9' && item.user === 'root'), true);

    calls.length = 0;
    const built = await call(server, 'POST', '/api/hosts/kore/build?name=demo', {
      token,
      contentType: 'text/plain',
      body: 'int x;\n'
    });
    assert.equal(built.status, 200, JSON.stringify(built.body));
    assert.equal(JSON.stringify(built.body).includes(nextKeys), false);
    assert.equal(calls.some((item) => item.host === '10.3.3.3' && item.user === 'builder' && item.script.includes('gen-vmlinux-h')), true);
    assert.equal(calls.every((item) => item.script.includes(nextKeys) === false), true);

    calls.length = 0;
    const loaded = await call(server, 'POST', '/api/hosts/spare/load', {
      token,
      contentType: 'application/octet-stream',
      body: Buffer.from('signed-load')
    });
    assert.equal(loaded.status, 200, JSON.stringify(loaded.body));
    assert.equal(calls.some((item) => item.host === '10.9.9.9' && item.script.includes('upatch load')), true);

    const snapshot = fs.readFileSync(hostsFile);
    const partial = await call(server, 'PATCH', '/api/settings', {
      token,
      contentType: 'application/json',
      body: JSON.stringify({ operator: patchedOperator })
    });
    assert.equal(partial.status, 400);
    assert.equal(fs.readFileSync(hostsFile).equals(snapshot), true);

    explode = `cannot read ${nextKeys}/key.pem`;
    const blown = await call(server, 'GET', '/api/hosts/kore/state', { token: viewerToken });
    assert.equal(blown.status, 502);
    assert.equal(JSON.stringify(blown.body).includes(nextKeys), false);
    assert.equal(JSON.stringify(blown.body).includes(keysDir), false);
    assert.match(blown.body.error, /\[redacted\]/);
  } finally {
    server.close();
    fs.rmSync(dir, { recursive: true, force: true });
    if (liveBefore != null) assert.equal(fs.statSync(liveHosts).mtimeMs, liveBefore);
  }
});
