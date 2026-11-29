import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { createApp, SHIRUDO_UPATCHES_URL, UPATCH_FEED_URL } from './server.js';
import { runRemote } from './ssh.js';
import { btfScript, loadHosts, redact, remoteCommand, resolveBuildName, sourceBuildScript, unloadBuildScript } from './lib.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const keysDir = '/srv/operator/bpf-keys';
const genVmlinuxH = '/opt/shirudo/gen-vmlinux-h';

function hosts() {
  return loadHosts({
    operator: {
      host: 'shirudo-op',
      user: 'steven',
      shirudo: '/usr/bin/shirudo',
      keysDir,
      genVmlinuxH
    },
    targets: [{
      name: 'edge',
      host: '192.0.2.10',
      user: 'root',
      shirudo: '/run/shirudo/runtime/usr/bin/shirudo'
    }]
  });
}

test('hosts file rejects a relative keys directory and hides it from redacted errors', () => {
  assert.throws(() => loadHosts({
    operator: { host: 'op', user: 'steven', shirudo: '/usr/bin/shirudo', keysDir: 'keys', genVmlinuxH },
    targets: [{ name: 'edge', host: 'edge', user: 'root', shirudo: '/usr/bin/shirudo' }]
  }));
  assert.throws(() => loadHosts({
    operator: { host: 'op', user: 'steven', shirudo: '/usr/bin/shirudo', keysDir, genVmlinuxH: 'gen-vmlinux-h' },
    targets: [{ name: 'edge', host: 'edge', user: 'root', shirudo: '/usr/bin/shirudo' }]
  }), /genVmlinuxH/);
  assert.throws(() => loadHosts({
    operator: { host: 'op', user: 'steven', shirudo: '/usr/bin/shirudo', keysDir, genVmlinuxH: '/opt/gen vmlinux' },
    targets: [{ name: 'edge', host: 'edge', user: 'root', shirudo: '/usr/bin/shirudo' }]
  }), /genVmlinuxH/);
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
    btfLength: 34,
    genVmlinuxH
  });
  assert.equal(script.includes(keysDir), false);
  assert.equal(script.includes('bpftool'), false);
  assert.equal(script.includes(genVmlinuxH), true);
  assert.equal(script.includes('/home/'), false);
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

    const state = await call(server, 'GET', '/api/hosts/edge/state', { token });
    assert.equal(state.status, 200);
    assert.equal(state.body.status, 'ok');
    assert.equal(state.body.unloadable[0].name, 'basic');
    assert.equal(JSON.stringify(state.body).includes(keysDir), false);

    const loaded = await call(server, 'POST', '/api/hosts/edge/load', {
      token,
      contentType: 'application/octet-stream',
      body: Buffer.from('signed-load')
    });
    assert.equal(loaded.status, 200);
    assert.match(loaded.body.report, /loaded/);

    const unloaded = await call(server, 'POST', '/api/hosts/edge/unload', {
      token,
      contentType: 'application/json',
      body: JSON.stringify({ name: 'basic', payloadSha256: 'ab'.repeat(32) })
    });
    assert.equal(unloaded.status, 200, JSON.stringify(unloaded.body));
    assert.match(unloaded.body.report, /ok/);
    assert.equal(JSON.stringify(unloaded.body).includes(keysDir), false);

    const badName = await call(server, 'POST', '/api/hosts/edge/unload', {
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
    const forbiddenLoad = await call(server, 'POST', '/api/hosts/edge/load', {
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
    const forbidden = await call(server, 'POST', '/api/hosts/edge/build?name=demo', {
      token: viewerLogin.body.token,
      contentType: 'text/plain',
      body: source
    });
    assert.equal(forbidden.status, 403);
    assert.deepEqual(forbidden.body, { error: 'forbidden' });

    const empty = await call(server, 'POST', '/api/hosts/edge/build?name=demo', {
      token,
      contentType: 'text/plain',
      body: ''
    });
    assert.equal(empty.status, 400);
    const nul = await call(server, 'POST', '/api/hosts/edge/build?name=demo', {
      token,
      contentType: 'text/plain',
      body: Buffer.from('int x;\0', 'utf8')
    });
    assert.equal(nul.status, 400);
    assert.equal(nul.body.error, 'source contains NUL');
    const missing = await call(server, 'POST', '/api/hosts/edge/build', {
      token,
      contentType: 'text/plain',
      body: source
    });
    assert.equal(missing.status, 400);
    assert.equal(missing.body.error, 'upatch name is required');

    const built = await call(server, 'POST', '/api/hosts/edge/build?name=demo', {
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
    assert.equal(builds[0].script.includes(genVmlinuxH), true);
    assert.equal(builds[0].script.includes('/home/'), false);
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
    keysDir: nextKeys,
    genVmlinuxH
  };
  const targets = [
    {
      name: 'edge',
      host: '192.0.2.10',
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
    assert.deepEqual(viewerHosts.body.targets, [{ name: 'edge', host: '192.0.2.10' }]);

    const current = await call(server, 'GET', '/api/settings', { token });
    assert.equal(current.status, 200);
    assert.equal(current.body.operator.keysDir, keysDir);
    assert.deepEqual(Object.keys(current.body.operator).sort(), ['genVmlinuxH', 'host', 'keysDir', 'shirudo', 'user']);
    assert.equal(JSON.stringify(await call(server, 'GET', '/api/hosts', { token })).includes(keysDir), false);

    const invalid = [
      [{ operator: { ...operatorBody, keysDir: 'keys' }, targets }, 'operator keysDir must be an absolute path'],
      [{ operator: { ...operatorBody, keysDir: '/tmp/../secret-keys' }, targets }, 'operator keysDir must be an absolute path'],
      [{ operator: { ...operatorBody, genVmlinuxH: 'gen-vmlinux-h' }, targets }, 'operator genVmlinuxH must be an absolute path'],
      [{ operator: { ...operatorBody, genVmlinuxH: '/tmp/../gen-vmlinux-h' }, targets }, 'operator genVmlinuxH must be an absolute path'],
      [{ operator: { ...operatorBody, genVmlinuxH: '/opt/gen vmlinux' }, targets }, 'operator genVmlinuxH must be an absolute path'],
      [{ operator: { ...operatorBody, host: '' }, targets }, 'operator host is invalid'],
      [{ operator: operatorBody, targets: [] }, 'hosts file has no targets'],
      [{ operator: operatorBody, targets: [{ ...targets[0], name: 'bad name' }] }, 'target name is invalid'],
      [{ operator: operatorBody, targets: [{ ...targets[0], name: 'edge/../x' }] }, 'target name is invalid'],
      [{ operator: operatorBody, targets: [targets[0], { ...targets[1], name: 'edge' }] }, 'duplicate target edge'],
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
    assert.deepEqual(listed.body.targets.map((item) => item.name), ['edge', 'spare']);
    assert.equal(JSON.stringify(listed.body).includes(nextKeys), false);

    const patchedOperator = { ...operatorBody, host: '10.3.3.3' };
    const patched = await call(server, 'PATCH', '/api/settings', {
      token,
      contentType: 'application/json',
      body: JSON.stringify({ operator: patchedOperator, targets })
    });
    assert.equal(patched.status, 200);
    assert.deepEqual(patched.body.targets.map((item) => item.name), ['edge', 'spare']);
    assert.equal(patched.body.operator.host, '10.3.3.3');
    assert.deepEqual(loadHosts(fs.readFileSync(hostsFile, 'utf8')).targets, targets);

    calls.length = 0;
    const state = await call(server, 'GET', '/api/hosts/spare/state', { token });
    assert.equal(state.status, 200, JSON.stringify(state.body));
    assert.equal(state.body.host, '10.9.9.9');
    assert.equal(JSON.stringify(state.body).includes(nextKeys), false);
    assert.equal(calls.some((item) => item.host === '10.9.9.9' && item.user === 'root'), true);

    calls.length = 0;
    const built = await call(server, 'POST', '/api/hosts/edge/build?name=demo', {
      token,
      contentType: 'text/plain',
      body: 'int x;\n'
    });
    assert.equal(built.status, 200, JSON.stringify(built.body));
    assert.equal(JSON.stringify(built.body).includes(nextKeys), false);
    assert.equal(calls.some((item) => item.host === '10.3.3.3' && item.user === 'builder' && item.script.includes(genVmlinuxH)), true);
    assert.equal(calls.every((item) => item.script.includes('/home/') === false), true);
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
    const blown = await call(server, 'GET', '/api/hosts/edge/state', { token: viewerToken });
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

const SAMPLE_FEED = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>upatch.dev: newest upatches</title>
    <item>
      <title>CVE-2026-88069: Pandora mitigation</title>
      <link>https://upatch.dev/cve/CVE-2026-88069</link>
      <guid isPermaLink="true">https://upatch.dev/cve/CVE-2026-88069</guid>
      <pubDate>Wed, 25 Nov 2026 16:31:36 GMT</pubDate>
      <description>Refuses Pandora archive extractor writes outside a task&apos;s extracted directory. Status: vetted.</description>
    </item>
    <item>
      <title>CVE-2026-9558: Mautic mitigation</title>
      <link>javascript:alert(1)</link>
      <pubDate>Wed, 25 Nov 2026 14:35:57 GMT</pubDate>
      <description>Refuses subprocess execution.</description>
    </item>
  </channel>
</rss>`;

test('upatch cve list is cached, readable by every role, and a bad feed is an error', async () => {
  assert.equal(UPATCH_FEED_URL, 'https://upatch.dev/feed.xml');
  const usersFile = path.join(os.tmpdir(), `shirudo-users-${process.pid}-cve.json`);
  let calls = 0;
  let mode = 'ok';
  const app = createApp({
    hosts: hosts(),
    token: 'test-token-value-1',
    identity: '/tmp/not-a-real-key',
    sshBin: 'ssh',
    usersFile,
    fetchUpatchFeed: async (...args) => {
      calls += 1;
      assert.equal(args.length, 0);
      if (mode === 'down') throw new Error(`connect refused ${keysDir}`);
      if (mode === 'bad') return '<rss><channel></channel></rss>';
      if (mode === 'big') return 'x'.repeat(256 * 1024 + 1);
      return SAMPLE_FEED;
    },
    fetchUpatch: async () => {
      if (mode === 'down' || mode === 'bad' || mode === 'big') throw new Error('shirudo down');
      return '[]';
    }
  });
  const server = await listen(app);
  try {
    const anon = await call(server, 'GET', '/api/upatch-cves', { token: '' });
    assert.equal(anon.status, 401);
    assert.equal(calls, 0);

    const login = await call(server, 'POST', '/api/login', {
      token: '',
      contentType: 'application/json',
      body: JSON.stringify({ username: 'admin', password: 'test-token-value-1' })
    });
    assert.equal(login.status, 200);
    const token = login.body.token;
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
      token: '',
      contentType: 'application/json',
      body: JSON.stringify({ username: 'viewer1', password: 'viewer-password-1' })
    });
    const operatorLogin = await call(server, 'POST', '/api/login', {
      token: '',
      contentType: 'application/json',
      body: JSON.stringify({ username: 'operator1', password: 'operator-password-1' })
    });

    const [first, second] = await Promise.all([
      call(server, 'GET', '/api/upatch-cves', { token }),
      call(server, 'GET', '/api/upatch-cves', { token: viewerLogin.body.token })
    ]);
    assert.equal(first.status, 200);
    assert.equal(second.status, 200);
    assert.equal(calls, 1);
    assert.deepEqual(first.body.sources, [
      { name: 'upatch.dev', url: 'https://upatch.dev/feed.xml' },
      { name: 'shirudo-upatches', url: SHIRUDO_UPATCHES_URL }
    ]);
    assert.deepEqual(first.body.errors, []);
    assert.deepEqual(first.body.items, [
      {
        id: 'CVE-2026-88069',
        title: 'Pandora mitigation',
        link: 'https://upatch.dev/cve/CVE-2026-88069',
        date: 'Wed, 25 Nov 2026 16:31:36 GMT',
        description: "Refuses Pandora archive extractor writes outside a task's extracted directory. Status: vetted.",
        source: 'upatch.dev'
      },
      {
        id: 'CVE-2026-9558',
        title: 'Mautic mitigation',
        link: null,
        date: 'Wed, 25 Nov 2026 14:35:57 GMT',
        description: 'Refuses subprocess execution.',
        source: 'upatch.dev'
      }
    ]);
    assert.equal(JSON.stringify(first.body).includes(keysDir), false);
    assert.equal(JSON.stringify(first.body).includes('&apos;'), false);

    const cached = await call(server, 'GET', '/api/upatch-cves', { token: operatorLogin.body.token });
    assert.equal(cached.status, 200);
    assert.equal(calls, 1);
    assert.equal(cached.body.items[0].id, 'CVE-2026-88069');

    const refreshed = await call(server, 'GET', '/api/upatch-cves?refresh=1', { token });
    assert.equal(refreshed.status, 200);
    assert.equal(calls, 2);

    mode = 'down';
    const down = await call(server, 'GET', '/api/upatch-cves?refresh=1', { token: viewerLogin.body.token });
    assert.equal(down.status, 502);
    assert.equal(down.body.error, 'upatch feed is unavailable');
    assert.equal(JSON.stringify(down.body).includes(keysDir), false);
    const stillCached = await call(server, 'GET', '/api/upatch-cves', { token });
    assert.equal(stillCached.status, 200);
    assert.equal(stillCached.body.items.length, 2);
    assert.equal(calls, 3);

    mode = 'bad';
    const badFeed = await call(server, 'GET', '/api/upatch-cves?refresh=1', { token });
    assert.equal(badFeed.status, 502);
    assert.equal(badFeed.body.error, 'upatch feed is invalid');

    mode = 'big';
    const big = await call(server, 'GET', '/api/upatch-cves?refresh=1', { token });
    assert.equal(big.status, 502);
    assert.equal(big.body.error, 'upatch feed is too large');
  } finally {
    server.close();
    fs.rmSync(usersFile, { force: true });
  }
});

test('upatch feed reader talks only to the configured stub', async () => {
  const usersFile = path.join(os.tmpdir(), `shirudo-users-${process.pid}-cve-stub.json`);
  const seen = [];
  const stub = http.createServer((req, res) => {
    seen.push({ url: req.url, authorization: req.headers.authorization, cookie: req.headers.cookie, agent: req.headers['user-agent'] });
    if (req.url === '/slow') return;
    if (req.url === '/down') {
      res.writeHead(503, { 'content-type': 'text/plain' });
      res.end('down');
      return;
    }
    if (req.url === '/big') {
      const body = Buffer.alloc(300 * 1024, 0x61);
      res.writeHead(200, { 'content-type': 'application/rss+xml', 'content-length': String(body.length) });
      res.end(body);
      return;
    }
    if (req.url === '/stream') {
      res.writeHead(200, { 'content-type': 'application/rss+xml' });
      res.write('x'.repeat(200 * 1024));
      res.end('y'.repeat(100 * 1024));
      return;
    }
    res.writeHead(200, { 'content-type': 'application/rss+xml; charset=utf-8' });
    res.end(SAMPLE_FEED);
  });
  await new Promise((resolve) => stub.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${stub.address().port}`;
  const app = createApp({
    hosts: hosts(),
    token: 'test-token-value-1',
    identity: '/tmp/not-a-real-key',
    sshBin: 'ssh',
    usersFile,
    feedUrl: `${base}/feed.xml`,
    fetchUpatch: async () => '[]'
  });
  const server = await listen(app);
  try {
    const login = await call(server, 'POST', '/api/login', {
      token: '',
      contentType: 'application/json',
      body: JSON.stringify({ username: 'admin', password: 'test-token-value-1' })
    });
    const token = login.body.token;
    const listed = await call(server, 'GET', '/api/upatch-cves', { token });
    assert.equal(listed.status, 200, JSON.stringify(listed.body));
    assert.equal(listed.body.items[0].id, 'CVE-2026-88069');
    assert.equal(listed.body.items[0].title, 'Pandora mitigation');
    assert.equal(listed.body.items[0].link, 'https://upatch.dev/cve/CVE-2026-88069');
    assert.equal(seen.length, 1);
    assert.equal(seen[0].url, '/feed.xml');
    assert.equal(seen[0].authorization, undefined);
    assert.equal(seen[0].cookie, undefined);
    assert.equal(seen[0].agent, 'shirudo-manager');
    assert.equal(JSON.stringify(seen).includes(keysDir), false);
    assert.equal(JSON.stringify(seen).includes('upatch.dev'), false);

    async function expectFeed(feedUrl, feedTimeoutMs, status, error) {
      const next = createApp({
        hosts: hosts(),
        token: 'test-token-value-1',
        identity: '/tmp/not-a-real-key',
        sshBin: 'ssh',
        usersFile,
        feedUrl,
        feedTimeoutMs,
        fetchUpatch: async () => {
          throw new Error('shirudo down');
        }
      });
      const nextServer = await listen(next);
      try {
        const signedIn = await call(nextServer, 'POST', '/api/login', {
          token: '',
          contentType: 'application/json',
          body: JSON.stringify({ username: 'admin', password: 'test-token-value-1' })
        });
        assert.equal(signedIn.status, 200);
        const result = await call(nextServer, 'GET', '/api/upatch-cves', { token: signedIn.body.token });
        assert.equal(result.status, status, JSON.stringify(result.body));
        assert.equal(result.body.error, error);
      } finally {
        nextServer.close();
      }
    }

    await expectFeed(`${base}/down`, undefined, 502, 'upatch feed is unavailable');
    await expectFeed(`${base}/big`, undefined, 502, 'upatch feed is too large');
    await expectFeed(`${base}/stream`, undefined, 502, 'upatch feed is too large');
    await expectFeed(`${base}/slow`, 300, 502, 'upatch feed is unavailable');
  } finally {
    server.close();
    stub.closeAllConnections?.();
    await new Promise((resolve) => stub.close(resolve));
    fs.rmSync(usersFile, { force: true });
  }
});

test('cve build-and-load uses the fetched source or signed bytes, and viewers cannot', async () => {
  const usersFile = path.join(os.tmpdir(), `shirudo-users-${process.pid}-cve-load.json`);
  const wrapper = path.join(os.tmpdir(), `shirudo-ssh-cve-${process.pid}.sh`);
  fs.writeFileSync(wrapper, `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} ${JSON.stringify(path.join(here, 'tests', 'fake-ssh.js'))} "$@"\n`, { mode: 0o755 });
  const board = hosts();
  board.targets.push({
    name: 'spare',
    host: '192.0.2.20',
    user: 'root',
    shirudo: '/usr/bin/shirudo'
  });
  const source = 'int BPF_PROG(demo) { return 0; }\n/* SHIRUDO_SRC_MARKER */\n';
  const signed = Buffer.from('already-signed-upatch');
  const tree = (slug) => `<a href="https://github.com/copper-helm/upatch-registry/tree/main/upatches/${slug}">source</a>`;
  const urls = [];
  const calls = [];
  let fail = false;
  const app = createApp({
    hosts: board,
    token: 'test-token-value-1',
    identity: wrapper,
    sshBin: wrapper,
    usersFile,
    run: (options) => {
      const input = Buffer.from(options.input || Buffer.alloc(0));
      calls.push({ host: options.host, script: options.script, input });
      return runRemote({ ...options, sshBin: wrapper, input });
    },
    fetchUpatch: async (url) => {
      urls.push(url);
      if (fail) throw new Error('connect refused');
      if (url.startsWith('https://api.github.com/repos/stevencoutts/shirudo-upatches/')
        || url.startsWith('https://raw.githubusercontent.com/stevencoutts/shirudo-upatches/')) {
        const missing = new Error('missing');
        missing.status = 404;
        throw missing;
      }
      if (url === 'https://upatch.dev/cve/CVE-2026-88069') return tree('cve-2026-88069');
      if (url === 'https://api.github.com/repos/copper-helm/upatch-registry/contents/upatches/cve-2026-88069') {
        return JSON.stringify([{
          name: 'cve-2026-88069-extractor-block.bpf.c',
          type: 'file',
          download_url: 'https://raw.githubusercontent.com/copper-helm/upatch-registry/main/upatches/cve-2026-88069/cve-2026-88069-extractor-block.bpf.c'
        }]);
      }
      if (url === 'https://raw.githubusercontent.com/copper-helm/upatch-registry/main/upatches/cve-2026-88069/cve-2026-88069-extractor-block.bpf.c') {
        return source;
      }
      if (url === 'https://upatch.dev/cve/CVE-2026-99999') return tree('cve-2026-99999');
      if (url === 'https://api.github.com/repos/copper-helm/upatch-registry/contents/upatches/cve-2026-99999') {
        return JSON.stringify([{
          name: 'cve-2026-99999.upatch',
          type: 'file',
          download_url: 'https://raw.githubusercontent.com/copper-helm/upatch-registry/main/upatches/cve-2026-99999/cve-2026-99999.upatch'
        }]);
      }
      if (url === 'https://raw.githubusercontent.com/copper-helm/upatch-registry/main/upatches/cve-2026-99999/cve-2026-99999.upatch') {
        return signed;
      }
      if (url === 'https://upatch.dev/cve/CVE-2026-11111') return tree('cve-2026-11111');
      if (url === 'https://api.github.com/repos/copper-helm/upatch-registry/contents/upatches/cve-2026-11111') {
        return JSON.stringify([
          { name: 'README.md', type: 'file', download_url: 'https://raw.githubusercontent.com/copper-helm/upatch-registry/main/upatches/cve-2026-11111/README.md' },
          { name: 'x.bpf.c', type: 'file', download_url: 'https://evil.example/x.bpf.c' }
        ]);
      }
      throw new Error(`unexpected upatch url ${url}`);
    }
  });
  const server = await listen(app);
  try {
    const login = await call(server, 'POST', '/api/login', {
      token: '',
      contentType: 'application/json',
      body: JSON.stringify({ username: 'admin', password: 'test-token-value-1' })
    });
    assert.equal(login.status, 200);
    const token = login.body.token;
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
      token: '',
      contentType: 'application/json',
      body: JSON.stringify({ username: 'viewer1', password: 'viewer-password-1' })
    });
    const operatorLogin = await call(server, 'POST', '/api/login', {
      token: '',
      contentType: 'application/json',
      body: JSON.stringify({ username: 'operator1', password: 'operator-password-1' })
    });

    const forbidden = await call(server, 'POST', '/api/hosts/spare/cve-load', {
      token: viewerLogin.body.token,
      contentType: 'application/json',
      body: JSON.stringify({ id: 'CVE-2026-88069' })
    });
    assert.equal(forbidden.status, 403);
    assert.deepEqual(forbidden.body, { error: 'forbidden' });
    assert.equal(urls.length, 0);
    assert.equal(calls.length, 0);

    const missing = await call(server, 'POST', '/api/hosts/spare/cve-load', {
      token,
      contentType: 'application/json',
      body: JSON.stringify({ id: 'CVE-2026-11111' })
    });
    assert.equal(missing.status, 422, JSON.stringify(missing.body));
    assert.equal(missing.body.error, 'this CVE has no fetchable upatch');
    assert.equal(calls.length, 0);
    assert.equal(urls.some((url) => url.includes('evil.example')), false);
    assert.equal(urls.some((url) => url.includes('upatch-registry') && url.endsWith('.bpf.c')), false);

    fail = true;
    const down = await call(server, 'POST', '/api/hosts/spare/cve-load', {
      token: operatorLogin.body.token,
      contentType: 'application/json',
      body: JSON.stringify({ id: 'CVE-2026-88069' })
    });
    assert.equal(down.status, 502);
    assert.equal(down.body.error, 'upatch source is unavailable');
    assert.equal(calls.length, 0);
    fail = false;
    urls.length = 0;

    const built = await call(server, 'POST', '/api/hosts/spare/cve-load', {
      token,
      contentType: 'application/json',
      body: JSON.stringify({ id: 'CVE-2026-88069' })
    });
    assert.equal(built.status, 200, JSON.stringify(built.body));
    assert.equal(built.body.message, 'Built and loaded CVE-2026-88069 on spare.');
    assert.match(built.body.report, /"category":"loaded"/);
    assert.equal(JSON.stringify(built.body).includes(keysDir), false);
    assert.equal(JSON.stringify(built.body).includes('SHIRUDO_SRC_MARKER'), false);
    assert.equal(JSON.stringify(built.body).includes('upatchBase64'), false);
    assert.deepEqual(urls, [
      'https://api.github.com/repos/stevencoutts/shirudo-upatches/contents/cve/cve-2026-88069',
      'https://raw.githubusercontent.com/stevencoutts/shirudo-upatches/main/cve/cve-2026-88069.bpf.c',
      'https://upatch.dev/cve/CVE-2026-88069',
      'https://api.github.com/repos/copper-helm/upatch-registry/contents/upatches/cve-2026-88069',
      'https://raw.githubusercontent.com/copper-helm/upatch-registry/main/upatches/cve-2026-88069/cve-2026-88069-extractor-block.bpf.c'
    ]);
    const btf = calls.filter((item) => item.script.includes('/sys/kernel/btf/vmlinux'));
    const compiles = calls.filter((item) => item.script.includes('gen-vmlinux-h'));
    const loads = calls.filter((item) => item.script.includes('upatch load'));
    assert.equal(btf.length, 1);
    assert.equal(btf[0].host, '192.0.2.20');
    assert.equal(compiles.length, 1);
    assert.equal(compiles[0].host, 'shirudo-op');
    assert.equal(compiles[0].script.includes(keysDir), false);
    assert.equal(compiles[0].script.includes('CVE-2026-88069.bpf.c'), true);
    assert.equal(compiles[0].script.includes(genVmlinuxH), true);
    assert.equal(compiles[0].input.includes(Buffer.from('SHIRUDO_SRC_MARKER')), true);
    assert.equal(compiles[0].input.subarray(0, Buffer.byteLength(source)).equals(Buffer.from(source)), true);
    assert.equal(loads.length, 1);
    assert.equal(loads[0].host, '192.0.2.20');
    assert.equal(loads[0].input.equals(Buffer.from('signed-build-bytes')), true);
    assert.equal(calls.some((item) => item.host === '192.0.2.10'), false);

    urls.length = 0;
    const before = calls.length;
    const pushed = await call(server, 'POST', '/api/hosts/edge/cve-load', {
      token: operatorLogin.body.token,
      contentType: 'application/json',
      body: JSON.stringify({ id: 'CVE-2026-99999' })
    });
    assert.equal(pushed.status, 200, JSON.stringify(pushed.body));
    assert.equal(pushed.body.message, 'Loaded CVE-2026-99999 on edge.');
    const extra = calls.slice(before);
    assert.equal(extra.some((item) => item.script.includes('gen-vmlinux-h')), false);
    assert.equal(extra.some((item) => item.script.includes('/sys/kernel/btf/vmlinux')), false);
    assert.equal(extra.length, 1);
    assert.equal(extra[0].host, '192.0.2.10');
    assert.equal(extra[0].script.includes('upatch load'), true);
    assert.equal(extra[0].input.equals(signed), true);
  } finally {
    server.close();
    fs.rmSync(wrapper, { force: true });
    fs.rmSync(usersFile, { force: true });
  }
});

test('cve list includes both sources, returns descriptions, and builds a shirudo bpf.c', async () => {
  const usersFile = path.join(os.tmpdir(), `shirudo-users-${process.pid}-cve-both.json`);
  const wrapper = path.join(os.tmpdir(), `shirudo-ssh-both-${process.pid}.sh`);
  fs.writeFileSync(wrapper, `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} ${JSON.stringify(path.join(here, 'tests', 'fake-ssh.js'))} "$@"\n`, { mode: 0o755 });
  const board = hosts();
  board.targets.push({
    name: 'spare',
    host: '192.0.2.20',
    user: 'root',
    shirudo: '/usr/bin/shirudo'
  });
  const ownSource = 'int BPF_PROG(nfs) { return 0; }\n/* SHIRUDO_SRC_MARKER */\n';
  const repoReadme = [
    '# shirudo-upatches',
    '',
    'These are upatch sources for the lab.',
    '',
    '`cve/cve-2026-99310.bpf.c` drops packets on local port 2049 so the NFSv4 `EXCHANGE_ID` path is not reached. An already-open NFS session stalls.',
    '',
    'Port 22 is not in the program.'
  ].join('\n');
  const urls = [];
  const calls = [];
  let feedMode = 'ok';
  let ownMode = 'ok';
  const app = createApp({
    hosts: board,
    token: 'test-token-value-1',
    identity: wrapper,
    sshBin: wrapper,
    usersFile,
    run: (options) => {
      const input = Buffer.from(options.input || Buffer.alloc(0));
      calls.push({ host: options.host, script: options.script, input });
      return runRemote({ ...options, sshBin: wrapper, input });
    },
    fetchUpatchFeed: async () => {
      if (feedMode === 'down') throw new Error('feed down');
      return SAMPLE_FEED;
    },
    fetchUpatch: async (url) => {
      urls.push(url);
      if (ownMode === 'down') throw new Error('shirudo down');
      if (url === 'https://api.github.com/repos/stevencoutts/shirudo-upatches/contents/cve') {
        return JSON.stringify([
          {
            name: 'cve-2026-99310.bpf.c',
            type: 'file',
            download_url: 'https://evil.example/cve-2026-99310.bpf.c'
          },
          { name: 'cve-2026-88069', type: 'dir' },
          { name: 'cve-2026-70001', type: 'dir' },
          { name: 'notes.txt', type: 'file', download_url: 'https://evil.example/notes.txt' }
        ]);
      }
      if (url === 'https://raw.githubusercontent.com/stevencoutts/shirudo-upatches/main/README.md') return repoReadme;
      if (url === 'https://raw.githubusercontent.com/stevencoutts/shirudo-upatches/main/cve/cve-2026-88069/README.md') {
        return 'Refuses the shirudo copy of Pandora writes.\n';
      }
      if (url === 'https://raw.githubusercontent.com/stevencoutts/shirudo-upatches/main/cve/cve-2026-70001/README.md') {
        const missing = new Error('missing');
        missing.status = 404;
        throw missing;
      }
      if (url === 'https://api.github.com/repos/stevencoutts/shirudo-upatches/contents/cve/cve-2026-99310') {
        const missing = new Error('missing');
        missing.status = 404;
        throw missing;
      }
      if (url === 'https://raw.githubusercontent.com/stevencoutts/shirudo-upatches/main/cve/cve-2026-99310.bpf.c') return ownSource;
      throw new Error(`unexpected upatch url ${url}`);
    }
  });
  const server = await listen(app);
  try {
    const login = await call(server, 'POST', '/api/login', {
      token: '',
      contentType: 'application/json',
      body: JSON.stringify({ username: 'admin', password: 'test-token-value-1' })
    });
    const token = login.body.token;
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
      token: '',
      contentType: 'application/json',
      body: JSON.stringify({ username: 'viewer1', password: 'viewer-password-1' })
    });
    const operatorLogin = await call(server, 'POST', '/api/login', {
      token: '',
      contentType: 'application/json',
      body: JSON.stringify({ username: 'operator1', password: 'operator-password-1' })
    });

    const listed = await call(server, 'GET', '/api/upatch-cves', { token: viewerLogin.body.token });
    assert.equal(listed.status, 200, JSON.stringify(listed.body));
    assert.deepEqual(listed.body.errors, []);
    assert.deepEqual(listed.body.sources.map((item) => item.name), ['upatch.dev', 'shirudo-upatches']);
    assert.deepEqual(listed.body.items.map((item) => item.id), [
      'CVE-2026-99310',
      'CVE-2026-88069',
      'CVE-2026-70001',
      'CVE-2026-9558'
    ]);
    const own = listed.body.items[0];
    const duplicate = listed.body.items[1];
    const missingReadme = listed.body.items[2];
    const feedOnly = listed.body.items[3];
    assert.equal(own.source, 'shirudo-upatches');
    assert.equal(own.description, '`cve/cve-2026-99310.bpf.c` drops packets on local port 2049 so the NFSv4 `EXCHANGE_ID` path is not reached. An already-open NFS session stalls.');
    assert.equal(own.description.includes('Port 22'), false);
    assert.equal(duplicate.source, 'shirudo-upatches');
    assert.equal(duplicate.description, 'Refuses the shirudo copy of Pandora writes.');
    assert.equal(duplicate.description.includes('archive extractor'), false);
    assert.equal(listed.body.items.filter((item) => item.id === 'CVE-2026-88069').length, 1);
    assert.equal(missingReadme.source, 'shirudo-upatches');
    assert.equal(missingReadme.description, '');
    assert.equal(feedOnly.source, 'upatch.dev');
    assert.equal(feedOnly.description, 'Refuses subprocess execution.');
    assert.equal(urls.some((url) => url.includes('evil.example')), false);
    assert.equal(urls.some((url) => url.includes('upatch.dev')), false);
    assert.equal(urls.some((url) => url.endsWith('.bpf.c')), false);

    feedMode = 'down';
    const feedDown = await call(server, 'GET', '/api/upatch-cves?refresh=1', { token });
    assert.equal(feedDown.status, 200, JSON.stringify(feedDown.body));
    assert.equal(feedDown.body.errors[0].error, 'upatch feed is unavailable');
    assert.equal(feedDown.body.items.some((item) => item.id === 'CVE-2026-99310'), true);
    assert.equal(feedDown.body.items.some((item) => item.source === 'upatch.dev'), false);
    assert.equal(feedDown.body.items[0].description.includes('port 2049'), true);

    feedMode = 'ok';
    ownMode = 'down';
    const ownDown = await call(server, 'GET', '/api/upatch-cves?refresh=1', { token });
    assert.equal(ownDown.status, 200, JSON.stringify(ownDown.body));
    assert.equal(ownDown.body.errors.some((item) => item.source === 'shirudo-upatches' && item.error === 'shirudo upatches are unavailable'), true);
    assert.equal(ownDown.body.items.some((item) => item.id === 'CVE-2026-88069' && item.source === 'upatch.dev'), true);
    assert.equal(ownDown.body.items.some((item) => item.source === 'shirudo-upatches'), false);
    ownMode = 'ok';

    const before = urls.length;
    const forbidden = await call(server, 'POST', '/api/hosts/spare/cve-load', {
      token: viewerLogin.body.token,
      contentType: 'application/json',
      body: JSON.stringify({ id: 'CVE-2026-99310' })
    });
    assert.equal(forbidden.status, 403);
    assert.deepEqual(forbidden.body, { error: 'forbidden' });
    assert.equal(urls.length, before);
    assert.equal(calls.length, 0);

    urls.length = 0;
    const built = await call(server, 'POST', '/api/hosts/spare/cve-load', {
      token: operatorLogin.body.token,
      contentType: 'application/json',
      body: JSON.stringify({ id: 'CVE-2026-99310' })
    });
    assert.equal(built.status, 200, JSON.stringify(built.body));
    assert.equal(built.body.message, 'Built and loaded CVE-2026-99310 on spare.');
    assert.equal(JSON.stringify(built.body).includes('SHIRUDO_SRC_MARKER'), false);
    assert.equal(JSON.stringify(built.body).includes(keysDir), false);
    assert.deepEqual(urls, [
      'https://api.github.com/repos/stevencoutts/shirudo-upatches/contents/cve/cve-2026-99310',
      'https://raw.githubusercontent.com/stevencoutts/shirudo-upatches/main/cve/cve-2026-99310.bpf.c'
    ]);
    const compiles = calls.filter((item) => item.script.includes('gen-vmlinux-h'));
    const loads = calls.filter((item) => item.script.includes('upatch load'));
    assert.equal(compiles.length, 1);
    assert.equal(compiles[0].script.includes('CVE-2026-99310.bpf.c'), true);
    assert.equal(compiles[0].input.subarray(0, Buffer.byteLength(ownSource)).equals(Buffer.from(ownSource)), true);
    assert.equal(loads.length, 1);
    assert.equal(loads[0].host, '192.0.2.20');
    assert.equal(loads[0].input.equals(Buffer.from('signed-build-bytes')), true);
  } finally {
    server.close();
    fs.rmSync(wrapper, { force: true });
    fs.rmSync(usersFile, { force: true });
  }
});
