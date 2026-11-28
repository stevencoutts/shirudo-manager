import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createUser,
  hashPassword,
  isLastEnabledAdmin,
  loadOrBootstrap,
  passwordMatches,
  publicUser,
  ROLES,
  saveUsers,
  USERNAME_RE
} from './accounts.js';
import {
  SHA_RE,
  NAME_RE,
  bad,
  check,
  loadHosts,
  targetByName,
  statusScript,
  listScript,
  loadScript,
  unloadBuildScript,
  unloadApplyScript,
  btfScript,
  sourceBuildScript,
  resolveBuildName,
  loadedUpatches,
  redact,
  saveHosts
} from './lib.js';
import { runRemote } from './ssh.js';

const root = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.join(root, 'public');
const MAX_UPATCH = 5 * 1024 * 1024;
const MAX_SOURCE = 256 * 1024;
const MAX_BTF = 16 * 1024 * 1024;
const SESSION_MS = 12 * 60 * 60 * 1000;

export function createApp({ hosts: initialHosts, token, identity, sshBin, run = runRemote, usersFile, hostsFile } = {}) {
  if (!token || token.length < 16) throw new Error('MANAGER_TOKEN must be at least 16 characters');
  const usersPath = usersFile || process.env.USERS_FILE || path.join(root, 'config', 'users.json');
  const hostsPath = hostsFile || process.env.HOSTS_FILE || path.join(root, 'config', 'hosts.json');
  let users = loadOrBootstrap(usersPath, token);
  let hosts = initialHosts;
  const sessions = [];
  const secrets = [hosts.operator.keysDir];

  function persist(next) {
    saveUsers(usersPath, next);
    users = next;
  }

  function findUser(username) {
    return users.find((item) => item.username === username) || null;
  }

  function bearer(req) {
    const header = req.headers.authorization || '';
    return header.startsWith('Bearer ') ? header.slice(7) : '';
  }

  function sweep(now) {
    for (let i = sessions.length - 1; i >= 0; i--) {
      if (sessions[i].expires <= now) sessions.splice(i, 1);
    }
  }

  function takeSession(raw, { revoke = false } = {}) {
    if (typeof raw !== 'string' || raw.length === 0) return null;
    const digest = crypto.createHash('sha256').update(raw).digest();
    const now = Date.now();
    sweep(now);
    let found = null;
    for (let i = sessions.length - 1; i >= 0; i--) {
      const session = sessions[i];
      if (session.digest.length === digest.length && crypto.timingSafeEqual(session.digest, digest)) {
        found = session;
        if (revoke) sessions.splice(i, 1);
      }
    }
    return found;
  }

  function issue(user) {
    sweep(Date.now());
    const raw = crypto.randomBytes(32).toString('hex');
    sessions.push({
      digest: crypto.createHash('sha256').update(raw).digest(),
      username: user.username,
      role: user.role,
      expires: Date.now() + SESSION_MS
    });
    return raw;
  }

  function actorFrom(req) {
    const raw = bearer(req);
    const session = takeSession(raw);
    if (!session) return null;
    const user = findUser(session.username);
    if (!user || user.disabled) {
      takeSession(raw, { revoke: true });
      return null;
    }
    session.role = user.role;
    return user;
  }

  function allowed(user, roles) {
    return roles.includes(user.role);
  }

  async function remote(endpoint, script, input) {
    try {
      return await run({
        sshBin,
        identity,
        user: endpoint.user,
        host: endpoint.host,
        script,
        input,
        secrets
      });
    } catch (err) {
      err.message = redact(err.message, secrets);
      throw err;
    }
  }

  function json(res, status, body) {
    const payload = JSON.stringify(body);
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff'
    });
    res.end(payload);
  }

  function readBody(req, limit) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let size = 0;
      req.on('data', (chunk) => {
        size += chunk.length;
        if (size > limit) {
          reject(Object.assign(new Error('upload is too large'), { status: 413 }));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => resolve(Buffer.concat(chunks)));
      req.on('error', reject);
    });
  }

  async function readJson(req) {
    const raw = (await readBody(req, 8192)).toString('utf8');
    const data = JSON.parse(raw || '{}');
    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      throw bad('json body is invalid');
    }
    return data;
  }

  function counterMap(block) {
    const counters = block?.counters;
    if (!counters || typeof counters !== 'object') return {};
    const out = {};
    for (const [key, value] of Object.entries(counters)) {
      if (!/^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(key)) continue;
      if (typeof value !== 'number' || !Number.isFinite(value)) continue;
      out[key] = value;
    }
    return out;
  }

  function parseJsonOutput(stdout) {
    const text = stdout.toString('utf8').trim();
    return JSON.parse(text);
  }

  function isTextPlain(req) {
    const header = req.headers['content-type'];
    if (typeof header !== 'string') return false;
    return header.split(';')[0].trim().toLowerCase() === 'text/plain';
  }

  function parseBuildResult(stdout) {
    const nl = stdout.indexOf(0x0a);
    if (nl < 1) throw bad('operator build output is invalid', 502);
    const header = stdout.slice(0, nl).toString('utf8').trim();
    if (!/^[0-9]+$/.test(header)) throw bad('operator build output is invalid', 502);
    const infoLen = Number(header);
    const start = nl + 1;
    if (!Number.isSafeInteger(infoLen) || infoLen < 2 || start + infoLen > stdout.length) {
      throw bad('operator build output is invalid', 502);
    }
    let info;
    try {
      info = JSON.parse(redact(stdout.slice(start, start + infoLen).toString('utf8'), secrets));
    } catch {
      throw bad('operator build info is invalid', 502);
    }
    if (!info || typeof info !== 'object' || Array.isArray(info)) {
      throw bad('operator build info is invalid', 502);
    }
    return { info, upatch: stdout.slice(start + infoLen) };
  }

  async function stateOf(target) {
    const [statusRes, listRes] = await Promise.all([
      remote(target, statusScript(target.shirudo)),
      remote(target, listScript(target.shirudo))
    ]);
    const status = parseJsonOutput(statusRes.stdout);
    const list = parseJsonOutput(listRes.stdout);
    return {
      name: target.name,
      host: target.host,
      status: status.status ?? null,
      conditions: Array.isArray(status.conditions) ? status.conditions : [],
      tamperTotal: status.tamper_attempts?.total ?? null,
      tamperCounters: counterMap(status.tamper_attempts),
      upatches: Array.isArray(list.upatches) ? list.upatches : [],
      unloadable: loadedUpatches(list)
    };
  }

  async function login(req, res) {
    let body;
    try {
      body = await readJson(req);
    } catch (err) {
      if (err.status === 413) throw err;
      json(res, 401, { error: 'unauthorized' });
      return;
    }
    const username = typeof body.username === 'string' ? body.username : '';
    const password = typeof body.password === 'string' ? body.password : '';
    const user = findUser(username);
    const matches = passwordMatches(password, user);
    if (!user || user.disabled || !matches) {
      json(res, 401, { error: 'unauthorized' });
      return;
    }
    json(res, 200, { token: issue(user), username: user.username, role: user.role });
  }

  function requireKnownUser(name) {
    const user = findUser(name);
    if (!user) throw bad('unknown user', 404);
    return user;
  }

  function applyPatch(user, body) {
    if (body.role === undefined && body.disabled === undefined && body.password === undefined) {
      throw bad('nothing to update');
    }
    let role = user.role;
    let disabled = user.disabled;
    let hash = user.hash;
    let salt = user.salt;
    if (body.role !== undefined) {
      if (!ROLES.has(body.role)) throw bad('role is invalid');
      role = body.role;
    }
    if (body.disabled !== undefined) {
      if (typeof body.disabled !== 'boolean') throw bad('disabled must be boolean');
      disabled = body.disabled;
    }
    if (isLastEnabledAdmin(users, user) && (role !== 'admin' || disabled)) {
      throw bad('cannot change the last enabled admin');
    }
    if (body.password !== undefined) {
      const hashed = hashPassword(body.password);
      hash = hashed.hash;
      salt = hashed.salt;
    }
    const updated = { id: user.id, username: user.username, role, disabled, hash, salt };
    persist(users.map((item) => item.username === user.username ? updated : item));
    return updated;
  }

  return async function handle(req, res) {
    try {
      const url = new URL(req.url, 'http://manager.local');
      if (req.method === 'GET' && url.pathname === '/LICENSE') {
        const body = fs.readFileSync(path.join(root, 'LICENSE'));
        res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
        res.end(body);
        return;
      }
      if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/app.js' || url.pathname === '/style.css' || url.pathname === '/favicon.svg' || url.pathname === '/couttsnet-logo.png')) {
        const file = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
        const body = fs.readFileSync(path.join(publicDir, file));
        const type = file.endsWith('.js') ? 'text/javascript' : file.endsWith('.css') ? 'text/css' : file.endsWith('.svg') ? 'image/svg+xml' : file.endsWith('.png') ? 'image/png' : 'text/html';
        const contentType = type === 'image/png' ? type : `${type}; charset=utf-8`;
        res.writeHead(200, { 'content-type': contentType, 'cache-control': 'no-store' });
        res.end(body);
        return;
      }
      if (req.method === 'POST' && url.pathname === '/api/login') {
        await login(req, res);
        return;
      }
      const actor = actorFrom(req);
      if (!actor) {
        json(res, 401, { error: 'unauthorized' });
        return;
      }
      if (req.method === 'DELETE' && url.pathname === '/api/logout') {
        takeSession(bearer(req), { revoke: true });
        json(res, 200, { ok: true });
        return;
      }
      if (req.method === 'GET' && url.pathname === '/api/me') {
        json(res, 200, { username: actor.username, role: actor.role });
        return;
      }
      if (req.method === 'GET' && url.pathname === '/api/hosts') {
        json(res, 200, { targets: hosts.targets.map((target) => ({ name: target.name, host: target.host })) });
        return;
      }
      if (url.pathname === '/api/settings' && (req.method === 'GET' || req.method === 'PUT' || req.method === 'PATCH')) {
        if (!allowed(actor, ['admin'])) {
          json(res, 403, { error: 'forbidden' });
          return;
        }
        if (req.method === 'GET') {
          json(res, 200, { operator: hosts.operator, targets: hosts.targets });
          return;
        }
        let body;
        try {
          body = await readJson(req);
        } catch (err) {
          if (err.status) throw err;
          throw bad('json body is invalid');
        }
        const saved = saveHosts(hostsPath, body);
        hosts = saved;
        secrets[0] = saved.operator.keysDir;
        json(res, 200, { operator: hosts.operator, targets: hosts.targets });
        return;
      }
      const stateMatch = url.pathname.match(/^\/api\/hosts\/([A-Za-z0-9][A-Za-z0-9_.-]{0,63})\/state$/);
      if (req.method === 'GET' && stateMatch) {
        json(res, 200, await stateOf(targetByName(hosts, stateMatch[1])));
        return;
      }
      const loadMatch = url.pathname.match(/^\/api\/hosts\/([A-Za-z0-9][A-Za-z0-9_.-]{0,63})\/load$/);
      if (req.method === 'POST' && loadMatch) {
        if (!allowed(actor, ['operator', 'admin'])) {
          json(res, 403, { error: 'forbidden' });
          return;
        }
        const target = targetByName(hosts, loadMatch[1]);
        const file = await readBody(req, MAX_UPATCH);
        if (!file.length) throw bad('choose a signed upatch');
        const result = await remote(target, loadScript(target.shirudo), file);
        json(res, 200, { report: result.stdout.toString('utf8'), stderr: result.stderr });
        return;
      }
      const buildMatch = url.pathname.match(/^\/api\/hosts\/([A-Za-z0-9][A-Za-z0-9_.-]{0,63})\/build$/);
      if (req.method === 'POST' && buildMatch) {
        if (!allowed(actor, ['operator', 'admin'])) {
          json(res, 403, { error: 'forbidden' });
          return;
        }
        if (!isTextPlain(req)) throw bad('content-type must be text/plain');
        const target = targetByName(hosts, buildMatch[1]);
        const source = await readBody(req, MAX_SOURCE);
        if (!source.length) throw bad('source is empty');
        if (source.includes(0)) throw bad('source contains NUL');
        const name = resolveBuildName(url.searchParams.get('name'));
        const btf = await remote(target, btfScript());
        if (!btf.stdout.length) throw bad('target returned an empty BTF', 502);
        if (btf.stdout.length > MAX_BTF) throw bad('target BTF is too large', 502);
        const built = await remote(hosts.operator, sourceBuildScript({
          bin: hosts.operator.shirudo,
          name,
          keysB64: Buffer.from(hosts.operator.keysDir).toString('base64'),
          sourceLength: source.length,
          btfLength: btf.stdout.length
        }), Buffer.concat([source, btf.stdout]));
        const parsed = parseBuildResult(built.stdout);
        if (!parsed.upatch.length) throw bad('operator returned an empty upatch', 502);
        if (parsed.upatch.length > MAX_UPATCH) throw bad('signed upatch is too large', 413);
        json(res, 200, {
          info: parsed.info,
          upatchBase64: parsed.upatch.toString('base64')
        });
        return;
      }
      const unloadMatch = url.pathname.match(/^\/api\/hosts\/([A-Za-z0-9][A-Za-z0-9_.-]{0,63})\/unload$/);
      if (req.method === 'POST' && unloadMatch) {
        if (!allowed(actor, ['operator', 'admin'])) {
          json(res, 403, { error: 'forbidden' });
          return;
        }
        const target = targetByName(hosts, unloadMatch[1]);
        const body = JSON.parse((await readBody(req, 8192)).toString('utf8') || '{}');
        const name = check(body.name, NAME_RE, 'upatch name is invalid');
        const sha = check(body.payloadSha256, SHA_RE, 'payload sha256 is invalid');
        const signed = await remote(hosts.operator, unloadBuildScript({
          bin: hosts.operator.shirudo,
          name,
          sha,
          keysB64: Buffer.from(hosts.operator.keysDir).toString('base64')
        }));
        if (!signed.stdout.length) throw bad('operator returned an empty unload upatch', 502);
        const applied = await remote(target, unloadApplyScript(target.shirudo), signed.stdout);
        json(res, 200, { report: applied.stdout.toString('utf8'), stderr: redact(`${signed.stderr}\n${applied.stderr}`, secrets) });
        return;
      }
      if (url.pathname === '/api/users' || url.pathname.startsWith('/api/users/')) {
        if (!allowed(actor, ['admin'])) {
          json(res, 403, { error: 'forbidden' });
          return;
        }
        if (req.method === 'GET' && url.pathname === '/api/users') {
          json(res, 200, users.map(publicUser));
          return;
        }
        if (req.method === 'POST' && url.pathname === '/api/users') {
          const body = await readJson(req);
          const username = body.username;
          if (typeof username !== 'string' || !USERNAME_RE.test(username)) throw bad('username is invalid');
          if (!ROLES.has(body.role)) throw bad('role is invalid');
          if (findUser(username)) throw bad('username already exists', 409);
          const created = createUser(username, body.role, body.password);
          persist([...users, created]);
          json(res, 200, publicUser(created));
          return;
        }
        const named = url.pathname.match(/^\/api\/users\/([a-z][a-z0-9_-]{0,31})$/);
        if (named && (req.method === 'PATCH' || req.method === 'DELETE')) {
          const user = requireKnownUser(named[1]);
          if (req.method === 'DELETE') {
            if (isLastEnabledAdmin(users, user)) throw bad('cannot change the last enabled admin');
            persist(users.filter((item) => item.username !== user.username));
            json(res, 200, { ok: true });
            return;
          }
          const updated = applyPatch(user, await readJson(req));
          json(res, 200, publicUser(updated));
          return;
        }
      }
      json(res, 404, { error: 'not found' });
    } catch (err) {
      const status = err.status || (err instanceof SyntaxError ? 400 : 500);
      json(res, status, { error: redact(err.message || 'request failed', secrets) });
    }
  };
}

export function start(options = {}) {
  const token = options.token ?? process.env.MANAGER_TOKEN;
  const hostsPath = options.hostsFile ?? (process.env.HOSTS_FILE || path.join(root, 'config', 'hosts.json'));
  const hosts = options.hosts ?? loadHosts(fs.readFileSync(hostsPath, 'utf8'));
  const identity = options.identity ?? process.env.SSH_IDENTITY;
  if (!identity) throw new Error('SSH_IDENTITY is required');
  const handle = createApp({
    hosts,
    hostsFile: hostsPath,
    token,
    identity,
    sshBin: options.sshBin ?? process.env.SSH_BIN ?? 'ssh',
    run: options.run,
    usersFile: options.usersFile ?? process.env.USERS_FILE
  });
  const server = http.createServer((req, res) => {
    handle(req, res).catch((err) => {
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'request failed' }));
      console.error(err && err.status ? 'request failed' : 'request failed');
    });
  });
  return server;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT || 8080);
  start().listen(port, '0.0.0.0', () => {
    console.log(`shirudo manager listening on ${port}`);
  });
}
