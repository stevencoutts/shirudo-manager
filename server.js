import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  SHA_RE,
  NAME_RE,
  check,
  loadHosts,
  targetByName,
  statusScript,
  listScript,
  loadScript,
  unloadBuildScript,
  unloadApplyScript,
  loadedUpatches,
  redact
} from './lib.js';
import { runRemote } from './ssh.js';

const root = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.join(root, 'public');
const MAX_UPATCH = 5 * 1024 * 1024;

export function createApp({ hosts, token, identity, sshBin, run = runRemote }) {
  if (!token || token.length < 16) throw new Error('MANAGER_TOKEN must be at least 16 characters');
  const secrets = [hosts.operator.keysDir];

  function authorized(req) {
    const header = req.headers.authorization || '';
    const provided = header.startsWith('Bearer ') ? header.slice(7) : '';
    const a = Buffer.from(provided);
    const b = Buffer.from(token);
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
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

  return async function handle(req, res) {
    try {
      const url = new URL(req.url, 'http://manager.local');
      if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/app.js' || url.pathname === '/style.css')) {
        const file = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
        const body = fs.readFileSync(path.join(publicDir, file));
        const type = file.endsWith('.js') ? 'text/javascript' : file.endsWith('.css') ? 'text/css' : 'text/html';
        res.writeHead(200, { 'content-type': `${type}; charset=utf-8`, 'cache-control': 'no-store' });
        res.end(body);
        return;
      }
      if (!authorized(req)) {
        json(res, 401, { error: 'unauthorized' });
        return;
      }
      if (req.method === 'GET' && url.pathname === '/api/hosts') {
        json(res, 200, { targets: hosts.targets.map((target) => ({ name: target.name, host: target.host })) });
        return;
      }
      const stateMatch = url.pathname.match(/^\/api\/hosts\/([A-Za-z0-9][A-Za-z0-9_.-]{0,63})\/state$/);
      if (req.method === 'GET' && stateMatch) {
        json(res, 200, await stateOf(targetByName(hosts, stateMatch[1])));
        return;
      }
      const loadMatch = url.pathname.match(/^\/api\/hosts\/([A-Za-z0-9][A-Za-z0-9_.-]{0,63})\/load$/);
      if (req.method === 'POST' && loadMatch) {
        const target = targetByName(hosts, loadMatch[1]);
        const file = await readBody(req, MAX_UPATCH);
        if (!file.length) throw Object.assign(new Error('choose a signed upatch'), { status: 400 });
        const result = await remote(target, loadScript(target.shirudo), file);
        json(res, 200, { report: result.stdout.toString('utf8'), stderr: result.stderr });
        return;
      }
      const unloadMatch = url.pathname.match(/^\/api\/hosts\/([A-Za-z0-9][A-Za-z0-9_.-]{0,63})\/unload$/);
      if (req.method === 'POST' && unloadMatch) {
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
        if (!signed.stdout.length) throw Object.assign(new Error('operator returned an empty unload upatch'), { status: 502 });
        const applied = await remote(target, unloadApplyScript(target.shirudo), signed.stdout);
        json(res, 200, { report: applied.stdout.toString('utf8'), stderr: redact(`${signed.stderr}\n${applied.stderr}`, secrets) });
        return;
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
  const hosts = options.hosts ?? loadHosts(fs.readFileSync(process.env.HOSTS_FILE || path.join(root, 'config', 'hosts.json'), 'utf8'));
  const identity = options.identity ?? process.env.SSH_IDENTITY;
  if (!identity) throw new Error('SSH_IDENTITY is required');
  const handle = createApp({
    hosts,
    token,
    identity,
    sshBin: options.sshBin ?? process.env.SSH_BIN ?? 'ssh',
    run: options.run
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
