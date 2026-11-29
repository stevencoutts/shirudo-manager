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
export const UPATCH_FEED_URL = 'https://upatch.dev/feed.xml';
export const SHIRUDO_UPATCHES_URL = 'https://github.com/stevencoutts/shirudo-upatches';
const SHIRUDO_CONTENTS_URL = 'https://api.github.com/repos/stevencoutts/shirudo-upatches/contents/cve';
const SHIRUDO_RAW_ROOT = 'https://raw.githubusercontent.com/stevencoutts/shirudo-upatches/main';
const FEED_MAX_BYTES = 256 * 1024;
const FEED_TIMEOUT_MS = 8000;
const FEED_CACHE_MS = 5 * 60 * 1000;
const CVE_RE = /CVE-\d{4}-\d{4,}/;
const CVE_ID_RE = /^CVE-\d{4}-\d{4,}$/;
const CVE_SLUG_RE = /^cve-\d{4}-\d{4,}$/;
const ARTIFACT_TIMEOUT_MS = 8000;
const DESCRIPTION_MAX = 8000;
const SHIRUDO_LIST_MAX = 30;
// Observed on https://upatch.dev/cve/CVE-2026-88069 (HTML and the .md twin):
// the page links the source tree
// https://github.com/copper-helm/upatch-registry/tree/main/upatches/cve-2026-88069
// and does not link a .upatch download. That tree's machine-readable listing is
// https://api.github.com/repos/copper-helm/upatch-registry/contents/upatches/cve-2026-88069
// whose .bpf.c download_url is
// https://raw.githubusercontent.com/copper-helm/upatch-registry/main/upatches/cve-2026-88069/cve-2026-88069-extractor-block.bpf.c
// The file name is not the CVE id, so the listing is what we follow. The upatch
// name is the CVE id: NAME_RE accepts CVE-2026-88069.
// stevencoutts/shirudo-upatches keeps programs under cve/. Today that is a file
// cve/<id>.bpf.c, described by the repository README. A directory cve/<id>/ with
// README.md and one .bpf.c is accepted too. No GitHub token is sent.

function allowedArtifactUrl(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) return false;
  if (url.hostname === 'upatch.dev') {
    const id = url.pathname.startsWith('/cve/') ? url.pathname.slice('/cve/'.length) : '';
    return CVE_ID_RE.test(id) && url.pathname === `/cve/${id}`;
  }
  if (url.hostname === 'api.github.com') {
    return /^\/repos\/copper-helm\/upatch-registry\/contents\/upatches\/[a-z0-9][a-z0-9_.-]{0,80}$/.test(url.pathname)
      || /^\/repos\/stevencoutts\/shirudo-upatches\/contents\/cve(?:\/cve-\d{4}-\d{4,})?$/.test(url.pathname);
  }
  if (url.hostname === 'raw.githubusercontent.com') {
    return /^\/copper-helm\/upatch-registry\/main\/upatches\/[a-z0-9][a-z0-9_.-]{0,80}\/[A-Za-z0-9][A-Za-z0-9_.-]{0,120}\.(?:bpf\.c|upatch)$/.test(url.pathname)
      || /^\/stevencoutts\/shirudo-upatches\/main\/(?:README\.md|cve\/cve-\d{4}-\d{4,}\.bpf\.c|cve\/cve-\d{4}-\d{4,}\/README\.md|cve\/cve-\d{4}-\d{4,}\/[A-Za-z0-9][A-Za-z0-9_.-]{0,80}\.bpf\.c)$/.test(url.pathname);
  }
  return false;
}

function registrySlug(page) {
  const match = String(page).match(/https:\/\/github\.com\/copper-helm\/upatch-registry\/tree\/main\/upatches\/([a-z0-9][a-z0-9_.-]{0,80})(?![A-Za-z0-9_.-])/);
  return match ? match[1] : '';
}

function pickArtifact(slug, listingText) {
  let files;
  try {
    files = JSON.parse(listingText);
  } catch {
    throw bad('this CVE has no fetchable upatch', 422);
  }
  if (!Array.isArray(files)) throw bad('this CVE has no fetchable upatch', 422);
  const sources = [];
  const signed = [];
  for (const file of files) {
    if (!file || file.type !== 'file' || typeof file.name !== 'string' || typeof file.download_url !== 'string') continue;
    if (!allowedArtifactUrl(file.download_url)) continue;
    const pathname = new URL(file.download_url).pathname;
    if (pathname !== `/copper-helm/upatch-registry/main/upatches/${slug}/${file.name}`) continue;
    if (file.name.endsWith('.bpf.c')) sources.push(file);
    else if (file.name.endsWith('.upatch')) signed.push(file);
  }
  if (sources.length === 1) return { kind: 'source', url: sources[0].download_url };
  if (sources.length === 0 && signed.length === 1) return { kind: 'upatch', url: signed[0].download_url };
  throw bad('this CVE has no fetchable upatch', 422);
}

function acceptFor(url) {
  const host = new URL(url).hostname;
  if (host === 'api.github.com') return 'application/vnd.github+json';
  if (url.endsWith('.upatch')) return 'application/octet-stream';
  if (url.endsWith('.bpf.c') || url.endsWith('.md')) return 'text/plain';
  return 'text/html';
}

async function readLimited(url, maxBytes, timeoutMs) {
  let current = url;
  for (let hop = 0; hop < 4; hop++) {
    if (!allowedArtifactUrl(current)) throw bad('upatch source is unavailable', 502);
    let response;
    try {
      response = await fetch(current, {
        method: 'GET',
        redirect: 'manual',
        credentials: 'omit',
        signal: AbortSignal.timeout(timeoutMs),
        headers: {
          accept: acceptFor(current),
          'user-agent': 'shirudo-manager'
        }
      });
    } catch {
      throw bad('upatch source is unavailable', 502);
    }
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      await response.body?.cancel().catch(() => {});
      if (!location) throw bad('upatch source is unavailable', 502);
      current = new URL(location, current).href;
      continue;
    }
    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      throw bad('upatch source is unavailable', response.status === 404 ? 404 : 502);
    }
    const declared = Number(response.headers.get('content-length'));
    if (Number.isFinite(declared) && declared > maxBytes) {
      await response.body?.cancel().catch(() => {});
      throw bad('upatch source is too large', 502);
    }
    if (!response.body) throw bad('upatch source is unavailable', 502);
    const reader = response.body.getReader();
    const chunks = [];
    let size = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > maxBytes) throw bad('upatch source is too large', 502);
        chunks.push(Buffer.from(value));
      }
    } catch (err) {
      await reader.cancel().catch(() => {});
      if (err.status) throw err;
      throw bad('upatch source is unavailable', 502);
    }
    return Buffer.concat(chunks);
  }
  throw bad('upatch source is unavailable', 502);
}

function codePoint(value) {
  if (!Number.isInteger(value) || value < 0 || value > 0x10ffff) return '';
  if (value >= 0xd800 && value <= 0xdfff) return '';
  return String.fromCodePoint(value);
}

function decodeXml(text) {
  return text
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&#x([0-9a-fA-F]+);/gi, (_, hex) => codePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec) => codePoint(Number(dec)))
    .replace(/&apos;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&gt;/g, '>')
    .replace(/&lt;/g, '<')
    .replace(/&amp;/g, '&');
}

function tagText(block, tag) {
  const match = block.match(new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)</${tag}>`, 'i'));
  if (!match) return '';
  return decodeXml(match[1]).replace(/<[^>]*>/g, '').replace(/\s+/g, ' ').trim();
}

function httpLink(value) {
  if (!value || value.length > 500) return null;
  let url;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
  return url.href;
}

export function parseUpatchFeed(xml) {
  if (typeof xml !== 'string') throw bad('upatch feed is invalid', 502);
  if (Buffer.byteLength(xml) > FEED_MAX_BYTES) throw bad('upatch feed is too large', 502);
  const items = [];
  const seen = new Set();
  const re = /<item\b[^>]*>([\s\S]*?)<\/item>/gi;
  let match;
  while ((match = re.exec(xml))) {
    const block = match[1];
    const rawTitle = tagText(block, 'title');
    const link = httpLink(tagText(block, 'link'));
    const date = tagText(block, 'pubDate').slice(0, 80);
    const description = tagText(block, 'description');
    const id = (rawTitle.match(CVE_RE) || (link || '').match(CVE_RE) || [''])[0];
    if (!id || seen.has(id)) continue;
    seen.add(id);
    let title = rawTitle.startsWith(id) ? rawTitle.slice(id.length).replace(/^[:\s-]+/, '') : rawTitle;
    if (!title) title = description;
    items.push({
      id,
      title: title.slice(0, 180),
      link,
      date: date || null,
      description: description.slice(0, DESCRIPTION_MAX),
      source: 'upatch.dev'
    });
  }
  if (!items.length) throw bad('upatch feed is invalid', 502);
  return items;
}

async function readFeed(url, timeoutMs) {
  let response;
  try {
    response = await fetch(url, {
      method: 'GET',
      redirect: 'follow',
      credentials: 'omit',
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        accept: 'application/rss+xml, application/xml, text/xml',
        'user-agent': 'shirudo-manager'
      }
    });
  } catch {
    throw bad('upatch feed is unavailable', 502);
  }
  if (!response.ok) {
    await response.body?.cancel().catch(() => {});
    throw bad('upatch feed is unavailable', 502);
  }
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > FEED_MAX_BYTES) {
    await response.body?.cancel().catch(() => {});
    throw bad('upatch feed is too large', 502);
  }
  if (!response.body) throw bad('upatch feed is unavailable', 502);
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > FEED_MAX_BYTES) throw bad('upatch feed is too large', 502);
      chunks.push(Buffer.from(value));
    }
  } catch (err) {
    await reader.cancel().catch(() => {});
    if (err.status) throw err;
    throw bad('upatch feed is unavailable', 502);
  }
  return Buffer.concat(chunks).toString('utf8');
}

export function createApp({ hosts: initialHosts, token, identity, sshBin, run = runRemote, usersFile, hostsFile, feedUrl = UPATCH_FEED_URL, feedTimeoutMs = FEED_TIMEOUT_MS, fetchUpatchFeed, fetchUpatch } = {}) {
  if (!token || token.length < 16) throw new Error('MANAGER_TOKEN must be at least 16 characters');
  const usersPath = usersFile || process.env.USERS_FILE || path.join(root, 'config', 'users.json');
  const hostsPath = hostsFile || process.env.HOSTS_FILE || path.join(root, 'config', 'hosts.json');
  let users = loadOrBootstrap(usersPath, token);
  let hosts = initialHosts;
  const sessions = [];
  const secrets = [hosts.operator.keysDir];
  let feedCache = null;
  let feedPending = null;

  async function pullFeedText() {
    if (fetchUpatchFeed) {
      let text;
      try {
        text = await fetchUpatchFeed();
      } catch (err) {
        if (err && err.status) throw err;
        throw bad('upatch feed is unavailable', 502);
      }
      if (typeof text !== 'string') throw bad('upatch feed is invalid', 502);
      if (Buffer.byteLength(text) > FEED_MAX_BYTES) throw bad('upatch feed is too large', 502);
      return text;
    }
    return readFeed(feedUrl, feedTimeoutMs);
  }

  function listedError(err, fallback) {
    const message = err && err.message;
    if (message === 'upatch feed is unavailable' || message === 'upatch feed is invalid' || message === 'upatch feed is too large' || message === 'shirudo upatches are unavailable') {
      return message;
    }
    return fallback;
  }

  function cveList(refresh) {
    if (!refresh && feedCache && Date.now() - feedCache.at < FEED_CACHE_MS) return Promise.resolve(feedCache.payload);
    if (!refresh && feedPending) return feedPending;
    const job = (async () => {
      const payload = await collectCvePayload();
      feedCache = { at: Date.now(), payload };
      return payload;
    })();
    if (!refresh) {
      feedPending = job;
      job.finally(() => {
        if (feedPending === job) feedPending = null;
      }).catch(() => {});
    }
    return job;
  }

  async function collectCvePayload() {
    const [feedResult, ownResult] = await Promise.allSettled([
      pullFeedText().then((text) => parseUpatchFeed(text)),
      loadShirudoItems()
    ]);
    const errors = [];
    const feedItems = feedResult.status === 'fulfilled' ? feedResult.value : [];
    const ownItems = ownResult.status === 'fulfilled' ? ownResult.value : [];
    if (feedResult.status === 'rejected') {
      errors.push({ source: 'upatch.dev', error: listedError(feedResult.reason, 'upatch feed is unavailable') });
    }
    if (ownResult.status === 'rejected') {
      errors.push({ source: 'shirudo-upatches', error: listedError(ownResult.reason, 'shirudo upatches are unavailable') });
    }
    if (feedResult.status === 'rejected' && ownResult.status === 'rejected') {
      throw bad(errors[0].error, 502);
    }
    const ownIds = new Set(ownItems.map((item) => item.id));
    return {
      sources: [
        { name: 'upatch.dev', url: feedUrl },
        { name: 'shirudo-upatches', url: SHIRUDO_UPATCHES_URL }
      ],
      errors,
      items: [...ownItems, ...feedItems.filter((item) => !ownIds.has(item.id))]
    };
  }

  async function readOptionalText(url) {
    try {
      return (await pullArtifact(url, MAX_SOURCE)).toString('utf8').replace(/^\uFEFF/, '').replace(/\u0000/g, '').trim();
    } catch {
      return '';
    }
  }

  function readmeTitle(text) {
    const plain = String(text || '').replace(/`/g, '').replace(/^#+\s*/gm, '').trim();
    const sentence = plain.split(/(?<=[.!?])\s/)[0] || plain;
    return sentence.replace(/\s+/g, ' ').slice(0, 180);
  }

  function paragraphsMentioning(readme, id, filename) {
    const idNeedle = id.toLowerCase();
    const fileNeedle = String(filename || '').toLowerCase();
    const hits = readme.split(/\n{2,}/).map((part) => part.trim()).filter((part) => {
      const text = part.toLowerCase();
      return text.includes(idNeedle) || (fileNeedle && text.includes(fileNeedle));
    });
    return hits.join('\n\n').slice(0, DESCRIPTION_MAX);
  }

  function shirudoSlug(name) {
    return CVE_SLUG_RE.test(name) ? name : '';
  }

  async function loadShirudoItems() {
    let listing;
    try {
      listing = JSON.parse((await pullArtifact(SHIRUDO_CONTENTS_URL, MAX_SOURCE)).toString('utf8'));
    } catch {
      throw bad('shirudo upatches are unavailable', 502);
    }
    if (!Array.isArray(listing)) throw bad('shirudo upatches are unavailable', 502);
    const kinds = new Map();
    for (const entry of listing) {
      if (!entry || typeof entry.name !== 'string') continue;
      if (entry.type === 'dir') {
        const slug = shirudoSlug(entry.name);
        if (slug) kinds.set(slug, 'dir');
      } else if (entry.type === 'file' && entry.name.endsWith('.bpf.c')) {
        const slug = shirudoSlug(entry.name.slice(0, -'.bpf.c'.length));
        if (slug && !kinds.has(slug)) kinds.set(slug, 'file');
      }
      if (kinds.size >= SHIRUDO_LIST_MAX) break;
    }
    const slugs = [...kinds.keys()].slice(0, SHIRUDO_LIST_MAX);
    const described = await Promise.all(slugs.map(async (slug) => {
      const fromDir = kinds.get(slug) === 'dir'
        ? (await readOptionalText(`${SHIRUDO_RAW_ROOT}/cve/${slug}/README.md`)).slice(0, DESCRIPTION_MAX)
        : '';
      return { slug, fromDir };
    }));
    let repoReadme = '';
    if (described.some((item) => !item.fromDir)) {
      repoReadme = await readOptionalText(`${SHIRUDO_RAW_ROOT}/README.md`);
    }
    return described.map(({ slug, fromDir }) => {
      const id = slug.toUpperCase();
      const description = fromDir || paragraphsMentioning(repoReadme, id, `${slug}.bpf.c`);
      return {
        id,
        title: readmeTitle(description),
        link: kinds.get(slug) === 'dir'
          ? `${SHIRUDO_UPATCHES_URL}/tree/main/cve/${slug}`
          : `${SHIRUDO_UPATCHES_URL}/blob/main/cve/${slug}.bpf.c`,
        date: null,
        description,
        source: 'shirudo-upatches'
      };
    });
  }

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

  async function pullArtifact(url, maxBytes) {
    if (!allowedArtifactUrl(url)) throw bad('upatch source is unavailable', 502);
    if (fetchUpatch) {
      let body;
      try {
        body = await fetchUpatch(url);
      } catch (err) {
        if (err && err.status) throw err;
        throw bad('upatch source is unavailable', 502);
      }
      const buf = Buffer.isBuffer(body) ? body : (typeof body === 'string' ? Buffer.from(body) : null);
      if (!buf) throw bad('upatch source is unavailable', 502);
      if (buf.length > maxBytes) throw bad('upatch source is too large', 502);
      return buf;
    }
    return readLimited(url, maxBytes, ARTIFACT_TIMEOUT_MS);
  }

  function pickShirudoSource(slug, listingText) {
    let files;
    try {
      files = JSON.parse(listingText);
    } catch {
      return null;
    }
    if (!Array.isArray(files)) return null;
    const sources = [];
    for (const file of files) {
      if (!file || file.type !== 'file' || typeof file.name !== 'string' || typeof file.download_url !== 'string') continue;
      if (!file.name.endsWith('.bpf.c') || !allowedArtifactUrl(file.download_url)) continue;
      const pathname = new URL(file.download_url).pathname;
      if (pathname !== `/stevencoutts/shirudo-upatches/main/cve/${slug}/${file.name}`) continue;
      sources.push(file);
    }
    if (sources.length !== 1) return null;
    return sources[0].download_url;
  }

  async function resolveShirudoArtifact(id) {
    const slug = id.toLowerCase();
    if (!CVE_SLUG_RE.test(slug)) return null;
    let listingText = '';
    try {
      listingText = (await pullArtifact(`${SHIRUDO_CONTENTS_URL}/${slug}`, MAX_SOURCE)).toString('utf8');
    } catch (err) {
      if (!err || err.status !== 404) throw err;
    }
    if (listingText) {
      const dirUrl = pickShirudoSource(slug, listingText);
      if (!dirUrl) throw bad('this CVE has no fetchable upatch', 422);
      const bytes = await pullArtifact(dirUrl, MAX_SOURCE);
      if (!bytes.length) throw bad('this CVE has no fetchable upatch', 422);
      return { kind: 'source', bytes };
    }
    const flatUrl = `${SHIRUDO_RAW_ROOT}/cve/${slug}.bpf.c`;
    try {
      const bytes = await pullArtifact(flatUrl, MAX_SOURCE);
      if (!bytes.length) throw bad('this CVE has no fetchable upatch', 422);
      return { kind: 'source', bytes };
    } catch (err) {
      if (err && err.status === 404) return null;
      throw err;
    }
  }

  async function resolveCveArtifact(id) {
    const own = await resolveShirudoArtifact(id);
    if (own) return own;
    const page = (await pullArtifact(`https://upatch.dev/cve/${id}`, MAX_SOURCE)).toString('utf8');
    const slug = registrySlug(page);
    if (!slug) throw bad('this CVE has no fetchable upatch', 422);
    const listing = (await pullArtifact(`https://api.github.com/repos/copper-helm/upatch-registry/contents/upatches/${slug}`, MAX_SOURCE)).toString('utf8');
    const artifact = pickArtifact(slug, listing);
    const bytes = await pullArtifact(artifact.url, artifact.kind === 'upatch' ? MAX_UPATCH : MAX_SOURCE);
    if (!bytes.length) throw bad('this CVE has no fetchable upatch', 422);
    return { kind: artifact.kind, bytes };
  }

  async function compileSource(target, name, source) {
    if (!source.length) throw bad('source is empty');
    if (source.includes(0)) throw bad('source contains NUL');
    const btf = await remote(target, btfScript());
    if (!btf.stdout.length) throw bad('target returned an empty BTF', 502);
    if (btf.stdout.length > MAX_BTF) throw bad('target BTF is too large', 502);
    const built = await remote(hosts.operator, sourceBuildScript({
      bin: hosts.operator.shirudo,
      name,
      keysB64: Buffer.from(hosts.operator.keysDir).toString('base64'),
      sourceLength: source.length,
      btfLength: btf.stdout.length,
      genVmlinuxH: hosts.operator.genVmlinuxH
    }), Buffer.concat([source, btf.stdout]));
    const parsed = parseBuildResult(built.stdout);
    if (!parsed.upatch.length) throw bad('operator returned an empty upatch', 502);
    if (parsed.upatch.length > MAX_UPATCH) throw bad('signed upatch is too large', 413);
    return parsed;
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
      if (req.method === 'GET' && url.pathname === '/api/upatch-cves') {
        json(res, 200, await cveList(url.searchParams.get('refresh') === '1'));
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
        const parsed = await compileSource(target, name, source);
        json(res, 200, {
          info: parsed.info,
          upatchBase64: parsed.upatch.toString('base64')
        });
        return;
      }
      const cveLoadMatch = url.pathname.match(/^\/api\/hosts\/([A-Za-z0-9][A-Za-z0-9_.-]{0,63})\/cve-load$/);
      if (req.method === 'POST' && cveLoadMatch) {
        if (!allowed(actor, ['operator', 'admin'])) {
          json(res, 403, { error: 'forbidden' });
          return;
        }
        const target = targetByName(hosts, cveLoadMatch[1]);
        let body;
        try {
          body = await readJson(req);
        } catch (err) {
          if (err.status) throw err;
          throw bad('json body is invalid');
        }
        if (typeof body.id !== 'string' || !CVE_ID_RE.test(body.id)) throw bad('cve id is invalid');
        const name = resolveBuildName(body.id);
        const artifact = await resolveCveArtifact(body.id);
        let loaded;
        let message;
        if (artifact.kind === 'source') {
          const parsed = await compileSource(target, name, artifact.bytes);
          loaded = await remote(target, loadScript(target.shirudo), parsed.upatch);
          message = `Built and loaded ${name} on ${target.name}.`;
        } else {
          loaded = await remote(target, loadScript(target.shirudo), artifact.bytes);
          message = `Loaded ${name} on ${target.name}.`;
        }
        const report = redact([loaded.stdout.toString('utf8'), loaded.stderr].filter(Boolean).join('\n'), secrets);
        json(res, 200, { message, report });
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
