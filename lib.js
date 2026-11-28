import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
export const SHA_RE = /^[0-9a-f]{64}$/;
export const HOST_RE = /^[A-Za-z0-9][A-Za-z0-9.-]{0,253}$/;
export const USER_RE = /^[a-z_][a-z0-9_-]{0,31}$/;
export const BIN_RE = /^\/[A-Za-z0-9_./-]{1,200}$/;
export const KEYDIR_RE = /^\/(?:[A-Za-z0-9._-]+\/)*[A-Za-z0-9._-]+$/;

export function bad(message, status = 400) {
  const err = new Error(message);
  err.status = status;
  return err;
}

export function check(value, pattern, message) {
  if (typeof value !== 'string' || !pattern.test(value) || value.split('/').includes('..')) {
    throw bad(message);
  }
  return value;
}

export function redact(text, secrets) {
  let out = String(text ?? '');
  const list = [...secrets].filter((item) => typeof item === 'string' && item.length > 0);
  list.sort((a, b) => b.length - a.length);
  for (const secret of list) out = out.split(secret).join('[redacted]');
  return out;
}

export function loadHosts(raw) {
  const data = typeof raw === 'string' ? JSON.parse(raw) : raw;
  const operator = {
    host: check(data.operator?.host, HOST_RE, 'operator host is invalid'),
    user: check(data.operator?.user, USER_RE, 'operator user is invalid'),
    shirudo: check(data.operator?.shirudo, BIN_RE, 'operator shirudo path is invalid'),
    keysDir: check(data.operator?.keysDir, KEYDIR_RE, 'operator keysDir must be an absolute path'),
    genVmlinuxH: check(data.operator?.genVmlinuxH, KEYDIR_RE, 'operator genVmlinuxH must be an absolute path')
  };
  const targets = (data.targets || []).map((target) => ({
    name: check(target.name, NAME_RE, 'target name is invalid'),
    host: check(target.host, HOST_RE, 'target host is invalid'),
    user: check(target.user, USER_RE, 'target user is invalid'),
    shirudo: check(target.shirudo, BIN_RE, 'target shirudo path is invalid')
  }));
  if (!targets.length) throw bad('hosts file has no targets');
  const names = new Set();
  for (const target of targets) {
    if (names.has(target.name)) throw bad(`duplicate target ${target.name}`);
    names.add(target.name);
  }
  return { operator, targets };
}

const HOSTS_FIELDS = new Set(['operator', 'targets']);
const OPERATOR_FIELDS = new Set(['host', 'user', 'shirudo', 'keysDir', 'genVmlinuxH']);
const TARGET_FIELDS = new Set(['name', 'host', 'user', 'shirudo']);

function plainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function unknownField(value, allowed) {
  return Object.keys(value).some((key) => !allowed.has(key));
}

export function parseHostsConfig(data) {
  if (!plainObject(data) || unknownField(data, HOSTS_FIELDS)) throw bad('hosts body is invalid');
  if (!plainObject(data.operator) || unknownField(data.operator, OPERATOR_FIELDS)) throw bad('operator is invalid');
  if (!Array.isArray(data.targets)) throw bad('targets are invalid');
  for (const target of data.targets) {
    if (!plainObject(target) || unknownField(target, TARGET_FIELDS)) throw bad('target is invalid');
  }
  return loadHosts(data);
}

export function saveHosts(file, data) {
  const clean = parseHostsConfig(data);
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true });
  const payload = `${JSON.stringify(clean, null, 2)}\n`;
  const tmp = path.join(dir, `.${path.basename(file)}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`);
  fs.writeFileSync(tmp, payload, { mode: 0o600 });
  try {
    try {
      fs.renameSync(tmp, file);
    } catch (err) {
      // A bind-mounted file cannot be replaced with rename.
      if (err.code !== 'EBUSY' && err.code !== 'EXDEV' && err.code !== 'EPERM') throw err;
      fs.writeFileSync(file, payload, { mode: 0o600 });
    }
    try {
      fs.chmodSync(file, 0o600);
    } catch (err) {
      if (err.code !== 'EPERM' && err.code !== 'EROFS' && err.code !== 'EBUSY') throw err;
    }
  } finally {
    fs.rmSync(tmp, { force: true });
  }
  return clean;
}

export function targetByName(hosts, name) {
  check(name, NAME_RE, 'target name is invalid');
  const target = hosts.targets.find((item) => item.name === name);
  if (!target) throw bad('unknown target', 404);
  return target;
}

function lines(parts) {
  return parts.join('\n');
}

export function statusScript(bin) {
  return lines(['set -euo pipefail', 'ulimit -l unlimited', `exec ${bin} status --json`]);
}

export function listScript(bin) {
  return lines(['set -euo pipefail', 'ulimit -l unlimited', `exec ${bin} upatch list --json`]);
}

export function loadScript(bin) {
  return lines([
    'set -euo pipefail',
    'ulimit -l unlimited',
    'umask 077',
    'tmp=$(mktemp /tmp/shirudo-mgr.XXXXXX.upatch)',
    'trap \'rm -f "$tmp"\' EXIT',
    'cat > "$tmp"',
    `${bin} upatch load --report=- "$tmp"`
  ]);
}

export function unloadBuildScript({ bin, name, sha, keysB64 }) {
  check(keysB64, /^[A-Za-z0-9+/]+=*$/, 'keys encoding is invalid');
  return lines([
    'set -euo pipefail',
    'ulimit -l unlimited',
    'umask 077',
    'tmp=$(mktemp /tmp/shirudo-mgr.XXXXXX.upatch)',
    'trap \'rm -f "$tmp"\' EXIT',
    `keys=$(printf %s ${keysB64} | base64 -d)`,
    `${bin} build --unload ${name} --payload-sha256 ${sha} --keys-dir "$keys" -o "$tmp" >/dev/null`,
    'cat "$tmp"'
  ]);
}

export function resolveBuildName(queryName) {
  if (queryName == null || queryName === '') throw bad('upatch name is required');
  const stem = queryName.endsWith('.bpf.c') ? queryName.slice(0, -6) : queryName;
  if (!stem) throw bad('upatch name is required');
  return check(stem, NAME_RE, 'upatch name is invalid');
}

function byteLength(value, message) {
  if (!Number.isSafeInteger(value) || value < 1) throw bad(message);
  return String(value);
}

export function btfScript() {
  return lines([
    'set -euo pipefail',
    'exec cat /sys/kernel/btf/vmlinux'
  ]);
}

export function sourceBuildScript({ bin, name, keysB64, sourceLength, btfLength, genVmlinuxH }) {
  check(name, NAME_RE, 'upatch name is invalid');
  check(keysB64, /^[A-Za-z0-9+/]+=*$/, 'keys encoding is invalid');
  const gen = check(genVmlinuxH, KEYDIR_RE, 'operator genVmlinuxH must be an absolute path');
  const srcN = byteLength(sourceLength, 'source length is invalid');
  const btfN = byteLength(btfLength, 'BTF length is invalid');
  return lines([
    'set -euo pipefail',
    'ulimit -l unlimited',
    'umask 077',
    'dir=$(mktemp -d /tmp/shirudo-mgr.XXXXXX)',
    'trap \'rm -rf "$dir"\' EXIT',
    `dd iflag=fullblock bs=${srcN} count=1 of="$dir/${name}.bpf.c" status=none`,
    `dd iflag=fullblock bs=${btfN} count=1 of="$dir/vmlinux.btf" status=none`,
    `keys=$(printf %s ${keysB64} | base64 -d)`,
    `${gen} "$dir/vmlinux.btf" > "$dir/vmlinux.h"`,
    'test -s "$dir/vmlinux.h"',
    `PATH=/usr/lib/llvm-23/bin:/usr/sbin:$PATH ${bin} build "$dir/${name}.bpf.c" --keys-dir "$keys" --vmlinux "$dir/vmlinux.h" -o "$dir/${name}.upatch" >/dev/null`,
    `${bin} upatch info --json "$dir/${name}.upatch" > "$dir/info.json"`,
    'test -s "$dir/info.json"',
    `test -s "$dir/${name}.upatch"`,
    'info_len=$(wc -c < "$dir/info.json" | tr -d \'[:space:]\')',
    'printf \'%s\\n\' "$info_len"',
    'cat "$dir/info.json"',
    `cat "$dir/${name}.upatch"`
  ]);
}

export function unloadApplyScript(bin) {
  return lines([
    'set -euo pipefail',
    'ulimit -l unlimited',
    'umask 077',
    'tmp=$(mktemp /tmp/shirudo-mgr.XXXXXX.upatch)',
    'trap \'rm -f "$tmp"\' EXIT',
    'cat > "$tmp"',
    `${bin} upatch unload --report=- "$tmp"`
  ]);
}

export function remoteCommand(script) {
  const encoded = Buffer.from(script).toString('base64');
  return `bash -c 'eval "$(printf %s ${encoded} | base64 -d)"'`;
}

export function loadedUpatches(listDoc) {
  const rows = Array.isArray(listDoc?.upatches) ? listDoc.upatches : [];
  return rows.filter((row) => row && row.loaded === true && row.type === 'load' && SHA_RE.test(row.payload_sha256 || '') && NAME_RE.test(row.name || ''));
}
