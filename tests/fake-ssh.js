import fs from 'node:fs';

const remote = process.argv.at(-1) || '';
const input = fs.readFileSync(0);
const log = process.env.SHIRUDO_FAKE_LOG;
if (log) fs.appendFileSync(log, `${JSON.stringify({ remote, bytes: input.length })}\n`);

function script() {
  const match = remote.match(/printf %s ([A-Za-z0-9+/=]+) \| base64 -d/);
  if (!match) return remote;
  return Buffer.from(match[1], 'base64').toString('utf8');
}

const text = script();
if (text.includes('status --json')) {
  process.stdout.write(JSON.stringify({
    status: 'ok',
    conditions: [{ type: 'LsmAttached', status: 'OK', detail: 'pinned' }],
    tamper_attempts: { total: 2, counters: { LoadNotLoader: 2, MapCreate: 0 } }
  }));
} else if (text.includes('upatch list --json')) {
  process.stdout.write(JSON.stringify({
    schema: 1,
    upatches: [{
      name: 'basic',
      type: 'load',
      payload_type: 'bpf',
      loaded: true,
      archived: true,
      payload_sha256: 'ab'.repeat(32)
    }]
  }));
} else if (text.includes('build --unload')) {
  if (!text.includes('basic') || !text.includes('ab'.repeat(32))) process.exit(2);
  process.stdout.write(Buffer.from('signed-unload-bytes'));
} else if (text.includes('upatch unload')) {
  if (!input.includes(Buffer.from('signed-unload-bytes'))) process.exit(3);
  process.stdout.write('{"category":"ok"}\n');
} else if (text.includes('upatch load')) {
  if (!input.length) process.exit(4);
  process.stdout.write(`{"category":"loaded","bytes":${input.length}}\n`);
} else if (text.includes('/sys/kernel/btf/vmlinux')) {
  if (text.includes('bpftool')) process.exit(5);
  process.stdout.write(Buffer.from('fake-btf'));
} else if (text.includes('gen-vmlinux-h')) {
  const banned = process.env.SHIRUDO_FAKE_KEYS;
  if (banned && text.includes(banned)) {
    process.stderr.write('keys leaked\n');
    process.exit(8);
  }
  if (text.includes('bpftool')) process.exit(5);
  const counts = [...text.matchAll(/bs=(\d+) count=1/g)].map((match) => Number(match[1]));
  if (counts.length !== 2 || input.length !== counts[0] + counts[1]) process.exit(6);
  const named = text.match(/\/([A-Za-z0-9][A-Za-z0-9_.-]{0,63})\.bpf\.c/);
  if (!named) process.exit(7);
  const info = JSON.stringify({
    schema: 1,
    name: named[1],
    type: 'load',
    payload_type: 'bpf',
    payload_sha256: 'cd'.repeat(32)
  });
  process.stdout.write(Buffer.concat([
    Buffer.from(`${Buffer.byteLength(info)}\n`),
    Buffer.from(info),
    Buffer.from('signed-build-bytes')
  ]));
} else {
  process.stderr.write('unexpected command\n');
  process.exit(9);
}
