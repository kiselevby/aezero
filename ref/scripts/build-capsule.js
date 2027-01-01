/**
 * Builds the AEZERO capsule: a reproducible, self-contained ustar archive holding the
 * specification, schemas, agent instructions, reference implementation, test vectors,
 * compatibility tests, license texts, and an integrity manifest.
 *
 * Reproducible: files are sorted, and owner, group, permissions, and timestamps are fixed,
 * so the same sources always produce the same bytes and the same digest.
 *
 * Usage: node scripts/build-capsule.js [outDir]
 */
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';

const ROOT = path.resolve(new URL('../..', import.meta.url).pathname);
const VERSION = JSON.parse(fs.readFileSync(path.join(ROOT, 'ref/package.json'), 'utf8')).version;
const NAME = `aezero-capsule-${VERSION}`;
const MTIME = Number(process.env.SOURCE_DATE_EPOCH ?? 1798761600); // 2027-01-01T00:00:00Z, the 0.3.0-beta.1 date
const INCLUDE = ['README.md', 'PRINCIPLES.md', 'LICENSE', 'spec', 'ref/package.json', 'ref/package-lock.json', 'ref/README.md', 'ref/src', 'ref/ext', 'ref/mcp', 'ref/net', 'ref/signer', 'ref/experiments', 'ref/test', 'ref/scripts', 'evidence', 'VALIDATION.md', 'SECURITY.md', 'ORIGIN.md', 'CITATION.cff', 'SUPPORT.json'];
const EXECUTABLE = new Set(['ref/src/cli.js', 'ref/mcp/server.js']);

const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

function collect(rel) {
  const abs = path.join(ROOT, rel);
  if (fs.statSync(abs).isDirectory()) {
    return fs.readdirSync(abs).filter((n) => !n.startsWith('.')).flatMap((n) => collect(path.posix.join(rel, n)));
  }
  return [rel];
}

function octal(value, width) {
  return `${value.toString(8).padStart(width - 1, '0')}\0`;
}

function header(name, size, mode) {
  const h = Buffer.alloc(512, 0);
  const write = (str, offset, len) => h.write(str, offset, Math.min(len, Buffer.byteLength(str)), 'utf8');
  if (Buffer.byteLength(name) > 100) throw new Error(`path too long for ustar: ${name}`);
  write(name, 0, 100);
  write(octal(mode, 8), 100, 8);
  write(octal(0, 8), 108, 8);
  write(octal(0, 8), 116, 8);
  write(octal(size, 12), 124, 12);
  write(octal(MTIME, 12), 136, 12);
  h.fill(0x20, 148, 156);
  write('0', 156, 1);
  write('ustar\0', 257, 6);
  write('00', 263, 2);
  let sum = 0;
  for (const b of h) sum += b;
  write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 8);
  return h;
}

export function buildCapsule() {
  const files = INCLUDE.flatMap(collect).sort();
  const entries = files.map((rel) => ({ rel, data: fs.readFileSync(path.join(ROOT, rel)) }));

  const manifest = {
    name: NAME,
    protocol: 'aezero/1',
    files: entries.map(({ rel, data }) => ({ path: rel, size: data.length, sha256: sha256(data) })),
  };
  const manifestData = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`);
  const sums = Buffer.from([...entries, { rel: 'MANIFEST.json', data: manifestData }]
    .map(({ rel, data }) => `${sha256(data)}  ${rel}\n`).join(''));
  entries.push({ rel: 'MANIFEST.json', data: manifestData }, { rel: 'SHA256SUMS', data: sums });
  entries.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));

  const blocks = [];
  for (const { rel, data } of entries) {
    blocks.push(header(`${NAME}/${rel}`, data.length, EXECUTABLE.has(rel) ? 0o755 : 0o644), data);
    const pad = (512 - (data.length % 512)) % 512;
    if (pad) blocks.push(Buffer.alloc(pad, 0));
  }
  blocks.push(Buffer.alloc(1024, 0));
  const tar = Buffer.concat(blocks);
  return { name: NAME, tar, digest: `sha256:${sha256(tar)}`, manifest };
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  const outDir = path.resolve(process.argv[2] ?? path.join(ROOT, 'dist'));
  fs.mkdirSync(outDir, { recursive: true });
  const { name, tar, digest, manifest } = buildCapsule();
  fs.writeFileSync(path.join(outDir, `${name}.tar`), tar);
  fs.writeFileSync(path.join(outDir, `${name}.tar.sha256`), `${digest.slice(7)}  ${name}.tar\n`);
  const has = (rel, marker) => fs.existsSync(path.join(ROOT, rel)) && fs.readFileSync(path.join(ROOT, rel), 'utf8').includes(marker);
  const incomplete = !has('LICENSE', 'Apache License') || !has('spec/LICENSE', 'CC0 1.0 Universal');
  process.stdout.write(`${JSON.stringify({ capsule: `${name}.tar`, digest, files: manifest.files.length, status: 'experimental release candidate: test networks only, not audited, not for real funds', licensesComplete: !incomplete }, null, 2)}\n`);
}
