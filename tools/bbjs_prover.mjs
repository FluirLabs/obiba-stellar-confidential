import { mkdirSync, readFileSync, writeFileSync } from 'fs';
import { join } from 'path';
import { createInterface } from 'readline';
import { pathToFileURL } from 'url';

const blocked = [];
globalThis.fetch = async (url) => {
  blocked.push(String(url));
  throw new Error(`network access blocked: ${url}`);
};

const entry = join(process.env.BBJS_DIR, 'node_modules', '@aztec', 'bb.js', 'dest', 'node', 'index.js');
const { UltraHonkBackend } = await import(pathToFileURL(entry).href);
const crsPath = process.env.SRS;
const threads = Number(process.env.BBJS_THREADS || 4);
const backends = new Map();

function backend(circuit) {
  if (!backends.has(circuit)) {
    const bytecode = JSON.parse(readFileSync(circuit, 'utf8')).bytecode;
    backends.set(circuit, new UltraHonkBackend(bytecode, { threads, crsPath }));
  }
  return backends.get(circuit);
}

function fieldsToBytes(fields) {
  return Buffer.concat(fields.map((f) => Buffer.from(f.slice(2).padStart(64, '0'), 'hex')));
}

function bytesToFields(bytes) {
  const fields = [];
  for (let i = 0; i < bytes.length; i += 32) {
    fields.push('0x' + bytes.subarray(i, i + 32).toString('hex'));
  }
  return fields;
}

async function handle(request) {
  const b = backend(request.circuit);
  if (request.cmd === 'prove') {
    const { proof, publicInputs } = await b.generateProof(readFileSync(request.witness), { keccakZK: true });
    mkdirSync(request.out, { recursive: true });
    writeFileSync(join(request.out, 'proof'), proof);
    writeFileSync(join(request.out, 'public_inputs'), fieldsToBytes(publicInputs));
    return { ok: true };
  }
  if (request.cmd === 'verify') {
    const proof = new Uint8Array(readFileSync(request.proof));
    const publicInputs = bytesToFields(readFileSync(request.public_inputs));
    return { ok: true, valid: await b.verifyProof({ proof, publicInputs }, { keccakZK: true }) };
  }
  throw new Error(`unknown command ${request.cmd}`);
}

for await (const line of createInterface({ input: process.stdin })) {
  let response;
  try {
    response = await handle(JSON.parse(line));
  } catch (error) {
    response = { ok: false, error: String(error?.message ?? error) };
  }
  response.blocked = blocked.splice(0);
  process.stdout.write(JSON.stringify(response) + '\n');
}
for (const b of backends.values()) {
  await b.destroy();
}
