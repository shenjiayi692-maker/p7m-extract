#!/usr/bin/env node
// Usage: p7m-extract [--info] [-o <dir>] <file.p7m> [more files]
// Writes the document inside each signed file next to it (or into <dir>) and prints who signed it.
import fs from 'node:fs';
import path from 'node:path';
import { openSigned } from '../src/index.js';

const args = process.argv.slice(2);
let outDir = null, infoOnly = false; const files = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === '-o' || args[i] === '--out') outDir = args[++i];
  else if (args[i] === '--info') infoOnly = true;
  else if (args[i] === '-h' || args[i] === '--help') { files.length = 0; break; }
  else files.push(args[i]);
}
if (!files.length) {
  console.log('Usage: p7m-extract [--info] [-o <dir>] <file.p7m> [more files]\n\n  --info   only print who signed, write nothing\n  -o dir   write the extracted documents into dir\n\nIt does not check whether a signature is valid.');
  process.exit(args.length ? 0 : 1);
}

const day = (d) => (d ? d.toISOString().slice(0, 16).replace('T', ' ') + ' UTC' : null);
let failed = 0;
for (const f of files) {
  try {
    const r = openSigned(fs.readFileSync(f), path.basename(f));
    if (infoOnly) console.log(`${f}: ${r.name} (${r.content.length} bytes)`);
    else {
      const out = path.join(outDir || path.dirname(f), r.name);
      fs.writeFileSync(out, r.content, { flag: 'wx' }); // never overwrite an existing file
      console.log(`${f} -> ${out}`);
    }
    for (const l of r.layers) {
      for (const s of l.signers) console.log(`  signed by ${[s.name || 'unknown (no certificate in the file)', s.taxId, s.organization].filter(Boolean).join(', ')}${s.signingTime ? `, declared time ${day(s.signingTime)}` : ''}`);
      if (l.timestamp && l.timestamp.time) console.log(`  timestamp ${day(l.timestamp.time)}${l.timestamp.tsa ? `, ${l.timestamp.tsa}` : ''}`);
    }
  } catch (e) {
    failed++;
    const why = { EEXIST: 'the output file already exists, not overwritten', ENOENT: 'file or folder not found', empty: 'the file is empty', not_signed: 'not a signed file', truncated: 'the file is incomplete', encrypted: 'the file is encrypted, not just signed', detached: 'detached signature: the document is not inside this file' };
    console.error(`${f}: ${why[e.code] || e.message}`);
  }
}
process.exit(failed ? 2 : 0);
