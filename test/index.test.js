// Every file in test/fixtures is synthetic: a TEST certificate authority, invented signers, invented invoices.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { openSigned, openDetached, isDetachedSignature } from '../src/index.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const read = (f) => new Uint8Array(fs.readFileSync(path.join(here, 'fixtures', f)));
const same = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
const pdf = read('originals/documento.pdf');

const OK = (layers, kind, extra = {}) => ({ ok: true, layers, kind, ...extra });
const FAIL = (code, extra = {}) => ({ ok: false, code, ...extra });
const cases = {
  '01-fattura-fpr12.xml.p7m': OK(1, 'fattura', { name: '01-fattura-fpr12.xml', signer: 'NICOLÒ BIANCHI', taxId: 'BNCNCL75C12F205Z', vat: 'IT01234567890', src: 'originals/fattura-fpr12.xml' }),
  '02-fattura-fpa12-pa.xml.p7m': OK(1, 'fattura', { src: 'originals/fattura-fpa12.xml' }),
  '03-fattura-semplificata.xml.p7m': OK(1, 'fattura', { signer: 'LUCIA VERDI', src: 'originals/fattura-semplificata.xml' }),
  '04-fattura-iso8859.xml.p7m': OK(1, 'fattura', { src: 'originals/fattura-latin1.xml' }),
  '05-fattura-con-bom.xml.p7m': OK(1, 'fattura', { src: 'originals/fattura-bom.xml' }),
  '06-fattura-lotto-2-documenti.xml.p7m': OK(1, 'fattura', { src: 'originals/fattura-lotto.xml' }),
  '10-documento-der.pdf.p7m': OK(1, 'pdf', { pdf: true, enc: 'der', signer: 'MARIO ROSSI', taxId: 'RSSMRA80A01H501U', name: '10-documento-der.pdf', time: true, cades: true }),
  '11-documento-base64.pdf.p7m': OK(1, 'pdf', { pdf: true, enc: 'base64' }),
  '12-documento-base64-una-riga.pdf.p7m': OK(1, 'pdf', { pdf: true, enc: 'base64' }),
  '13-documento-pem-pkcs7.pdf.p7m': OK(1, 'pdf', { pdf: true, enc: 'pem' }),
  '14-documento-pem-cms-crlf.pdf.p7m': OK(1, 'pdf', { pdf: true, enc: 'pem' }),
  '20-doppia-firma.pdf.p7m.p7m': OK(2, 'pdf', { pdf: true, name: '20-doppia-firma.pdf' }),
  '21-tripla-firma.pdf.p7m.p7m.p7m': OK(3, 'pdf', { pdf: true }),
  '22-due-firmatari.pdf.p7m': OK(1, 'pdf', { pdf: true, signers: 2 }),
  '23-doppia-firma-esterno-base64.pdf.p7m.p7m': OK(2, 'pdf', { pdf: true }),
  '30-ber-lunghezza-indefinita.pdf.p7m': OK(1, 'pdf', { pdf: true, ber: true }),
  '31-ber-base64.pdf.p7m': OK(1, 'pdf', { pdf: true, ber: true }),
  '32-senza-certificati.pdf.p7m': OK(1, 'pdf', { pdf: true, noCert: true }),
  '33-senza-attributi.pdf.p7m': OK(1, 'pdf', { pdf: true, noTime: true }),
  '34-byte-extra-in-coda.pdf.p7m': OK(1, 'pdf', { pdf: true, warn: 'trailing_bytes' }),
  '35-certificato-scaduto.pdf.p7m': OK(1, 'pdf', { pdf: true, expired: true }),
  '40-lettera.docx.p7m': OK(1, 'file', { name: '40-lettera.docx' }),
  '41-foto.jpg.p7m': OK(1, 'image', { name: '41-foto.jpg' }),
  '42-SENZA-ESTENSIONE-INTERNA.P7M': OK(1, 'pdf', { name: '42-SENZA-ESTENSIONE-INTERNA.pdf' }),
  '43-marcato.pdf.m7m': OK(2, 'pdf', { pdf: true, name: '43-marcato.pdf' }),
  '44-marca-temporale.pdf.m7m': OK(2, 'pdf', { pdf: true, ts: 'm7m' }),
  '45-marcato.pdf.p7m.tsd': OK(2, 'pdf', { pdf: true, ts: 'tsd', name: '45-marcato.pdf' }),
  '62-daticert.xml': FAIL('not_signed', { passthrough: 'daticert' }),
  '70-IT01234567890_00042_MT_001.xml': FAIL('not_signed', { passthrough: 'sdi' }),
  '71-IT01234567890_00043_NS_001.xml': FAIL('not_signed', { passthrough: 'sdi' }),
  '72-IT01234567890_00042_RC_001.xml': FAIL('not_signed', { passthrough: 'sdi' }),
  '50-originale.pdf.p7s': FAIL('detached'),
  '90-troncato.pdf.p7m': FAIL('truncated'),
  '91-pdf-non-firmato.pdf.p7m': FAIL('not_signed', { passthrough: 'pdf' }),
  '92-cifrato.pdf.p7m': FAIL('encrypted'),
  '93-testo-qualsiasi.p7m': FAIL('not_signed'),
  '94-vuoto.p7m': FAIL('empty'),
  '95-fattura-non-firmata.xml': FAIL('not_signed', { passthrough: 'fattura' }),
};

for (const [f, exp] of Object.entries(cases)) {
  test(f, () => {
    let r, err;
    try { r = openSigned(read(f), f); } catch (e) { err = e; }
    if (!exp.ok) {
      assert.ok(err, 'should have failed');
      assert.equal(err.code, exp.code);
      if (exp.passthrough) assert.equal(err.type.kind, exp.passthrough);
      return;
    }
    assert.ifError(err);
    const layer = r.layers.find((l) => l.kind === 'cades'); const s = layer.signers[0];
    assert.equal(r.layers.length, exp.layers);
    assert.equal(r.type.kind, exp.kind);
    if (exp.pdf) assert.ok(same(r.content, pdf), 'PDF bytes differ from the original');
    if (exp.src) assert.ok(same(r.content, read(exp.src)), 'content differs from the source');
    if (exp.name) assert.equal(r.name, exp.name);
    if (exp.enc) assert.equal(layer.encoding, exp.enc);
    if (exp.signer) assert.equal(s.name, exp.signer);
    if (exp.taxId) assert.equal(s.taxId, exp.taxId);
    if (exp.vat) assert.equal(s.vatId, exp.vat);
    if (exp.time) assert.ok(s.signingTime instanceof Date && !Number.isNaN(+s.signingTime));
    if (exp.cades) assert.ok(s.cades);
    if (exp.signers) assert.equal(layer.signers.length, exp.signers);
    if (exp.ber) assert.ok(layer.ber);
    if (exp.noCert) assert.ok(!s.certFound && s.certSerial);
    if (exp.noTime) assert.ok(!s.signingTime && s.name);
    if (exp.warn) assert.ok(r.warnings.includes(exp.warn));
    if (exp.expired) assert.ok(s.notAfter < new Date());
    if (exp.ts) { const t = r.layers.find((l) => l.kind === exp.ts).timestamp; assert.ok(t.time instanceof Date); assert.equal(t.tsa, 'Esempio TSA TEST'); }
    if (!exp.noCert) assert.ok(s.issuer);
  });
}

test('detached .p7s together with the original', () => {
  const sig = read('50-originale.pdf.p7s'); const data = read('50-originale.pdf');
  assert.ok(isDetachedSignature(sig));
  assert.ok(!isDetachedSignature(data));
  const r = openDetached(sig, data, '50-originale.pdf');
  assert.equal(r.layers[0].signers[0].name, 'MARIO ROSSI');
  assert.equal(r.type.kind, 'pdf');
});

test('damaged files always fail with a P7mError code', () => {
  let seed = 7; const rnd = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
  for (const f of ['10-documento-der.pdf.p7m', '30-ber-lunghezza-indefinita.pdf.p7m', '45-marcato.pdf.p7m.tsd', '20-doppia-firma.pdf.p7m.p7m']) {
    const orig = read(f);
    for (let i = 0; i < 1500; i++) {
      const b = orig.slice(0, i % 3 ? orig.length : 1 + rnd(orig.length));
      for (let k = 0; k < 1 + (i % 4); k++) b[rnd(Math.min(b.length, i % 2 ? 200 : b.length))] = rnd(256);
      try { openSigned(b, f); } catch (e) { assert.equal(e.constructor.name, 'P7mError', `${f}: ${e.stack}`); }
    }
  }
});

test('command line: extracts, reports the signer, never overwrites', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'p7m-'));
  const run = (...a) => spawnSync(process.execPath, [path.join(here, '../bin/p7m-extract.js'), ...a], { encoding: 'utf8' });
  const input = path.join(here, 'fixtures/20-doppia-firma.pdf.p7m.p7m');
  const first = run('-o', dir, input);
  assert.equal(first.status, 0, first.stderr);
  assert.match(first.stdout, /MARIO ROSSI/);
  assert.ok(same(fs.readFileSync(path.join(dir, '20-doppia-firma.pdf')), pdf));
  const second = run('-o', dir, input);
  assert.equal(second.status, 2);
  assert.match(second.stderr, /already exists/);
  fs.rmSync(dir, { recursive: true });
});
