// p7m-extract — open CAdES/PKCS#7 signed files (.p7m, .p7s, .m7m, .tsd) in the browser or in Node. No dependencies.
// Reads DER and BER (indefinite lengths, chunked OCTET STRINGs), base64 and PEM, strips nested
// signature layers, and reports who signed. It does NOT check signatures cryptographically or
// validate certificates against any trust list: this is a viewer, not a legal verifier.

export class P7mError extends Error {
  constructor(code, detail) { super(code + (detail ? ': ' + detail : '')); this.code = code; this.detail = detail; }
}

// ---------- ASN.1 (DER + BER) ----------
function readHeader(b, off, end) {
  if (off >= end) throw new P7mError('truncated', 'header');
  const start = off;
  const first = b[off++];
  const cls = first >> 6, cons = (first & 0x20) !== 0;
  let tag = first & 0x1f;
  if (tag === 0x1f) { tag = 0; let c; do { if (off >= end) throw new P7mError('truncated', 'tag'); c = b[off++]; tag = tag * 128 + (c & 0x7f); } while (c & 0x80); }
  if (off >= end) throw new P7mError('truncated', 'length');
  let len = b[off++];
  let indef = false;
  if (len === 0x80) { if (!cons) throw new P7mError('bad_asn1', 'indefinite primitive'); indef = true; len = -1; }
  else if (len & 0x80) {
    const n = len & 0x7f;
    if (n > 6) throw new P7mError('bad_asn1', 'length too long');
    if (off + n > end) throw new P7mError('truncated', 'length bytes');
    len = 0; for (let i = 0; i < n; i++) len = len * 256 + b[off++];
  }
  return { start, cls, cons, tag, hdr: off - start, cstart: off, len, indef };
}

// Parse one node; children are parsed for constructed types. Returns node with .end.
function parseNode(b, off, end, depth = 0) {
  if (depth > 64) throw new P7mError('bad_asn1', 'too deep');
  const h = readHeader(b, off, end);
  if (h.indef) {
    const kids = []; let p = h.cstart;
    for (;;) {
      if (p + 2 > end) throw new P7mError('truncated', 'indefinite');
      if (b[p] === 0 && b[p + 1] === 0) { p += 2; break; }
      const k = parseNode(b, p, end, depth + 1); kids.push(k); p = k.end;
    }
    h.kids = kids; h.end = p; h.cend = p - 2;
  } else {
    h.end = h.cstart + h.len; h.cend = h.end;
    if (h.end > end) throw new P7mError('truncated', 'content');
    if (h.cons) { const kids = []; let p = h.cstart; while (p < h.cend) { const k = parseNode(b, p, h.cend, depth + 1); kids.push(k); p = k.end; } h.kids = kids; }
  }
  h.b = b;
  return h;
}
const bytesOf = (n) => n.b.subarray(n.cstart, n.cend);
const derOf = (n) => n.b.subarray(n.start, n.end);
const is = (n, cls, tag) => n && n.cls === cls && n.tag === tag;
const UNIV = 0, CTX = 2;

// OCTET STRING content, joining BER chunks (constructed OCTET STRING) when needed.
function octets(n) {
  if (!n.cons) return bytesOf(n);
  const parts = []; const walk = (x) => { if (x.cons) x.kids.forEach(walk); else parts.push(bytesOf(x)); };
  walk(n);
  let len = 0; parts.forEach((p) => (len += p.length));
  const out = new Uint8Array(len); let o = 0; parts.forEach((p) => { out.set(p, o); o += p.length; });
  return out;
}

function oid(n) {
  const c = bytesOf(n); const parts = []; let v = 0;
  for (let i = 0; i < c.length; i++) { v = v * 128 + (c[i] & 0x7f); if (!(c[i] & 0x80)) { parts.push(v); v = 0; } }
  if (!parts.length) return '';
  const f = parts[0] < 40 ? 0 : parts[0] < 80 ? 1 : 2;
  return [f, parts[0] - f * 40, ...parts.slice(1)].join('.');
}

const td = (enc) => { try { return new TextDecoder(enc); } catch { return new TextDecoder('utf-8'); } };
function str(n) {
  const c = bytesOf(n);
  switch (n.tag) {
    case 0x1e: { let s = ''; for (let i = 0; i + 1 < c.length; i += 2) s += String.fromCharCode((c[i] << 8) | c[i + 1]); return s; } // BMPString
    case 0x1c: { let s = ''; for (let i = 0; i + 3 < c.length; i += 4) s += String.fromCodePoint(((c[i] << 24) | (c[i + 1] << 16) | (c[i + 2] << 8) | c[i + 3]) >>> 0); return s; }
    case 0x14: return td('latin1').decode(c); // T61 (close enough for names)
    default: return td('utf-8').decode(c); // UTF8, Printable, IA5, Visible, Numeric
  }
}

function time(n) {
  const s = td('latin1').decode(bytesOf(n));
  const m = n.tag === 0x17 ? /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?(Z|[+-]\d{4})?$/.exec(s) : /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?(?:[.,]\d+)?(Z|[+-]\d{4})?$/.exec(s);
  if (!m) return null;
  let y = +m[1]; if (n.tag === 0x17) y += y < 50 ? 2000 : 1900;
  let t = Date.UTC(y, +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0));
  if (m[7] && m[7] !== 'Z') { const sg = m[7][0] === '-' ? -1 : 1; t -= sg * (+m[7].slice(1, 3) * 60 + +m[7].slice(3)) * 60000; }
  return new Date(t);
}

const hex = (u8) => Array.from(u8, (x) => x.toString(16).padStart(2, '0')).join('');
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// ---------- OIDs ----------
const OID = {
  data: '1.2.840.113549.1.7.1', signedData: '1.2.840.113549.1.7.2', envelopedData: '1.2.840.113549.1.7.3',
  encryptedData: '1.2.840.113549.1.7.6', authEnveloped: '1.2.840.113549.1.9.16.1.23', tsd: '1.2.840.113549.1.9.16.1.31',
  tstInfo: '1.2.840.113549.1.9.16.1.4',
  signingTime: '1.2.840.113549.1.9.5', tsToken: '1.2.840.113549.1.9.16.2.14', signingCertV2: '1.2.840.113549.1.9.16.2.47',
  signingCert: '1.2.840.113549.1.9.16.2.12', counterSig: '1.2.840.113549.1.9.6', ski: '2.5.29.14',
};
const NAME_OID = {
  '2.5.4.3': 'CN', '2.5.4.4': 'SN', '2.5.4.5': 'serialNumber', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST',
  '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.12': 'title', '2.5.4.42': 'GN', '2.5.4.46': 'dnQualifier',
  '2.5.4.97': 'organizationIdentifier', '1.2.840.113549.1.9.1': 'email',
};
const DIGEST = { '1.3.14.3.2.26': 'SHA-1', '2.16.840.1.101.3.4.2.1': 'SHA-256', '2.16.840.1.101.3.4.2.2': 'SHA-384', '2.16.840.1.101.3.4.2.3': 'SHA-512' };

function parseName(n) {
  const out = {};
  for (const rdn of n.kids || []) for (const atv of rdn.kids || []) {
    const [o, v] = atv.kids || []; if (!o || !v) continue;
    const k = NAME_OID[oid(o)] || oid(o); const val = str(v).trim();
    out[k] = out[k] ? out[k] + ', ' + val : val;
  }
  return out;
}

// Certificate → summary
function parseCert(n) {
  const tbs = n.kids[0]; let i = 0; const k = tbs.kids;
  if (is(k[0], CTX, 0)) i++; // version
  const serial = bytesOf(k[i]); const issuerN = k[i + 2]; const validity = k[i + 3]; const subjectN = k[i + 4];
  let ski = null;
  const ext = k.find((x) => is(x, CTX, 3));
  if (ext && ext.kids && ext.kids[0]) for (const e of ext.kids[0].kids) {
    if (oid(e.kids[0]) === OID.ski) { try { ski = bytesOf(parseNode(octets(e.kids[e.kids.length - 1]), 0, octets(e.kids[e.kids.length - 1]).length)); } catch { /* ignore */ } }
  }
  return {
    serial, serialHex: hex(serial), issuerDer: derOf(issuerN), issuer: parseName(issuerN), subject: parseName(subjectN),
    notBefore: time(validity.kids[0]), notAfter: time(validity.kids[1]), ski,
  };
}

function taxId(subject) {
  const sn = subject.serialNumber || '';
  let m = /^(?:TIN|IDC|PAS|CF)(IT)[-:]?(.+)$/i.exec(sn) || /^IT:([A-Z0-9]{11,16})$/i.exec(sn);
  if (m) return m.length > 2 ? m[2].toUpperCase() : m[1].toUpperCase();
  m = /\b([A-Z]{6}\d{2}[A-Z]\d{2}[A-Z]\d{3}[A-Z])\b/i.exec(subject.CN || '');
  return m ? m[1].toUpperCase() : (/^[A-Z0-9]{11,16}$/i.test(sn) ? sn : null);
}
function vatId(subject) {
  const m = /^VAT([A-Z]{2})-?(.+)$/i.exec(subject.organizationIdentifier || '');
  return m ? m[1].toUpperCase() + m[2] : null;
}

// RFC 3161 token (ContentInfo → SignedData → TSTInfo) → { time, tsa }
function parseTimestampToken(ci) {
  try {
    const sdNode = ci.kids[1].kids[0]; const enc = sdNode.kids.find((x, j) => j > 0 && is(x, UNIV, 16));
    if (!enc || oid(enc.kids[0]) !== OID.tstInfo) return null;
    const raw = octets(enc.kids[1].kids[0]); const tst = parseNode(raw, 0, raw.length);
    const gt = tst.kids.find((x) => is(x, UNIV, 0x18));
    let tsa = null;
    try { const sd = parseSignedData(sdNode); const s = sd.signers[0]; tsa = s && (s.commonName || s.organization) || null; } catch { /* no cert */ }
    return gt ? { time: time(gt), tsa } : null;
  } catch { return null; }
}
// TimeStampResp (.tsr) → { time, tsa } or null
export function parseTimestampResponse(u8) {
  try {
    const un = unwrapEncoding(u8); if (!un) return null;
    const r = parseNode(un.der, 0, un.der.length);
    const tok = r.kids.find((x, j) => j > 0 && is(x, UNIV, 16));
    if (tok) return parseTimestampToken(tok);
    return oid(r.kids[0]) === OID.signedData ? parseTimestampToken(r) : null; // bare token (.tst)
  } catch { return null; }
}

function parseSignedData(sdNode) {
  const k = sdNode.kids; let i = 1; // version
  const digestSet = k[i++]; void digestSet;
  const encap = k[i++];
  const eContentType = oid(encap.kids[0]);
  const eContent = encap.kids[1] ? octets(encap.kids[1].kids[0]) : null;
  let certsN = null; let signerSet = null;
  for (; i < k.length; i++) {
    if (is(k[i], CTX, 0)) certsN = k[i]; else if (is(k[i], CTX, 1)) continue; else if (is(k[i], UNIV, 17)) signerSet = k[i];
  }
  const certs = [];
  for (const c of certsN ? certsN.kids : []) if (is(c, UNIV, 16)) { try { certs.push(parseCert(c)); } catch { /* skip odd cert */ } }
  const signers = [];
  for (const si of signerSet ? signerSet.kids : []) {
    const s = si.kids; let j = 1; const sid = s[j++]; const dig = s[j++];
    let cert = null;
    if (is(sid, UNIV, 16)) { const ser = bytesOf(sid.kids[1]); const iss = derOf(sid.kids[0]); cert = certs.find((c) => eq(c.serial, ser) && eq(c.issuerDer, iss)) || certs.find((c) => eq(c.serial, ser)); }
    else if (is(sid, CTX, 0)) { const id = bytesOf(sid); cert = certs.find((c) => c.ski && eq(c.ski, id)); }
    let signingTime = null, cades = false, timestamp = null, counterSigners = 0;
    for (const x of s.slice(j)) {
      if (!(is(x, CTX, 0) || is(x, CTX, 1))) continue;
      for (const attr of x.kids || []) {
        const o = oid(attr.kids[0]); const vals = attr.kids[1] && attr.kids[1].kids || [];
        if (o === OID.signingTime && vals[0]) signingTime = time(vals[0]);
        else if (o === OID.signingCertV2 || o === OID.signingCert) cades = true;
        else if (o === OID.tsToken && vals[0]) { const tk = parseTimestampToken(vals[0]); if (tk) timestamp = tk.time; }
        else if (o === OID.counterSig) counterSigners += vals.length;
      }
    }
    const subject = cert ? cert.subject : null;
    signers.push({
      name: subject ? (subject.GN && subject.SN ? `${subject.GN} ${subject.SN}` : subject.CN || null) : null,
      commonName: subject && subject.CN || null,
      taxId: subject ? taxId(subject) : null,
      organization: subject && subject.O && !/^NON PRESENTE$/i.test(subject.O) ? subject.O : null,
      vatId: subject ? vatId(subject) : null,
      issuer: cert ? (cert.issuer.CN || cert.issuer.O || null) : null,
      issuerOrg: cert ? cert.issuer.O || null : null,
      certSerial: cert ? cert.serialHex : (is(sid, UNIV, 16) ? hex(bytesOf(sid.kids[1])) : null),
      notBefore: cert ? cert.notBefore : null, notAfter: cert ? cert.notAfter : null,
      signingTime, timestamp, cades, counterSigners,
      digest: DIGEST[oid(dig.kids[0])] || oid(dig.kids[0]),
      certFound: !!cert,
    });
  }
  return { eContentType, eContent, signers, certCount: certs.length };
}

// ---------- input decoding ----------
const B64 = /^[A-Za-z0-9+/=_-]+$/;
function b64decode(s) {
  s = s.replace(/[-_]/g, (c) => (c === '-' ? '+' : '/'));
  const pad = s.length % 4; if (pad === 1) throw new P7mError('bad_base64'); if (pad) s += '='.repeat(4 - pad);
  const bin = atob(s); const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// Returns { der: Uint8Array, encoding: 'der'|'base64'|'pem' } or null when it is not an ASN.1 blob.
export function unwrapEncoding(u8) {
  if (u8.length && u8[0] === 0x30) return { der: u8, encoding: 'der' };
  if (u8.length > 64 * 1024 * 1024) return null;
  // Fast exit for binary payloads (PDF, images, Office files): Base64 and PEM are plain text, so a control byte
  // in the first 4 KB means this cannot be one of them. Avoids decoding the whole file as text for nothing.
  for (let i = 0, n = Math.min(u8.length, 4096); i < n; i++) { const c = u8[i]; if (c < 0x20 && c !== 0x09 && c !== 0x0a && c !== 0x0d && c !== 0x00) return null; }
  let s = new TextDecoder('latin1').decode(u8.length > 4 && u8[0] === 0xef && u8[1] === 0xbb && u8[2] === 0xbf ? u8.subarray(3) : u8);
  let encoding = 'base64';
  const pem = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/.exec(s);
  if (pem) { s = pem[2].replace(/^[A-Za-z-]+:.*$/gm, ''); encoding = 'pem'; }
  s = s.replace(/[\s\0]+/g, '');
  if (s.length < 16 || !B64.test(s)) return null;
  try { const der = b64decode(s); return der[0] === 0x30 ? { der, encoding } : null; } catch { return null; }
}

// ---------- content sniffing ----------
const SDI_ROOT = /<(?:[\w-]+:)?(FileMetadati|RicevutaConsegna|NotificaScarto|NotificaMancataConsegna|RicevutaImpossibilitaRecapito|NotificaEsito|NotificaDecorrenzaTermini|AttestazioneTrasmissioneFattura|NotificaEsitoCommittente|ScartoEsitoCommittente)[\s>]/;
const startsWith = (u8, sig, at = 0) => sig.every((x, i) => u8[at + i] === x);
const ascii = (s) => Array.from(s, (c) => c.charCodeAt(0));
export function sniff(u8, hintName = '') {
  const lower = hintName.toLowerCase();
  if (startsWith(u8, ascii('%PDF')) || (u8.length > 1024 && new TextDecoder('latin1').decode(u8.subarray(0, 1024)).includes('%PDF-'))) return { ext: 'pdf', mime: 'application/pdf', kind: 'pdf' };
  if (startsWith(u8, [0xff, 0xd8, 0xff])) return { ext: 'jpg', mime: 'image/jpeg', kind: 'image' };
  if (startsWith(u8, [0x89, 0x50, 0x4e, 0x47])) return { ext: 'png', mime: 'image/png', kind: 'image' };
  if (startsWith(u8, ascii('GIF8'))) return { ext: 'gif', mime: 'image/gif', kind: 'image' };
  if (startsWith(u8, [0x49, 0x49, 0x2a, 0]) || startsWith(u8, [0x4d, 0x4d, 0, 0x2a])) return { ext: 'tif', mime: 'image/tiff', kind: 'file' };
  if (startsWith(u8, ascii('{\\rtf'))) return { ext: 'rtf', mime: 'application/rtf', kind: 'file' };
  if (startsWith(u8, [0xd0, 0xcf, 0x11, 0xe0])) { const e = /\.(doc|xls|ppt|msg)$/.exec(lower); return { ext: e ? e[1] : 'doc', mime: 'application/octet-stream', kind: 'file' }; }
  if (startsWith(u8, ascii('PK'))) {
    const head = new TextDecoder('latin1').decode(u8.subarray(0, Math.min(u8.length, 4096)));
    const zipExt = /mimetypeapplication\/vnd\.oasis\.opendocument\.(text|spreadsheet|presentation)/.exec(head);
    if (zipExt) { const e = { text: 'odt', spreadsheet: 'ods', presentation: 'odp' }[zipExt[1]]; return { ext: e, mime: 'application/vnd.oasis.opendocument.' + zipExt[1], kind: 'file' }; }
    const all = new TextDecoder('latin1').decode(u8.length > 2e6 ? u8.subarray(u8.length - 2e5) : u8);
    if (all.includes('word/')) return { ext: 'docx', mime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', kind: 'file' };
    if (all.includes('xl/')) return { ext: 'xlsx', mime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', kind: 'file' };
    if (all.includes('ppt/')) return { ext: 'pptx', mime: 'application/vnd.openxmlformats-officedocument.presentationml.presentation', kind: 'file' };
    return { ext: 'zip', mime: 'application/zip', kind: 'file' };
  }
  const head = new TextDecoder('latin1').decode(u8.subarray(0, Math.min(u8.length, 2048))).replace(/^﻿|^\xEF\xBB\xBF/, '');
  if (/^\s*</.test(head)) {
    if (SDI_ROOT.test(head)) return { ext: 'xml', mime: 'application/xml', kind: 'sdi' };
    if (/<postacert[\s>]/.test(head)) return { ext: 'xml', mime: 'application/xml', kind: 'daticert' };
    if (/FatturaElettronica/i.test(head) || /FatturaElettronica/.test(new TextDecoder('latin1').decode(u8.subarray(0, Math.min(u8.length, 20000))))) return { ext: 'xml', mime: 'application/xml', kind: 'fattura' };
    if (/<html/i.test(head)) return { ext: 'html', mime: 'text/plain', kind: 'text' };
    return { ext: 'xml', mime: 'application/xml', kind: 'xml' };
  }
  // printable text?
  let bad = 0; const n = Math.min(u8.length, 4096);
  for (let i = 0; i < n; i++) { const c = u8[i]; if (c < 9 || (c > 13 && c < 32)) bad++; }
  if (n && bad / n < 0.02) return { ext: 'txt', mime: 'text/plain', kind: 'text' };
  const m = /\.([a-z0-9]{2,5})$/.exec(lower);
  return { ext: m ? m[1] : 'bin', mime: 'application/octet-stream', kind: 'file' };
}

// Name of the inner document: "fattura.xml.p7m" → "fattura.xml"; adds the sniffed extension if missing.
export function innerName(name, ext) {
  let base = (name || 'documento').replace(/^.*[\\/]/, '');
  while (/\.(p7m|p7s|tsd|p7c|p7b|m7m)$/i.test(base)) base = base.replace(/\.(p7m|p7s|tsd|p7c|p7b|m7m)$/i, '');
  base = base.replace(/\s*\(\d+\)$/, '').replace(/\.$/, '') || 'documento';
  const hasExt = /\.(?=[a-z0-9]*[a-z])[a-z0-9]{2,5}$/i.test(base);
  return hasExt ? base : base + '.' + ext;
}

// .m7m = MIME message carrying a .p7m plus a timestamp (.tsr). Returns the .p7m bytes or null.
export function unwrapM7m(u8) {
  const head = new TextDecoder('latin1').decode(u8.subarray(0, Math.min(u8.length, 4096)));
  if (!/^(MIME-Version|Content-Type)\s*:/im.test(head)) return null;
  const s = new TextDecoder('latin1').decode(u8);
  const parts = s.split(/\r?\n--[^\r\n]+/);
  let p7m = null, tsr = null;
  for (const p of parts) {
    const sep = p.search(/\r?\n\r?\n/); if (sep < 0) continue;
    const hdr = p.slice(0, sep); const body = p.slice(sep).trim();
    if (!/base64/i.test(hdr)) continue;
    let bytes; try { bytes = b64decode(body.replace(/\s+/g, '')); } catch { continue; }
    if (!p7m && /pkcs7-mime|\.p7m/i.test(hdr)) p7m = bytes;
    else if (!tsr && /timestamp|\.tsr|\.tst/i.test(hdr)) tsr = bytes;
  }
  return p7m ? { p7m, tsr } : null;
}

// ---------- main entry ----------
// Damaged files can parse as ASN.1 but miss the fields SignedData needs: report that as bad_asn1, not a TypeError.
function structural(fn) {
  try { return fn(); } catch (e) { if (e instanceof P7mError) throw e; throw new P7mError('bad_asn1', 'unexpected structure'); }
}

// openSigned(bytes, fileName) → { content, name, type, layers:[{signers,encoding,ber}], warnings:[] }
// Throws P7mError with codes: empty, not_signed (with .content when it is an ordinary file),
// truncated, bad_asn1, encrypted, detached, unsupported, too_deep.
export function openSigned(input, fileName = '') {
  return structural(() => open(input, fileName));
}
function open(input, fileName) {
  const u8 = input instanceof Uint8Array ? input : new Uint8Array(input);
  if (!u8.length) throw new P7mError('empty');
  const layers = []; const warnings = [];
  let cur = u8;
  for (let depth = 0; ; depth++) {
    const un = unwrapEncoding(cur);
    if (!un && depth === 0 && !layers.length) {
      const inner = unwrapM7m(cur);
      if (inner) { layers.push({ kind: 'm7m', encoding: 'mime', ber: false, signers: [], timestamp: inner.tsr ? parseTimestampResponse(inner.tsr) : null }); cur = inner.p7m; depth--; continue; }
    }
    if (!un) {
      if (depth === 0) { const e = new P7mError('not_signed'); e.content = u8; e.type = sniff(u8, fileName); throw e; }
      break; // reached the real document
    }
    let root;
    try { root = parseNode(un.der, 0, un.der.length); }
    catch (err) {
      if (depth === 0) throw err;
      break; // inner content just happens to start with 0x30: treat as document
    }
    const ctype = root.kids && root.kids[0] && is(root.kids[0], UNIV, 6) ? oid(root.kids[0]) : null;
    if (!ctype) { if (depth === 0) { const e = new P7mError('not_signed'); e.content = u8; e.type = sniff(u8, fileName); throw e; } break; }
    if (ctype === OID.envelopedData || ctype === OID.encryptedData || ctype === OID.authEnveloped) throw new P7mError('encrypted');
    if (root.end < un.der.length) {
      const rest = un.der.subarray(root.end);
      if (rest.some((x) => x !== 0 && x !== 0x0d && x !== 0x0a && x !== 0x20)) warnings.push('trailing_bytes');
    }
    if (ctype === OID.tsd) { // RFC 5544 TimeStampedData: version, dataUri?, metaData?, content?, evidence
      const tsd = root.kids[1].kids[0];
      const c = tsd.kids.find((x) => is(x, UNIV, 4));
      if (!c) throw new P7mError('detached', 'tsd');
      let ts = null;
      const ev = tsd.kids.find((x) => is(x, CTX, 0) && x.cons);
      try { if (ev && ev.kids[0] && ev.kids[0].kids[0]) ts = parseTimestampToken(ev.kids[0].kids[0]); } catch { /* no evidence */ }
      layers.push({ kind: 'tsd', encoding: un.encoding, ber: !!root.indef, signers: [], timestamp: ts });
      cur = octets(c); continue;
    }
    if (ctype !== OID.signedData) { if (depth === 0) throw new P7mError('unsupported', ctype); break; }
    if (depth > 20) throw new P7mError('too_deep');
    const sd = parseSignedData(root.kids[1].kids[0]);
    layers.push({ kind: 'cades', encoding: un.encoding, ber: !!root.indef, signers: sd.signers, certCount: sd.certCount });
    if (!sd.eContent) {
      const e = new P7mError('detached'); e.layers = layers; throw e;
    }
    cur = sd.eContent;
  }
  const type = sniff(cur, fileName);
  return { content: cur, name: innerName(fileName, type.ext), type, layers, warnings };
}

// Detached signature: .p7s plus the original file. Returns the same shape as openSigned.
export function openDetached(sigBytes, dataBytes, dataName = '') {
  return structural(() => openPair(sigBytes, dataBytes, dataName));
}
function openPair(sigBytes, dataBytes, dataName) {
  const un = unwrapEncoding(sigBytes instanceof Uint8Array ? sigBytes : new Uint8Array(sigBytes));
  if (!un) throw new P7mError('not_signed');
  const root = parseNode(un.der, 0, un.der.length);
  if (oid(root.kids[0]) !== OID.signedData) throw new P7mError('unsupported');
  const sd = parseSignedData(root.kids[1].kids[0]);
  const data = dataBytes instanceof Uint8Array ? dataBytes : new Uint8Array(dataBytes);
  const type = sniff(data, dataName);
  return { content: data, name: dataName || innerName('documento', type.ext), type, layers: [{ kind: 'cades', encoding: un.encoding, ber: !!root.indef, signers: sd.signers, certCount: sd.certCount, detached: true }], warnings: sd.eContent ? ['p7s_has_content'] : [] };
}

// Is this a detached signature (no content inside)? Used to pair a .p7s with its original.
export function isDetachedSignature(u8) {
  try { openSigned(u8, 'x.p7s'); return false; } catch (e) { return e.code === 'detached'; }
}
