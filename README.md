# p7m-extract

Extract the document inside Italian **.p7m** signed files (CAdES / PKCS#7) and read who signed it. Pure JavaScript, no dependencies. It runs in the browser, so the file never leaves the device, and in Node.

[Leggi in italiano](#in-italiano)

This is the parser behind **[P7M Aperto](https://p7maperto.com/)**, a free in-browser .p7m viewer in Italian. If you only need to open a file, use the website.

> **It is a reader, not a verifier.** It does not check signatures cryptographically and does not validate certificates against a trust list. For that, use a verifier listed by [AgID](https://www.agid.gov.it/it/piattaforme/firma-elettronica-qualificata/software-verifica).

## What it opens

| Input | Notes |
|---|---|
| `.p7m` | binary DER, BER with indefinite lengths, Base64 (with or without line breaks), PEM |
| `.p7m.p7m` | nested signatures, unwrapped down to the document |
| `.m7m`, `.tsd` | signed files with a timestamp; the timestamp date is reported |
| `.p7s` | detached signatures, together with the original file |

A signed FatturaPA invoice (`.xml.p7m`) comes out as the original XML, byte for byte. Encrypted files are recognised and reported, not decrypted.

## Command line

Node 18 or later. Not on npm yet, so run it from a clone:

```
git clone https://github.com/shenjiayi692-maker/p7m-extract.git
node p7m-extract/bin/p7m-extract.js invoice.xml.p7m
```

```
invoice.xml.p7m -> invoice.xml
  signed by NICOLÒ BIANCHI, BNCNCL75C12F205Z, Officina Esempio S.r.l., declared time 2026-12-11 10:20 UTC
```

`--info` prints the signers without writing anything. `-o dir` writes into another folder. Existing files are never overwritten.

## Use it in code

```js
import { openSigned } from './p7m-extract/src/index.js';

const bytes = new Uint8Array(await file.arrayBuffer()); // a File, or fs.readFileSync(path) in Node
const doc = openSigned(bytes, file.name);

doc.name;               // "invoice.xml"
doc.content;            // Uint8Array with the original document
doc.type.kind;          // "pdf", "fattura", "image", "file", …
doc.layers[0].signers;  // [{ name, taxId, organization, vatId, issuer, signingTime, notAfter, … }]
```

When a file can't be opened it throws a `P7mError` with a `code`: `empty`, `not_signed`, `truncated`, `bad_asn1`, `encrypted`, `detached`, `unsupported` or `too_deep`.

Also exported: `openDetached(p7sBytes, originalBytes, name)`, `isDetachedSignature(bytes)`, `parseTimestampResponse(bytes)`, `sniff(bytes, name)`.

`signingTime` is the time the signer's computer declared. Only a timestamp is issued by a third party.

## Tests

```
npm test
```

The files in `test/fixtures` cover the encodings above plus damaged, encrypted and unsigned files. They are all synthetic: a test certificate authority, invented signers and invented invoices. A real-world file that fails is the most useful bug report, but please don't attach documents with personal data.

## In italiano

`p7m-extract` estrae il documento contenuto nei file **.p7m** (firma CAdES) e mostra chi li ha firmati. È JavaScript puro, senza dipendenze, e funziona nel browser e in Node.

- Apre .p7m in formato binario, Base64 e PEM, firme multiple (`.p7m.p7m`), file con marca temporale (`.m7m`, `.tsd`) e firme separate (`.p7s`) insieme al file originale.
- Dalle fatture elettroniche `.xml.p7m` ricava l'XML originale, senza modifiche.
- **Non verifica la validità della firma**: legge i dati contenuti nel file. Per la verifica usa uno dei software indicati da [AgID](https://www.agid.gov.it/it/piattaforme/firma-elettronica-qualificata/software-verifica).

Da riga di comando:

```
node p7m-extract/bin/p7m-extract.js fattura.xml.p7m
```

Per aprire un file senza installare nulla c'è [P7M Aperto](https://p7maperto.com/), che usa questo codice.

## License

[MIT](LICENSE)
