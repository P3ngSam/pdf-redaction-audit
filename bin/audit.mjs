#!/usr/bin/env node
/**
 * pdf-redaction-audit — Zero-dependency local CLI checker.
 * Detects whether a "redacted" PDF still leaks selectable text, sensitive patterns,
 * /Info metadata, XMP streams, annotations, form fields, embedded files, or scripts.
 *
 * Security hygiene: NEVER prints raw matched SSNs, card/account numbers, emails, or phones.
 * Only reports aggregate counts and risk findings.
 */

import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const INFO_KEYS = ['Title', 'Author', 'Subject', 'Keywords', 'Creator', 'Producer', 'CreationDate', 'ModDate'];

const SENSITIVE_PATTERNS = {
  ssn: /\b\d{3}-\d{2}-\d{4}\b/g,
  email: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  phone: /(?:\+?\d{1,3}[-\s.])?(?:\(\d{3}\)|\d{3})[-\s.]\d{3}[-\s.]\d{4}\b/g,
  iban: /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g,
  account_or_card: /\b\d{8,19}\b/g,
  currency_amount: /[$£€]\s?-?\d{1,3}(?:,\d{3})*\.\d{2}\b/g,
};

/** Extract decompressed FlateDecode streams from PDF binary bytes (best-effort, zero deps). */
function extractStreamTexts(buf) {
  const raw = buf.toString('latin1');
  const chunks = [];

  // 1) Scan uncompressed literal PDF text operators directly
  chunks.push(raw);

  // 2) Scan FlateDecode compressed streams (avoid matching "endstream")
  const streamRe = /(?<!end)stream\r?\n/g;
  let m;
  while ((m = streamRe.exec(raw)) !== null) {
    const start = m.index + m[0].length;
    const end = raw.indexOf('endstream', start);
    if (end === -1) break;
    let slice = buf.subarray(start, end);
    // Trim trailing CR/LF before endstream
    while (slice.length && (slice[slice.length - 1] === 0x0a || slice[slice.length - 1] === 0x0d)) {
      slice = slice.subarray(0, slice.length - 1);
    }
    try {
      const header = raw.slice(Math.max(0, m.index - 220), m.index);
      if (/\/DCTDecode\b|\/JPXDecode\b/.test(header)) continue;
      if (/\/FlateDecode\b/.test(header)) {
        const inflated = zlib.inflateSync(slice);
        chunks.push(inflated.toString('latin1'));
      }
    } catch {
      // Ignore non-zlib or partial streams
    }
  }
  return chunks;
}

/** Pull printable text inside PDF text blocks (BT ... ET) and literal/hex strings. */
function extractPdfTextStrings(streamTexts) {
  const collected = [];
  for (const text of streamTexts) {
    const btRe = /\bBT\b([\s\S]*?)\bET\b/g;
    let bm;
    while ((bm = btRe.exec(text)) !== null) {
      const block = bm[1];
      // Literal strings: (...) Tj or [(...) ...] TJ
      const litRe = /\(([^()\\]*(?:\\.[^()\\]*)*)\)/g;
      let lm;
      while ((lm = litRe.exec(block)) !== null) {
        const unescaped = lm[1]
          .replace(/\\n/g, '\n')
          .replace(/\\r/g, ' ')
          .replace(/\\t/g, ' ')
          .replace(/\\([()\\])/g, '$1');
        if (/[A-Za-z0-9]/.test(unescaped)) collected.push(unescaped);
      }
      // Hex strings: <48656c6c6f> Tj or [<48656c6c6f> ...] TJ (common in PyMuPDF / bank PDFs)
      const hexRe = /<([0-9A-Fa-f\s]{2,})>/g;
      let hm;
      while ((hm = hexRe.exec(block)) !== null) {
        let hex = hm[1].replace(/\s+/g, '');
        if (hex.length % 2 === 1) hex += '0';
        const decoded = Buffer.from(hex, 'hex').toString('latin1');
        if (/^[\x20-\x7E\r\n\t]+$/.test(decoded) && /[A-Za-z0-9]/.test(decoded)) {
          collected.push(decoded);
        }
      }
    }
  }
  return collected.join(' ').replace(/\s+/g, ' ').trim();
}

export function auditPdfBuffer(buf, fileName = 'document.pdf') {
  const raw = buf.toString('latin1');
  if (!raw.startsWith('%PDF-')) {
    throw new Error(`${fileName} does not start with a valid %PDF- header.`);
  }

  const versionMatch = raw.match(/^%PDF-(\d+\.\d+)/);
  const pdfVersion = versionMatch ? versionMatch[1] : 'unknown';

  const pagesMatch = raw.match(/\/Type\s*\/Page\b(?!s)/g);
  const pageCount = pagesMatch ? pagesMatch.length : 0;

  // Check /Info metadata dictionary & keys
  const metadataKeysFound = [];
  const hasInfoDict = /\/Info\s+\d+\s+\d+\s+R\b|\/Info\s*<</.test(raw);
  for (const key of INFO_KEYS) {
    const re = new RegExp(`/${key}\\s*(?:\\(([^)]*)\\)|<([^>]*)>)`);
    if (re.test(raw)) metadataKeysFound.push(key);
  }
  const hasXmp = /\/Type\s*\/Metadata\b|<x:xmpmeta\b/i.test(raw);
  const hasAnnotations = /\/Annots\s*\[|\/Subtype\s*\/(?:Text|Highlight|FreeText|Link|Redact|Square)\b/.test(raw);
  const hasAcroForm = /\/AcroForm\b/.test(raw);
  const hasEmbeddedFiles = /\/EmbeddedFiles\b|\/Type\s*\/Filespec\b/.test(raw);
  const hasJavaScript = /\/JavaScript\b|\/JS\s*\(/.test(raw);
  const hasFonts = /\/Type\s*\/Font\b|\/Font\s*<</.test(raw);

  // Check extractable text across uncompressed + FlateDecode streams
  const streamTexts = extractStreamTexts(buf);
  const extractedText = extractPdfTextStrings(streamTexts);
  const textCharCount = extractedText.replace(/\s+/g, '').length;

  // Count sensitive patterns WITHOUT exposing raw values
  const sensitiveCounts = {};
  let totalSensitiveHits = 0;
  for (const [kind, re] of Object.entries(SENSITIVE_PATTERNS)) {
    re.lastIndex = 0;
    const hits = extractedText.match(re) || [];
    const filtered = kind === 'account_or_card'
      ? hits.filter((h) => !/^\d{4}\d{2}\d{2}$/.test(h)) // ignore compact YYYYMMDD dates
      : hits;
    if (filtered.length) {
      sensitiveCounts[kind] = filtered.length;
      totalSensitiveHits += filtered.length;
    }
  }

  const findings = [];
  if (textCharCount > 0) findings.push({ level: 'HIGH', code: 'TEXT_LAYER_PRESENT', msg: `Found ~${textCharCount} extractable text character(s) inside BT/ET blocks — black boxes do NOT erase them.` });
  if (totalSensitiveHits > 0) findings.push({ level: 'HIGH', code: 'SENSITIVE_PATTERN_FOUND', msg: `Sensitive pattern matches detected (values masked): ${JSON.stringify(sensitiveCounts)}` });
  if (metadataKeysFound.length || hasInfoDict) findings.push({ level: 'MEDIUM', code: 'METADATA_PRESENT', msg: `PDF metadata present (/Info dict: ${hasInfoDict}, keys: ${metadataKeysFound.join(', ') || 'present'}).` });
  if (hasXmp) findings.push({ level: 'MEDIUM', code: 'XMP_METADATA_PRESENT', msg: 'XMP XML metadata stream detected.' });
  if (hasAnnotations) findings.push({ level: 'MEDIUM', code: 'ANNOTATIONS_PRESENT', msg: 'Annotations or markup overlays detected (may hide removable shapes or comments).' });
  if (hasAcroForm) findings.push({ level: 'MEDIUM', code: 'FORM_FIELDS_PRESENT', msg: 'Interactive AcroForm fields detected.' });
  if (hasEmbeddedFiles) findings.push({ level: 'HIGH', code: 'EMBEDDED_FILES_PRESENT', msg: 'Embedded file attachments detected.' });
  if (hasJavaScript) findings.push({ level: 'HIGH', code: 'JAVASCRIPT_PRESENT', msg: 'PDF JavaScript actions detected.' });
  if (hasFonts && textCharCount === 0) findings.push({ level: 'LOW', code: 'FONTS_PRESENT', msg: 'Font objects still exist (verify with `pdftotext` or PyMuPDF if text was only encoded via ToUnicode/CID).' });

  const highCount = findings.filter((f) => f.level === 'HIGH').length;
  const medCount = findings.filter((f) => f.level === 'MEDIUM').length;
  const status = highCount > 0 ? 'FAIL' : medCount > 0 ? 'WARN' : 'PASS';

  return {
    file: fileName,
    pdfVersion,
    bytes: buf.length,
    pageCount,
    status,
    textCharCount,
    hasInfoDict,
    metadataKeysFound,
    hasXmp,
    hasFonts,
    hasAnnotations,
    hasAcroForm,
    hasEmbeddedFiles,
    hasJavaScript,
    sensitiveCounts,
    findings,
  };
}

function main() {
  const args = process.argv.slice(2);
  const asJson = args.includes('--json');
  const files = args.filter((a) => !a.startsWith('--'));

  if (!files.length) {
    console.log('Usage: pdf-redaction-audit [--json] <file1.pdf> [file2.pdf ...]');
    console.log('Checks locally (0 uploads) whether a PDF still leaks text, sensitive patterns, or metadata.');
    console.log('Need irreversible browser-local redaction? https://localstatement.p3ngsam.com/redact/');
    process.exit(2);
  }

  let exitCode = 0;
  const reports = [];
  for (const f of files) {
    const abs = path.resolve(f);
    const buf = fs.readFileSync(abs);
    const rep = auditPdfBuffer(buf, path.basename(f));
    reports.push(rep);
    if (rep.status === 'FAIL') exitCode = 1;
  }

  if (asJson) {
    console.log(JSON.stringify(reports.length === 1 ? reports[0] : reports, null, 2));
    process.exit(exitCode);
  }

  for (const r of reports) {
    const badge = r.status === 'PASS' ? 'PASS (image-only, metadata-free)' : r.status === 'WARN' ? 'WARN (review metadata/annotations)' : 'FAIL (hidden data still extractable)';
    console.log(`\n=== ${r.file} [PDF ${r.pdfVersion}, ${r.pageCount} page(s), ${(r.bytes / 1024).toFixed(1)} KB] ===`);
    console.log(`Status: ${badge}`);
    if (!r.findings.length) {
      console.log('  - No extractable BT/ET text, /Info metadata, XMP, annotations, or embedded files found.');
    } else {
      for (const f of r.findings) {
        console.log(`  - [${f.level}] ${f.code}: ${f.msg}`);
      }
    }
    if (r.status !== 'PASS') {
      console.log('\n  Note: Standard PDF black rectangles do NOT remove underlying text.');
      console.log('  Fix offline in your browser (0 uploads): https://localstatement.p3ngsam.com/redact/');
    }
  }
  process.exit(exitCode);
}

const isDirectRun = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
if (isDirectRun) main();
