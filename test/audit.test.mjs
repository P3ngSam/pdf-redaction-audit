import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { auditPdfBuffer } from '../bin/audit.mjs';

function makeUnsafePdf() {
  const stream = zlib.deflateSync(
    Buffer.from(
      'BT /F1 12 Tf 72 720 Td (SSN: 123-45-6789  Email: leak@example.com  Balance: $4,250.00) Tj ET\n'
      + '0 0 0 rg 72 718 200 14 re f\n', // fake black box painted ON TOP of live text!
      'latin1',
    ),
  );
  const parts = [
    '%PDF-1.4\n',
    '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n',
    '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n',
    '3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >> endobj\n',
    `4 0 obj << /Filter /FlateDecode /Length ${stream.length} >>\nstream\n`,
  ];
  const tail = '\nendstream\nendobj\n'
    + '5 0 obj << /Author (Jane Doe) /Creator (Preview) >> endobj\n'
    + 'trailer << /Root 1 0 R /Info 5 0 R >>\n%%EOF\n';
  return Buffer.concat([Buffer.from(parts.join(''), 'latin1'), stream, Buffer.from(tail, 'latin1')]);
}

function makeCleanImageOnlyPdf() {
  // Minimal valid image-only PDF 1.4 with zero /Info, zero /Font, zero BT/ET
  const dummyJpeg = Buffer.from([0xff, 0xd8, 0xff, 0xd9]);
  const s =
    '%PDF-1.4\n'
    + '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n'
    + '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n'
    + '3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im1 4 0 R >> >> /Contents 5 0 R >> endobj\n'
    + `4 0 obj << /Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${dummyJpeg.length} >>\nstream\n`;
  const mid = '\nendstream endobj\n5 0 obj << /Length 26 >>\nstream\nq 612 0 0 792 0 0 cm /Im1 Do Q\nendstream endobj\n';
  const tail = 'trailer << /Root 1 0 R >>\n%%EOF\n';
  return Buffer.concat([Buffer.from(s, 'latin1'), dummyJpeg, Buffer.from(mid + tail, 'latin1')]);
}

const unsafe = auditPdfBuffer(makeUnsafePdf(), 'fake-redacted.pdf');
assert.equal(unsafe.status, 'FAIL');
assert.ok(unsafe.textCharCount > 30, 'Must detect hidden text behind black rectangle');
assert.equal(unsafe.sensitiveCounts.ssn, 1);
assert.equal(unsafe.sensitiveCounts.email, 1);
assert.equal(unsafe.sensitiveCounts.currency_amount, 1);
assert.ok(unsafe.metadataKeysFound.includes('Author'));
assert.ok(!JSON.stringify(unsafe).includes('123-45-6789'), 'NEVER echo raw SSN in report');
assert.ok(!JSON.stringify(unsafe).includes('leak@example.com'), 'NEVER echo raw email in report');
console.log('[PASS] Unsafe black-box PDF caught -> FAIL (raw values strictly masked)');

const clean = auditPdfBuffer(makeCleanImageOnlyPdf(), 'true-redacted.pdf');
assert.equal(clean.status, 'PASS');
assert.equal(clean.textCharCount, 0);
assert.equal(clean.hasInfoDict, false);
assert.equal(clean.findings.length, 0);
console.log('[PASS] Clean image-only PDF -> PASS (0 text, 0 metadata, 0 findings)');

// Also test against parent workspace fictional sample PDF if present
const samplePdf = path.resolve('../outsea-first-10/public/sample-bank-statement.pdf');
if (fs.existsSync(samplePdf)) {
  const rep = auditPdfBuffer(fs.readFileSync(samplePdf), 'sample-bank-statement.pdf');
  assert.equal(rep.status, 'FAIL', 'Original text-layer sample bank statement must FAIL audit');
  assert.ok(rep.sensitiveCounts.currency_amount > 0);
  console.log(`[PASS] Dogfood sample-bank-statement.pdf -> ${rep.status} (${rep.textCharCount} chars, hits=${JSON.stringify(rep.sensitiveCounts)})`);
}

console.log('ALL pdf-redaction-audit TESTS PASSED');
