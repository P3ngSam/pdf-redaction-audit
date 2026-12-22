# pdf-redaction-audit

Zero-dependency local CLI tool that checks whether a "redacted" PDF still leaks selectable text, sensitive patterns (SSNs, account numbers, IBANs, emails, phone numbers, currency amounts), `/Info` metadata, XMP streams, annotations, form fields, embedded files, or JavaScript.

**Zero uploads. Never prints raw sensitive values** — only aggregate hit counts and risk findings.

> [中文说明](./README.zh-CN.md)

## Why?

Drawing black rectangles in basic PDF viewers (or free web editors) often paints a dark overlay **on top of live text**. Anyone can still press `Ctrl+A`, copy-paste, or extract the hidden SSN, card number, or bank balance underneath.

## Quick Start

### Node.js (zero dependencies, Node 18+)

```bash
node bin/audit.mjs path/to/statement-redacted.pdf
# JSON output for CI / scripts:
node bin/audit.mjs --json path/to/file.pdf
```

### Python (stdlib fallback; enhanced if `pymupdf` is installed)

```bash
python pdf_redaction_audit.py path/to/statement-redacted.pdf
```

## Example Output

```text
=== sample-bank-statement.pdf [PDF 1.7, 2 page(s), 17.1 KB] ===
Status: FAIL (hidden data still extractable)
  - [HIGH] TEXT_LAYER_PRESENT: Found ~1253 extractable text character(s) inside BT/ET blocks — black boxes do NOT erase them.
  - [HIGH] SENSITIVE_PATTERN_FOUND: Sensitive pattern matches detected (values masked): {"currency_amount":28}
  - [MEDIUM] METADATA_PRESENT: PDF metadata present (/Info dict: true, keys: Producer).

  Note: Standard PDF black rectangles do NOT remove underlying text.
  Fix offline in your browser (0 uploads): https://localstatement.p3ngsam.com/redact/
```

Exit codes: `0` for `PASS`/`WARN`, `1` for `FAIL` (safe for CI pre-share gates).

## Run Tests

```bash
npm test
```

## Honest Limits

- The zero-dep Node/stdlib scanner inspects uncompressed and `FlateDecode` streams with standard `BT ... ET` literal strings. If a PDF uses custom `ToUnicode`/CID-encoded glyph streams (flagged as `FONTS_PRESENT`), double-check with `pymupdf` (`pip install pymupdf`) or `pdftotext`.
- This is an auxiliary security check, not a legal/compliance certification. Always inspect redacted pages visually before sharing.

## Need to Fix a Failing PDF Offline?

If you need a quick browser-local tool that physically overwrites canvas pixels with solid `#000000` and writes a clean image-only PDF 1.4 with zero metadata (disconnect Wi-Fi to prove 0 bytes upload), see [LocalStatement True PDF Redactor](https://localstatement.p3ngsam.com/redact/) (Page 1 free, no signup).

## License

MIT — Copyright (c) 2026 P3ngSam
