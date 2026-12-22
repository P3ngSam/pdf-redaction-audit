"""
Zero-dependency Python fallback + PyMuPDF-enhanced PDF redaction leak auditor.
Never prints raw sensitive strings (only aggregate counts).
"""

import json
import re
import sys
import zlib
from pathlib import Path

SENSITIVE_PATTERNS = {
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "phone": re.compile(r"(?:\+?\d{1,3}[-\s.])?(?:\(\d{3}\)|\d{3})[-\s.]\d{3}[-\s.]\d{4}\b"),
    "iban": re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"),
    "account_or_card": re.compile(r"\b\d{8,19}\b"),
    "currency_amount": re.compile(r"[$£€]\s?-?\d{1,3}(?:,\d{3})*\.\d{2}\b"),
}

INFO_KEYS = ("Title", "Author", "Subject", "Keywords", "Creator", "Producer", "CreationDate", "ModDate")


def _extract_text_pymupdf(path: Path):
    import pymupdf  # type: ignore

    doc = pymupdf.open(str(path))
    try:
        text = "\n".join(page.get_text() for page in doc)
        meta = {k: v for k, v in (doc.metadata or {}).items() if v and k != "format"}
        has_annots = any(list(page.annots() or []) for page in doc)
        return len(doc), text, list(meta.keys()), has_annots, "pymupdf"
    finally:
        doc.close()


def _extract_text_stdlib(data: bytes):
    raw = data.decode("latin-1", errors="ignore")
    pages = len(re.findall(r"/Type\s*/Page\b(?!s)", raw))
    chunks = [raw]
    for m in re.finditer(r"(?<!end)stream\r?\n", raw):
        start = m.end()
        end = raw.find("endstream", start)
        if end == -1:
            break
        header = raw[max(0, m.start() - 220) : m.start()]
        if "/DCTDecode" in header or "/JPXDecode" in header:
            continue
        if "/FlateDecode" in header:
            payload = data[start:end].rstrip(b"\r\n")
            try:
                chunks.append(zlib.decompress(payload).decode("latin-1", errors="ignore"))
            except Exception:
                pass
    text_parts = []
    for chunk in chunks:
        for bm in re.finditer(r"\bBT\b(.*?)\bET\b", chunk, flags=re.S):
            for lm in re.finditer(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)", bm.group(1)):
                text_parts.append(lm.group(1))
            for hm in re.finditer(r"<([0-9A-Fa-f\s]{2,})>", bm.group(1)):
                hx = re.sub(r"\s+", "", hm.group(1))
                if len(hx) % 2 == 1:
                    hx += "0"
                try:
                    dec = bytes.fromhex(hx).decode("latin-1")
                    if re.search(r"[A-Za-z0-9]", dec):
                        text_parts.append(dec)
                except Exception:
                    pass
    meta_keys = [k for k in INFO_KEYS if re.search(rf"/{k}\s*(?:\(|<)", raw)]
    has_annots = bool(re.search(r"/Annots\s*\[", raw))
    return pages, " ".join(text_parts), meta_keys, has_annots, "stdlib"


def audit_pdf(pdf_path: Path) -> dict:
    data = pdf_path.read_bytes()
    if not data.startswith(b"%PDF-"):
        raise ValueError(f"{pdf_path.name} is not a valid PDF file.")
    raw = data.decode("latin-1", errors="ignore")
    try:
        pages, text, meta_keys, has_annots, engine = _extract_text_pymupdf(pdf_path)
    except ImportError:
        pages, text, meta_keys, has_annots, engine = _extract_text_stdlib(data)

    text_chars = len(re.sub(r"\s+", "", text))
    sensitive_counts = {}
    for kind, pat in SENSITIVE_PATTERNS.items():
        hits = pat.findall(text)
        if kind == "account_or_card":
            hits = [h for h in hits if not re.fullmatch(r"\d{8}", h)]
        if hits:
            sensitive_counts[kind] = len(hits)

    has_info = bool(re.search(r"/Info\s+\d+\s+\d+\s+R\b|/Info\s*<<", raw))
    has_xmp = bool(re.search(r"/Type\s*/Metadata\b|<x:xmpmeta\b", raw, flags=re.I))

    findings = []
    if text_chars > 0:
        findings.append(("HIGH", "TEXT_LAYER_PRESENT", f"{text_chars} extractable text character(s) remain."))
    if sensitive_counts:
        findings.append(("HIGH", "SENSITIVE_PATTERN_FOUND", f"Counts (values masked): {sensitive_counts}"))
    if meta_keys or has_info:
        findings.append(("MEDIUM", "METADATA_PRESENT", f"Keys: {meta_keys or ['present']}"))
    if has_xmp:
        findings.append(("MEDIUM", "XMP_METADATA_PRESENT", "XMP stream detected."))
    if has_annots:
        findings.append(("MEDIUM", "ANNOTATIONS_PRESENT", "Annotations/overlays detected."))

    high = any(f[0] == "HIGH" for f in findings)
    med = any(f[0] == "MEDIUM" for f in findings)
    status = "FAIL" if high else "WARN" if med else "PASS"
    return {
        "file": pdf_path.name,
        "engine": engine,
        "pages": pages,
        "status": status,
        "text_chars": text_chars,
        "metadata_keys": meta_keys,
        "has_xmp": has_xmp,
        "has_annotations": has_annots,
        "sensitive_counts": sensitive_counts,
        "findings": [{"level": a, "code": b, "msg": c} for a, b, c in findings],
    }


def main():
    args = [a for a in sys.argv[1:] if a != "--json"]
    as_json = "--json" in sys.argv[1:]
    if not args:
        print("Usage: python pdf_redaction_audit.py [--json] <file1.pdf> [file2.pdf ...]")
        sys.exit(2)
    reports = [audit_pdf(Path(a)) for a in args]
    if as_json:
        print(json.dumps(reports[0] if len(reports) == 1 else reports, indent=2))
    else:
        for r in reports:
            print(f"\n=== {r['file']} ({r['pages']} page(s), engine={r['engine']}) === {r['status']}")
            for f in r["findings"]:
                print(f"  - [{f['level']}] {f['code']}: {f['msg']}")
            if not r["findings"]:
                print("  - Clean: 0 extractable text, 0 metadata tags, 0 annotations.")
    sys.exit(1 if any(r["status"] == "FAIL" for r in reports) else 0)


if __name__ == "__main__":
    main()
