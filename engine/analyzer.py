"""
engine/analyzer.py  --  محرّك التحليل الجنائي لملفات PDF
=========================================================

كل منطق التحليل (static analysis) في مكان واحد، عشان يستخدمه:
  - الـ CLI (pdf_forensics.py)
  - الـ Web API (app.py)

التحليل بيقرا البايتات الخام فقط — مفيش فتح للملف ولا تنفيذ لأي كود.
"""

import hashlib
import re
import zlib

# ---------------------------------------------------------------------------
# المؤشرات: الاسم -> (الوصف بالعربي, الوصف بالإنجليزي, الوزن, الفئة)
# ---------------------------------------------------------------------------
INDICATORS = {
    "/JavaScript":  ("كود JavaScript مدمج داخل الملف", "Embedded JavaScript", 3, "code"),
    "/JS":          ("اختصار JavaScript قابل للتنفيذ", "JavaScript shorthand", 3, "code"),
    "/OpenAction":  ("إجراء يُنفّذ تلقائيًا عند فتح الملف", "Auto-run on open", 3, "auto"),
    "/AA":          ("إجراءات تلقائية إضافية", "Additional Actions", 2, "auto"),
    "/Launch":      ("تشغيل برنامج/أمر خارجي", "Launch external program", 4, "exec"),
    "/EmbeddedFile":("ملف مدفون داخل الـ PDF", "Embedded file", 2, "file"),
    "/Filespec":    ("مواصفات ملف خارجي/مدفون", "File specification", 1, "file"),
    "/URI":         ("رابط خارجي (phishing / beaconing)", "External URL", 2, "net"),
    "/SubmitForm":  ("إرسال بيانات نموذج لجهة خارجية", "Form data submission", 2, "net"),
    "/RichMedia":   ("وسائط غنية (Flash) — سطح هجوم تاريخي", "Rich media / Flash", 2, "media"),
    "/XFA":         ("نماذج XFA — سطح هجوم معروف", "XFA forms", 1, "form"),
    "/AcroForm":    ("نموذج تفاعلي داخل الملف", "Interactive form", 1, "form"),
    "/JBIG2Decode": ("فلتر JBIG2 — مرتبط بثغرة FORCEDENTRY", "JBIG2 filter (CVE history)", 3, "exploit"),
    "/GoToR":       ("انتقال لملف/وجهة خارجية", "Remote go-to", 1, "net"),
}

AUTO_TRIGGER = ("/OpenAction", "/AA", "/Launch")
EXEC_NAMES = ("/JavaScript", "/JS", "/Launch")

URL_RE = re.compile(rb"https?://[^\s/$.?#].[^\s)>\]]*", re.IGNORECASE)
HEX_NAME_RE = re.compile(rb"/\w*#[0-9A-Fa-f]{2}\w*")
JS_FUNC_RE = re.compile(
    rb"(app\.\w+|this\.\w+|eval|unescape|String\.fromCharCode|util\.\w+)\s*\([^\n]{0,120}")


def _hashes(data: bytes):
    return (hashlib.md5(data).hexdigest(),
            hashlib.sha1(data).hexdigest(),
            hashlib.sha256(data).hexdigest())


def _decode_hex_names(data: bytes) -> bytes:
    def repl(m):
        token = m.group(0)
        out = bytearray()
        i = 0
        while i < len(token):
            if token[i:i + 1] == b"#" and i + 2 < len(token):
                try:
                    out.append(int(token[i + 1:i + 3], 16))
                    i += 3
                    continue
                except ValueError:
                    pass
            out.append(token[i])
            i += 1
        return bytes(out)
    return HEX_NAME_RE.sub(repl, data)


def _streams_text(data: bytes) -> bytes:
    """فك ضغط الـ streams (FlateDecode/zlib) للبحث جوّه المحتوى المضغوط."""
    out = bytearray()
    for m in re.finditer(rb"stream\r?\n", data):
        start = m.end()
        end = data.find(b"endstream", start)
        if end == -1:
            continue
        chunk = data[start:end].rstrip(b"\r\n")
        try:
            out += zlib.decompress(chunk) + b"\n"
        except Exception:
            continue
    return bytes(out)


def _count_objects(data: bytes) -> dict:
    return {
        "objects": len(re.findall(rb"\d+\s+\d+\s+obj", data)),
        "streams": data.count(b"stream"),
        "endstreams": data.count(b"endstream"),
    }


def analyze_bytes(raw: bytes, filename: str = "uploaded.pdf") -> dict:
    """التحليل الأساسي. بياخد بايتات الملف ويرجّع dict بالنتيجة الكاملة."""
    md5, sha1, sha256 = _hashes(raw)

    deobf = _decode_hex_names(raw)
    streams = _streams_text(raw)
    haystack = raw + b"\n" + deobf + b"\n" + streams

    is_pdf = raw[:5] == b"%PDF-"
    version = raw[5:8].decode("latin-1", "ignore").strip() if is_pdf else None

    findings = []
    score = 0
    for name, (desc_ar, desc_en, weight, category) in INDICATORS.items():
        count = haystack.count(name.encode())
        if count:
            findings.append({
                "indicator": name,
                "description": desc_ar,
                "description_en": desc_en,
                "count": count,
                "weight": weight,
                "category": category,
            })
            score += weight

    present = {f["indicator"] for f in findings}
    auto_exec = bool(present & set(AUTO_TRIGGER)) and bool(present & set(EXEC_NAMES))
    if auto_exec:
        score += 3

    obfuscated = bool(HEX_NAME_RE.search(raw))
    if obfuscated:
        score += 2

    urls = sorted({u.decode("latin-1", "ignore") for u in URL_RE.findall(haystack)})
    js_snips = sorted({m.group(0).decode("latin-1", "ignore")
                       for m in JS_FUNC_RE.finditer(streams)})[:20]

    if score >= 7:
        level = "HIGH"
    elif score >= 3:
        level = "MEDIUM"
    else:
        level = "LOW"

    # درجة من 100 للعرض في الـ gauge
    score_100 = min(100, round(score / 18 * 100))

    return {
        "file_name": filename,
        "size_bytes": len(raw),
        "is_valid_pdf": is_pdf,
        "pdf_version": version,
        "structure": _count_objects(raw),
        "hashes": {"md5": md5, "sha1": sha1, "sha256": sha256},
        "risk_score": score,
        "risk_score_100": score_100,
        "risk_level": level,
        "auto_execute_on_open": auto_exec,
        "obfuscation_detected": obfuscated,
        "findings": sorted(findings, key=lambda x: -x["weight"]),
        "iocs": {"urls": urls, "javascript_snippets": js_snips},
        "recommendations": _recommendations(present, auto_exec, obfuscated, level),
    }


def _recommendations(present, auto_exec, obfuscated, level):
    recs = []
    if "/JavaScript" in present or "/JS" in present:
        recs.append("عطّل تنفيذ JavaScript في قارئ الـ PDF (إعداد أمان معروف في Adobe).")
    if auto_exec:
        recs.append("الملف يُنفّذ كودًا تلقائيًا عند الفتح — لا تفتحه إلا في بيئة معزولة (sandbox/VM).")
    if "/Launch" in present:
        recs.append("الملف يحاول تشغيل برامج خارجية — مؤشر خطر مرتفع جدًا.")
    if "/URI" in present or "/SubmitForm" in present:
        recs.append("راجع الروابط الخارجية؛ قد تكون phishing أو قناة لتسريب البيانات.")
    if obfuscated:
        recs.append("الأسماء مُخفّاة بترميز hex — أسلوب شائع للتهرّب من الكشف.")
    if level == "LOW":
        recs.append("لا توجد مؤشرات خطيرة، لكن افحص دائمًا المصدر قبل الفتح.")
    recs.append("حدّث نظامك وقارئ الملفات باستمرار؛ معظم الهجمات تستغل ثغرات قديمة.")
    return recs


def analyze_file(path: str) -> dict:
    import os
    with open(path, "rb") as f:
        return analyze_bytes(f.read(), os.path.basename(path))
