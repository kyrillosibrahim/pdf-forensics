#!/usr/bin/env python3
"""
pdf_forensics.py  --  واجهة سطر الأوامر (CLI) لمحرّك التحليل
=============================================================

نفس محرّك التحليل المستخدم في المنصة (engine/analyzer.py)، بس من التيرمنال.

الاستخدام:
    python pdf_forensics.py <file.pdf>
    python pdf_forensics.py <file.pdf> --json reports/out.json
"""

import argparse
import json
import os
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from engine import analyze_file  # noqa: E402

COLORS = {"HIGH": "\033[91m", "MEDIUM": "\033[93m", "LOW": "\033[92m", "_end": "\033[0m"}


def print_report(r, use_color=True):
    def c(level, text):
        return f"{COLORS.get(level, '')}{text}{COLORS['_end']}" if use_color else text

    print("=" * 64)
    print("  PDF Forensic Analyzer  --  تقرير التحليل الجنائي")
    print("=" * 64)
    print(f"  الملف        : {r['file_name']}")
    print(f"  الحجم        : {r['size_bytes']} bytes")
    print(f"  PDF صالح     : {'نعم' if r['is_valid_pdf'] else 'لا'}  (version {r['pdf_version']})")
    print(f"  الكائنات     : {r['structure']['objects']} | streams: {r['structure']['streams']}")
    print(f"  MD5          : {r['hashes']['md5']}")
    print(f"  SHA256       : {r['hashes']['sha256']}")
    print("-" * 64)
    print(f"  درجة الخطورة : {r['risk_score']}  ({r['risk_score_100']}/100)")
    print(f"  المستوى      : {c(r['risk_level'], r['risk_level'])}")
    print(f"  تنفيذ تلقائي عند الفتح : {'نعم ⚠️' if r['auto_execute_on_open'] else 'لا'}")
    print(f"  إخفاء/Obfuscation     : {'نعم ⚠️' if r['obfuscation_detected'] else 'لا'}")
    print("-" * 64)
    if r["findings"]:
        print("  المؤشرات المكتشفة:")
        for fd in r["findings"]:
            print(f"    [{fd['weight']}] {fd['indicator']:<14} x{fd['count']}  — {fd['description']}")
    else:
        print("  لا توجد مؤشرات خطيرة. الملف يبدو نظيفًا.")
    print("-" * 64)
    if r["iocs"]["urls"]:
        print(f"  روابط (IOCs) — {len(r['iocs']['urls'])}:")
        for u in r["iocs"]["urls"][:30]:
            print(f"    • {u}")
    if r["iocs"]["javascript_snippets"]:
        print(f"  لمحات JavaScript — {len(r['iocs']['javascript_snippets'])}:")
        for s in r["iocs"]["javascript_snippets"]:
            print(f"    > {s}")
    print("=" * 64)


def main(argv=None):
    p = argparse.ArgumentParser(description="PDF Forensic Analyzer — تحليل static لملفات PDF")
    p.add_argument("pdf", help="مسار ملف الـ PDF")
    p.add_argument("--json", metavar="PATH", help="حفظ التقرير كملف JSON")
    p.add_argument("--no-color", action="store_true", help="تعطيل الألوان")
    args = p.parse_args(argv)

    if not os.path.isfile(args.pdf):
        print(f"خطأ: الملف غير موجود: {args.pdf}", file=sys.stderr)
        return 2

    result = analyze_file(args.pdf)
    print_report(result, use_color=not args.no_color)

    if args.json:
        os.makedirs(os.path.dirname(os.path.abspath(args.json)), exist_ok=True)
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
        print(f"\nتم حفظ تقرير JSON في: {args.json}")

    return {"LOW": 0, "MEDIUM": 1, "HIGH": 1}[result["risk_level"]]


if __name__ == "__main__":
    sys.exit(main())
