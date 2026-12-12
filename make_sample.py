#!/usr/bin/env python3
"""
make_sample.py  --  مولّد عيّنات PDF تجريبية *آمنة* لأغراض الـ demo
====================================================================

بيولّد ملفي PDF:
  1) demo_suspicious.pdf  — فيه مؤشرات "مشبوهة" بريئة (OpenAction + JavaScript
     بسيط بيعمل app.alert + رابط URI لسيرفر تجريبي محلي). الهدف إن أداة
     pdf_forensics.py تكتشفه وتطلع Risk = HIGH.
  2) demo_clean.pdf       — ملف نظيف عادي (نص فقط) عشان نثبت إن الأداة بتفرّق.

⚠️ ملاحظة أخلاقية: مفيش هنا أي استغلال ثغرة حقيقية. الـ JavaScript مجرد
app.alert تعليمي، والرابط لـ localhost يملكه الطالب. الـ PDF ده بيوضّح
"شكل" الملف الخبيث للأداة الكاشفة، مش بيأذي أي جهاز.

الاستخدام:
    python make_sample.py
"""

import os
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples")

# الرابط التجريبي — غيّره لو سيرفرك على بورت تاني
BEACON_URL = "http://127.0.0.1:8000/opened?id=demo"

# JavaScript تعليمي آمن: بيعرض رسالة فقط (مفيش وصول لأي بيانات)
DEMO_JS = (
    "app.alert('Demo PoC: this PDF auto-runs JavaScript on open. "
    "In a real attack this code could try to exploit the reader.');"
)


def _obj(num, body):
    return f"{num} 0 obj\n{body}\nendobj\n"


def build_suspicious_pdf() -> bytes:
    """
    بيبني PDF يدويًا فيه:
      - /OpenAction  -> يشغّل JavaScript تلقائيًا عند الفتح
      - /JavaScript  -> الكود التعليمي
      - /URI         -> رابط للسيرفر التجريبي (annotation)
    الهيكل بسيط ومقصود إنه يكون مقروء للأداة الكاشفة.
    """
    objs = []
    # 1: Catalog (فيه OpenAction + Names->JavaScript)
    objs.append(_obj(1,
        "<< /Type /Catalog /Pages 2 0 R "
        "/OpenAction 4 0 R "
        "/Names << /JavaScript << /Names [(DemoJS) 5 0 R] >> >> >>"))
    # 2: Pages
    objs.append(_obj(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"))
    # 3: Page (فيه Annotation رابط URI)
    objs.append(_obj(3,
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        "/Contents 6 0 R /Annots [7 0 R] >>"))
    # 4: OpenAction -> JavaScript action
    objs.append(_obj(4,
        f"<< /Type /Action /S /JavaScript /JS ({DEMO_JS}) >>"))
    # 5: Named JavaScript action
    objs.append(_obj(5,
        f"<< /Type /Action /S /JavaScript /JS ({DEMO_JS}) >>"))
    # 6: Page content stream (نص مرئي)
    content = ("BT /F1 14 Tf 60 700 Td "
               "(Demo Suspicious PDF - for forensic analysis only) Tj ET")
    objs.append(_obj(6,
        f"<< /Length {len(content)} >>\nstream\n{content}\nendstream"))
    # 7: Link annotation -> URI action
    objs.append(_obj(7,
        "<< /Type /Annot /Subtype /Link /Rect [60 690 400 710] "
        f"/A << /Type /Action /S /URI /URI ({BEACON_URL}) >> >>"))

    header = "%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"
    body = "".join(objs)

    # بناء xref بشكل مبسّط (الأداة بتعمل static scan فمش محتاجة xref مظبوط 100%)
    pdf = header + body
    pdf += ("trailer\n<< /Root 1 0 R /Size 8 >>\n"
            "startxref\n0\n%%EOF\n")
    return pdf.encode("latin-1")


def build_clean_pdf() -> bytes:
    """PDF نظيف: نص فقط، مفيش JavaScript ولا OpenAction ولا روابط."""
    content = "BT /F1 16 Tf 70 700 Td (This is a clean, harmless PDF document.) Tj ET"
    objs = [
        _obj(1, "<< /Type /Catalog /Pages 2 0 R >>"),
        _obj(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
        _obj(3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>"),
        _obj(4, f"<< /Length {len(content)} >>\nstream\n{content}\nendstream"),
    ]
    pdf = "%PDF-1.7\n" + "".join(objs) + "trailer\n<< /Root 1 0 R /Size 5 >>\nstartxref\n0\n%%EOF\n"
    return pdf.encode("latin-1")


def main():
    os.makedirs(OUT_DIR, exist_ok=True)

    susp = os.path.join(OUT_DIR, "demo_suspicious.pdf")
    with open(susp, "wb") as f:
        f.write(build_suspicious_pdf())

    clean = os.path.join(OUT_DIR, "demo_clean.pdf")
    with open(clean, "wb") as f:
        f.write(build_clean_pdf())

    print("تم توليد العيّنات الآمنة:")
    print(f"  • {susp}   (مفروض يطلع Risk = HIGH)")
    print(f"  • {clean}  (مفروض يطلع Risk = LOW)")
    print("\nالخطوة التالية:")
    print(f"  python pdf_forensics.py samples/demo_suspicious.pdf")
    print(f"  python pdf_forensics.py samples/demo_clean.pdf")


if __name__ == "__main__":
    main()
