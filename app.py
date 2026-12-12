#!/usr/bin/env python3
"""
app.py  --  PDF Threat Scanner (Web API + UI)
==============================================

منصة ويب لتحليل ملفات PDF تحليلًا جنائيًا (Digital Forensics).
المستخدم بيرفع ملف PDF، الباك إند بيحلّله static (من غير تنفيذ)،
ويرجّع تقرير JSON يعرضه الـ frontend في داشبورد احترافي.

التشغيل:
    pip install flask
    python app.py
    # افتح:  http://127.0.0.1:5000
"""

import os
import sys

from flask import Flask, jsonify, render_template, request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from engine import analyze_bytes  # noqa: E402

MAX_UPLOAD = 10 * 1024 * 1024  # 10 MB

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/scan", methods=["POST"])
def scan():
    if "file" not in request.files:
        return jsonify({"error": "لم يتم إرسال أي ملف"}), 400

    f = request.files["file"]
    if not f.filename:
        return jsonify({"error": "اسم الملف فارغ"}), 400

    raw = f.read()
    if not raw:
        return jsonify({"error": "الملف فارغ"}), 400

    if raw[:5] != b"%PDF-":
        # نكمّل التحليل لكن ننبّه إنه قد لا يكون PDF صالح
        pass

    result = analyze_bytes(raw, filename=os.path.basename(f.filename))
    return jsonify(result)


@app.errorhandler(413)
def too_large(e):
    return jsonify({"error": f"الملف أكبر من الحد المسموح ({MAX_UPLOAD // (1024*1024)}MB)"}), 413


if __name__ == "__main__":
    print("PDF Threat Scanner  ->  http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
