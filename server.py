#!/usr/bin/env python3
"""
server.py  --  سيرفر تجريبي محلي لإثبات فكرة "beaconing" تعليميًا
==================================================================

لما الـ PDF التجريبي يحتوي رابط URI للسيرفر ده، وتفتح الرابط من القارئ،
السيرفر بيسجّل "حدث الفتح" (التاريخ + الـ IP + الـ User-Agent).

ده بيوضّح أكاديميًا إزاي ملف ممكن "يتصل بالخارج" (callback) — *من غير*
ما يسحب أي بيانات حقيقية من الجهاز. كله على localhost وفي بيئة الطالب.

⚠️ تعليمي فقط — مفيش جمع بيانات حساسة ولا استهداف لأي شخص.

الاستخدام (مكتبة قياسية فقط، مش محتاج Flask):
    python server.py
    # افتح المتصفح على:  http://127.0.0.1:8000/opened?id=demo
"""

import datetime
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

LOG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports", "beacon_log.txt")
HOST, PORT = "127.0.0.1", 8000


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/opened":
            qs = parse_qs(parsed.query)
            ident = qs.get("id", ["unknown"])[0]
            ts = datetime.datetime.now().isoformat(timespec="seconds")
            ua = self.headers.get("User-Agent", "-")
            line = f"[{ts}] OPEN id={ident} ip={self.client_address[0]} ua={ua}\n"

            os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(line)
            print("سُجّل حدث فتح:", line.strip())

            body = (
                "<html><meta charset='utf-8'><body style='font-family:sans-serif'>"
                "<h2>✅ Beacon received (demo)</h2>"
                "<p>السيرفر سجّل إن الملف/الرابط اتفتح — لأغراض التحليل فقط.</p>"
                "<p>لا يتم جمع أي بيانات حساسة.</p></body></html>"
            )
            self._respond(200, body)
        else:
            self._respond(404, "<h3>Not found</h3>")

    def _respond(self, code, html):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(html.encode("utf-8"))

    def log_message(self, *args):
        pass  # نكتم لوج HTTP الافتراضي ونستخدم print بتاعنا


def main():
    print(f"سيرفر التجربة شغّال على http://{HOST}:{PORT}")
    print(f"سجل الأحداث: {LOG_FILE}")
    print("للإيقاف: Ctrl+C")
    HTTPServer((HOST, PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
