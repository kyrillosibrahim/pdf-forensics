# PDF Threat Scanner 🔍

Full-stack static-analysis tool that inspects PDF files for malicious indicators and scores their risk, without opening the file or executing any code.

> منصة تحليل جنائي لملفات PDF: كشف المؤشرات الخبيثة وتقييم الخطورة بدون تنفيذ أي كود.

![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-000000?style=flat-square&logo=flask&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=flat-square&logo=javascript&logoColor=black)
![HTML5](https://img.shields.io/badge/HTML5-E34F26?style=flat-square&logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?style=flat-square&logo=css3&logoColor=white)

## Features ✨

- Detects risky PDF indicators: `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/Filespec`, `/URI`, `/SubmitForm`, `/RichMedia`, `/XFA`, `/AcroForm`, `/JBIG2Decode`, `/GoToR`.
- Flags auto-execution on open (OpenAction combined with JavaScript).
- Detects obfuscation such as hex-encoded names (e.g. `/J#61vaScript`).
- Extracts URLs and JavaScript snippets from compressed (FlateDecode) streams.
- Risk score (0-18 raw, shown as 0-100) with LOW / MEDIUM / HIGH levels, based on weighted indicators in the spirit of Didier Stevens' `pdfid`.
- MD5 / SHA1 / SHA256 fingerprints and generated protection recommendations.
- Arabic right-to-left web dashboard with drag-and-drop upload, animated risk gauge and result cards (10 MB upload limit).
- Same engine available from the command line, plus safe demo sample generator and a local beacon demo server.

## Architecture

```
Browser UI  --upload-->  Flask API (/api/scan)  -->  engine/analyzer.py
                         app.py                      (static analysis, no execution)
```

## Tech Stack

- Python, Flask (the analysis engine uses only the standard library)
- Vanilla JavaScript, HTML5, CSS3

## Getting Started 🚀

```bash
python -m venv .venv
.venv\Scripts\activate        # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:5000>, then drag a PDF in or use the quick demo (<http://127.0.0.1:5000/#demo>).

### Command line and demo tools

```bash
python make_sample.py                                   # generate safe sample PDFs
python pdf_forensics.py samples/demo_suspicious.pdf     # analyze from terminal
python pdf_forensics.py samples/demo_suspicious.pdf --json reports/out.json
python server.py                                        # local beacon demo server on port 8000
```

## Project Structure

```
pdf-forensics/
├── app.py              # Flask app + /api/scan
├── engine/analyzer.py  # analysis engine (shared by web and CLI)
├── pdf_forensics.py    # CLI
├── make_sample.py      # safe sample generator
├── server.py           # demo beacon server
├── templates/  static/ # dashboard UI
├── samples/            # demo PDFs
└── requirements.txt
```

## Ethical Use

This is a defensive, detection-only tool; it contains no exploits. The generated samples are harmless (a demo `app.alert` and a `localhost` link). Use it only on files you own or in an isolated environment.

## Author

**Kyrillos Ibrahim** — Front-End Developer

- GitHub: [@kyrillosibrahim](https://github.com/kyrillosibrahim)
- LinkedIn: [Kyrillos Ibrahim](https://www.linkedin.com/in/kyrillos-ibrahim-259217255/)
