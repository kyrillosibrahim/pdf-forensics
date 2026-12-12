/* =========================================================================
   PDF Threat Scanner — Frontend logic
   ========================================================================= */
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  const fileInput = $("fileInput");
  const dropzone  = $("dropzone");
  const dzFile    = $("dzFile");
  const scanBtn   = $("scanBtn");
  const resetBtn  = $("resetBtn");
  const form      = $("uploadForm");
  const errorBox  = $("errorBox");
  const results   = $("results");

  let selectedFile = null;

  /* ---------- file selection ---------- */
  function setFile(file) {
    if (!file) return;
    if (!/\.pdf$/i.test(file.name) && file.type !== "application/pdf") {
      showError("الملف لازم يكون بصيغة PDF.");
      return;
    }
    selectedFile = file;
    dzFile.hidden = false;
    dzFile.textContent = `📄 ${file.name} · ${formatSize(file.size)}`;
    scanBtn.disabled = false;
    resetBtn.hidden = false;
    hideError();
  }

  fileInput.addEventListener("change", (e) => setFile(e.target.files[0]));

  ["dragenter", "dragover"].forEach((ev) =>
    dropzone.addEventListener(ev, (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    })
  );
  ["dragleave", "drop"].forEach((ev) =>
    dropzone.addEventListener(ev, (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
    })
  );
  dropzone.addEventListener("drop", (e) => {
    if (e.dataTransfer.files.length) setFile(e.dataTransfer.files[0]);
  });
  dropzone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fileInput.click(); }
  });

  /* ---------- reset ---------- */
  resetBtn.addEventListener("click", () => {
    selectedFile = null;
    fileInput.value = "";
    dzFile.hidden = true;
    scanBtn.disabled = true;
    resetBtn.hidden = true;
    results.hidden = true;
    hideError();
  });

  /* ---------- quick demo (loads a bundled sample report) ---------- */
  async function loadDemo() {
    hideError();
    try {
      const res = await fetch("/static/sample_report.json");
      render(await res.json());
    } catch {
      showError("تعذّر تحميل العيّنة التجريبية");
    }
  }
  $("demoBtn").addEventListener("click", loadDemo);
  // فتح الصفحة بـ  #demo  يعرض العيّنة فورًا (مفيد للعرض المباشر)
  if (location.hash === "#demo") window.addEventListener("load", loadDemo);

  /* ---------- submit / scan ---------- */
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!selectedFile) return;

    setLoading(true);
    hideError();

    try {
      const fd = new FormData();
      fd.append("file", selectedFile);
      const res = await fetch("/api/scan", { method: "POST", body: fd });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "فشل التحليل");
      render(data);
    } catch (err) {
      showError(err.message || "حدث خطأ أثناء التحليل");
    } finally {
      setLoading(false);
    }
  });

  function setLoading(on) {
    scanBtn.disabled = on || !selectedFile;
    scanBtn.querySelector(".btn-label").textContent = on ? "جارٍ التحليل…" : "تحليل الملف";
    scanBtn.querySelector(".spinner").hidden = !on;
  }

  /* ---------- render report ---------- */
  function render(d) {
    results.hidden = false;

    $("rFileName").textContent = d.file_name;
    $("rMeta").textContent =
      `${formatSize(d.size_bytes)} · ${d.structure.objects} كائن · ${d.findings.length} مؤشر`;

    const badge = $("rBadge");
    badge.textContent = levelLabel(d.risk_level);
    badge.className = "verdict-badge " + d.risk_level;

    drawGauge(d.risk_score_100, d.risk_level);

    // summary
    $("sValid").innerHTML = d.is_valid_pdf
      ? '<span class="flag-no">PDF صالح</span>'
      : '<span class="flag-yes">غير صالح/مشبوه</span>';
    $("sVersion").textContent = d.pdf_version || "—";
    $("sSize").textContent = formatSize(d.size_bytes);
    $("sObjects").textContent = d.structure.objects;
    $("sAuto").innerHTML = flag(d.auto_execute_on_open);
    $("sObf").innerHTML = flag(d.obfuscation_detected);

    // findings
    $("fCount").textContent = d.findings.length;
    const fc = $("findings");
    fc.innerHTML = "";
    if (!d.findings.length) {
      fc.innerHTML = '<div class="empty">لا توجد مؤشرات خطيرة — الملف يبدو نظيفًا.</div>';
    } else {
      d.findings.forEach((f) => {
        const el = document.createElement("div");
        el.className = "finding";
        el.innerHTML = `
          <div class="f-sev w${f.weight}">${f.weight}</div>
          <div class="f-body">
            <div class="f-name">${escapeHtml(f.indicator)}</div>
            <div class="f-desc">${escapeHtml(f.description)}</div>
          </div>
          <div class="f-count">×${f.count}</div>`;
        fc.appendChild(el);
      });
    }

    // IOCs
    fillList("iocUrls", d.iocs.urls, "لا توجد روابط");
    fillList("iocJs", d.iocs.javascript_snippets, "لا توجد لمحات JavaScript");

    // recommendations
    const rl = $("recs");
    rl.innerHTML = "";
    d.recommendations.forEach((r) => {
      const li = document.createElement("li");
      li.textContent = r;
      rl.appendChild(li);
    });

    // hashes
    const h = $("hashes");
    h.innerHTML = "";
    Object.entries(d.hashes).forEach(([k, v]) => {
      const row = document.createElement("div");
      row.className = "hash-row";
      row.innerHTML = `
        <span class="label">${k.toUpperCase()}</span>
        <span class="val">${v}</span>
        <button class="copy-btn" data-val="${v}">نسخ</button>`;
      h.appendChild(row);
    });
    h.querySelectorAll(".copy-btn").forEach((b) =>
      b.addEventListener("click", () => {
        navigator.clipboard.writeText(b.dataset.val);
        b.textContent = "تم النسخ ✓";
        setTimeout(() => (b.textContent = "نسخ"), 1400);
      })
    );

    results.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  /* ---------- gauge ---------- */
  function drawGauge(value, level) {
    const path = $("gaugeFill");
    const len = path.getTotalLength();
    const pct = Math.max(0, Math.min(100, value));
    path.style.strokeDasharray = len;
    path.style.strokeDashoffset = len; // start empty
    const color = level === "HIGH" ? "#ff5d6c" : level === "MEDIUM" ? "#f5b94a" : "#22c98a";
    path.style.stroke = color;

    // animate number + arc
    requestAnimationFrame(() => {
      path.style.strokeDashoffset = len - (len * pct) / 100;
    });
    animateNumber($("gaugeNum"), pct);

    const lvl = $("gaugeLevel");
    lvl.textContent = levelLabel(level);
    lvl.style.color = color;
    lvl.style.background = hexA(color, 0.12);
  }

  function animateNumber(el, target) {
    const dur = 900, start = performance.now();
    function step(now) {
      const t = Math.min(1, (now - start) / dur);
      el.textContent = Math.round(target * (1 - Math.pow(1 - t, 3)));
      if (t < 1) requestAnimationFrame(step);
    }
    requestAnimationFrame(step);
  }

  /* ---------- helpers ---------- */
  function fillList(id, items, emptyMsg) {
    const c = $(id);
    c.innerHTML = "";
    if (!items || !items.length) {
      c.innerHTML = `<div class="empty">${emptyMsg}</div>`;
      return;
    }
    items.forEach((it) => {
      const d = document.createElement("div");
      d.className = "item";
      d.textContent = it;
      c.appendChild(d);
    });
  }

  function flag(on) {
    return on
      ? '<span class="flag-yes">نعم ⚠️</span>'
      : '<span class="flag-no">لا</span>';
  }
  function levelLabel(l) {
    return { LOW: "منخفض", MEDIUM: "متوسط", HIGH: "مرتفع" }[l] || l;
  }
  function formatSize(b) {
    if (b < 1024) return b + " B";
    if (b < 1048576) return (b / 1024).toFixed(1) + " KB";
    return (b / 1048576).toFixed(2) + " MB";
  }
  function hexA(hex, a) {
    const n = parseInt(hex.slice(1), 16);
    return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${a})`;
  }
  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }
  function showError(msg) { errorBox.textContent = msg; errorBox.hidden = false; }
  function hideError() { errorBox.hidden = true; }
})();
