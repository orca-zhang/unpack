(() => {
  const URLS = {
    "GZIP": "https://www.gzip.org/", "ZLIB": "https://zlib.net/", "XZ": "https://tukaani.org/xz/",
    "LZMA": "https://www.7-zip.org/sdk.html", "AP32": "https://ibsensoftware.com/products_aPLib.html",
    "UPX": "https://upx.github.io/", "ASPack": "https://www.aspack.com/", "Petite": "https://www.un4seen.com/petite/",
    "Themida": "https://www.oreans.com/themida.php", "PECompact": "https://bitsum.com/pecompact/",
    "MPRESS": "https://www.matcode.com/mpress.htm", "PELock": "https://www.pelock.com/",
    "MoleBox": "https://www.molebox.com/", "BeRoEXEPacker": "https://github.com/BeRo1985/beroexepacker",
    "Crinkler": "https://github.com/runestubbe/Crinkler", "VMProtect": "https://vmpsoft.com/",
    "Enigma": "https://enigmaprotector.com/", "Obsidium": "https://www.obsidium.de/",
    "CodeVirtualizer": "https://www.oreans.com/codevirtualizer.php", "kkrunchy": "https://github.com/farbrausch/kkrunchy",
    "ConfuserEx": "https://github.com/yck1509/ConfuserEx", ".NET Reactor": "https://www.eziriz.com/dotnet_reactor.htm",
    "SmartAssembly": "https://www.red-gate.com/products/smartassembly/", "Babel Obfuscator": "https://www.babelfor.net/",
    "Eazfuscator": "https://www.gapotchenko.com/eazfuscator.net", "Dotfuscator": "https://www.preemptive.com/products/dotfuscator/overview/",
    "Obfuscar": "https://github.com/obfuscar/obfuscar", "Agile.NET": "https://www.secureteam.net/",
    "CryptoObfuscator": "https://www.ssware.com/cryptoobfuscator/obfuscator-net.htm", "Skater": "https://www.rustemsoft.com/skater.htm",
    "Spices.Net": "https://www.9rays.net/products/Spices.Net/", "PyInstaller": "https://pyinstaller.org/",
    "Nuitka": "https://nuitka.net/", "cx_Freeze": "https://cx-freeze.readthedocs.io/", "AutoIt": "https://www.autoitscript.com/",
    "Il2Cpp": "https://docs.unity3d.com/Manual/IL2CPP.html", "BoxedApp": "https://www.boxedapp.com/",
    "NSIS": "https://nsis.sourceforge.io/", "Inno Setup": "https://jrsoftware.org/isinfo.php",
    "Denuvo": "https://irdeto.com/denuvo/", "StarForce": "https://www.star-force.com/",
    "Py2Exe": "https://www.py2exe.org/", "PyArmor": "https://github.com/dashingsoft/pyarmor",
    "EnigmaVB": "https://enigmaprotector.com/en/aboutvb.html", "WiX": "https://wixtoolset.org/",
    "InstallShield": "https://www.revenera.com/install/products/installshield",
    "Electron": "https://www.electronjs.org/", "Tauri": "https://tauri.app/"
  };

  const I18N = {
    en: {
      nav_home: "Home", nav_formats: "Formats", nav_engine: "Pipeline", nav_cli: "One-liner CLI", nav_sdk: "SDK", nav_agent: "AI Agent", nav_btn_dl: "Download",
      hero_title: "See through every layer",
      hero_subtitle: "Executable packer detection and layer-by-layer unpacking with a Rust core. Native GZIP / ZLIB / XZ / LZMA / AP32 decoding, official UPX backend, and per-layer detection evidence. Analyzed programs are never run.",
      hero_cta: "Get started", hero_sublink_formats: "Browse all formats", hero_sublink_skill: "View AI Agent SKILL.md",
      stat_total: "built-in formats", stat_decode: "full decode", stat_recovery: "static PE recovery", stat_detect: "detect only",
      ins_eyebrow: "Install", ins_title: "Three commands to start", ins_desc: "Requires Rust 1.85+. UPX unpacking also requires official UPX.",
      fmt_eyebrow: "Formats", fmt_title: "Tiered by real capability",
      fmt_desc: "Full decode restores content; static recovery needs explicit --recover and only repairs PE entry and structure without guaranteeing runnable output; detect-only does not unpack. Click a name to visit its website or project page.",
      fmt_search: "Search formats, sections or signatures…", fmt_empty: "No matching formats",
      tier_all: "All", tier_unpack: "Full decode", tier_recovery: "Static recovery", tier_detect: "Detect only",
      eng_eyebrow: "Pipeline", eng_title: "Detect → process each layer → verify",
      eng_desc: "Rust library, CLI and Go SDK share one core. Every layer is bounded by size and depth limits and reports evidence and warnings.",
      f1_title: "Native decoding", f1_desc: "Multi-member GZIP, ZLIB, XZ (BCJ / delta), LZMA-Alone and aPLib AP32 containers in pure Rust.",
      f2_title: "Official UPX backend", f2_desc: "Delegates PE / ELF / Mach-O to official upx; verified against real 5.1.0 fixtures.",
      f3_title: "Static PE recovery", f3_desc: "Opt-in OEP search, section flag and import repair. Static only; runnable output is not promised.",
      f4_title: "Detect only", f4_desc: "VM protectors, .NET obfuscators, Python bundlers, installers and DRM: evidence is reported and unpack returns unsupported.",
      f5_title: "Recursive layers", f5_desc: "Unwraps layers automatically (hard cap 1024) and records format, version and support level for each.",
      f6_title: "Never runs samples", f6_desc: "Purely static. Output is written atomically, never overwrites the input, 256 MiB default size limit.",
      cli_eyebrow: "CLI", cli_title: "One-liner invocation", cli_desc: "filens / drj style: state the intent in one string, in English or Chinese, or pipe it via stdin. Classic flags still work.",
      cli_c1: "One-line unpack (EN / 中文)", cli_c2: "One-line detect / recover", cli_c3: "Pipes and classic flags",
      sdk_title: "purego or cgo, your choice", sdk_desc: "With CGO_ENABLED=0 the Rust dynamic library is loaded via purego at runtime; with CGO_ENABLED=1 it is linked statically.",
      agent_eyebrow: "AI Agent integration", agent_title: "Ready-to-use SKILL.md",
      agent_desc: "Calls unpack detect / unpack FILE [OUTPUT] or a one-line sentence directly, never help or hex dumps first; retries LZMA-Alone and damaged samples once each and never adds --force without permission.",
      agent_view_skill: "View /SKILL.md", footer_license: "MIT License", copy_btn: "Copy", copied: "Copied"
    }
  };
  const zh = {};
  document.querySelectorAll("[data-i18n]").forEach(el => { zh[el.dataset.i18n] = el.textContent; });
  document.querySelectorAll("[data-i18n-placeholder]").forEach(el => { zh[el.dataset.i18nPlaceholder] = el.placeholder; });
  Object.assign(zh, { tier_all: "全部", copied: "已复制" });
  I18N["zh-CN"] = zh;

  const TIER_LABEL = {
    "zh-CN": { unpack: "完整解码", recovery: "静态恢复", detect_only: "仅识别" },
    en: { unpack: "Full decode", recovery: "Static recovery", detect_only: "Detect only" }
  };

  let lang = localStorage.getItem("unpack-lang") || (navigator.language.startsWith("zh") ? "zh-CN" : "en");
  let tier = "all", query = "", formats = [];
  const t = k => (I18N[lang] && I18N[lang][k]) || zh[k] || k;

  function applyLang() {
    document.documentElement.lang = lang;
    document.querySelectorAll("[data-i18n]").forEach(el => { el.textContent = t(el.dataset.i18n); });
    document.querySelectorAll("[data-i18n-placeholder]").forEach(el => { el.placeholder = t(el.dataset.i18nPlaceholder); });
    document.getElementById("langBtn").textContent = lang === "en" ? "中" : "EN";
    document.getElementById("demoGif").src = lang === "en" ? "demo.gif" : "demo-zh.gif";
    renderFilters(); renderGrid();
  }

  const esc = s => s.replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const printable = s => [...s].every(c => c.charCodeAt(0) >= 32 && c.charCodeAt(0) < 127);

  function tags(f) {
    const out = [...f.sections.slice(0, 2)];
    for (const s of f.signatures) { if (out.length >= 3) break; if (printable(s) && !out.includes(s)) out.push(s); }
    return out.length ? out : [f.name.toLowerCase()];
  }

  function renderFilters() {
    const counts = { all: formats.length };
    formats.forEach(f => { counts[f.support] = (counts[f.support] || 0) + 1; });
    document.querySelectorAll(".fmt-filter").forEach(b => {
      const key = b.dataset.tier;
      b.innerHTML = `${esc(t(b.dataset.i18n))}<span class="count">${counts[key] || 0}</span>`;
      b.classList.toggle("active", key === tier);
    });
  }

  function renderGrid() {
    const q = query.trim().toLowerCase();
    const list = formats.filter(f => (tier === "all" || f.support === tier) &&
      (!q || [f.name, ...f.sections, ...f.signatures].some(s => s.toLowerCase().includes(q))));
    document.getElementById("fmtGrid").innerHTML = list.map(f => {
      const url = URLS[f.name];
      const name = url ? `<a class="fmt-name" href="${url}" target="_blank" rel="noopener">${esc(f.name)}</a>` : `<span class="fmt-name">${esc(f.name)}</span>`;
      return `<div class="fmt-card" data-tier="${f.support}"><div><div class="fmt-tier-label">${TIER_LABEL[lang][f.support]}</div>${name}</div><div class="fmt-tags">${tags(f).map(s => `<code class="fmt-tag" title="${esc(s)}">${esc(s)}</code>`).join("")}</div></div>`;
    }).join("");
    document.getElementById("fmtEmpty").hidden = list.length > 0;
  }

  fetch("formats.json").then(r => r.json()).then(data => {
    formats = data;
    const c = s => data.filter(f => f.support === s).length;
    document.getElementById("statTotal").textContent = data.length;
    document.getElementById("statDecode").textContent = c("unpack");
    document.getElementById("statRecovery").textContent = c("recovery");
    document.getElementById("statDetect").textContent = c("detect_only");
    renderFilters(); renderGrid();
  });

  document.querySelectorAll(".fmt-filter").forEach(b => b.addEventListener("click", () => { tier = b.dataset.tier; renderFilters(); renderGrid(); }));
  document.getElementById("fmtSearch").addEventListener("input", e => { query = e.target.value; renderGrid(); });
  document.getElementById("langBtn").addEventListener("click", () => {
    lang = lang === "en" ? "zh-CN" : "en"; localStorage.setItem("unpack-lang", lang); applyLang();
  });

  const root = document.documentElement;
  const savedTheme = localStorage.getItem("unpack-theme") || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  root.dataset.theme = savedTheme;
  document.getElementById("themeToggle").addEventListener("click", () => {
    root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
    localStorage.setItem("unpack-theme", root.dataset.theme);
  });

  document.addEventListener("click", e => {
    const btn = e.target.closest(".copy-chip");
    if (!btn) return;
    const text = btn.dataset.copy || document.getElementById(btn.dataset.copyTarget)?.textContent || "";
    navigator.clipboard.writeText(text.trim()).then(() => {
      btn.textContent = t("copied");
      setTimeout(() => { btn.textContent = t("copy_btn"); }, 1400);
    });
  });

  const links = [...document.querySelectorAll(".nav-links a")];
  const onScroll = () => {
    let current = "top";
    document.querySelectorAll("main section[id]").forEach(s => { if (s.getBoundingClientRect().top < 120) current = s.id; });
    links.forEach(a => a.classList.toggle("active", a.getAttribute("href") === "#" + current));
  };
  addEventListener("scroll", onScroll, { passive: true });

  if (lang !== "zh-CN") applyLang();
})();
