/* فينرير — واجهة الصفحة. جافاسكريبت عادي، من غير أي مكتبات. */
(function () {
  "use strict";

  var SEV_AR = { critical: "حرجة", high: "عالية", medium: "متوسطة", low: "منخفضة", info: "معلومة", good: "سليم" };
  var SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4, good: 5 };
  var state = { targets: [], scans: [], ai: { ai: false }, phases: [], profile: "full", kind: "domain" };
  var current = null;   // snapshot
  var es = null;
  var timerId = null;
  var filter = "all";
  var logLines = [];
  var logTool = "all";

  var $ = function (id) { return document.getElementById(id); };

  /* ---------------------------------------------------------- helpers */
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function show(view) {
    ["home", "run", "report"].forEach(function (v) {
      $("view-" + v).classList.toggle("on", v === view);
    });
    window.scrollTo({ top: 0, behavior: "instant" in window ? "instant" : "auto" });
  }
  function fmtTime(ts) {
    var d = new Date((ts || 0) * 1000);
    var now = new Date();
    var sameDay = d.toDateString() === now.toDateString();
    var hh = ("0" + d.getHours()).slice(-2), mm = ("0" + d.getMinutes()).slice(-2);
    if (sameDay) return hh + ":" + mm;
    return d.getDate() + "/" + (d.getMonth() + 1) + " · " + hh + ":" + mm;
  }
  function fmtDur(s) {
    s = Math.max(0, Math.round(s));
    return ("0" + Math.floor(s / 60)).slice(-2) + ":" + ("0" + (s % 60)).slice(-2);
  }

  /* ---------------------------------------------------------- boot */
  function boot() {
    if ($("authMode")) {
      $("authMode").addEventListener("change", authModeChanged);
      authModeChanged();
    }
    fetch("/api/state").then(function (r) { return r.json(); }).then(function (d) {
      state.targets = d.targets || [];
      state.scans = d.scans || [];
      state.schedules = d.schedules || [];
      state.heartbeat = !!d.heartbeat;
      state.ai = d.ai || { ai: false };
      state.phases = d.phases || [];
      renderAI();
      state.schedules = d.schedules || state.schedules || [];
      state.heartbeat = !!d.heartbeat;
      renderTargets();
      renderSchedules();
      renderHistory();
      renderPhases();
      var m = /^#scan\/(\w+)/.exec(location.hash || "");
      if (m) openScan(m[1]);
    }).catch(function () {
      $("aiBadge").textContent = "السيرفر مش راد";
    });
  }

  function renderAI() {
    var b = $("aiBadge");
    b.textContent = "";
    var dot = el("span", "dot" + (state.ai.ai ? " on" : ""));
    b.appendChild(dot);
    var t = el("span", null, state.ai.ai ? "المحلل: Gemini" : "المحلل: قواعد محلية");
    b.appendChild(t);
    b.title = state.ai.ai
      ? "Gemini شغال — الملخّص بيتكتب بالذكاء الاصطناعي"
      : "مفيش مفتاح Gemini — الملخّص بيتكتب بقواعد عربية جاهزة";
  }

  function renderTargets() {
    var box = $("targetList");
    box.textContent = "";
    $("targetCount").textContent = state.targets.length;
    if (!state.targets.length) {
      box.appendChild(el("div", "empty", "مفيش أهداف لسه. اكتب اسم موقعك فوق وضيفه."));
      return;
    }
    state.targets.forEach(function (t) {
      var chip = el("div", "tg");
      chip.appendChild(el("span", null, t.host));
      var x = el("button", null, "×");
      x.title = "شيل من القايمة";
      x.addEventListener("click", function () {
        if (!confirm("تشيل " + t.host + " من الأهداف؟")) return;
        fetch("/api/targets?host=" + encodeURIComponent(t.host), { method: "DELETE" })
          .then(function () { return refresh(); });
      });
      chip.appendChild(x);
      box.appendChild(chip);
    });
  }

  var INTERVALS = [[0, "مقفول"], [360, "كل 6 ساعات"], [720, "كل 12 ساعة"],
                   [1440, "كل يوم"], [10080, "كل أسبوع"]];

  function scheduleFor(host) {
    var list = state.schedules || [];
    for (var i = 0; i < list.length; i++) {
      if (list[i].target === host) return list[i];
    }
    return null;
  }

  function renderSchedules() {
    var box = $("scheduleList");
    if (!box) return;
    box.textContent = "";
    var targets = state.targets || [];
    $("schedNote").textContent = state.heartbeat ? "نبضة خارجية مفعّلة" : "";
    if (!targets.length) {
      box.appendChild(el("div", "empty", "ضيف هدف الأول عشان تقدر تجدوله."));
      return;
    }
    targets.forEach(function (t) {
      var sched = scheduleFor(t.host);
      var row = el("div", "srow");
      row.appendChild(el("span", "sh", t.host));
      var sel = document.createElement("select");
      INTERVALS.forEach(function (opt) {
        var o = document.createElement("option");
        o.value = String(opt[0]);
        o.textContent = opt[1];
        if ((sched && opt[0] === sched.interval_minutes) || (!sched && opt[0] === 0)) o.selected = true;
        sel.appendChild(o);
      });
      sel.addEventListener("change", function () {
        var mins = parseInt(sel.value, 10);
        if (!mins) {
          fetch("/api/schedules?target=" + encodeURIComponent(t.host), { method: "DELETE" })
            .then(function () { return refresh(); });
          return;
        }
        fetch("/api/schedules", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target: t.host, interval_minutes: mins, profile: state.profile })
        }).then(function () { return refresh(); });
      });
      row.appendChild(sel);
      var st = el("div", "sst");
      if (sched && sched.last_run_at) {
        st.innerHTML = "";
        st.appendChild(el("span", null, "آخر فحص: " + fmtTime(sched.last_run_at)));
        st.appendChild(el("span", null, " · الجاي: " + fmtTime(sched.next_due_at)));
        if (sched.missed) {
          var w = el("span", "warn", " · فات وهو نايم: " + sched.missed);
          st.appendChild(w);
        }
      } else if (sched) {
        st.textContent = "مجدول، لسه ماشتغلش.";
      } else {
        st.textContent = "مش مجدول.";
      }
      row.appendChild(st);
      box.appendChild(row);
    });
  }

  function renderDiff(snap) {
    var box = $("diffBox");
    var d = snap && snap.meta && snap.meta.diff;
    if (!box) return;
    if (!d || !d.previous_scan) { box.classList.add("hidden"); return; }
    box.classList.remove("hidden");
    box.textContent = "";
    box.appendChild(el("b", null, "اللي اتغير من آخر فحص: "));
    box.appendChild(el("span", "n", d.new_count + " جديد"));
    box.appendChild(el("span", null, " · "));
    box.appendChild(el("span", "f", d.fixed_count + " اتصلح"));
    if (d.changed_count) box.appendChild(el("span", null, " · " + d.changed_count + " اتغير مستواه"));
    (d.new || []).slice(0, 5).forEach(function (f) {
      box.appendChild(el("div", "n", "جديد [" + (SEV_AR[f.severity] || f.severity) + "] " + f.title));
    });
    (d.fixed || []).slice(0, 5).forEach(function (f) {
      box.appendChild(el("div", "f", "اتصلح: " + f.title));
    });
  }

  function renderHistory() {
    var box = $("history");
    box.textContent = "";
    $("scanCount").textContent = state.scans.length;
    if (!state.scans.length) {
      box.appendChild(el("div", "empty", "أول فحص لسه جاي."));
      box.style.border = "0";
      return;
    }
    box.style.border = "";
    state.scans.forEach(function (s) {
      var row = el("button", "hrow");
      row.appendChild(el("span", "hhost", s.target));
      var c = s.counts || {};
      var worst = "";
      ["critical", "high", "medium", "low"].forEach(function (k) {
        if (c[k] && !worst) worst = k;
      });
      if (worst) {
        var tag = el("span", "sevtag " + worst, SEV_AR[worst] + " " + c[worst]);
        row.appendChild(tag);
      }
      row.appendChild(el("span", "hscore", (s.score === null || s.score === undefined ? "—" : s.score) + "/100"));
      row.appendChild(el("span", "hwhen", fmtTime(s.started_at)));
      row.addEventListener("click", function () { openScan(s.id); });
      box.appendChild(row);
    });
  }

  function refresh() {
    return fetch("/api/state").then(function (r) { return r.json(); }).then(function (d) {
      state.targets = d.targets || [];
      state.scans = d.scans || [];
      state.schedules = d.schedules || [];
      state.heartbeat = !!d.heartbeat;
      state.schedules = d.schedules || state.schedules || [];
      state.heartbeat = !!d.heartbeat;
      renderTargets();
      renderSchedules();
      renderHistory();
    });
  }

  /* ---------------------------------------------------------- login (optional) */
  function authPayload() {
    var mode = ($("authMode") && $("authMode").value) || "none";
    if (mode === "none") return null;
    if (mode === "cookie") {
      var c = ($("authCookie").value || "").trim();
      if (!c) { hint("الصق الكوكي أو اختار من غير دخول."); return false; }
      return { mode: "cookie", cookie: c };
    }
    var u = ($("authUser").value || "").trim();
    var p = $("authPass").value || "";
    if (!u || !p) { hint("اكتب اسم المستخدم وكلمة السر، أو اختار من غير دخول."); return false; }
    return { mode: "form", username: u, password: p,
             login_url: ($("authLoginUrl").value || "").trim() };
  }

  function authModeChanged() {
    var mode = $("authMode").value;
    $("authCookieWrap").classList.toggle("hidden", mode !== "cookie");
    $("authFormWrap").classList.toggle("hidden", mode !== "form");
  }

  /* ---------------------------------------------------------- start scan */
  var KIND_LABEL = {
    domain: "ابدأ الفحص", server: "افحص السيرفر", apk: "افحص الحزمة",
    api: "افحص الـ API", secrets: "افحص التسريبات", mail: "افحص البريد"
  };
  var KIND_INPUT = { domain: "targetInput", server: "srvHost", api: "apiBase",
                     secrets: "secRepo", mail: "mailHost" };
  var KIND_NAME = { server: "سيرفر / IP", apk: "تطبيق أندرويد (APK)", api: "API",
                    secrets: "تسريب أسرار", mail: "بريد ونطاق" };
  var KIND_HERO = {
    domain: ["افحص موقعك", "أدوات حقيقية بتشتغل من جهازك، والنتيجة مشروحة بالعربي."],
    server: ["افحص سيرفرك", "منافذ مفتوحة، إصدارات الخدمات، والثغرات المعروفة على كل واحدة."],
    apk: ["افحص تطبيقك", "أذونات خطيرة، أسرار مكتوبة جوه الحزمة، وروابط غير مشفرة."],
    api: ["افحص الـ API", "مصادقة، وصول لبيانات مستخدم تاني، وحد لعدد الطلبات."],
    secrets: ["دوّر على الأسرار", "ريبو أو أرشيف، وبنطلّع المفاتيح وكلمات السر المدفونة."],
    mail: ["افحص بريدك", "SPF وDKIM وDMARC، نطاقات فرعية منسية، وبورتات مكشوفة."]
  };

  function setKind(k) {
    state.kind = k;
    Array.prototype.forEach.call($("kindBar").children, function (c) {
      c.classList.toggle("sel", c.dataset.kind === k);
    });
    ["domain", "server", "apk", "api", "secrets", "mail"].forEach(function (name) {
      var el = $("kpanel-" + name);
      if (el) el.classList.toggle("hidden", name !== k);
    });
    $("startBtn").innerHTML = (KIND_LABEL[k] || "ابدأ الفحص") + ' <span class="arr">←</span>';
    var hero = KIND_HERO[k];
    if (hero) {
      var h1 = document.querySelector("#view-home h1");
      var sub = document.querySelector("#view-home .sub");
      if (h1) h1.textContent = hero[0];
      if (sub) sub.textContent = hero[1];
    }
    hint("");
    var inp = $(KIND_INPUT[k] || "targetInput");
    if (inp) setTimeout(function () { inp.focus(); }, 60);
  }

  function readFileB64(input, cb) {
    var f = input.files && input.files[0];
    if (!f) { cb(null, null); return; }
    var fr = new FileReader();
    fr.onload = function () {
      var b64 = String(fr.result).split(",")[1] || "";
      cb(b64, f.name);
    };
    fr.onerror = function () { cb(null, null); };
    fr.readAsDataURL(f);
  }

  function buildBody(cb) {
    var kind = state.kind || "domain";
    var body = { kind: kind, profile: state.profile };

    if (kind === "domain") {
      var host = ($("targetInput").value || "").trim();
      if (!host) { hint("اكتب اسم الموقع الأول."); return cb(null); }
      body.target = host;
      var mode = ($("authMode") || {}).value || "none";
      if (mode !== "none") {
        body.auth = { mode: mode,
          cookie: ($("authCookie").value || "").trim(),
          login_url: ($("authLoginUrl").value || "").trim(),
          username: ($("authUser").value || "").trim(),
          password: $("authPass").value || "" };
      }
      return cb(body);
    }

    if (kind === "server") {
      var sh = ($("srvHost").value || "").trim();
      if (!sh) { hint("اكتب IP أو اسم السيرفر."); return cb(null); }
      body.target = sh;
      body.spec = { host: sh, ports: ($("srvPorts").value || "1-1000").trim() };
      return cb(body);
    }

    if (kind === "mail") {
      var mh = ($("mailHost").value || "").trim();
      if (!mh) { hint("اكتب اسم النطاق."); return cb(null); }
      body.target = mh;
      body.spec = { host: mh };
      return cb(body);
    }

    if (kind === "api") {
      var base = ($("apiBase").value || "").trim();
      if (!base) { hint("اكتب عنوان الـ API."); return cb(null); }
      body.target = base.replace(/^https?:\/\//, "").split("/")[0];
      body.spec = {
        base: base,
        endpoints: ($("apiPaths").value || "/").split(",").map(function (x) { return x.trim(); })
          .filter(Boolean),
        token_a: ($("apiTokenA").value || "").trim(),
        token_b: ($("apiTokenB").value || "").trim()
      };
      return cb(body);
    }

    if (kind === "apk") {
      readFileB64($("apkFile"), function (b64, name) {
        if (!b64) { hint("اختار ملف APK الأول."); return cb(null); }
        body.file_b64 = b64;
        body.filename = name;
        body.target = name;
        cb(body);
      });
      return;
    }

    if (kind === "secrets") {
      var repo = ($("secRepo").value || "").trim();
      if (repo) {
        body.target = repo.split("/").slice(-1)[0] || "repo";
        body.spec = { repo: repo };
        return cb(body);
      }
      readFileB64($("secFile"), function (b64, name) {
        if (!b64) { hint("حط رابط ريبو أو ارفع أرشيف."); return cb(null); }
        body.file_b64 = b64;
        body.filename = name;
        body.target = name;
        cb(body);
      });
      return;
    }
    cb(body);
  }

  function submit(e) {
    if (e) e.preventDefault();
    hint("");
    buildBody(function (body) {
      if (!body) return;
      $("startBtn").disabled = true;
      fetch("/api/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
      }).then(function (r) { return r.json().then(function (d) { return { ok: r.ok, d: d }; }); })
        .then(function (res) {
          $("startBtn").disabled = false;
          if (!res.ok) {
            var msg = (res.d && res.d.error) || "حصلت مشكلة.";
            if (msg.indexOf("\u0642\u0627\u064a\u0645\u0629") >= 0 && body.kind === "domain") {
              askConfirm(body.target);
            } else {
              hint(msg);
            }
            return;
          }
          location.hash = "#scan/" + res.d.id;
          openScan(res.d.id);
        })
        .catch(function () {
          $("startBtn").disabled = false;
          hint("مش قادر أوصل للسيرفر.");
        });
    });
  }

  function hint(t) { $("formHint").textContent = t || ""; }

  function askConfirm(host) {
    var clean = host.replace(/^https?:\/\//, "").split("/")[0];
    $("confirmHost").textContent = clean;
    $("confirmBox").classList.remove("hidden");
    $("cfOwn").checked = false;
    $("cfAdd").disabled = true;
    $("cfOwn").onchange = function () { $("cfAdd").disabled = !$("cfOwn").checked; };
    $("cfAdd").onclick = function () {
      if (!$("cfOwn").checked) { hint("أكّد الأول إن الهدف بتاعك أو مصرّح لك باختباره."); return; }
      $("cfAdd").disabled = true;
      // خطوة واحدة: السيرفر بيضيف الهدف ويسجّل تأكيدك ويبدأ الفحص
      fetch("/api/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: clean, profile: state.profile,
                               confirm_authorised: true, auth: authPayload() || null })
      }).then(function (r) { return r.json().then(function (d) { return { ok: r.ok, d: d }; }); })
        .then(function (res) {
          $("cfAdd").disabled = false;
          if (!res.ok) { hint((res.d && res.d.error) || "مش قادر أضيف الموقع."); return; }
          $("confirmBox").classList.add("hidden");
          $("authPass").value = "";
          refresh();
          location.hash = "#scan/" + res.d.id;
          openScan(res.d.id);
        })
        .catch(function () { $("cfAdd").disabled = false; hint("مش قادر أوصل للسيرفر."); });
    };
    $("cfCancel").onclick = function () { $("confirmBox").classList.add("hidden"); };
  }

  /* ---------------------------------------------------------- target record */
  function targetLine(snap) {
    var rec = (snap && snap.meta && snap.meta.target_record) || null;
    if (!rec) return "";
    var who = rec.added_by === "app" ? "من شاشة فينرير" : (rec.added_by || "—");
    var when = rec.added_at ? fmtTime(rec.added_at) : "—";
    var txt = "بتختبر: " + (snap.target || "") + " · في القايمة من " + when + " · " + who;
    if (rec.just_added) txt += " · اتضاف دلوقتي بعد تأكيدك";
    if (snap.meta && snap.meta.confirmed_authorised) txt += " · التأكيد مسجّل مع الفحص";
    return txt;
  }

  /* ---------------------------------------------------------- running */
  function renderPhases() {
    var box = $("phaseList");
    box.textContent = "";
    state.phases.forEach(function (p) {
      var row = el("div", "ph");
      row.dataset.phase = p.key;
      row.appendChild(el("span", "ic", "○"));
      row.appendChild(el("span", "nm", p.label));
      row.appendChild(el("span", "ct", ""));
      box.appendChild(row);
    });
  }

  function setPhase(key, st, found) {
    var row = $("phaseList").querySelector('[data-phase="' + key + '"]');
    if (!row) return;
    row.classList.remove("run", "done");
    if (st === "start") { row.classList.add("run"); row.querySelector(".ic").textContent = "▸"; }
    if (st === "done") { row.classList.add("done"); row.querySelector(".ic").textContent = "✓"; }
    if (st === "skip") { row.classList.add("done"); row.querySelector(".ic").textContent = "–"; }
    if (found !== undefined && found !== null) row.querySelector(".ct").textContent = found;
  }

  function openScan(id) {
    closeStream();
    current = null;
    logLines = [];
    $("termBody").textContent = "";
    renderPhases();
    $("liveCount").textContent = "0";
    $("runBar").style.width = "2%";
    $("runPct").textContent = "0%";
    show("run");
    var started = Date.now();
    $("runTimer").textContent = "00:00";
    clearInterval(timerId);
    timerId = setInterval(function () {
      $("runTimer").textContent = fmtDur((Date.now() - started) / 1000);
    }, 1000);
    $("runTarget").textContent = "…";

    fetch("/api/scans/" + id).then(function (r) {
      return r.json().then(function (d) { return { ok: r.ok, d: d }; });
    }).then(function (res) {
      if (!res.ok) { show("home"); return; }
      var snap = res.d;
      $("runTarget").textContent = snap.target;
      var k = snap.meta && snap.meta.kind;
      if (k && k !== "domain") {
        var box = $("phaseList");
        box.textContent = "";
        var row = el("div", "ph run");
        row.dataset.phase = k;
        row.appendChild(el("span", "ic", "\u25b8"));
        row.appendChild(el("span", "nm", KIND_NAME[k] || k));
        row.appendChild(el("span", "ct", ""));
        box.appendChild(row);
      }
      $("runMeta").textContent = targetLine(snap);
      if (snap.status && snap.status !== "running") {
        renderReport(snap);
        return;
      }
      stream(id);
    });
  }

  function stream(id) {
    es = new EventSource("/api/scans/" + id + "/stream");
    es.onmessage = function (msg) {
      var ev;
      try { ev = JSON.parse(msg.data); } catch (e) { return; }
      handle(ev);
    };
    es.onerror = function () {
      if (current && current.status === "running") {
        // نحاول نقفل ونقرا الحالة النهائية
        closeStream();
        fetch("/api/scans/" + id).then(function (r) { return r.json(); })
          .then(function (d) { if (d && d.status !== "running") renderReport(d); });
      }
    };
  }

  function closeStream() {
    if (es) { es.close(); es = null; }
    clearInterval(timerId);
    timerId = null;
  }

  function handle(ev) {
    if (ev.type === "line") {
      addLog(ev.tool, ev.text);
    } else if (ev.type === "phase") {
      setPhase(ev.phase, ev.state, ev.found);
      if (ev.state === "start" && ev.label) $("runPhase").textContent = ev.label;
    } else if (ev.type === "progress") {
      $("runBar").style.width = Math.max(2, ev.percent) + "%";
      $("runPct").textContent = ev.percent + "%";
      if (ev.label) $("runPhase").textContent = ev.label;
    } else if (ev.type === "finding") {
      var n = parseInt($("liveCount").textContent, 10) || 0;
      $("liveCount").textContent = String(n + 1);
    } else if (ev.type === "summary") {
      $("runPhase").textContent = "المحلل كتب الملخّص";
    } else if (ev.type === "done") {
      closeStream();
      renderReport(ev.scan);
    } else if (ev.type === "failed") {
      closeStream();
      addLog("engine", "الفحص وقف: " + (ev.error || "خطأ"));
    } else if (ev.type === "snapshot") {
      renderReport(ev.scan);
    }
  }

  function addLog(tool, text) {
    var entry = { tool: tool, text: text };
    logLines.push(entry);
    if (logLines.length > 1500) logLines.shift();
    if (logTool !== "all" && logTool !== tool) return;
    var body = $("termBody");
    var atBottom = body.scrollHeight - body.scrollTop - body.clientHeight < 60;
    var ln = el("div", "ln", text);
    if (/^(✓|خلصت|الرد:|الثقة:)/.test(text)) ln.classList.add("acc");
    if (/فشل|error|Error|رفض/.test(text)) ln.classList.add("err");
    body.appendChild(ln);
    while (body.childNodes.length > 900) body.removeChild(body.firstChild);
    if (atBottom) body.scrollTop = body.scrollHeight;
  }

  function rebuildLog() {
    var body = $("termBody");
    body.textContent = "";
    logLines.forEach(function (e) {
      if (logTool !== "all" && logTool !== e.tool) return;
      var ln = el("div", "ln", e.text);
      if (/^(✓|خلصت|الرد:|الثقة:)/.test(e.text)) ln.classList.add("acc");
      body.appendChild(ln);
    });
    body.scrollTop = body.scrollHeight;
  }

  /* ---------------------------------------------------------- report */
  function renderReport(snap) {
    current = snap;
    closeStream();
    show("report");
    location.hash = "#scan/" + snap.id;
    $("repTarget").textContent = snap.target;
    $("repMeta").textContent = targetLine(snap);
    var score = snap.score === null || snap.score === undefined ? 0 : snap.score;
    var sc = $("repScore");
    sc.textContent = score;
    sc.className = "score" + (score >= 80 ? "" : score >= 60 ? " mid" : score >= 35 ? " bad" : " worst");
    var sb = document.querySelector(".scorebox");
    if (sb) sb.style.setProperty("--pct", String(Math.max(0, Math.min(100, score))));
    $("repVerdict").textContent = verdict(score, snap.counts || {});
    $("aiSrc").textContent = snap.summary_source === "gemini" ? "Gemini" : "قواعد محلية";
    $("aiText").textContent = snap.summary || "…";
    renderDiff(snap);
    var bullets = $("aiBullets");
    bullets.textContent = "";
    $("aiAnswer").classList.add("hidden");
    $("askInput").value = "";

    var counts = snap.counts || {};
    var row = $("repCounts");
    row.textContent = "";
    ["critical", "high", "medium", "low", "info", "good"].forEach(function (k) {
      var n = counts[k] || 0;
      var s = el("div", "sev " + k + (n ? "" : " zero"));
      s.appendChild(el("b", null, n));
      s.appendChild(el("span", null, SEV_AR[k]));
      row.appendChild(s);
    });

    var total = (snap.findings || []).filter(function (f) { return f.severity !== "good"; }).length;
    $("repTotal").textContent = total;
    $("dlReport").href = "/api/scans/" + snap.id + "/report.md";
    renderFindings();
    loadShare(snap.id);
  }

  /* ---------------------------------------------------------- share link */
  function shareUrl(token) {
    return location.origin + "/r/" + token;
  }

  function showShare(row) {
    var box = $("shareBox");
    box.textContent = "";
    box.classList.remove("hidden");
    box.appendChild(el("b", null, "لينك التقرير المشترك"));
    var u = el("span", "su", shareUrl(row.token));
    box.appendChild(u);
    var row2 = el("div", "srow2");
    var cp = el("button", "ghost", "انسخ اللينك");
    cp.type = "button";
    cp.onclick = function () {
      var url = shareUrl(row.token);
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(url).then(function () { cp.textContent = "اتنسخ ✓"; },
          function () { cp.textContent = url; });
      } else { cp.textContent = url; }
    };
    var rv = el("button", "ghost danger", "الغي اللينك");
    rv.type = "button";
    rv.onclick = function () {
      fetch("/api/shares?token=" + encodeURIComponent(row.token), { method: "DELETE" })
        .then(function () { box.classList.add("hidden"); });
    };
    row2.appendChild(cp);
    row2.appendChild(rv);
    box.appendChild(row2);
    box.appendChild(el("div", "snote",
      "أي حد عنده اللينك يفتحه من غير المفتاح، والقيم الحساسة بتظهر مخفية فيه. " +
      "تقدر تلغيه في أي وقت من هنا."));
  }

  function loadShare(scanId) {
    var box = $("shareBox");
    if (box) box.classList.add("hidden");
    fetch("/api/shares?scan_id=" + encodeURIComponent(scanId))
      .then(function (r) { return r.json(); })
      .then(function (d) {
        var active = (d.shares || []).filter(function (s) { return s.active; })[0];
        if (active) showShare(active);
      }).catch(function () {});
  }

  function verdict(score, c) {
    var bad = (c.critical || 0) + (c.high || 0);
    if (score >= 90) return "الوضع كويس. اللي فاضل تحسينات مش حرجة، بس متسيبهاش تتراكم.";
    if (score >= 75) return bad ? "أساسيات الحماية موجودة. فيه " + bad + " عالية أو حرجة تستاهل تتصلّح قبل أي حاجة تانية." : "أساسيات الحماية موجودة، ومفيش نتيجة عالية أو حرجة. اللي فاضل تحسينات.";
    if (score >= 55) return "فيه ثغرات مفتوحة تستاهل شغل — منها " + bad + " عالية أو حرجة، ومحتاجة تصليح قريب.";
    if (score >= 30) return "الوضع ضعيف. فيه " + bad + " عالية أو حرجة، والباب مفتوح فعلاً.";
    return "الوضع خطر. الموقع محتاج تصليح فوري، والأولوية للنتايج الحرجة.";
  }

  function renderFindings() {
    var box = $("findingList");
    box.textContent = "";
    if (!current) return;
    var items = (current.findings || []).slice().sort(function (a, b) {
      return (SEV_ORDER[a.severity] === undefined ? 9 : SEV_ORDER[a.severity]) -
             (SEV_ORDER[b.severity] === undefined ? 9 : SEV_ORDER[b.severity]);
    });
    if (filter !== "all") {
      items = items.filter(function (f) { return f.severity === filter; });
    }
    if (!items.length) {
      box.appendChild(el("div", "empty", filter === "all" ? "مفيش نتايج في الفحص ده." : "مفيش نتايج في التصنيف ده."));
      return;
    }
    items.forEach(function (f) {
      var card = el("div", "fc " + f.severity);
      var head = el("div", "fchead");
      head.appendChild(el("span", "sevtag " + f.severity, SEV_AR[f.severity] || f.severity));
      head.appendChild(el("div", "fctitle", f.title));
      head.appendChild(el("span", "fctool", f.tool || ""));
      card.appendChild(head);
      if (f.evidence) card.appendChild(el("div", "fcev", f.evidence));
      var body = el("div", "fcbody");
      [["إيه ده", f.what], ["ليه مهم", f.why]].forEach(function (p) {
        if (!p[1]) return;
        var r = el("div", "fcrow");
        r.appendChild(el("span", "k", p[0]));
        r.appendChild(document.createTextNode(p[1]));
        body.appendChild(r);
      });
      if (f.snippet) {
        var srow = el("div", "fcsniprow");
        var cp = el("button", "copybtn", "نسخ الإعداد");
        cp.type = "button";
        cp.onclick = function () {
          var done = function () { cp.textContent = "اتنسخ ✓"; setTimeout(function () { cp.textContent = "نسخ الإعداد"; }, 1600); };
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(f.snippet).then(done, done);
          } else {
            var ta = document.createElement("textarea");
            ta.value = f.snippet; document.body.appendChild(ta); ta.select();
            try { document.execCommand("copy"); } catch (e) {}
            document.body.removeChild(ta); done();
          }
        };
        srow.appendChild(cp);
        srow.appendChild(el("pre", "fcsnip", f.snippet));
        card.appendChild(srow);
      }
      if (f.fix) {
        var r = el("div", "fcrow fix");
        r.appendChild(el("span", "k", "إزاي تصلّح"));
        r.appendChild(document.createTextNode(f.fix));
        body.appendChild(r);
      }
      card.appendChild(body);
      box.appendChild(card);
    });
  }

  function ask() {
    if (!current) return;
    var q = ($("askInput").value || "").trim();
    if (!q) return;
    var out = $("aiAnswer");
    out.classList.remove("hidden");
    out.textContent = "بيفكر…";
    fetch("/api/scans/" + current.id + "/ask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ question: q })
    }).then(function (r) { return r.json(); }).then(function (d) {
      out.textContent = d.text || d.error || "مفيش رد.";
    }).catch(function () { out.textContent = "مش قادر أوصل للسيرفر."; });
  }

  /* ---------------------------------------------------------- wire up */
  $("scanForm").addEventListener("submit", submit);
  $("kindBar").addEventListener("click", function (e) {
    var t = e.target.closest("[data-kind]");
    if (t) setKind(t.dataset.kind);
  });
  ["apkFile", "secFile"].forEach(function (id) {
    var el = $(id);
    if (!el) return;
    el.addEventListener("change", function () {
      var lbl = $(id === "apkFile" ? "apkName" : "secName");
      lbl.textContent = (el.files && el.files[0]) ? el.files[0].name : "مفيش ملف مختار";
    });
  });
  $("profileSeg").addEventListener("click", function (e) {
    var t = e.target.closest("[data-profile]");
    if (!t) return;
    state.profile = t.dataset.profile;
    Array.prototype.forEach.call(this.children, function (c) {
      c.classList.toggle("sel", c === t);
    });
  });
  $("termTabs").addEventListener("click", function (e) {
    var t = e.target.closest("[data-tool]");
    if (!t) return;
    logTool = t.dataset.tool;
    Array.prototype.forEach.call(this.children, function (c) {
      c.classList.toggle("sel", c === t);
    });
    rebuildLog();
  });
  $("filters").addEventListener("click", function (e) {
    var t = e.target.closest("[data-f]");
    if (!t) return;
    filter = t.dataset.f;
    Array.prototype.forEach.call(this.children, function (c) {
      c.classList.toggle("sel", c === t);
    });
    renderFindings();
  });
  $("stopBtn").addEventListener("click", function () {
    if (!current) return;
    var m = /^#scan\/(\w+)/.exec(location.hash || "");
    if (!m) return;
    fetch("/api/scans/" + m[1] + "/stop", { method: "POST" });
  });
  $("askBtn").addEventListener("click", ask);
  $("askInput").addEventListener("keydown", function (e) { if (e.key === "Enter") ask(); });
  $("shareBtn").addEventListener("click", function () {
    if (!current) return;
    var btn = $("shareBtn");
    btn.disabled = true;
    fetch("/api/shares", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scan_id: current.id, ttl_hours: 168 })
    }).then(function (r) { return r.json(); })
      .then(function (d) {
        btn.disabled = false;
        if (d && d.share) showShare(d.share);
      })
      .catch(function () { btn.disabled = false; });
  });
  $("againBtn").addEventListener("click", function () {
    location.hash = "";
    current = null;
    show("home");
    refresh();
    $("targetInput").focus();
  });
  window.addEventListener("hashchange", function () {
    var m = /^#scan\/(\w+)/.exec(location.hash || "");
    if (m && (!current || current.id !== m[1])) openScan(m[1]);
  });

  boot();
})();

/* splash: بيتشال بعد ثانية وسبع من فتح الصفحة، أو أول لمسة */
(function(){var s=document.getElementById("splash");if(!s)return;
function bye(){s.classList.add("gone");}
setTimeout(bye,1700);window.addEventListener("pointerdown",bye,{once:true});})();
