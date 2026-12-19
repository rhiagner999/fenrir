# -*- coding: utf-8 -*-
"""المحلل: ملخّص عربي للنتايج.

بيجرّب Gemini (مفتاح مجاني من Google AI Studio) الأول، ولو المفتاح مش موجود
أو الخدمة مش رادة بيرجع لملخّص مبني على قواعد مكتوبة بإيد — بنفس الجودة اللغوية.
"""
import json
import os
import re
import urllib.error
import urllib.request

import rules

MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")
ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent"

_SEV_AR = rules.SEV_AR


def load_key(root):
    key = os.environ.get("GEMINI_API_KEY", "").strip()
    if key:
        return key, "env"
    path = os.path.join(root, "data", "settings.json")
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                key = (json.load(fh).get("gemini_api_key") or "").strip()
                if key:
                    return key, "settings"
        except Exception:
            pass
    return "", ""


def status(root):
    key, src = load_key(root)
    return {"ai": bool(key), "model": MODEL if key else None, "source": src or None}


def _counts(findings):
    c = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        c[f["severity"]] = c.get(f["severity"], 0) + 1
    return c


def _ordered(findings):
    return sorted(findings, key=lambda f: (rules.SEV_ORDER.get(f["severity"], 9), f["title"]))


# ------------------------------------------------------------- rule-based
def _rules_summary(target, findings, score):
    c = _counts(findings)
    real = [f for f in findings if f["severity"] not in ("info", "good")]
    lines = []
    if not real:
        lines.append("فحصت %s ومفيش حاجة واضحة اتكشفت. الحماية الأساسية موجودة، "
                     "بس ده مش معناه إن الموقع آمن ١٠٠٪ — الفحص ده بيغطي الظاهر من بره بس." % target)
    else:
        parts = []
        for sev in ("critical", "high", "medium", "low"):
            if c[sev]:
                parts.append("%d %s" % (c[sev], _SEV_AR[sev]))
        lines.append("فحصت %s ولقيت %d مشكلة: %s. التقييم %d من 100."
                     % (target, len(real), " و".join(parts), score))

        top = _ordered(real)[:2]
        for f in top:
            lines.append("%s: %s — %s" % (_SEV_AR[f["severity"]], f["title"], f["why"]))

        first = _ordered(real)[0]
        lines.append("ابدأ بـ: %s" % first["fix"])

    bullets = []
    for f in _ordered(real)[:3]:
        bullets.append("%s · %s" % (_SEV_AR[f["severity"]], f["title"]))
    return {"text": "\n\n".join(lines), "bullets": bullets, "source": "rules"}


# ------------------------------------------------------------- Gemini
def _prompt(target, findings, score, question=None):
    c = _counts(findings)
    rows = []
    for f in _ordered(findings)[:20]:
        rows.append("- [%s] %s | الأداة: %s | الدليل: %s"
                    % (_SEV_AR[f["severity"]], f["title"], f["tool"], (f.get("evidence") or "")[:160]))
    body = "\n".join(rows) if rows else "(مفيش نتايج)"
    head = (
        "انت محلل أمن سيبراني مصري بيكتب عربي بسيط لصاحب موقع مش خبير تقني.\n"
        "الموقع: %s\nالتقييم: %d من 100\nعدد النتايج: حرجة %d، عالية %d، متوسطة %d، منخفضة %d.\n"
        "النتايج:\n%s\n\n"
    ) % (target, score, c["critical"], c["high"], c["medium"], c["low"], body)
    if question:
        tail = ("السؤال من صاحب الموقع: «%s»\n"
                "جاوب في ٣ جمل بالكتير، بلهجة مصرية مفهومة، من غير مقدمات ومن غير "
                "عناوين ولا ماركداون. لو السؤال مش عن نتايج الفحص قول إن ده بره الفحص." % question)
    else:
        tail = ("اكتب ملخّص في ٤ جمل كتير: أول جملة الحالة العامة، وبعدين أخطر حاجة "
                "وليه مهمة، وبعدين أول خطوة عملية يعملها. لهجة مصرية مفهومة، من غير "
                "عناوين ولا ماركداون ولا نقاط مرقّمة، ومن غير أي كلام تحفيزي فاضي.")
    return head + tail


def _call_gemini(key, prompt, timeout=25):
    data = json.dumps({
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.35, "maxOutputTokens": 700},
    }).encode("utf-8")
    req = urllib.request.Request(
        (ENDPOINT % MODEL) + "?key=" + key,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    cands = payload.get("candidates") or []
    if not cands:
        raise RuntimeError("رد فاضي من Gemini")
    parts = cands[0].get("content", {}).get("parts", [])
    text = "".join(p.get("text", "") for p in parts).strip()
    if not text:
        raise RuntimeError("رد فاضي من Gemini")
    text = re.sub(r"^#+\s*", "", text, flags=re.M)
    text = text.replace("**", "").replace("*", "")
    return text


def summarize(root, target, findings, score):
    fallback = _rules_summary(target, findings, score)
    key, _src = load_key(root)
    if not key:
        return fallback
    try:
        text = _call_gemini(key, _prompt(target, findings, score))
        return {"text": text, "bullets": fallback["bullets"], "source": "gemini"}
    except Exception as e:
        out = dict(fallback)
        out["note"] = "Gemini مش راد (%s) — الملخّص ده من القواعد المحلية." % str(e)[:80]
        return out


def ask(root, target, findings, score, question):
    key, _src = load_key(root)
    if key:
        try:
            return {"text": _call_gemini(key, _prompt(target, findings, score, question)),
                    "source": "gemini"}
        except Exception as e:
            note = "Gemini مش راد (%s)." % str(e)[:60]
    else:
        note = "مفيش مفتاح Gemini مضبوط."
    # إجابة محلية
    q = question.lower()
    real = [f for f in findings if f["severity"] not in ("info", "good")]
    if not real:
        text = "مفيش نتايج تستاهل الشرح في الفحص ده."
    elif any(w in q for w in ("اخطر", "أخطر", "اهم", "أهم", "اول", "أول")):
        f = _ordered(real)[0]
        text = "أخطر حاجة: %s. %s والتصليح: %s" % (f["title"], f["why"], f["fix"])
    elif any(w in q for w in ("اصلح", "أصلح", "حل", "اتصرف", "اعمل")):
        f = _ordered(real)[0]
        text = "ابدأ بـ %s. %s" % (f["title"], f["fix"])
    elif any(w in q for w in ("كام", "عدد", "نتيجة")):
        c = _counts(findings)
        text = "الفحص لقى %d نتيجة: %d حرجة، %d عالية، %d متوسطة، %d منخفضة." % (
            len(real), c["critical"], c["high"], c["medium"], c["low"])
    else:
        f = _ordered(real)[0]
        text = ("مِلخّص سريع: %s\n\nأخطر حاجة: %s — %s" % (
            "، ".join("%s %s" % (_SEV_AR[x["severity"]], x["title"]) for x in _ordered(real)[:3]),
            f["title"], f["fix"]))
    return {"text": text, "source": "rules", "note": note}
