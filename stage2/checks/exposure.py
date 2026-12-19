"""Exposed paths and files - the deep wordlist.

Read-only: every probe is a single GET. A hit is only reported when the response
body actually carries the artefact's own signature (a real .git/config, a real
.env, a real archive), and never when the site answers 200 with its normal page
for every path (soft-404), which is what most single-page apps do.

This runs in addition to fahis.check_paths, which keeps its short list; nothing
in fahis.py is replaced.
"""

from __future__ import annotations

import hashlib
import re
from typing import Callable, List, Optional, Tuple

from ..model import Finding, Scope
from ..webclient import BudgetExhausted, Client, OutOfScope, Response

# ---------------------------------------------------------------- redaction

_ENV_LINE = re.compile(r"(?m)^([A-Za-z_][A-Za-z0-9_]{2,40})\s*=\s*(.{0,200})$")
_SECRET_KEY = re.compile(
    r"(?i)(pass|secret|token|key|dsn|database_url|conn|auth|credential|salt|private)"
)


def secret_excerpt(text: str, max_lines: int = 14) -> str:
    """The leaked file as it really is.

    The owner's own report shows the real values: he is the one who has to tell a
    live key from a placeholder. Masking is a rendering decision for the public
    share link (stage2/secrets.py), applied on the way out, never here.
    """
    lines = [l[:200] for l in text.splitlines() if l.strip()]
    return "\n".join(lines[:max_lines])


def _is_html(r: Response) -> bool:
    if "html" in r.header("content-type").lower():
        return True
    head = r.text[:400].lower().lstrip()
    return head.startswith("<!doctype") or head.startswith("<html")


# ---------------------------------------------------------------- matchers

def _git_config(r: Response) -> bool:
    t = r.text
    return "[core]" in t and ("repositoryformatversion" in t or "bare = " in t)


def _git_head(r: Response) -> bool:
    return bool(re.match(r"^ref:\s+refs/", r.text.strip()))


def _env(r: Response) -> bool:
    if _is_html(r):
        return False
    return len([l for l in r.text.splitlines()
                if re.match(r"^[A-Z][A-Z0-9_]{2,40}=", l.strip())]) >= 3


def _private_key(r: Response) -> bool:
    return "PRIVATE KEY" in r.text[:200]


def _sql_dump(r: Response) -> bool:
    t = r.text[:6000].upper()
    return ("INSERT INTO" in t and "VALUES" in t) or "CREATE TABLE" in t


def _zip(r: Response) -> bool:
    return r.body[:4] == b"PK\x03\x04"


def _sqlite(r: Response) -> bool:
    return r.body[:16].startswith(b"SQLite format 3")


def _phpinfo(r: Response) -> bool:
    return "PHP Version" in r.text[:4000] or "phpinfo()" in r.text[:4000]


def _apache_status(r: Response) -> bool:
    return "Apache Server Status" in r.text[:2000]


def _actuator(r: Response) -> bool:
    t = r.text[:3000]
    return '"propertySources"' in t or '"activeProfiles"' in t or '"systemProperties"' in t


def _swagger(r: Response) -> bool:
    t = r.text[:3000]
    return '"swagger"' in t or '"openapi"' in t or "Swagger UI" in t


def _ds_store(r: Response) -> bool:
    return r.body[:8] == b"\x00\x00\x00\x01Bud1"


def _archive(r: Response) -> bool:
    return _zip(r) or _sql_dump(r) or _sqlite(r) or _git_config(r)


def _wp_config(r: Response) -> bool:
    t = r.text[:4000]
    return "DB_PASSWORD" in t or "DB_NAME" in t


def _aws(r: Response) -> bool:
    return "aws_access_key_id" in r.text[:2000]


def _logfile(r: Response) -> bool:
    t = r.text[:6000]
    return bool(re.search(r"(?m)^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}", t)) or "Stack trace" in t


def _dockerfile(r: Response) -> bool:
    t = r.text[:2000]
    return bool(re.search(r"(?m)^FROM\s+\S+", t)) and ("RUN " in t or "COPY " in t)


def _compose(r: Response) -> bool:
    t = r.text[:4000]
    return "services:" in t and ("image:" in t or "build:" in t)


def _htaccess(r: Response) -> bool:
    return bool(re.search(r"(?m)^\s*(RewriteEngine|Options|AuthType|Deny from|Require all)",
                          r.text[:2000]))


def _webconfig(r: Response) -> bool:
    return "<configuration" in r.text[:2000] and "</configuration" in r.text[:6000]


def _listing(r: Response) -> bool:
    return "<title>Index of /" in r.text[:1500] or "Directory listing for" in r.text[:1500]


def _composer(r: Response) -> bool:
    return '"packages"' in r.text[:3000] and '"name"' in r.text[:6000]


def _crossdomain(r: Response) -> bool:
    return 'allow-access-from domain="*"' in r.text[:1000]


def _elmah(r: Response) -> bool:
    return "Error Log for" in r.text[:2000] or "elmah" in r.text[:600].lower()


def _jenkins(r: Response) -> bool:
    return "Jenkins" in r.text[:2000] and ("Dashboard" in r.text[:4000] or "jenkins" in r.text[:800].lower())


def _graphql(r: Response) -> bool:
    t = r.text[:2000]
    return "__schema" in t or '"data"' in t and "query" in t.lower()


# path, severity, title, what, why, fix, matcher
Entry = Tuple[str, str, str, str, str, str, Callable[[Response], bool]]

WORDLIST: List[Entry] = [
    ("/.git/config", "critical", "مجلد .git مكشوف",
     "ملف إعدادات الريبو بيرجع 200 ومحتواه إعدادات Git حقيقية.",
     "أي حد يقدر ينزّل الكود كله بتاريخه، ويلاقي فيه مفاتيح وأسماء مسارات داخلية.",
     "امنع الوصول لـ /.git من الويب سيرفر أو الـ CDN.", _git_config),
    ("/.git/HEAD", "high", "مجلد .git مكشوف",
     "ملف HEAD بتاع الريبو متاح للقراءة.",
     "ده أول خطوة لتنزيل الكود كامل بأداة واحدة.",
     "امنع الوصول لـ /.git.", _git_head),
    ("/.env", "critical", "ملف .env مكشوف",
     "ملف متغيرات البيئة متاح للقراءة من غير أي مصادقة.",
     "الملف ده فيه كلمات سر القاعدة ومفاتيح الدفع والتوقيع، يعني تسريب مباشر للأسرار.",
     "انقل الأسرار لمتغيرات بيئة على السيرفر نفسه وامنع الوصول لأي ملف .env.", _env),
    ("/.env.local", "critical", "ملف .env.local مكشوف",
     "نسخة محلية من متغيرات البيئة متاحة للقراءة.",
     "نفس خطر .env: أسرار الإنتاج في ملف متاح لأي حد.",
     "امنع الوصول لملفات .env.* كلها.", _env),
    ("/.env.production", "critical", "ملف .env.production مكشوف",
     "متغيرات بيئة الإنتاج متاحة للقراءة.",
     "أسرار الإنتاج مكشوفة للعامة.",
     "امنع الوصول لملفات .env.* كلها.", _env),
    ("/.aws/credentials", "critical", "مفاتيح AWS مكشوفة",
     "ملف اعتمادات AWS متاح للقراءة.",
     "أي حد يقدر يستخدم حساب السحابة بتاعك: يقرا أو يمسح أو يفتح موارد على حسابك.",
     "شيل الملف فورا واعمل تدوير للمفاتيح من IAM.", _aws),
    ("/id_rsa", "critical", "مفتاح SSH خاص مكشوف",
     "مفتاح SSH خاص متاح للقراءة.",
     "المفتاح ده بيدخل السيرفرات اللي بتثق فيه من غير باسورد.",
     "شيل المفتاح واعمله تدوير، وحدّد صلاحياته من جديد.", _private_key),
    ("/server.key", "critical", "مفتاح TLS خاص مكشوف",
     "المفتاح الخاص بالشهادة متاح للقراءة.",
     "بالمفتاح ده ممكن انتحال الموقع في هجمات وسيطة.",
     "شيل المفتاح واعمل شهادة جديدة.", _private_key),
    ("/backup.zip", "high", "نسخة احتياطية مكشوفة",
     "أرشيف باك أب متاح للتنزيل من غير مصادقة.",
     "الباك أب فيه الكود وبيانات القاعدة، يعني نسخة كاملة من الموقع لأي حد.",
     "شيل الباك أب من مجلد الويب أو حطه وراء مصادقة.", _archive),
    ("/backup.sql", "critical", "نسخة قاعدة بيانات مكشوفة",
     "ملف SQL فيه أوامر إنشاء وإدخال بيانات متاح للتنزيل.",
     "ده تفريغ قاعدة البيانات: بيانات المستخدمين كلها.",
     "شيل الملف فورا وامنع أي ملف .sql من الويب.", _sql_dump),
    ("/db.sql", "critical", "نسخة قاعدة بيانات مكشوفة",
     "ملف SQL متاح للتنزيل.",
     "تفريغ قاعدة البيانات معناه تسريب بيانات كامل.",
     "شيل الملف فورا.", _sql_dump),
    ("/dump.sql", "critical", "نسخة قاعدة بيانات مكشوفة",
     "ملف تفريغ قاعدة بيانات متاح للتنزيل.",
     "بيانات المستخدمين مكشوفة بالكامل.",
     "شيل الملف فورا.", _sql_dump),
    ("/data.sqlite", "high", "ملف قاعدة بيانات مكشوف",
     "ملف SQLite متاح للتنزيل.",
     "الملف ده هو القاعدة نفسها، بكل جداولها.",
     "شيل الملف من مجلد الويب.", _sqlite),
    ("/phpinfo.php", "medium", "phpinfo مكشوف",
     "صفحة phpinfo متاحة للعامة.",
     "بتكشف إصدارات ومسارات وإعدادات السيرفر، وبتسهّل على المهاجم يختار ثغرة مناسبة.",
     "امنع الوصول للصفحة أو شيلها.", _phpinfo),
    ("/server-status", "medium", "حالة Apache مكشوفة",
     "صفحة server-status متاحة.",
     "بتوري الطلبات الجارية وعناوين العملاء ومسارات داخلية.",
     "اقفل /server-status أو خليها على localhost بس.", _apache_status),
    ("/actuator/env", "high", "Actuator مكشوف",
     "endpoint الإعدادات في Spring Boot بيرجع متغيرات البيئة.",
     "بيكشف إعدادات الاتصال بالخدمات الداخلية وأحيانا أسرار.",
     "اقفل actuator أو خليه وراء مصادقة.", _actuator),
    ("/actuator", "medium", "Actuator مكشوف",
     "endpoint الإدارة في Spring Boot متاح من غير مصادقة.",
     "بيكشف مسارات إدارة ممكن تنفّذ أو تعيد تشغيل خدمات.",
     "اقفل actuator أو خليه وراء مصادقة.", _actuator),
    ("/v2/api-docs", "medium", "توثيق API مكشوف",
     "وصف الـ API كامل متاح للقراءة.",
     "بيدّي المهاجم خريطة كاملة للمسارات والمدخلات اللي يجرّب عليها.",
     "اقفل التوثيق في الإنتاج.", _swagger),
    ("/swagger.json", "medium", "توثيق API مكشوف",
     "ملف وصف الـ API متاح للقراءة.",
     "خريطة كاملة للمداخل المتاحة للتجربة.",
     "اقفل التوثيق في الإنتاج.", _swagger),
    ("/swagger-ui.html", "low", "واجهة Swagger مكشوفة",
     "واجهة تجربة الـ API متاحة للعامة.",
     "بتسهّل تجربة كل endpoint من المتصفح مباشرة.",
     "اقفل الواجهة في الإنتاج.", _swagger),
    ("/wp-config.php.bak", "critical", "نسخة wp-config مكشوفة",
     "نسخة احتياطية من إعدادات ووردبريس متاحة.",
     "فيها اسم القاعدة وكلمة سرها ومفاتيح التشفير.",
     "شيل النسخة الاحتياطية فورا.", _wp_config),
    ("/config.php.bak", "critical", "نسخة config مكشوفة",
     "نسخة احتياطية من إعدادات الموقع متاحة.",
     "فيها بيانات الاتصال بالقاعدة وأسرار التطبيق.",
     "شيل النسخة الاحتياطية فورا.", _wp_config),
    ("/.DS_Store", "low", "ملف .DS_Store مكشوف",
     "ملف .DS_Store متاح للقراءة.",
     "بيكشف أسماء ملفات ومجلدات في السيرفر، وده بيسهّل اكتشاف مسارات مخفية.",
     "امنع الوصول لـ .DS_Store.", _ds_store),
    ("/Dockerfile", "medium", "Dockerfile مكشوف",
     "ملف بناء الحاوية متاح للقراءة.",
     "بيكشف الصورة الأساسية وإصداراتها وأوامر البناء، وده أساس لاختيار ثغرة.",
     "امنع الوصول للملفات المصدرية من الويب.", _dockerfile),
    ("/docker-compose.yml", "high", "docker-compose مكشوف",
     "ملف تركيب الخدمات متاح للقراءة.",
     "بيكشف الخدمات الداخلية وأسماء الشبكات وأحيانا كلمات سر القواعد.",
     "امنع الوصول للملف.", _compose),
    ("/.htaccess", "low", "‏.htaccess مكشوف",
     "قواعد Apache الداخلية متاحة للقراءة.",
     "بتكشف مسارات محمية وقواعد إعادة كتابة ممكن تتجاوز.",
     "امنع الوصول للملف.", _htaccess),
    ("/web.config", "medium", "web.config مكشوف",
     "إعدادات IIS متاحة للقراءة.",
     "بيكشف مسارات واتصال قواعد وأحيانا مفاتيح.",
     "امنع الوصول للملف.", _webconfig),
    ("/composer.lock", "low", "composer.lock مكشوف",
     "قايمة حزم PHP بإصداراتها الدقيقة متاحة.",
     "بيدّي قايمة إصدارات جاهزة للبحث عن ثغرات معروفة فيها.",
     "امنع الوصول للملف.", _composer),
    ("/crossdomain.xml", "low", "crossdomain.xml مفتوح للكل",
     "الملف بيسمح لأي دومين يقرأ من الموقع.",
     "بيوسّع سطح الهجوم على محتوى الموقع.",
     "حدّد الدومينات المسموح لها بدل النجمة.", _crossdomain),
    ("/storage/logs/laravel.log", "high", "ملف لوج مكشوف",
     "لوج Laravel متاح للقراءة.",
     "اللوج فيه مسارات وبيانات جلسات وأحيانا أسرار من رسائل الأخطاء.",
     "امنع الوصول لمجلد logs.", _logfile),
    ("/debug.log", "high", "ملف لوج مكشوف",
     "لوج التصحيح متاح للقراءة.",
     "بيكشف مسارات وأخطاء داخلية وبيانات حساسة.",
     "امنع الوصول لملفات اللوج.", _logfile),
    ("/elmah.axd", "medium", "ELMAH مكشوف",
     "صفحة أخطاء .NET متاحة.",
     "بتكشف تفاصيل الاستثناءات ومسارات الملفات على السيرفر.",
     "اقفل elmah في الإنتاج.", _elmah),
    ("/jenkins/", "high", "Jenkins مكشوف",
     "واجهة Jenkins متاحة من غير مصادقة.",
     "لوحة البناء دي بتقدر تشغّل أوامر على السيرفر، وده طريق مباشر لتنفيذ كود.",
     "اقفل Jenkins أو خليه على شبكة داخلية وراء مصادقة.", _jenkins),
    ("/graphql", "low", "GraphQL متاح",
     "نقطة GraphQL بترد على الاستعلامات.",
     "لو الاستعلامات مش محدودة، أي حد يقدر يسأل عن بيانات مش المفروض يشوفها.",
     "اقفل الـ introspection في الإنتاج وحدّد الاستعلامات المسموحة.", _graphql),
    ("/uploads/", "low", "قايمة مجلد مكشوفة",
     "مجلد المرفوعات بيعرض محتواه.",
     "بيكشف ملفات المستخدمين وأسماء الملفات الداخلية.",
     "اقفل عرض المجلدات.", _listing),
    ("/backup/", "medium", "قايمة مجلد نسخ احتياطية",
     "مجلد النسخ الاحتياطية بيعرض محتواه.",
     "كل النسخ اللي فيه قابلة للتنزيل بأسمائها.",
     "اقفل عرض المجلدات وشيل النسخ من الويب.", _listing),
]


def _soft404(client: Client) -> Optional[Tuple[int, int, str]]:
    try:
        r = client.get(client.random_path(), follow_redirects=2)
    except Exception:
        return None
    return (r.status, len(r.body), hashlib.sha256(r.body[:8000]).hexdigest()[:16])


def _is_soft404(r: Response, fp: Optional[Tuple[int, int, str]]) -> bool:
    if fp is None:
        return False
    status, length, digest = fp
    if r.status != status:
        return False
    if abs(len(r.body) - length) > max(64, int(length * 0.15)):
        return False
    return hashlib.sha256(r.body[:8000]).hexdigest()[:16] == digest


def run(scope: Scope, client: Client) -> List[Finding]:
    findings: List[Finding] = []
    fp = _soft404(client)

    for path, sev, title, what, why, fix, matcher in WORDLIST:
        if scope.expired() or scope.stopped() or scope.remaining_requests() <= 2:
            break
        try:
            r = client.get(path, follow_redirects=2)
        except BudgetExhausted:
            break
        except OutOfScope:
            continue
        except Exception:
            continue

        if r.status not in (200, 206) or _is_soft404(r, fp):
            continue
        try:
            if not matcher(r):
                continue
        except Exception:
            continue

        if path.endswith(".env") or ".env." in path or "credential" in path:
            excerpt = secret_excerpt(r.text)
        elif _is_html(r) and len(r.text) > 400:
            excerpt = r.snippet(200)
        else:
            excerpt = " ".join(r.text.split())[:240]

        findings.append(
            Finding(
                check="exposure",
                severity=sev,
                title_ar=title,
                what_ar="%s (المسار %s رجّع %d ومحتواه مطابق للملف ده)" % (what, path, r.status),
                why_ar=why,
                fix_ar=fix,
                evidence="GET %s -> %d · %s\n%s" % (
                    path, r.status, r.header("content-type") or "?", excerpt),
                url=scope.base_url.rstrip("/") + path,
                confidence="confirmed",
                extra={"path": path, "status": str(r.status)},
            )
        )

    return findings
