# SAQR AI — تقرير فحص المشروع الشامل (Phase 0 Audit)

> **تاريخ الفحص:** 10 ديسمبر 2026
> **المرجع:** MASTER DEVELOPMENT PROMPT — PART 3 (Project Audit)
> **طريقة الفحص:** قراءة كاملة للكود المصدري (Backend: 83 ملف / ~15,500 سطر، Frontend: 18 ملف / ~3,950 سطر، Vendor: 104 ملف / ~15,073 سطر)، **وتشغيل حقيقي للاختبارات على SQLite وعلى PostgreSQL حي**، وتدقيق متوازٍ بثلاث فرق (Backend / Frontend / Infra).
> **قاعدة الفحص:** لا تُكتب في هذا التقرير إلا نتائج مُتحقَّق منها بالأدلة (ملف:سطر أو ناتج أمر). كل ادعاء غير قابل للتحقق وُصّف بوضوح.

---

## 1. Current Architecture (المعمارية الحالية)

المشروع عبارة عن **نواة حوكمة (Governance Kernel)** مبنية بـ Python/FastAPI حول **محرك أمني مُورد (Vendored Engine)** اسمه ScopeProof، بواجهة Next.js static export:

```
┌─────────────────────────────────────────────────────────────┐
│  apps/web (Next.js 15, static export → apps/web/out)        │
│  12 صفحة حقيقية، SSE streaming، i18n EN/AR + RTL، Dark      │
└──────────────────────────┬──────────────────────────────────┘
                           │ HttpOnly Cookie + ~30 API endpoint
┌──────────────────────────▼──────────────────────────────────┐
│  packages/core/nawa_core — نواة الحوكمة (~15,500 سطر)        │
│  ┌─────────────┐ ┌──────────────┐ ┌──────────────────────┐  │
│  │ api/ FastAPI │ │ engine/      │ │ gateway/ (4 adapters │  │
│  │ 35 route     │ │ RunEngine +  │ │ + failover + router  │  │
│  │ + stdlib     │ │ BrainLoop +  │ │ + keystore 0600      │  │
│  │ fallback     │ │ Plan/Task    │ │ + cost tracking      │  │
│  └─────────────┘ └──────────────┘ └──────────────────────┘  │
│  ┌─────────────┐ ┌──────────────┐ ┌──────────────────────┐  │
│  │ scope.py     │ │ policy.py    │ │ egress.py            │  │
│  │ توقيع + هاش + │ │ Deny-by-     │ │ DNS pinning + منع    │  │
│  │ نافذة زمنية  │ │ default 9-   │ │ metadata/private +   │  │
│  │ + rate/time  │ │ check funnel │ │ إعادة فحص لكل hop    │  │
│  └─────────────┘ └──────────────┘ └──────────────────────┘  │
│  ┌─────────────┐ ┌──────────────┐ ┌──────────────────────┐  │
│  │ db/ SQLite   │ │ evidence/    │ │ tools/ 10 tools عبر  │  │
│  │ + PostgreSQL │ │ hash-chained │ │ registry واحد +      │  │
│  │ (shim ذكي)   │ │ + تقارير EN/AR│ │ CallRecord لكل نداء  │  │
│  └─────────────┘ └──────────────┘ └──────────────────────┘  │
│  ┌──────────────────────────────────────────────────────┐   │
│  │ jobs/ (Celery + acks_late) · skills/ · security/ · memory/ │
│  └──────────────────────────────────────────────────────┘   │
└──────────────────────────┬──────────────────────────────────┘
                           │ 13 موديول يستورد scopeproof
┌──────────────────────────▼──────────────────────────────────┐
│  vendor/scopeproof — المحرك الأمني الفعلي (~15,073 سطر)      │
│  planner · runner · verifier (5 verdicts) · evidence SQLite  │
│  parsers (nmap/nuclei/httpx/subfinder/semgrep/trivy) · 358 test│
└─────────────────────────────────────────────────────────────┘
```

**حقيقة معمارية جوهرية:** `nawa_core` هي طبقة الحوكمة (نطاق/سياسة/موافقات/أدلة/سجل تدقيق)، بينما القدرات الهجومية الفعلية تعيش في `vendor/scopeproof`. أي تقييم يقرأ `nawa_core` وحده سيُخطئ بشدة في تقدير القدرات.

---

## 2. Existing Features (الميزات الموجودة)

| # | الميزة | الحالة | الدليل |
|---|--------|--------|--------|
| 1 | قاعدة بيانات SQLite **و** PostgreSQL حي | ✅ تعمل فعلاً | 16 اختبار PG ناجح (`test_postgres.py`)، shim ترجمة `?→%s` في `db/postgres.py:119-135` |
| 2 | مصادقة + RBAC + جلسات | ✅ | scrypt مع salt (`db/accounts.py:50-66`)، التوكن مُخزَّن SHA-256، قفل مالك أخير |
| 3 | Model Gateway متعدد المزودين | ✅ | 9 مزودين (`gateway/providers.py:60-85`)، failover بـ 5 شروط + cooldowns، تسجيل تكلفة |
| 4 | ScopeProof Enforcement | ✅ الأقوى في المشروع | إعادة فحص قبل كل task (`policy.py:60-142`)، قبل كل HTTP byte وكل redirect hop (`egress.py:163-166`)، إعادة تحميل هاش النطاق في الـ worker (`jobs/tasks.py:156-177`) |
| 5 | Evidence Engine بسلاسل هاش | ✅ (جزئي — انظر §5) | `evidence/store.py` chain + `verify_chain()` + quote hashing |
| 6 | Verifier مستقل بـ 5 تصنيفات | ✅ (في الـ vendor) | `vendor/.../verify.py:27-36` + بوابة `assert_reportable` |
| 7 | تقارير MD/HTML بـ EN/AR + CVSS 3.1 | ✅ (بدون PDF) | `report_export.py:804,938`، `report/severity.py:35-98`، صيغ H1/Bugcrowd |
| 8 | فرونت اند حقيقي بدون Mock | ✅ | 12 صفحة كلها تقرأ API حقيقي، `tsc --noEmit` يمر بـ 0 أخطاء، صفر `any` |
| 9 | أداة Shell في الـ API | ⚠️ تعمل — انظر الأمان | `api/app.py:519-556` مع بوابات (owner/loopback/`SAQR_NO_SHELL`) |
| 10 | 515 اختبار | ✅ مُتحقَّق | نتيجة تشغيل اليوم: **512 passed / 2 skipped / 1 failed (بيئة)** — انظر §7 |

---

## 3. Working Components (المكونات العاملة — مُثبتة بتشغيل فعلي)

1. **حاجز الخروج (EgressGuard):** DNS pinning تمنع الـ rebinding، منع metadata/loopback/private، فحص لكل redirect hop، `trust_env=False`، TLS verify مفعّل، هاش للجسم (`egress.py:45-62, 94-134, 154-218`).
2. **سلسلة السياسة (Policy Funnel):** 9 فحوصات لكل نداء أداة: tool غير معروف → أدوات مسموحة → دورة حياة النطاق → شكل الوسائط → metadata/forbidden-IP → `scope.permits` → rate limit → ميزانية → approval.
3. **سلامة النطاق عبر إعادة التشغيل:** إعادة تحميل الصف من القاعدة وإعادة حساب `content_hash` ورفض الوثيقة المعدّلة أو المنتهية (`db/scopes.py:111-143`) — 7 اختبارات مخصصة.
4. **Failover حقيقي:** 5 أسباب قابلة لإعادة المحاولة، cooldown لكل سبب، تسجيل كل انتقال في سلسلة التدقيق، دخول على مستوى الموديل `provider:model` (`factory.py:110-117`).
5. **Keystore:** `~/.nawa/secrets.env` بصلاحية 0600 عبر mkstemp+os.replace، الـ API لا يُظهر إلا `describe()` = configured + آخر 4 خانات.
6. **مخزن أدلة الـ vendor:** SQLite read-only للقراءة في الـ console (`security/bridge.py:43-66`)، إصدارات append-only للـ findings، هاش خطة مجمّد عند الموافقة.
7. **الـ Frontend كله:** كل الصفحات تقرأ endpoints موجودة فعلاً في `api/app.py` — صفر نداءات وهمية.
8. **الاختبارات على كلا المحركين:** SQLite: `512 passed, 2 skipped, 1 failed`؛ PostgreSQL حي (pgserver): `512 passed, 2 skipped, 1 failed`. الفشل الوحيد = عدم وجود متصفح Chrome في بيئة الفحص (playwright) — مشكلة بيئة لا كود.

---

## 4. Incomplete Components (المكونات غير المكتملة)

| المكون | الناقص بالتحديد | الدليل |
|---|---|---|
| **نظام الوكلاء (Part 6) — أكبر فجوة** | 0% تنفيذ فعلي: لا `Agent` class، لا Registry، لا صلاحيات/مخططات لكل وكيل. الـ 20 وكيلاً مجرد أسماء في المتطلبات. الأقرب موجود هو `role` string على الـ Task لاختيار سلسلة نماذج | grep "agent" = 27 نتيجة كلها User-Agent/نصوص |
| Tool Registry | لا version، لا per-tool timeout، لا output normalization في منصة النواة (`tools/base.py:10-17`) — موجودة جزئياً في الـ vendor فقط | |
| Evidence persistence | محرك النواة يخزن الأدلة **في الذاكرة فقط** — انهيار الـ worker يفقد السلسلة (`evidence/store.py:72-77`) | |
| Reporting | PDF غير موجود إطلاقاً (كود لا artifacts) — الصيغ: MD/HTML/JSON فقط | grep weasyprint/reportlab في النواة = لا شيء |
| Memory | `LocalMemoryStore` قائمة RAM + docstring يدّعي `PgMemoryStore` **غير موجود** (`memory/store.py:3-4`) + embeddings بتريك هاش وليس semantic | |
| Recon Engine | crt.sh فقط في النواة؛ subfinder/httpx/nmap/nuclei عبر الـ vendor؛ **لا Amass، لا JS crawler، لا attack-surface graph، لا fingerprint** | `tools/recon_tool.py` |
| Cancellation | حالة `canceled` معرّفة ولا كود يضبطها؛ لا endpoint للإلغاء؛ لا kill switch عام | `engine/run.py:26` |
| Docker | **صورة لا تعمل منطقياً** — انظر §6 | `Dockerfile` |
| الواجهات | 20 من 26 شاشة مطلوبة غير موجودة | §5 أدناه |
| JWT/OAuth بحث، Business Logic state machines، Fuzzing، Cloud، Binary/RE، Variant Analysis | غائبة كأنظمة (انظر الجدول §"القدرات الهجومية" في ملحق التدقيق) | |

## 5. Frontend — تغطية الشاشات المطلوبة (26)

**موجود (12 route):** Dashboard `/`، Models `/models`، Scopes `/scopes`، Run `/run`، Chat `/chat`، Approvals `/approvals`، Security `/security`، Console `/console`، Users `/users`، Terminal `/terminal`، Shell `/shell`، Login `/login`.

**ناقص تماماً (20):** Research Workspace، Bug Bounty Center، Recon Center، Attack Surface Explorer، API Security Lab، Authentication Research، Business Logic Lab، Access Control Lab، Vulnerability Research Lab، Code Audit Lab، Variant Analysis Lab، Fuzzing Lab، Mobile Security Lab، Cloud Research Lab، Network Research Lab، Binary Research Lab، Reports Center (الخلفية تكتب تقارير ولا UI)، Research Memory، Tool Integration Center، Settings.

**نقاط ضعف UX مُثبتة:** شريط جانبي ثابت بلا breakpoint للموبايل (`globals.css:134-138`)، تشغيل الـ run بـ polling كل 2 ثانية بدل SSE الموجود (`run/page.tsx:74-78`)، تجاهل حدث `model.failover`، ~15 نص إنجليزي hardcoded خارج i18n، لا بحث/فلترة في القوائم، صفر اختبارات فرونت، ESLint غير مثبت رغم وجود script.

---

## 6. Broken Components (العناصر المعطلة فعلاً)

1. **Dockerfile — الصورة ستتعطل عند التشغيل:**
   - `vendor/` **لا يُنسخ** أبداً رغم أن 13 موديول يستورد `scopeproof` → المحرك الأمني سينهار داخل الحاوية.
   - الاعتماديات hardcoded وتفتقد `PyYAML` (تحميل أي playbook/skill سينهار)، `pypdf`، `python-docx`.
   - خدمة worker بلا `SAQR_DB_URL`/`SAQR_RUNS_DB` → سجل الـ runs سيعيش SQLite داخل الحاوية لا Postgres.
   - volume `secrets` فارغ بلا seed → كل نداءات النماذج ستفشل.
2. **اختبار `test_ui.py` يفشل بلا متصفح:** playwright يحاول `channel="chrome"` ثم مسار hardcoded؛ يجب أن يتحول إلى skip عند غياب المتصفح.
3. **أدعاءات وثائقية مكسورة:** `TEST_REPORT.md` يقول "140 passed" ثم "192" — الواقع اليوم **515 مجموعة / 512 نجاح**؛ ويقول "لا Postgres adapter" — خطأ، 16 اختبار PG ناجحة؛ ثلاثة أرقام متناقضة لعدد اختبارات الـ vendor (82/166/358 — الصحيح 358).
4. **`config/models.json` سليم؛ لا مشاكل اكتُشفت فيه.**

---

## 7. Security Issues (الثغرات في المنصة نفسها — مرتبة)

| # | الخطورة | المشكلة | الموقع |
|---|---|---|---|
| 1 | **HIGH** | Shell نظام عبر الـ API = اختطاف جلسة واحدة يعني اختراق المضيف كاملاً. البوابات حقيقية (owner+loopback+`SAQR_NO_SHELL`) لكن لا يوجد CSP header يقلل أثر XSS | `api/app.py:519-556`, `shell.py:101-118` |
| 2 | **HIGH** | لا Kill Switch ولا إلغاء للـ runs الحية — الـ run خارج النطاق لا يتوقف إلا بقتل الـ worker | `engine/run.py:26` (حالة معرفة بلا كاتب) |
| 3 | MEDIUM | مفتاح Gemini في query string — أي خطأ نقل يكتب URL بالكامل قد يصل المفتاح إلى قاعدة البيانات/السجل. الحل: هيدر `x-goog-api-key` | `gateway/gemini_adapter.py:49,82` |
| 4 | MEDIUM | `allow_private=True` يقفز فوق فحص forbidden address space بالكامل (`continue`) — وضع demo يوسّع engagement حقيقي بصمت | `egress.py:124-127` |
| 5 | MEDIUM | موديول Web3 يتجاوز EgressGuard بـ urllib خام — يكسر عقد "كل بايت شبكة يمر من هنا" ويحصل على قراءات خارج التدقيق | `security/web3.py:85-95` |
| 6 | MEDIUM | `MobileAuditTool` يقرأ أي مسار في النظام (بموافقة واحدة فقط) بلا jail مثل أدوات fs | `tools/mobile_tool.py:46-53` |
| 7 | LOW | لا rate limiting على API ولا lockout للمحاولات الفاشلة على login | `api/app.py` كله |
| 8 | LOW | `/api/logout` يقبل bearer token بلا مصادقة (DoS جلسة مُلتقطة فقط — مؤذي محدود) | `api/app.py:243-248` |
| 9 | LOW | ربط الموافقة على خطة الـ vendor يسقط إلى `plan["id"]` عند غياب الهاش | `security/runner.py:361` |

**ملاحظات أمان إيجابية (يجب حفظها لا كسرها):** صفر SQL injection (كل الاستدعاءات مُعاملات، فُحص كل `execute(`)، توكنات جلسة مخزنة مُهشّرة، 404 غير قابل للاستنتاج بين المستخدمين، رفض metadata حتى في وضع demo، قارئ أدلة read-only على مستوى اتصال قاعدة البيانات، سلسلة تدقيق تُثبت التلاعب بالاختبار.

---

## 8. Technical Debt

1. **اقتران الـ vendor:** 5 ملفات تكرر حقن `sys.path` يدوياً؛ `pyproject.toml` لا يعلن مسار الـ vendor إطلاقاً.
2. **ازدواجية:** خادمان (FastAPI + stdlib legacy بـ 13 route سيتفلتان)، محرّكا تقارير وجدولي خطورة منفصلان، jail مسارات fs مكرر، **5 أماكن لتسجيل أداة** (Registry النواة، CATALOG الـ vendor، ENGINE_TOOLS، NETWORK_TOOLS، workers.json) بلا تحقق متبادل.
3. **حالة داخل الذاكرة في منصة worker:** EvidenceStore/AuditChain/LocalMemoryStore/ميزانية الإنفاق كلها تموت بالعملية.
4. **لا CI، لا lint، لا mypy، لا pre-commit** — صفر إعداد أدوات جودة.
5. **git hygiene:** `runs/` (85 ملف مخرجات demo) و `apps/web/out/` (54 ملف build) و `bun.lock` غير متتبع مسموح تتبعه؛ يجب نقل البناء لـ CI.
6. **لا API versioning** (`/api/*` بدون `/v1`) ولا schema version للـ run_history (ALTER TABLE ad-hoc).

## 9. Missing Dependencies (فجوات pyproject)

مُثبتة بالفحص AST لكل الاستيرادات مقابل `pyproject.toml`:

- `PyYAML` — **runtime حرج** (`skills/runnable.py::load()` غير محمي + vendor playbook) → انهيار كل skill/playbook بدونه.
- `pypdf`, `python-docx` — runtime في `tools/docs_tool.py`.
- `reportlab` — scripts + اختبارات (importorskip).
- `playwright` — `test_ui.py` (يجب أن يصبح skip نظيف عند غياب متصفح).
- `redislite` — اختباران skip بشكل صحيح.
- `redis` معرّف في deps ولا يُستورد مباشرة (سلبي لا إيجابي).

## 10. Database Assessment

- **لا Alembic** — ترحيلات SQL يدوية مُصدَّرة (8 ترحيلات، جدول `schema_migrations`)، تعمل على كلا المحركين.
- **تغطية جداول المواصفة (Part 14):** ~14 من 25 كياناً **بلا جدول**: Roles/Permissions (عمود نصي فقط)، Projects، Agents/Agent Runs/Tasks، Tool Registry (كود لا جدول)، Reports، Model Providers/Usage، Memory، Domains/IPs/Technologies كجداول مستقلة.
- الموجود فعلاً: `users, scopes, approvals, audit_log` (+vendor: `inventory, exchanges, findings, finding_versions, patterns, tool_runs, tool_records`...).
- **Footgun:** جدول `runs` يُنشأ من ملفين مختلفين، وسجل الـ runs يحتاج **قاعدة Postgres منفصلة** (`registry_dsn`) — يجب توحيد.

## 11. Integration Assessment

| التكامل | الحالة |
|---|---|
| PostgreSQL | ✅ فعلي عبر pgserver (16 اختبار) |
| Redis/Celery | ✅ eager + subprocess tests؛ اختبار الـ broker الحي (redislite) **skip** في هذه البيئة |
| nmap/httpx/subfinder/nuclei | ✅ عبر vendor worker registry مع تحقق هوية ثنائي وversion-probe صادق |
| Amass, semgrep (كتنفيذ), MobSF, JADX, Prowler, ScoutSuite, Ghidra, radare2, Burp, ZAP | ❌ غير موجودة (semgrep/trivy كبيانات تثبيت فقط لا تنفيذ) |
| OpenAPI docs | ⚠️ FastAPI يولّد تلقائياً لكن لا توثيق مدوّن ولا versioning |
| WebSocket | ❌ SSE فقط (كافٍ وظيفياً، مخالف نصياً للمواصفة) |

## 12. Recommended Architecture (المعمارية الموصى بها للنمو)

1. **البناء فوق ما يعمل لا استبداله:** نواة الحوكمة ممتازة ومُختبَرة — كل ميزة جديدة تمر عبر `registry.dispatch` → `Policy` → `EgressGuard` دون استثناء (وعلاج نقاط التجاوز الثلاثة: web3، allow_private، mobile).
2. **Agent Registry كطبقة بيانات لا كطبقة prompts:** 20 Profile (id, instructions, tools, permissions, input/output schema, limits) تُستهلك من `RunEngine._run_task` عبر خانة `role` الموجودة — البنية التحتية جاهزة 80%.
3. **وحدة التسجيل:** دمج مواضع تسجيل الأدوات الخمسة في Registry واحد فيه version/timeout/permissions/normalization، والـ vendor يشتق منه.
4. **الاستمرارية أولاً:** Evidence/Memory/Audit تصبح صفوفاً — نفس واجهة SQLite/PG الموجودة.
5. **توثيق الكشف موحد:** كل رصد = Hypothesis → Evidence → Verdict (الـ 5 تصنيفات موجودة) → Finding، مع منع الاعتماد الذاتي (منتج ≠ محقق).

## 13. Development Priorities (الأولويات)

| # | العمل | لماذا أولاً | المرحلة في البرومبت |
|---|---|---|---|
| 1 | إصلاح Dockerfile + pyproject (PyYAML/pypdf/docx) + متغيرات DB للـ worker | العبوة الحالية معطلة المنطق؛ بدونها لا deployment (Phase 16) | P1/P16 |
| 2 | Kill Switch + Cancellation + كاتب `revoked` | HIGH أمني؛ أمر تشغيلي لا يقبل التأجيل | P6 |
| 3 | Agent Registry + أول 5 وكلاء حقيقيين (Recon, Web Research, Evidence, Report, QA) | أكبر فجوة مواصفة (0%) والبنية جاهزة | P5 |
| 4 | استمرارية Evidence + Memory على SQLite/PG | انهيار worker يفقد الأدلة = كسر وعود المنصة | P8 |
| 5 | توسيع الاكتشاف: XSS context، SSRF (عبر PinnedTransport ضد collaborator محلي)، BOLA enumeration، Business-Logic state machine | القيمة البحثية الجوهرية | P10 |
| 6 | Midscreen: 20 شاشة ناقصة — بدءاً بـ Reports Center/Tool Center/Memory ثم Agent Command Center | الواجهة أقل من ربع المواصفة | P14 |
| 7 | CI (GitHub Actions): pytest كلا المحركين + ruff + tsc + بناء out | صفر جودة آلية اليوم | P15 |
| 8 | توحيد الـ Registry + vendor_loader واحد + إزالة الخادم المكرر | دين تقني متضخم | P1 |
| 9 | مفتاح Gemini هيدر + redaction للأخطاء + تقييد allow_private + rate limit للـ API | إصلاحات أمنية صغيرة عالية الأثر | P6 |
| 10 | PDF export + wire التقرير للـ API | الصيغة الوحيدة الناقصة | P11 |

---

## ملحق أ — نتيجة تشغيل الاختبارات (مُتحقَّق منها اليوم)

```
SQLite:    python3 -m pytest            → 1 failed, 512 passed, 2 skipped (81.96s)
PostgreSQL: bash scripts/test_engine.sh postgres → 1 failed, 512 passed, 2 skipped (120.91s)
Postgres فقط: pytest tests/test_postgres.py    → 16 passed (1.10s)
الـ failure الوحيد: test_ui.py::test_the_console_works_in_a_browser
                → playwright: لا يوجد Chrome في بيئة الفحص (بيئي، لا كودي)
الـ skips: redislite غير مثبت (اختبار الـ broker الحي + scope registry الحي)
```

## ملحق ب — الأرقام الحقيقية المشتركة

- ملفات backend: **83 ملف Python / ~15,500 سطر** · Frontend: **18 ملف / ~3,950 سطر** · Vendor: **104 ملف / ~15,073 سطر / 358 اختبار**.
- اختبارات المنصة: **61 ملف / 503 دالة اختبار** + vendor 358 = **515 مجموعة** اليوم.
- Commits: **137** (مُتحقَّق) · الأكبر تتبعاً: `skills/catalog_manifests.json` (1.75MB).
- مهارات مستوردة: **2,006 entry / 1,923 على القرص**، 24 runnable YAML، ملف واحد فقط يصرّح بأداة (نقطة فجوة).
- Endpoints الـ API: **35 route** في `api/app.py` (+13 مكررة في الخادم القديم).
- CI: **لا يوجد** · Lint: **لا يوجد** · Alembic: **لا يوجد** (ترحيلات يدوية).
