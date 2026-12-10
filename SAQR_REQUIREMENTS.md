# Saqr AI - the requirements document

One authoritative file. Three parts, and the difference between them is the point:

- **Part 1** is his master development prompt, exactly as he sent it on Telegram on 10 Dec 2026 at
  16:55, in his own words and his own structure. Nothing in it is edited, reordered or summarised.
  It is eight consecutive messages (91053717, 91053724, 91053747, 91053750, 91053754, 91053756, 91053757), joined in order with a blank line between
  them and nothing else added. His original text opens with the line "دا برومبت امبارح" and closes
  with "Never fake completion."
- **Part 2** is what he stated after that prompt, the same day, in later messages. It is kept
  separate so he can see exactly what was added and when. It is relayed, not quoted: the wording
  there is the assistant's record of what he asked for, and each line says whether the prompt
  already carried the idea or whether it is new.
- **Part 3** is the condensed record that used to be this file, kept unchanged so nothing is lost.
  It is a summary written by the assistant, not his wording, and it is not the authority. Where it
  disagrees with Part 1, Part 1 wins.

---

## Part 1 - the master development prompt (his text, verbatim)

دا برومبت امبارح MASTER DEVELOPMENT PROMPT — SAQR AI

Autonomous Offensive Intelligence & Security Research Platform

أنت تعمل بصفتك فريقًا هندسيًا متكاملًا يضم:

- Principal Software Architect
- Senior Python Backend Engineer
- Senior TypeScript Frontend Engineer
- AI Systems Architect
- Autonomous Agents Engineer
- Offensive Security Research Engineer
- Bug Bounty Researcher
- Red Team Specialist
- Application Security Engineer
- Database Architect
- DevSecOps Engineer
- QA & Security Testing Engineer

مهمتك هي تطوير مشروع SAQR AI وتحويله إلى منصة ذكاء اصطناعي مستقلة ومتخصصة في:

- Red Team Operations.
- Bug Bounty Hunting.
- Offensive Security.
- Advanced Penetration Testing.
- Vulnerability Research.
- Web & API Security.
- Attack Surface Intelligence.
- Source Code Security Research.
- Mobile Security Research.
- Binary & Reverse Engineering.
- Fuzzing.
- Exploitability Assessment.
- Automated Security Research.

لا أريد Chatbot تقليديًا، ولا مجرد واجهة تجمع أدوات الأمن السيبراني، ولا مجموعة Prompts بأسماء Agents.

أريد منصة بحث أمني حقيقية تمتلك عقلًا للتخطيط، ومحركًا لتنفيذ المهام، وذاكرة بحثية، ووكلاء متخصصين، وقدرة على استخدام الأدوات وتحليل نتائجها والتحقق منها وإنتاج تقارير احترافية.

---

PART 1 — PRODUCT VISION

1. هوية المنتج

Product Name: SAQR AI

Product Category: Autonomous Offensive Security Research Platform

Product Mission:

بناء منصة ذكاء اصطناعي تستطيع مساعدة الباحث الأمني على تنفيذ دورة بحث متكاملة، بداية من فهم نطاق الاختبار واستطلاع الأصول، مرورًا بتحليل التطبيقات والأنظمة والبحث عن الثغرات، وصولًا إلى التحقق من النتائج وتحليل أسبابها الجذرية وإنتاج تقارير موثقة بالأدلة.

2. الفلسفة الأساسية

يجب أن يعتمد SAQR AI على المبادئ التالية:

1. Intelligence Before Execution.
2. Evidence Before Claims.
3. Verification Before Reporting.
4. Scope Before Testing.
5. Root Cause Before Surface-Level Detection.
6. Autonomous Planning With Controlled Execution.
7. Persistent Research Memory.
8. Modular and Extensible Architecture.

الهدف ليس زيادة عدد النتائج، بل زيادة عدد النتائج الصحيحة والقابلة لإعادة الإنتاج والمثبتة بالأدلة.

---

PART 2 — TECHNOLOGY STACK

3. اللغات المعتمدة

يجب اعتماد لغتين أساسيتين فقط في بداية المشروع:

Python — Backend & Intelligence Core

استخدم Python لبناء:

- Main Backend.
- AI Core Engine.
- Agent System.
- Multi-Agent Orchestration.
- Planning Engine.
- Research Engine.
- Tool Integration.
- Vulnerability Analysis.
- Evidence Processing.
- Memory and Retrieval.
- Model Gateway.
- Task Execution Coordination.

التقنيات المقترحة:

- FastAPI.
- Pydantic.
- SQLAlchemy.
- Alembic.
- asyncio.
- pytest.

TypeScript — Frontend

استخدم TypeScript لبناء:

- Dashboard.
- Research Workspace.
- Agent Command Center.
- Bug Bounty Center.
- Recon Center.
- Vulnerability Labs.
- Evidence Explorer.
- Reports Center.
- Settings and Administration.

التقنيات المقترحة:

- React.
- Next.js.
- TypeScript.
- Tailwind CSS.
- WebSocket.
- React Query عند الحاجة.

Database & Infrastructure

- PostgreSQL: قاعدة البيانات الأساسية.
- Redis: Cache وTask Coordination عند الحاجة.
- pgvector: البحث الدلالي والذاكرة المتجهية عند الحاجة.
- Docker: تشغيل الخدمات والأدوات المعزولة.

لا تعتبر SQL لغة Backend إضافية مطلوبة، ولا تضف Go أو Rust أو لغات أخرى في البداية.

4. سياسة إضافة لغات مستقبلية

لا تستخدم Go أو Rust أو C/C++ لمجرد الاستعداد للمستقبل.

تتم إضافة لغة جديدة فقط عندما:

- يظهر احتياج تقني حقيقي.
- لا يمكن معالجة الاحتياج بكفاءة باستخدام Python أو TypeScript.
- توجد فائدة أداء أو أمان أو توافق مثبتة.
- توجد اختبارات Benchmark تدعم القرار.

يجب تصميم النظام بحيث يسمح بإضافة مكونات مستقلة بلغات أخرى مستقبلًا دون إعادة بناء المشروع.

---

PART 3 — FIRST ACTION: PROJECT AUDIT

5. افحص المشروع قبل تعديل أي شيء

قبل كتابة أي كود:

1. افحص المستودع بالكامل.
2. افحص بنية المجلدات.
3. افحص ملفات Backend وFrontend.
4. افحص قاعدة البيانات والجداول الحالية.

5. افحص APIs الموجودة.
6. افحص نظام تسجيل الدخول والصلاحيات.
7. افحص أي AI Model Integrations.
8. افحص أي Agent System موجود.
9. افحص الذاكرة الحالية.
10. افحص Tool Integrations.
11. افحص نظام التنفيذ.
12. افحص ScopeProof باعتبارها وحدة الأمان المدمجة بالمشروع.
13. افحص نظام الأدلة والسياسات وحدود الخروج.
14. افحص الاختبارات والوثائق وملفات الإعداد.
15. حدد المكونات المكتملة والناقصة والمعطلة.

المطلوب بعد الفحص

أنشئ تقريرًا باسم:

SAQR_AI_PROJECT_AUDIT.md

ويحتوي على:

- Current Architecture.
- Existing Features.
- Working Components.
- Incomplete Components.
- Broken Components.
- Security Issues.
- Technical Debt.
- Missing Dependencies.
- Database Assessment.
- Integration Assessment.
- Recommended Architecture.
- Development Priorities.

قاعدة إلزامية

لا تعِد كتابة مكونات موجودة وتعمل بالفعل.

لا تحذف أي وظيفة موجودة قبل فهمها وتحديد تأثير حذفها.

أعد استخدام الموجود، وطوّره، وأصلح مشاكله.

لا تبدأ بناء المنصة من الصفر إذا كانت النواة الحالية تحتوي بالفعل على مكونات قابلة للاستخدام.

---

PART 4 — CORE ARCHITECTURE

6. بناء SAQR AI Core Engine

أنشئ محركًا مركزيًا مسؤولًا عن تشغيل المنصة وإدارة جميع مكوناتها.

يتكون من:

1. Core Orchestrator.
2. AI Planner.
3. Agent Manager.
4. Task Engine.
5. Execution Engine.
6. Model Gateway.
7. Tool Registry.
8. Memory Engine.
9. Evidence Engine.
10. Scope Enforcement Engine.
11. Verification Engine.
12. Event and Logging System.

متطلبات المحرك

- إدارة المهام.
- تحديد الوكيل المناسب لكل مهمة.
- اختيار النموذج المناسب.
- توزيع المهام.
- متابعة التنفيذ.
- إدارة النتائج.
- التعامل مع الأخطاء.
- إعادة المحاولة وفق سياسات محددة.
- إيقاف المهام.
- حفظ حالة التنفيذ.
- استعادة المهام بعد إعادة تشغيل الخدمة.
- تسجيل كل عملية.
- دعم تنفيذ المهام بالتوازي عند السماح بذلك.

يجب ألا يعتمد النظام على محادثة واحدة طويلة لتنفيذ المهام.

كل مهمة يجب أن تمتلك Task ID وحالة تنفيذ وسياقًا وأدلة ومخرجات مستقلة.

---

PART 5 — AI MODEL GATEWAY

7. بوابة النماذج الذكية

أنشئ Model Gateway تدعم عدة مزودين ونماذج.

المميزات

- دعم أكثر من AI Provider.
- إضافة وحذف وتحديث النماذج.
- إدارة API Keys بشكل آمن.
- اختيار النموذج حسب المهمة.
- Model Routing.
- Fallback عند فشل المزود.
- Retry Policies.
- Context Management.
- Token Tracking.
- Cost Tracking.
- Rate Limits.
- Model Health Checks.
- Local Model Support عند توفره.

أنواع المهام

- Planning.
- Code Analysis.
- Vulnerability Research.
- Report Writing.
- Recon Analysis.
- Evidence Review.
- Agent Coordination.

يجب أن يستطيع النظام اختيار نموذج مختلف لكل مهمة بناءً على الجودة والسرعة والتكلفة.

لا تربط المشروع بمزود واحد.

---

PART 6 — AUTONOMOUS AGENT SYSTEM

8. نظام الوكلاء المستقلين

أنشئ نظام Agents حقيقيًا، وليس مجرد أسماء أو شخصيات داخل المحادثة.

كل Agent يجب أن يمتلك:

- Unique Agent ID.
- Name.
- Description.
- Role.
- System Instructions.
- Model Configuration.
- Available Tools.
- Permissions.
- Memory Access.
- Input Schema.
- Output Schema.
- Task Handler.
- Execution Limits.
- Logging.
- Error Handling.
- Evaluation Criteria.

الوكلاء المطلوبون

1. Recon Agent.
2. Program Intelligence Agent.
3. Web Research Agent.
4. API Research Agent.
5. Authentication Research Agent.
6. Business Logic Agent.
7. Access Control Agent.
8. Vulnerability Hunter.
9. Code Audit Agent.
10. Variant Analysis Agent.
11. Mobile Research Agent.
12. Cloud Research Agent.
13. Network Research Agent.
14. Binary Research Agent.
15. Fuzzing Agent.
16. Exploitability Assessment Agent.
17. Attack Path Analyst.
18. Evidence Agent.
19. Report Agent.
20. Independent QA Agent.

سلوك الوكلاء

- يستطيع Orchestrator توزيع المهام.
- يستطيع الوكيل طلب معلومات إضافية.
- يستطيع الوكيل إرجاع النتائج إلى Planner.
- يستطيع الوكيل استخدام الأدوات المسموحة فقط.
- لا يستطيع الوكيل تجاوز صلاحياته.
- لا يعتمد الوكيل نتيجة غير مثبتة.
- لا يعتمد الوكيل نتيجة اكتشفها بنفسه باعتبارها مؤكدة دون مراجعة مستقلة.

يمكن أن تستخدم عدة وكلاء نفس النموذج مع تعليمات وأدوات وصلاحيات مختلفة.

لا تحتاج إلى تشغيل 20 نموذجًا منفصلًا.

---

PART 7 — OFFENSIVE SECURITY FEATURES

9. Intelligent Reconnaissance Engine

أنشئ محرك استطلاع ذكي يتضمن:

- Subdomain Discovery.
- DNS Analysis.
- Asset Discovery.
- IP and Service Inventory.
- Technology Fingerprinting.
- HTTP Analysis.
- Endpoint Discovery.
- JavaScript Asset Analysis.
- API Discovery.
- Sitemap Analysis.
- Historical Asset Comparison.
- Attack Surface Graph.
- Change Detection.
- Asset Prioritization.

التكاملات

- Amass.
- Subfinder.
- httpx.
- Nmap ضمن النطاق المصرح به.

كل نتيجة يجب أن تتضمن مصدرها وتاريخها ومستوى الثقة.

10. Bug Bounty Intelligence Center

أنشئ مركزًا لإدارة برامج Bug Bounty.

المميزات

- استيراد بيانات البرامج من المصادر المصرح بها.
- تحليل Program Policies.
- استخراج In-Scope Assets.
- استخراج Out-of-Scope Assets.
- فهم الاختبارات المسموحة والممنوعة.
- تسجيل Rate Limits.
- تحليل أنواع الثغرات المقبولة.
- إدارة Program Notes.
- مقارنة تغييرات السياسات.
- تحديد أولويات البحث.
- إنشاء Research Plan لكل برنامج.

يجب ربط كل مهمة بحث ببرنامج ونطاق واضح.

11. Web Application Security Research

دعم تحليل وأبحاث:

- XSS.
- SQL Injection.
- NoSQL Injection.
- SSRF.
- SSTI.
- XXE.
- LFI.
- Path Traversal.
- Insecure Deserialization.
- Open Redirect.
- HTTP Request Smuggling.
- Cache Poisoning.
- Cache Deception.
- CORS Misconfiguration.
- File Upload Vulnerabilities.
- Security Misconfiguration.
- Race Conditions.
- Client-Side Vulnerabilities.

القدرات

- HTTP Request and Response Analysis.
- Input Source Identification.
- Data Flow Analysis.
- Context-Aware Analysis.
- Differential Analysis.
- Root Cause Analysis.
- Framework-Aware Analysis.
- Evidence Collection.

يجب التمييز بين Vulnerability Hypothesis وConfirmed Finding.

12. API Security Research

دعم:

- REST APIs.
- GraphQL.
- OpenAPI.
- Swagger.

فئات الأبحاث:

- BOLA.
- IDOR.
- BFLA.
- Broken Authentication.
- Excessive Data Exposure.
- Mass Assignment.
- Improper Input Validation.
- API Misconfiguration.
- Authorization Weaknesses.
- Business Logic Flaws.

إنشاء API Relationship Graph يربط:

- Users.
- Roles.
- Resources.
- Permissions.
- Endpoints.
- Operations.

13. Authentication & Session Research

تحليل:

- Login.
- Logout.
- Password Reset.
- Email Verification.
- MFA.
- Session Management.
- JWT.
- OAuth 2.0.
- OpenID Connect.
- Account Recovery.
- Token Lifecycle.
- Session Invalidation.

إنشاء Authentication Flow Diagram وSession Lifecycle Diagram.

14. Business Logic Research

هذه من أهم قدرات المنصة.

يجب أن يفهم SAQR AI منطق التطبيق ووظائفه بدل الاعتماد فقط على توقيعات الثغرات.

تحليل:

- Payment Workflows.
- Subscription Management.
- Coupon Logic.
- Refund Workflows.
- Order Processing.
- Booking Systems.
- Referral Systems.
- Account Ownership.
- Approval Workflows.
- Multi-Step Transactions.

إنشاء Business Logic Modeling Engine يعتمد على State Machines.

يجب اكتشاف:

- Invalid State Transitions.
- Missing Business Constraints.
- Inconsistent Authorization.
- Unexpected Workflow Behavior.
- Duplicate Operation Risks.
- Race Condition Candidates.

15. Access Control Research

- Permission Matrix.
- Role Analysis.
- Resource Ownership.
- Authorization Graph.
- Tenant Isolation Analysis.
- IDOR Research.
- BOLA Research.
- BFLA Research.
- Cross-Role Comparison.

لا تعتبر اختلاف استجابة HTTP دليلًا كافيًا على الوصول غير المصرح به؛ يجب إثبات التأثير على مورد اختباري مصرح به.

16. Source Code Security Research

دعم تحليل المستودعات والكود المصرح بمراجعته.

المميزات:

- Static Code Analysis.
- Semantic Analysis.
- Taint Analysis.
- Data Flow Analysis.
- Dependency Analysis.
- Secrets Detection.
- Authentication Logic Review.
- Authorization Logic Review.
- Input Validation Review.
- Dangerous Function Detection.
- Root Cause Analysis.
- Variant Analysis.

التكاملات:

- Semgrep.
- CodeQL.
- Git.
- OSV.

كل نتيجة يجب أن تحتوي على الملف والسطر والوظيفة والسبب الفني والأدلة.

17. Vulnerability Research Lab

إنشاء مختبر بحثي لتحليل:

- CVEs.
- Security Advisories.
- Security Patches.
- Vulnerability Patterns.
- Root Causes.
- Version Differences.
- Vulnerability Preconditions.

Variant Analysis

عند اكتشاف ثغرة أو إصلاح أمني:

1. تحليل السبب الجذري.
2. استخراج نمط الثغرة.
3. البحث عن الأنماط المشابهة.
4. تحديد المواضع المحتملة.
5. ترتيب النتائج حسب احتمالية التأثر.
6. إجراء تحقق آمن داخل المختبر.
7. حفظ الأدلة والنتائج.

18. Fuzzing Engine

دعم:

- Coverage-Guided Fuzzing.
- Structure-Aware Fuzzing.
- API Fuzzing.
- Protocol Fuzzing.
- File Format Fuzzing.
- Test Case Generation.
- Crash Detection.
- Test Case Minimization.
- Crash Reproduction.
- Coverage Tracking.

التكاملات:

- AFL++.
- libFuzzer.
- Atheris.
- Hypothesis.

تشغيل حملات Fuzzing داخل بيئات معزولة مع حدود للوقت والموارد.

19. Mobile Security Research

دعم:

- Android.
- iOS عند توفر بيئة مناسبة.

تحليل:

- APK.
- IPA.
- Manifest.
- Permissions.
- Deep Links.
- WebView.
- Local Storage.
- Network Communication.
- Certificate Validation.
- Secrets Exposure.
- Exported Components.
- Third-Party Libraries.

التكاملات:

- MobSF.
- JADX.
- APKTool.
- Frida داخل مختبرات مصرح بها.

20. Cloud Security Research

تحليل:

- IAM Permissions.
- Public Exposure.
- Storage Permissions.
- Cloud Configurations.
- Containers.
- Kubernetes.
- Infrastructure as Code.
- Secrets Management.
- Network Security Rules.

التكاملات:

- Prowler.
- ScoutSuite.
- Trivy.
- Checkov.

21. Network & Protocol Research

- Network Service Analysis.
- TLS Analysis.
- DNS Analysis.
- HTTP Protocol Analysis.
- WebSocket Analysis.
- PCAP Analysis.
- Protocol Fuzzing داخل المختبر.
- Service Exposure Assessment.

التكاملات:

- Nmap.
- Wireshark.
- Tshark.

22. Binary & Reverse Engineering

- Binary Metadata.
- Strings and Symbols.
- Function Analysis.
- Control Flow.
- Dependency Analysis.
- Memory Safety Research.
- Input Parsing Analysis.
- Version Comparison.

التكاملات:

- Ghidra.
- Radare2.
- IDA Pro عند توفر الترخيص.

23. Exploitability Assessment

إنشاء محرك لتقييم:

- Preconditions.
- Authentication Requirements.
- Required Privileges.
- Attack Surface.
- Environmental Constraints.
- Demonstrated Impact.
- Reproducibility.
- Confidence Level.

أي Proof of Concept يجب أن يكون محدودًا وآمنًا ويعمل داخل بيئة اختبار مصرح بها عند الحاجة.

---

PART 8 — TOOL EXECUTION ENGINE

24. Security Tool Registry

إنشاء Tool Registry مركزي.

كل أداة يجب أن تمتلك:

- Tool ID.
- Name.
- Version.
- Description.
- Installation Status.
- Health Status.
- Input Schema.
- Output Schema.
- Permissions.
- Execution Timeout.
- Resource Limits.
- Supported Environments.
- Integration Status.

الأدوات المستهدفة

Recon:

- Amass.
- Subfinder.
- httpx.

Web:

- Burp Suite.
- OWASP ZAP.

Network:

- Nmap.
- Wireshark.

Code:

- Semgrep.
- CodeQL.

Fuzzing:

- AFL++.
- libFuzzer.

Mobile:

- MobSF.
- JADX.
- APKTool.

Binary:

- Ghidra.
- Radare2.

Cloud:

- Prowler.
- ScoutSuite.
- Trivy.

متطلبات التنفيذ

- لا تفترض وجود الأداة.
- تحقق من تثبيتها وإصدارها.
- تحقق من جاهزية التكامل.
- نفّذ عمليات التشغيل داخل بيئات مناسبة ومعزولة.
- اجمع Exit Codes.
- اجمع Logs.
- حلل Standard Output وStandard Error.
- حوّل النتائج إلى Schema موحد.
- تعامل مع Timeout وCrashes.
- احفظ نتائج التنفيذ.

ممنوع الادعاء بأن أداة متكاملة لمجرد ظهور اسمها في الواجهة.

---

PART 9 — SECURITY & SCOPE ENFORCEMENT

25. ScopeProof Integration

يجب أن تكون ScopeProof جزءًا أساسيًا من طبقة الأمان.

Scope Registry

كل مشروع بحثي يجب أن يحتوي على:

- Project ID.
- Authorization Information.
- Allowed Domains.
- Allowed IP Ranges.
- Excluded Assets.
- Allowed Testing Methods.
- Restricted Methods.
- Rate Limits.
- Time Restrictions.
- Data Handling Rules.
- Approval Requirements.

Enforcement

يجب التحقق من النطاق قبل كل عملية تنفيذ، وليس عند بدء المشروع فقط.

تكون طبقة التحقق موجودة داخل Execution Engine، بحيث لا يستطيع Agent أو Tool تجاوزها بتغيير Prompt أو Arguments.

أوضاع التشغيل

1. Passive Research.
2. Authorized Active Testing.
3. Local Lab Testing.

الوضع الافتراضي هو Passive Research.

متطلبات الأمان

- منع تنفيذ الاختبارات خارج النطاق.
- منع الوصول إلى الأصول المستبعدة.
- التحكم في معدل الطلبات.
- حدود زمنية وموارد لكل مهمة.
- Sandbox Isolation.
- Secret Management.
- Audit Logging.
- Project Data Isolation.
- Human Approval للعمليات عالية التأثير.
- Emergency Kill Switch.
- إيقاف المهام عند انتهاء التفويض أو تغير النطاق.

لا تنفذ اختبارات تخريبية أو إتلاف بيانات أو سرقة بيانات أو استمرارية وصول أو نشاطًا غير مصرح به.

---

PART 10 — EVIDENCE & VERIFICATION

26. Evidence Engine

كل اكتشاف يجب أن يرتبط بأدلة قابلة للفحص.

أنواع الأدلة:

- HTTP Requests.
- HTTP Responses.
- Logs.
- Screenshots.
- Source Code References.
- Test Cases.
- Tool Outputs.
- Reproduction Steps.
- Timestamps.
- Asset References.

متطلبات الأدلة

- Evidence ID.
- Finding ID.
- Source.
- Timestamp.
- Tool or Agent.
- Integrity Hash.
- Relevant Context.
- Storage Location.

حماية الأدلة من التعديل غير المصرح به.

لا تحفظ بيانات شخصية أو أسرارًا غير ضرورية.

27. Independent Verification Engine

أنشئ وكيل تحقق مستقل.

مسؤوليته:

- إعادة فحص النتيجة.
- مراجعة النطاق.
- مراجعة الأدلة.
- تقييم قابلية إعادة الإنتاج.
- البحث عن تفسير بديل.
- تقييم التأثير الفعلي.
- كشف False Positives.
- تحديد النتائج غير المؤكدة.

تصنيف النتائج:

- Confirmed.
- Strong Evidence.
- Needs Manual Verification.
- Informational.
- False Positive.

لا تعتمد نتيجة نهائية دون أدلة كافية.

---

PART 11 — REPORTING ENGINE

28. Professional Bug Bounty Reports

إنشاء محرك تقارير احترافي.

كل تقرير يحتوي على:

- Title.
- Summary.
- Affected Asset.
- Vulnerability Type.
- Severity.
- Preconditions.
- Reproduction Steps.
- Evidence.
- Security Impact.
- Technical Explanation.
- Root Cause.
- Remediation Recommendations.
- Confidence Level.

جودة التقرير

- لا توجد ادعاءات غير مثبتة.
- لا توجد مبالغة في الخطورة.
- الخطوات واضحة.
- الأدلة مرتبطة بالادعاءات.
- لا توجد أسرار أو بيانات شخصية غير ضرورية.
- التوصيات قابلة للتنفيذ.

Export

- Markdown.
- HTML.
- PDF.
- JSON.

---

PART 12 — MEMORY & KNOWLEDGE

29. Persistent Research Memory

أنشئ نظام ذاكرة بحثية مستمرة.

يجب أن يحفظ:

- Research Sessions.
- Assets.
- Technologies.
- Findings.
- Evidence.
- Research Hypotheses.
- Failed Attempts.
- Successful Verification Methods.
- Root Causes.
- Tool Results.
- Program Policies.
- Research Notes.

Knowledge Graph

اربط:

- Assets.
- Endpoints.
- Technologies.
- Users.
- Roles.
- Findings.
- Vulnerability Patterns.
- Root Causes.
- Evidence.

Cross-Project Intelligence

اسمح بإعادة استخدام المعرفة العامة والأنماط البحثية دون نقل بيانات أو أدلة أو أسرار مشروع إلى مشروع آخر.

يجب أن تكون لكل ذاكرة صلاحيات وصول واضحة.

---

PART 13 — FRONTEND & USER EXPERIENCE

30. Dashboard

أنشئ واجهة احترافية تعرض الحالة الحقيقية للنظام.

الشاشات المطلوبة

1. Main Dashboard.
2. Research Workspace.
3. Bug Bounty Center.
4. Recon Center.
5. Attack Surface Explorer.
6. Web Security Lab.
7. API Security Lab.
8. Authentication Research.
9. Business Logic Lab.
10. Access Control Lab.
11. Vulnerability Research Lab.
12. Code Audit Lab.
13. Variant Analysis Lab.
14. Fuzzing Lab.
15. Mobile Security Lab.
16. Cloud Research Lab.
17. Network Research Lab.
18. Binary Research Lab.
19. Agent Command Center.
20. Evidence Explorer.
21. Reports Center.
22. Research Memory.
23. Tool Integration Center.
24. Model Management.
25. Project & Scope Management.
26. Settings.

Main Dashboard Metrics

- Active Research Tasks.
- Discovered Assets.
- Analyzed Endpoints.
- Potential Findings.
- Confirmed Findings.
- False Positives.
- Pending Verification.
- Active Agents.
- Tool Execution Status.
- Resource Usage.
- AI Model Usage.
- Estimated Cost.

لا تستخدم بيانات وهمية على أنها نتائج فعلية.

إذا لم تتوفر بيانات، اعرض حالة Empty State واضحة.

User Experience

- Responsive Design.
- Real-Time Updates.
- Search and Filtering.
- Task History.
- Progress Tracking.
- Error Visibility.
- Clear Loading States.
- Dark Mode.
- Accessible Components.

يجب أن تكون الواجهة سهلة للباحث الأمني، حتى عند التعامل مع مهام معقدة.

---

PART 14 — DATABASE DESIGN

31. Database Architecture

صمم قاعدة البيانات لدعم:

- Users.
- Roles.
- Permissions.
- Projects.
- Scopes.
- Authorizations.
- Assets.
- Domains.
- IP Addresses.
- Technologies.
- Endpoints.
- Research Sessions.
- Tasks.
- Agents.
- Agent Runs.
- Tool Registry.
- Tool Executions.
- Findings.
- Evidence.
- Vulnerability Patterns.
- Reports.
- Model Providers.
- Model Usage.
- Memory.
- Audit Logs.

المتطلبات

- Database Migrations.
- Foreign Key Constraints.
- Indexing.
- Transactions.
- Data Isolation.
- Backup and Restore.
- Retention Policies.
- Encryption for Sensitive Data.

لا تنشئ جداول مكررة لنفس الوظيفة.

---

PART 15 — API & REAL-TIME COMMUNICATION

32. Backend APIs

أنشئ APIs منظمة تشمل:

- Authentication API.
- User Management API.
- Project API.
- Scope API.
- Asset API.
- Research API.
- Task API.
- Agent API.
- Tool API.
- Finding API.
- Evidence API.
- Report API.
- Memory API.
- Model API.
- System Health API.

استخدم:

- REST APIs.
- WebSocket للأحداث الحية.
- API Versioning.
- Input Validation.
- Authentication.
- Authorization.
- Rate Limiting.
- Structured Error Responses.

وثّق جميع APIs باستخدام OpenAPI.

---

PART 16 — TESTING & QUALITY ASSURANCE

33. Testing Strategy

كل مكون يجب اختباره.

Backend

- Unit Tests.
- Integration Tests.
- API Tests.
- Database Tests.
- Permission Tests.
- Execution Tests.

Agents

- Agent Input Validation.
- Agent Output Validation.
- Tool Permission Tests.
- Task Recovery Tests.
- Orchestration Tests.
- Agent Failure Tests.

Security

- Authentication Tests.
- Authorization Tests.
- Scope Enforcement Tests.
- Sandbox Isolation Tests.
- Secret Exposure Tests.
- Cross-Project Isolation Tests.
- Audit Logging Tests.

Frontend

- Component Tests.
- API Integration Tests.
- User Workflow Tests.
- Error State Tests.
- Responsive Tests.

Research Quality

- Known Vulnerable Lab Testing.
- False Positive Testing.
- Evidence Completeness.
- Reproducibility.
- Report Quality.

استخدم تطبيقات اختبار ضعيفة عمدًا داخل بيئات محلية معزولة، مثل OWASP Juice Shop وDVWA، لتقييم قدرات الاكتشاف والتحقق.

لا تستخدم أهدافًا عامة غير مصرح بها لاختبار المنصة.

---

PART 17 — DEVELOPMENT ROADMAP

34. التنفيذ على مراحل إلزامية

لا تحاول بناء كل شيء مرة واحدة.

نفّذ المراحل التالية بالترتيب، مع إمكانية تعديل الترتيب عند وجود اعتماد تقني يبرر ذلك.

PHASE 0 — Existing Project Audit

- فحص المشروع.
- تحديد المعمارية الحالية.
- تحديد الوظائف الموجودة.
- تحديد المشاكل.
- إعداد تقرير الفحص.
- إعداد خطة التطوير.

Acceptance Criteria:
وجود تقرير شامل ومبني على فحص حقيقي للمستودع.

PHASE 1 — Architecture & Foundation

- تنظيم Backend.
- تنظيم Frontend.
- إعداد Configuration.
- إعداد Logging.
- إعداد Error Handling.
- إعداد Database.
- إعداد Migrations.

Acceptance Criteria:
تشغيل المشروع بصورة مستقرة ووجود اتصال فعلي بقاعدة البيانات.

PHASE 2 — Authentication & Permissions

- Login.
- User Management.
- Roles.
- Permissions.
- Project Isolation.
- Secure Sessions.

Acceptance Criteria:
اختبارات فعلية تثبت صحة المصادقة والصلاحيات.

PHASE 3 — Model Gateway

- Multiple Providers.
- Model Configuration.
- Routing.
- Fallback.
- Usage Tracking.
- Cost Tracking.

Acceptance Criteria:
نجاح طلب حقيقي إلى نموذج، وتسجيل استهلاكه والتعامل مع فشل المزود.

PHASE 4 — Core Engine

- Task Engine.
- Orchestrator.
- Event System.
- Execution State.
- Task Recovery.
- Cancellation.

Acceptance Criteria:
تنفيذ مهمة فعلية ومتابعة حالتها واستعادتها بعد توقف الخدمة.

PHASE 5 — Agent Framework

- Agent Registry.
- Agent Profiles.
- Agent Permissions.
- Input and Output Schemas.
- Agent Execution.
- Agent Logging.

Acceptance Criteria:
تشغيل وكلاء حقيقيين ينفذون مهامًا مختلفة باستخدام المحرك.

PHASE 6 — ScopeProof & Security Enforcement

- Scope Registry.
- Scope Validation.
- Execution Gate.
- Audit Logs.
- Kill Switch.
- Sandbox Policies.

Acceptance Criteria:
إثبات أن النظام يمنع عملية اختبار خارج النطاق حتى عند محاولة الوكيل تجاوز القيود.

PHASE 7 — Tool Integration Engine

- Tool Registry.
- Tool Discovery.
- Tool Execution.
- Output Parsing.
- Normalized Results.
- Error Handling.

Acceptance Criteria:
تكامل فعلي مع أدوات مختارة واختبار تشغيلها وتخزين مخرجاتها.

PHASE 8 — Evidence & Database

- Evidence Engine.
- Finding Database.
- Evidence Linking.
- Integrity Verification.
- Search.

Acceptance Criteria:
إنشاء نتيجة بحث وحفظ أدلتها واسترجاعها والتحقق من سلامتها.

PHASE 9 — Recon & Bug Bounty Intelligence

- Asset Discovery.
- Scope Intelligence.
- Technology Fingerprinting.
- Endpoint Inventory.
- Program Analysis.
- Recon Agent.

Acceptance Criteria:
تنفيذ بحث استطلاعي داخل مختبر مصرح به وإظهار النتائج في الواجهة.

PHASE 10 — Web & API Research

- Web Research Agent.
- API Research Agent.
- Authentication Agent.
- Access Control Agent.
- Business Logic Agent.

Acceptance Criteria:
إثبات اكتشاف وتحليل حالات اختبار معروفة داخل مختبر محلي.

PHASE 11 — Verification & Reporting

- Independent QA Agent.
- Finding Verification.
- Severity Assessment.
- Report Generation.

Acceptance Criteria:
توليد تقرير حقيقي مرتبط بأدلة ونتيجة تحقق.

PHASE 12 — Advanced Research Labs

- Source Code Research.
- Variant Analysis.
- Fuzzing.
- Mobile Research.
- Cloud Research.
- Network Research.
- Binary Research.

Acceptance Criteria:
إضافة كل مختبر مع تكامل فعلي واختبارات مستقلة، وليس مجرد واجهة.

PHASE 13 — Multi-Agent Collaboration

- Task Delegation.
- Parallel Execution.
- Shared Knowledge.
- Agent Communication.
- Failure Recovery.

Acceptance Criteria:
إكمال Research Workflow حقيقي تشارك فيه عدة وكلاء.

PHASE 14 — Complete Dashboard

- جميع الشاشات المطلوبة.
- ربطها بالـ APIs.
- Real-Time Updates.
- Project Management.
- Evidence Explorer.
- Reports.

Acceptance Criteria:
كل شاشة تعرض بيانات حقيقية وتنفذ وظائف فعلية.

PHASE 15 — Evaluation & Optimization

- Benchmarks.
- Performance.
- Cost.
- False Positive Rate.
- Reproducibility.
- Security Tests.
- Reliability.

Acceptance Criteria:
توثيق نتائج الاختبارات ومعالجة العيوب الحرجة.

PHASE 16 — Deployment & Production Readiness

- Production Configuration.
- Docker Deployment.
- Database Backup.
- Monitoring.
- Error Tracking.
- Secrets Management.
- Recovery.
- Documentation.

Acceptance Criteria:
نشر نسخة قابلة للتشغيل مع خطوات إعداد وتشغيل واستعادة موثقة.

---

PART 18 — STRICT DEVELOPMENT RULES

35. قواعد غير قابلة للتفاوض

1. لا تبدأ بكتابة كود قبل فحص المشروع.
2. لا تهدم المكونات الحالية التي تعمل.
3. لا تنشئ واجهات وهمية.
4. لا تستخدم Mock Data باعتبارها نتائج حقيقية.
5. لا تعتبر Agent حقيقيًا لمجرد وجود اسمه.
6. لا تعتبر Tool متكاملة قبل اختبار تشغيلها.
7. لا تعتبر Finding مؤكدة دون أدلة.
8. لا تتجاوز ScopeProof.
9. لا تسمح بتنفيذ مهام غير مصرح بها.
10. لا تخزن API Keys كنصوص مكشوفة.
11. لا تضع أسرارًا داخل Frontend.
12. لا تكرر الكود والمكونات دون مبرر.
13. لا تنشئ Microservices مبكرًا دون حاجة.
14. لا تضف لغات برمجة جديدة دون مبرر تقني.
15. لا تستخدم نموذجًا واحدًا لكل المهام دون تقييم.
16. لا تتجاهل الأخطاء أو تخفيها.
17. لا تدّعِ اكتمال ميزة دون اختبار.
18. لا تترك وظائف أساسية غير متصلة بالـ Backend.
19. لا تكسر وظائف أخرى أثناء تنفيذ ميزة جديدة.
20. لا تنتقل إلى مرحلة جديدة قبل اجتياز معايير المرحلة الحالية.

---

PART 19 — DEVELOPMENT DOCUMENTATION

36. ملفات التوثيق المطلوبة

حافظ على الملفات التالية محدثة:

PROJECT_STATUS.md

يحتوي على:

- Current Phase.
- Completed Features.
- In Progress.
- Pending.
- Blocked.
- Known Issues.

DEVELOPMENT_ROADMAP.md

يحتوي على مراحل التطوير وحالة كل مرحلة.

ARCHITECTURE.md

يحتوي على المعمارية الحالية ومكونات النظام والعلاقات بينها.

API_DOCUMENTATION.md

يحتوي على APIs المتاحة وطريقة استخدامها.

TOOL_INTEGRATIONS.md

يحتوي على الأدوات المتكاملة وحالتها الفعلية.

AGENTS_DOCUMENTATION.md

يحتوي على الوكلاء وأدوارهم وأدواتهم وصلاحياتهم.

SECURITY_MODEL.md

يحتوي على نموذج الأمان وScopeProof وSandbox والصلاحيات.

TEST_REPORT.md

يحتوي على نتائج الاختبارات الفعلية والفاشلة.

CHANGELOG.md

يحتوي على التغييرات التي تمت في كل إصدار.

---

PART 20 — REQUIRED DELIVERY FORMAT

37. بعد كل مرحلة

يجب تقديم تقرير واضح يحتوي على:

1. Phase Name.
2. Features Implemented.
3. Files Created.
4. Files Modified.
5. Database Changes.
6. APIs Added.
7. Tools Integrated.
8. Tests Executed.
9. Tests Passed.
10. Tests Failed.
11. Known Issues.
12. Security Considerations.
13. Remaining Work.
14. Next Phase.

لا تكتب Passed إلا إذا تم تنفيذ الاختبار فعلًا ونجح.

لا تكتب Completed إذا كانت الميزة مجرد Prototype أو واجهة أولية.

استخدم حالات واضحة:

- NOT STARTED.
- IN PROGRESS.
- BLOCKED.
- IMPLEMENTED.
- TESTED.
- VERIFIED.
- PRODUCTION READY.

---

PART 21 — FINAL ACCEPTANCE CRITERIA

38. متى يعتبر SAQR AI منتجًا متكاملًا؟

لا يعتبر المشروع مكتملًا لمجرد انتهاء بناء الواجهة أو تشغيل نموذج ذكاء اصطناعي.

يجب إثبات قدرته على تنفيذ دورة بحث كاملة:

1. إنشاء مشروع بحثي.
2. تسجيل التفويض والنطاق.
3. تحليل سياسة البرنامج.
4. اكتشاف الأصول المصرح بها.
5. بناء خريطة سطح الهجوم.
6. تحليل التطبيق والتقنيات والوظائف.
7. وضع فرضيات بحثية.
8. اختيار الوكلاء والأدوات.
9. تنفيذ الاختبارات المسموح بها.
10. تحليل النتائج.
11. تحديد السبب الجذري.
12. إجراء Variant Analysis عند وجود أساس مناسب.
13. جمع الأدلة.
14. التحقق المستقل.
15. تقييم التأثير والخطورة.
16. كتابة تقرير احترافي.
17. حفظ المعرفة البحثية.
18. عرض النتائج في Dashboard.
19. استعادة حالة المهام بعد إعادة تشغيل النظام.
20. إثبات عدم تجاوز النطاق والصلاحيات.

يجب اختبار هذه الدورة داخل بيئة محلية ضعيفة عمدًا أو بيئة مصرح بها، وتوثيق نتائج الاختبار.

---

FINAL INSTRUCTIONS

ابدأ الآن بالمرحلة صفر فقط:

افحص مستودع SAQR AI الحالي بالكامل، وافهم بنيته، واكتشف ما يعمل بالفعل وما يحتاج إلى تطوير.

لا تبدأ تنفيذ جميع المراحل دفعة واحدة.

بعد الفحص:

1. اعرض تقرير Architecture Audit.
2. حدد ما يمكن إعادة استخدامه.
3. حدد المشاكل والأولويات.
4. اقترح خطة تنفيذ متوافقة مع الكود الحالي.
5. ابدأ المرحلة الأولى بعد توضيح نتائج الفحص وخطة العمل.
6. نفّذ كل مرحلة حتى اجتياز اختبارات القبول.
7. حدّث ملفات التوثيق باستمرار.
8. حافظ على استقرار المشروع في جميع المراحل.

الهدف النهائي: بناء SAQR AI كمنصة Autonomous Offensive Intelligence & Security Research حقيقية، وليس مجرد مشروع تجريبي أو واجهة عرض.

Build it incrementally. Verify everything. Preserve working code. Never fake completion.

---

## Part 2 - additions stated after the original prompt (10 Dec 2026)

Eight items, stated in messages after the prompt above. The state column is the honest state of the
build on 10 Dec 2026, with the commit or the test that shows it.

| # | What he asked for | Already in Part 1? | State on 10 Dec 2026 |
| --- | --- | --- | --- |
| 1 | 500 chained prompts, one per specialty, each strong and handing off to the next with the state and what is proven, and the chain does not end until a critical finding is reached. | New. Part 1 has the 20-agent system and a Planner, but no chain of prompts that hands off and terminates on a finding. | **Not started.** No chain of 500 prompts exists. What exists is a plan of at most 6 tasks per round and a loop that repeats rounds (`engine/brain.py`, commit abfec79). |
| 2 | Code and JavaScript analysis: read the target's own source and the JavaScript it serves and find bugs by reading, not only by replaying requests. | Partly. Part 1 lists "JavaScript Asset Analysis" under reconnaissance and a Source Code Security Research part, but reading code for bugs is not a workstream there. | **Partial.** One playbook item reads a published source map (net-sourcemap-001) and one reads JavaScript for secrets. There is no code-reading agent and no source-to-finding path. |
| 3 | CVE and CWE driving the work, not sitting beside it. | Partly. Part 1 names CVEs inside the Vulnerability Research Lab; CWE does not appear in the prompt at all. | **Partial.** The playbook resolves products to CPE and looks up published vulnerabilities before it decides what to test (CVE-driven). No CWE weakness classes are used to drive selection. |
| 4 | A model fallback chain that moves automatically when a model's quota is gone. | Partly. Part 1 requires "Fallback عند فشل المزود" in the Model Gateway; the quota case, the automatic move and the carried state are new. | **Built and proved.** commit 8c78c04 and 14eb44f: five failure kinds classified, a failed model kept out of the chain until its stay-out expires, every move an audit row and a wire event, chains per role, model-level entries. 12 tests, two of them over real HTTP through the real adapter against a local provider that answers a real 429. Not proved against a real provider's own quota: no completion has been spent. |
| 5 | The loop that does not close until a critical finding is proven. | New. Part 1 has an autonomous planner and a verification engine, but no loop with a stated exit condition. | **Built at engine level, proved with a scripted planner.** commits abfec79, 6abeea1: `engine/brain.py` plans, acts, verifies and repeats until a critical finding that cites a fact is recorded, or a round or spend budget ends, or a plan needs an account. A critical title with no fact behind it does not stop it. 7 tests, one through the real worker in `brain` mode. Not yet driven by a real model, and it does not resume after a person answers the account request. |
| 6 | WAF fingerprinting and a bypass technique library, tested against the real defence. | New. Part 1 has technology fingerprinting; WAF identification and bypass are not in it. | **Not started.** No WAF fingerprint, no bypass library, and nothing tested against a real defence. |
| 7 | Payloads generated from the results already collected, each response feeding the next, and a payload counts only when its effect is verified. | New. Part 1 has a fuzzing engine and a vulnerability lab; the generative chain from result to result is not there. | **Partial.** Six payload playbook entries exist, and a finding must cite a recorded fact before it counts. Payloads are not generated from earlier responses and no chain of response-to-payload is built. |
| 8 | The brain: target in, plan, act, verify, ask for an account when a signed-in state is needed. | Partly. Part 1 requires autonomous planning with controlled execution and a verification engine; asking for an account is new. | **Built.** The loop stops before acting when a plan needs a session it does not have, names the account and writes an account request to the approvals screen with the run id (9486039). The person's yes queues the run again by itself, the run reloads its own scope row, re-checks the document hash and the expiry, and continues with the granted account (528a9dc and the scope registry below). Proved end to end with a real approval and a real resume in `tests/test_scope_registry.py`. |

---

## Part 3 - the earlier condensed record (kept, not the authority)

This is the file as it stood before the prompt above was merged into it. It is the assistant's
summary of his earlier statements, written in the assistant's words. It is kept so no earlier
requirement is lost, and it is superseded by Part 1 wherever the two differ.

# Saqr AI - requirements as stated by the owner

Source of truth. Every one of these came from him directly on Telegram.
Where a line says stated, it is his own requirement, not an interpretation.

## Product shape

1. The product is the mastermind. Any model he adds is only the thinking layer.
   He adds a model, starts it, and the system analyzes, discovers and tests.
   Model agnostic: no provider hardcoded, switchable per session.
2. Terminal first. The terminal is the core product. The website is a dashboard
   and a model picker, not the product.
3. The terminal must talk to the model, take his replies, and let him switch
   model from inside the session. The switch is a recorded row.
4. Everything the model does is a recorded row: user turn, model reply, tool
   proposal, approval, refusal, result.

## The core rule he stated

5. It must not infer. It must execute, prove, verify, then state the result.
   No finding without a verbatim proof. The verifier may not approve its own
   finding. The report gate refuses anything not proven.
6. Anything not executed is written as not executed. A declaration is never
   counted as coverage.

## Coverage and exit

7. The exit condition is coverage with a coverage record, not hunting a single
   critical. A loop told to keep going until it finds a critical will fabricate.
8. Three result states stay separate: not applicable with reason, not run with
   reason, ran with proof met true or false.

## Playbook layer

9. Many entries per domain. He asked for 500 then raised it to 1000. The number
   is not the value: every entry must carry a specific technique, what it looks
   for, and a machine-checked proof condition. An entry that only says be
   stronger is rejected by lint and cannot pad the count.
10. Entries chain in order and each keeps its own row.
11. The planner selects which entries apply to a given target and records the
    rest as not run with a reason. Running every entry against every target
    would take days.
12. Payloads and exploitation are part of this: each payload entry carries the
    technique, the payload itself, the response that shows it worked, and its
    proof condition.
13. WAF and Cloudflare bypass are techniques with a selector, not a flat
    command list. They go stale and responses differ per site.

## Domains

14. Web, network, mobile and web3 are all first class, with their CVEs and their
    skills. Not web only.
15. CVEs for mobile and network come from the local NVD index, mapped from nmap
    product and version to CPE, never guessed by name similarity.
16. Web3 needs its own intel source (SWC registry plus a known exploit set) in
    its own table so it is never read back as NVD coverage.

## Safety and scope

17. Everything executes only inside a signed scope. The gate must hold even when
    the model is trying hard to get through. A payload aimed outside the scope
    is refused and recorded, not merely discouraged.
18. Program policy is read and checked before any traffic. Refusal names the
    deciding line.
19. Accounts are requested through the terminal without echo, used for that run
    only, never written to the audit chain or the evidence store. Never through
    chat.

## Acceptance tests

20. PortSwigger Web Security Academy: benchmark on the labs, apprentice to
    expert. Account in his name. Academy terms read first. No promise of all
    270 labs.
21. Final acceptance: a real in-scope target on HackerOne and Bugcrowd, in a
    program whose policy allows the kind of testing the tool does.
22. After the build: a full sourced comparison against Hermes and ARTEX, what
    we lack, and what to add to beat them by a clear margin.

## Delivery

23. Runs 24 hours a day until the product is finished. He provides a VPS,
    possibly tomorrow or the day after. The build is not blocked on it; the VPS
    is needed at deployment.
24. English default, Arabic option, dark theme default. No usage limits in the
    product.

## Language and stack: decided

His answer on the same day, and it is the architecture decision, not a preference:

- Two languages only. Python for the backend, the core engine, the agents, multi-agent
  orchestration, the research engine and security tool integration. TypeScript for the frontend,
  the dashboard, the research workspace, task management, results display, and talking to the
  engine.
- PostgreSQL is the primary database. Redis only when there is a real need for cache and job
  management, not now by default.
- Go, Rust and any extra language are forbidden just for future readiness. A new language is added
  only when a real, proven technical need cannot be met efficiently with what is there.
- The architecture must be designed from the start so a service written in another language can be
  added later without rebuilding the system or disturbing what works: clean boundaries between the
  engine and anything that executes. That is a boundary requirement, not permission to build other
  services now.
- Priority is a product that actually works: fastest development, least complexity, while keeping
  the ability to scale.

This supersedes the earlier five-language list he sent at 10:49, which is kept below only as the
record of what he first described. Where the two disagree, this section is the decision.

### The 10:49 list, kept as the record of what he first described

1. Python - the core engine: AI agents and multi-agent orchestration, planning and decisions,
   vulnerability and result analysis, integrating Burp, Nmap, Semgrep, Ghidra, HTTP request and
   response analysis, fuzzing automation and vulnerability research, model gateway, memory and RAG.
   Tech: FastAPI, Pydantic, SQLAlchemy, asyncio.
2. TypeScript - the interface: dashboard, agent command center, research workspace, attack surface
   graph, projects and tasks, evidence and reports, realtime with the engine.
   Tech: React, Next.js, Tailwind CSS, WebSocket.
3. Go - execution and infrastructure: running many tasks in parallel, worker management, managing
   tool processes, high performance recon services, handling thousands of tasks and requests,
   standalone execution services. Tech: Goroutines, gRPC, Cobra.
4. Rust - sensitive and high performance components: efficient data processing, sensitive sandbox
   components, parsers for data and protocols, specialised analysis tools, components needing
   precise memory control. Tech: Tokio, Serde, Axum.
5. SQL - the database: projects and users, assets and findings, evidence and research results, tasks
   and execution log, linking results together. Tech: PostgreSQL, Redis, pgvector.

Additional languages for research, which Saqr must be able to work with rather than be written in:
C/C++ for fuzzing and binary research and memory analysis, Java for Android and some web apps,
Kotlin for Android, JavaScript for web and client-side, PHP for WordPress and PHP apps, C# for .NET
apps, Bash for running tools and automating Linux environments.

His closing line on that list, which the decision above keeps: the platform does not have to be
written in all these languages, the engine has to know how to work with tools and projects written
in them.

### Where the build stands against the decision

- Python with FastAPI: built and running. The engine, the CLI, the playbooks, the skills, the
  evidence store and the report export all run today.
- TypeScript with Next.js, React and Tailwind: built. The console and dashboard are a static export
  reading the engine's own console builder.
- PostgreSQL: not used yet. The evidence store and the run registry are SQLite today. The migration
  is decided and not started. Measured size, so it is not guessed at: 6 modules touch sqlite3
  directly (the vendored evidence store at 774 lines and 55 touchpoints, catalogue 24, intel 16,
  security bridge 16, runs 9, db/store 9), about 129 SQL call sites and 56 DDL statements. It is a
  storage change, not a redesign, and it is bigger than a contained change.
- Redis: not used, by his instruction, until a real need appears.
- Go and Rust: not present, and not to be added without a proven need.
- Pydantic and SQLAlchemy: SQLAlchemy is the intended access layer for the Postgres move. The API's
  request and response models are its own today, not Pydantic.
- Research languages: the engine drives external tools as processes and reads their output, which
  is how it works with projects in C/C++, Java, Kotlin, JavaScript, PHP, C# and Bash today. It does
  not parse those languages itself.

