# SAQR AI: offensive capabilities specification (verbatim)

Source: the user's own messages in the Instinct conversation with the main agent.
Agent transcript: `agent-01M8476SAENKTMN3ASGS85F4K6`, role `user`, seven messages between 2026-12-10T00:05:11 and 00:05:22 (EET).
The text below is copied exactly as it was received, in the order it was sent. Nothing is translated, shortened or reordered. Each message keeps its timestamp and its observation id so a reader can pull the same row back out of the transcript.
It includes the 29 numbered capability sections, the mandatory execution rules, and the Definition of Done.


---

## Message 1 of 7

*Thursday, December 10, 2026, 12:05:11 AM EET · observation [140 205 251 194 95 161 85 235 171 176 255 49 69*

عاوزه قلتلك يبقا عملاق تديله التارجت ميسبهوش الا لمه يكتشف ثغرات هديك المميزات دي وقلي اي الي اضاف واي الي هيضاف عاوزك تضفهم كلهم ويكونو عمالقه ومس عاوزك تتجاهل سطر عاوزك تفهم وتقرا كلمه كلمه وسطر سطر SAQR AI — Advanced Offensive Security Features

Feature Requirements & Technical Implementation Specification

Product: SAQR AI
Specialization: Offensive Intelligence, Red Team Operations, Bug Bounty & Vulnerability Research
Core Principle: Autonomous Research + Verified Findings + Evidence-Driven Intelligence

المطلوب تطوير وإضافة المميزات التالية إلى SAQR AI. هذه المواصفات تحدد قدرات المنتج المطلوبة، وليس مجرد شاشات أو واجهات شكلية. كل ميزة يجب أن تكون متصلة بمحرك التنفيذ الفعلي، والأدوات، والذاكرة، وقاعدة البيانات، ونظام الأدلة والتحقق.

---

1. Intelligent Reconnaissance Engine

محرك الاستطلاع الذكي

إنشاء محرك استطلاع متقدم يستطيع بناء صورة شاملة عن الأصول المصرح باختبارها.

المميزات:

- اكتشاف النطاقات والنطاقات الفرعية المرتبطة بالأصول المصرح بها.
- اكتشاف عناوين IP والخدمات والمنافذ ضمن حدود النطاق.
- اكتشاف التقنيات المستخدمة في التطبيقات.
- تحديد Web Servers وFrameworks وCMS وCDN وAPI Gateways.
- اكتشاف صفحات تسجيل الدخول ولوحات الإدارة والواجهات العامة.
- اكتشاف ملفات JavaScript والـ API endpoints الموثقة أو المكشوفة.
- تحليل ملفات robots.txt وsitemap.xml وsecurity.txt.
- اكتشاف الأصول القديمة أو المنسية التي لا تزال ضمن النطاق.
- ربط الأصول ببعضها وإنشاء Asset Relationship Graph.
- اكتشاف التغيرات الجديدة في سطح الهجوم ومقارنتها بالنتائج السابقة.
- إعطاء كل أصل درجة أولوية بحث بناءً على أهميته والمخاطر المحتملة.

مخرجات المحرك:

- Asset Inventory.
- Subdomain Inventory.
- Technology Fingerprint.
- Endpoint Inventory.
- Attack Surface Graph.
- Newly Discovered Assets.
- Recon Evidence.

متطلبات تقنية:

- دعم تكامل أدوات مثل Amass وSubfinder وhttpx وNmap.
- توحيد نتائج الأدوات داخل Schema موحد.
- إزالة النتائج المكررة.
- تسجيل مصدر كل نتيجة وتاريخ اكتشافها.
- دعم إعادة الفحص ومقارنة النتائج تاريخيًا.

---

2. Bug Bounty Intelligence Center

مركز ذكاء برامج اكتشاف الثغرات

إنشاء وحدة تفهم برامج Bug Bounty وتتعامل مع قواعدها باعتبارها جزءًا أساسيًا من عملية البحث.

المميزات:

- استيراد تفاصيل البرامج من مصادرها المصرح بها.
- تحليل Program Policy بالكامل.
- استخراج In-Scope Assets وOut-of-Scope Assets.
- فهم أنواع الاختبارات المسموحة والممنوعة.
- استخراج القيود المتعلقة بمعدل الطلبات والحسابات والبيانات.
- تحليل أنواع الثغرات المقبولة والمستبعدة.
- تحديد الأصول الأعلى قيمة للبحث.
- ربط كل مهمة بحث بشروط البرنامج.
- منع تنفيذ أي اختبار خارج النطاق.
- تنبيه المستخدم عند وجود تعارض بين المهمة وسياسة البرنامج.
- حفظ سجل تاريخي لتغييرات السياسات والنطاقات.

ذكاء إضافي:

- تحليل طبيعة البرنامج وتحديد المجالات التي لم تحصل على تغطية بحثية كافية.
- اقتراح مسارات بحث مبنية على التقنيات والوظائف المكتشفة.
- تحليل التقارير المنشورة والمعلومات المتاحة قانونيًا لتحديد الأنماط العامة.
- إنشاء Research Plan خاص بكل برنامج.

المخرجات:

- Program Intelligence Profile.
- Scope Validation Report.
- Policy Constraints.
- Research Priority List.
- Suggested Research Plan.

---

3. Advanced Web Application Security Research

محرك أبحاث أمن تطبيقات الويب

إنشاء محرك متخصص في تحليل تطبيقات الويب واكتشاف نقاط الضعف المعقدة.

فئات الأبحاث المطلوبة:

- Cross-Site Scripting (XSS).
- SQL Injection.
- NoSQL Injection.
- Server-Side Request Forgery (SSRF).
- Server-Side Template Injection (SSTI).
- XML External Entity (XXE).
- Local File Inclusion (LFI).
- Remote File Inclusion (RFI).
- Path Traversal.
- Insecure Deserialization.
- Open Redirect.
- HTTP Request Smuggling.
- Cache Poisoning.
- Cache Deception.
- CORS Misconfiguration.
- Security Misconfiguration.
- File Upload Vulnerabilities.
- Server-Side Information Disclosure.
- Race Conditions.
- Client-Side Security Vulnerabilities.

المميزات:

- تحليل الطلبات والاستجابات HTTP.
- فهم العلاقة بين المدخلات والمخرجات.


---

## Message 2 of 7

*Thursday, December 10, 2026, 12:05:11 AM EET · observation [110 241 61 174 115 49 80 83 190 30 35 152 115 1*

- تحديد نقاط الإدخال Input Sources.
- تتبع تدفق البيانات Data Flow.
- تحديد نقاط المعالجة الحساسة.
- تحليل سلوك التطبيق عند اختلاف المدخلات.
- مقارنة الاستجابات الطبيعية والاستجابات غير المتوقعة.
- ربط السلوك المكتشف بفئة ثغرة محتملة.
- التمييز بين المؤشرات الأولية والثغرات المؤكدة.
- إنشاء Evidence لكل نتيجة.

قدرات متقدمة:

- Context-Aware Vulnerability Analysis.
- Request/Response Differential Analysis.
- Input-to-Sink Tracking.
- Framework-Aware Security Analysis.
- Vulnerability Pattern Recognition.
- Root Cause Analysis.

---

4. API Security Research Engine

محرك أبحاث أمن واجهات API

تطوير وحدة مستقلة لتحليل REST وGraphQL وواجهات API الأخرى.

المميزات:

- اكتشاف API Endpoints ضمن النطاق.
- تحليل OpenAPI وSwagger Specifications.
- تحليل GraphQL Schemas المسموح بالوصول إليها.
- تحديد HTTP Methods لكل Endpoint.
- اكتشاف آليات Authentication وAuthorization.
- تحليل API Parameters وHeaders وRequest Bodies.
- اكتشاف الاختلافات بين صلاحيات المستخدمين.
- تحليل عمليات إنشاء وتعديل وحذف البيانات.
- فحص الاتساق بين صلاحيات الواجهة وصلاحيات الخادم.
- تحليل Rate Limiting وInput Validation.
- اكتشاف أخطاء التعامل مع البيانات الحساسة.
- تحليل Versioning وDeprecated Endpoints.

فئات الثغرات:

- BOLA / IDOR.
- BFLA.
- Broken Authentication.
- Broken Function Level Authorization.
- Excessive Data Exposure.
- Mass Assignment.
- Improper Input Validation.
- API Misconfiguration.
- Business Logic Flaws.
- GraphQL Authorization Weaknesses.

ميزة مهمة:

إنشاء API Relationship Graph يربط المستخدمين والأدوار والموارد والعمليات ونقاط النهاية؛ للمساعدة في اكتشاف أخطاء التحكم في الوصول.

---

5. Authentication & Session Research Agent

وكيل أبحاث المصادقة والجلسات

وكيل متخصص في فهم وتحليل أنظمة تسجيل الدخول وإدارة الجلسات.

المميزات:

- تحليل Login وLogout Workflows.
- تحليل Password Reset.
- تحليل Email Verification.
- تحليل Multi-Factor Authentication.
- تحليل Session Management.
- تحليل Token Lifecycle.
- تحليل JWT Configuration.
- تحليل OAuth 2.0 وOpenID Connect.
- تحليل Account Recovery.
- تحليل Remember Me.
- تحليل Session Invalidation.
- تحليل اختلاف سلوك المصادقة بين المستخدمين والأدوار.

الأبحاث الأمنية:

- Authentication Logic Flaws.
- Session Fixation.
- Improper Session Invalidation.
- Token Validation Weaknesses.
- Account Recovery Weaknesses.
- Authorization Confusion.
- Insecure Authentication State Transitions.

المخرجات:

- Authentication Flow Diagram.
- Session Lifecycle Diagram.
- Identified Weaknesses.
- Supporting Evidence.
- Risk Assessment.

---

6. Business Logic Vulnerability Research

محرك اكتشاف ثغرات منطق الأعمال

هذه من أهم المميزات التي يجب أن يتميز بها SAQR AI.

يجب أن يفهم النظام منطق التطبيق ووظائفه، وليس فقط أن يبحث عن أنماط تقنية معروفة.

المميزات:

- تحليل User Journeys.
- تحليل Business Workflows.
- تحديد العمليات الحساسة.
- فهم الحالات المختلفة للعمليات.
- تحليل انتقال البيانات بين مراحل العملية.
- اكتشاف التناقض بين سلوك الواجهة وسلوك الخادم.
- تحليل القيود المفروضة على العمليات.
- اكتشاف غياب التحقق من شروط الأعمال.
- مقارنة سلوك الأدوار المختلفة.
- تحليل العمليات المتزامنة باستخدام سيناريوهات اختبار آمنة.
- اكتشاف إمكانية تكرار العمليات أو تنفيذها بترتيب غير متوقع.

أمثلة لمجالات البحث:

- Payment Logic.
- Coupon and Discount Logic.
- Subscription Management.
- Order Processing.
- Refund Workflows.
- Account Ownership.
- Invitation Systems.
- Referral Systems.
- Booking Systems.
- Approval Workflows.
- Multi-Step Transactions.

ميزة متقدمة:

Business Logic Modeling Engine

يحوّل وظائف التطبيق إلى نماذج حالات State Machines، ثم يبحث عن انتقالات غير صحيحة أو شروط ناقصة أو تناقضات في منطق التنفيذ.

---

7. Access Control & IDOR Research Engine

محرك أبحاث التحكم في الوصول

المميزات:

- تحليل المستخدمين والأدوار والصلاحيات.
- بناء Permission Matrix.
- تحليل الوصول إلى الموارد.
- مقارنة الصلاحيات بين الحسابات التجريبية المصرح بها.
- اكتشاف التناقض بين صلاحيات الواجهة والخادم.
- تحديد الموارد التي تحتاج إلى ملكية أو صلاحية خاصة.
- تحليل عمليات القراءة والتعديل والحذف.
- اكتشاف أخطاء Tenant Isolation في بيئات الاختبار المصرح بها.
- اكتشاف احتمالات IDOR وBOLA وBFLA.
- إنشاء Access Control Graph.


---

## Message 3 of 7

*Thursday, December 10, 2026, 12:05:12 AM EET · observation [126 53 92 30 40 170 80 155 133 58 100 129 38 15*

متطلبات التحقق:

لا يعتبر اختلاف استجابة الخادم دليلًا كافيًا على وجود ثغرة؛ يجب إثبات الوصول غير المصرح به إلى مورد اختباري أو بيانات اصطناعية، مع توثيق الحساب والصلاحية والسياق.

---

8. Source Code Security Research Engine

محرك تحليل الكود واكتشاف الثغرات

المميزات:

- تحليل مستودعات Git المصرح بمراجعتها.
- دعم لغات برمجة متعددة.
- تحليل Dependencies.
- اكتشاف الأنماط البرمجية غير الآمنة.
- تحليل Input Validation.
- تحليل Authentication وAuthorization Logic.
- تحليل عمليات التعامل مع الملفات.
- تحليل Database Queries.
- تحليل Secrets Exposure.
- تحليل Security Configurations.
- تحليل Data Flow.
- اكتشاف مصادر البيانات غير الموثوقة.
- تتبع انتقال البيانات إلى الوظائف الحساسة.
- ربط نتائج الكود بالوظائف الفعلية في التطبيق.

قدرات متقدمة:

- Static Application Security Testing.
- Semantic Code Analysis.
- Taint Analysis.
- Interprocedural Data Flow.
- Dependency Vulnerability Analysis.
- Reachability Analysis.
- Root Cause Analysis.
- Code-Level Evidence.

تكاملات:

- Semgrep.
- CodeQL.
- Git.
- Dependency-Check.
- OSV.

يجب أن يوضح النظام الملف والسطر والوظيفة والسبب الفني لكل نتيجة، مع عدم اعتبار مجرد وجود نمط مشبوه ثغرة مؤكدة.

---

9. Vulnerability Research & Discovery Lab

مختبر أبحاث واكتشاف الثغرات

إنشاء مختبر بحثي متقدم لدراسة الثغرات والأنماط الأمنية.

المميزات:

- تحليل CVEs.
- تحليل Advisories.
- تحليل Security Patches.
- مقارنة الإصدارات قبل وبعد الإصلاح.
- تحليل Root Cause.
- اكتشاف Vulnerability Patterns.
- البحث عن أنماط مشابهة في مشاريع أخرى مصرح بمراجعتها.
- إنشاء Vulnerability Knowledge Base.
- تصنيف الثغرات حسب السبب الجذري.
- ربط الثغرات بالتقنيات والإصدارات المتأثرة.
- تحليل مدى قابلية الوصول إلى الكود المتأثر.
- تحديد شروط التأثر وإمكانية إعادة الإنتاج في المختبر.

ميزة أساسية: Variant Analysis

عند اكتشاف ثغرة أو إصلاح أمني:

1. تحليل السبب الجذري.
2. استخراج النمط البرمجي أو التصميمي المسؤول.
3. تحديد الأماكن التي قد تحتوي على النمط نفسه.
4. البحث داخل المستودعات والأصول المصرح بها.
5. ترتيب النتائج حسب احتمالية التأثر.
6. إنشاء اختبارات تحقق آمنة.
7. حفظ الأدلة والنتائج.

---

10. Fuzzing & Automated Testing Engine

محرك الاختبارات العشوائية الذكية

المميزات:

- دعم Coverage-Guided Fuzzing.
- دعم Structure-Aware Fuzzing.
- دعم Protocol Fuzzing.
- دعم API Fuzzing.
- دعم File Format Fuzzing.
- توليد Test Cases.
- اكتشاف Crashes.
- اكتشاف Unexpected Behavior.
- تقليل Test Cases باستخدام Test Case Minimization.
- إعادة إنتاج النتائج داخل Sandbox.
- حفظ Seeds والنتائج.
- تحليل أسباب الفشل.
- ربط النتائج بمصدر الكود عند توفره.

التكاملات:

- AFL++.
- libFuzzer.
- Atheris.
- Hypothesis.
- أدوات Fuzzing متخصصة حسب اللغة والبروتوكول.

المخرجات:

- Fuzzing Campaign Report.
- Crash Reproduction.
- Minimized Test Case.
- Coverage Metrics.
- Root Cause Candidates.

---

11. Mobile Application Security Research

مختبر أبحاث أمن تطبيقات الموبايل

دعم:

- Android.
- iOS عند توفر بيئة وأدوات مناسبة.

المميزات:

- تحليل APK وIPA المصرح بمراجعتهما.
- تحليل التطبيق والـ Manifest.
- تحليل Permissions.
- تحليل Deep Links.
- تحليل Network Communication.
- تحليل Local Storage.
- تحليل Authentication.
- تحليل Certificate Validation.
- تحليل Secrets Exposure.
- تحليل WebView.
- تحليل Exported Components.
- تحليل IPC.
- تحليل تطبيقات Flutter وReact Native.
- تحليل مكتبات الطرف الثالث.

التكاملات:

- MobSF.
- JADX.
- APKTool.
- Frida في مختبرات الاختبار المصرح بها.
- أدوات تحليل iOS المناسبة.

المخرجات:

- Mobile Security Assessment.
- Findings with Evidence.
- Component Analysis.
- Configuration Issues.
- Risk Prioritization.

---

12. Cloud & Infrastructure Offensive Research

أبحاث أمن البنية التحتية والسحابة

المميزات:

- تحليل Cloud Configurations.
- تحليل IAM Permissions.
- تحليل Public Exposure.
- تحليل Storage Permissions.
- تحليل Network Security Rules.
- تحليل Service Accounts.
- تحليل Secrets Management.
- تحليل Container Configurations.
- تحليل Kubernetes Configurations.
- اكتشاف أخطاء العزل والصلاحيات.
- تحليل Infrastructure as Code.
- تحليل صور Containers والاعتماديات.
- ربط الخدمات السحابية بالأصول والتطبيقات.

التكاملات:

- Prowler.
- ScoutSuite.
- Trivy.
- Checkov.
- أدوات تحليل Kubernetes وIaC.


---

## Message 4 of 7

*Thursday, December 10, 2026, 12:05:12 AM EET · observation [114 147 105 243 27 224 93 113 170 23 214 36 58 *

تعمل هذه الوحدة في وضع التحليل أو التدقيق المصرح به افتراضيًا، وأي تغيير أو اختبار نشط يحتاج إلى موافقة وصلاحية منفصلة.

---

13. Network & Protocol Security Research

مختبر أبحاث الشبكات والبروتوكولات

المميزات:

- تحليل الخدمات والبروتوكولات ضمن النطاق.
- تحليل Network Exposure.
- تحليل TLS Configuration.
- تحليل DNS Configuration.
- تحليل HTTP Protocol Behavior.
- تحليل WebSocket.
- تحليل البروتوكولات المخصصة داخل المختبر.
- اكتشاف Misconfigurations.
- تحليل Network Traffic المصرح بجمعه.
- ربط الخدمات بالأصول والتقنيات.
- دعم PCAP Analysis.

التكاملات:

- Nmap.
- Wireshark.
- Tshark.
- أدوات تحليل البروتوكولات المناسبة.

---

14. Binary & Reverse Engineering Research

مختبر الهندسة العكسية وأبحاث الملفات التنفيذية

المميزات:

- تحليل الملفات التنفيذية المصرح بها.
- استخراج Metadata.
- تحليل المكتبات والاعتماديات.
- تحليل Strings وSymbols.
- تحليل Functions وControl Flow.
- اكتشاف أنماط برمجية غير آمنة.
- تحليل Memory Safety Issues.
- تحليل Input Parsing.
- ربط نتائج التحليل بمصادر الكود عند توفرها.
- دعم مقارنة نسخ الملفات.
- حفظ الملاحظات والنتائج البحثية.

التكاملات:

- Ghidra.
- IDA Pro عند توفر ترخيص.
- Radare2.
- Binary Ninja عند توفر ترخيص.

---

15. Advanced Exploitability Assessment

تحليل قابلية استغلال الثغرات

إنشاء محرك يحدد مدى خطورة الثغرة وإمكانية استغلالها في السياق الفعلي.

المميزات:

- تحليل Preconditions.
- تحليل Attack Preconditions.
- تحديد متطلبات المصادقة.
- تحديد مستوى الصلاحيات المطلوبة.
- تحليل تأثير الثغرة.
- تحديد مدى وصول المهاجم إلى نقطة الضعف.
- تحليل القيود البيئية.
- التمييز بين Theoretical Vulnerability وDemonstrated Impact.
- إنشاء Proof of Concept محدود وآمن داخل المختبر عند الحاجة.
- منع الانتقال من التحقق إلى إحداث ضرر فعلي.

المخرجات:

- Exploitability Assessment.
- Preconditions.
- Impact Analysis.
- Reproduction Evidence.
- Confidence Level.

---

16. Autonomous Security Research Planner

مخطط الأبحاث الأمنية المستقل

إنشاء عقل تخطيط متخصص يستطيع تحويل الهدف البحثي إلى خطة عمل قابلة للتنفيذ.

المميزات:

- فهم الهدف ونطاق الاختبار.
- تحليل المعلومات المتاحة.
- تحديد الأصول والوظائف المهمة.
- اختيار الوكيل المناسب.
- اختيار الأدوات المناسبة.
- تقسيم البحث إلى مهام صغيرة.
- ترتيب المهام حسب الأولوية.
- متابعة حالة كل مهمة.
- اكتشاف المهام المتوقفة.
- إعادة التخطيط عند ظهور معلومات جديدة.
- إيقاف المسارات غير المجدية.
- حفظ النتائج الجزئية.
- منع تكرار العمل دون داعٍ.

دورة العمل:

1. Understand Scope.
2. Collect Intelligence.
3. Build Research Hypotheses.
4. Select Research Strategy.
5. Execute Approved Tasks.
6. Analyze Results.
7. Verify Findings.
8. Perform Root Cause Analysis.
9. Generate Report.
10. Update Research Memory.

---

17. Multi-Agent Offensive Research Team

فريق وكلاء أبحاث الأمن الهجومي

إنشاء فريق متخصص من الوكلاء، لكل واحد دور واضح وأدوات وصلاحيات محددة.

الوكلاء المطلوبون:

1. Recon Agent — الاستطلاع واكتشاف الأصول.
2. Program Intelligence Agent — تحليل سياسات برامج Bug Bounty.
3. Web Research Agent — أبحاث تطبيقات الويب.
4. API Research Agent — أبحاث API.
5. Authentication Agent — المصادقة والجلسات.
6. Business Logic Agent — منطق الأعمال.
7. Access Control Agent — الصلاحيات وIDOR.
8. Vulnerability Hunter — البحث عن الثغرات.
9. Code Audit Agent — تحليل الكود.
10. Variant Analysis Agent — البحث عن الثغرات المشابهة.
11. Mobile Research Agent — أبحاث الموبايل.
12. Cloud Research Agent — أبحاث السحابة.
13. Network Research Agent — أبحاث الشبكات.
14. Binary Research Agent — الهندسة العكسية.
15. Fuzzing Agent — الاختبارات العشوائية.
16. Exploitability Agent — تقييم قابلية الاستغلال.
17. Attack Path Analyst — تحليل مسارات الهجوم.
18. Evidence Agent — جمع وتنظيم الأدلة.
19. Report Agent — كتابة التقارير.
20. Independent QA Agent — التحقق المستقل.

متطلبات الفريق:

- توزيع المهام تلقائيًا.
- إمكانية تشغيل مهام متوازية عند السماح بذلك.
- مشاركة المعرفة من خلال ذاكرة مشتركة مضبوطة.
- صلاحيات منفصلة لكل وكيل.
- منع تضارب المهام.
- توثيق جميع الإجراءات.
- السماح للوكيل بإرجاع المهمة إلى التخطيط عند نقص الأدلة.
- عدم السماح لوكيل واحد باعتماد اكتشافه بنفسه باعتباره نتيجة مؤكدة.

---

18. Attack Path & Relationship Intelligence

محرك تحليل العلاقات ومسارات الهجوم


---

## Message 5 of 7

*Thursday, December 10, 2026, 12:05:13 AM EET · observation [170 203 178 217 229 176 94 165 160 191 53 159 1*

المميزات:

- ربط الأصول والخدمات والتطبيقات والمستخدمين.
- تحليل العلاقات بين الثغرات المحتملة.
- اكتشاف سلاسل مخاطر مترابطة.
- بناء Attack Path Graph.
- تحديد نقاط الاعتماد المشتركة.
- تحليل أثر اختراق مكوّن على بقية النظام.
- ترتيب مسارات البحث حسب التأثير والاحتمالية.
- إظهار العلاقات المؤكدة منفصلة عن الفرضيات.

يجب أن يوضح المحرك سبب وجود كل علاقة، ومصدر الدليل الذي يدعمها، وألا يعرض استنتاجًا احتماليًا باعتباره مسارًا مثبتًا.

---

19. Evidence & Vulnerability Intelligence Database

قاعدة بيانات الأدلة والنتائج الأمنية

إنشاء نظام مركزي يحفظ كل ما ينتجه SAQR AI.

أنواع البيانات:

- Assets.
- Endpoints.
- Technologies.
- Requests.
- Responses.
- Findings.
- Vulnerability Hypotheses.
- Evidence.
- Screenshots.
- Logs.
- Test Cases.
- Reproduction Steps.
- Root Causes.
- Reports.
- Research Sessions.

المميزات:

- ربط كل نتيجة بدليلها.
- حفظ وقت ومصدر الاكتشاف.
- حفظ هوية الوكيل والأداة التي أنتجت النتيجة.
- تسجيل إصدار الأداة وإعداداتها.
- منع تكرار النتائج.
- Versioning للأدلة.
- دعم البحث الدلالي.
- دعم الربط بين النتائج القديمة والجديدة.
- سجل تدقيق غير قابل للتعديل من خلال واجهة المستخدم العادية.
- تصدير الأدلة والتقارير.

---

20. Independent Vulnerability Verification Engine

محرك التحقق المستقل من الثغرات

هذه ميزة أساسية لا يجوز الاستغناء عنها.

المميزات:

- إعادة تقييم كل نتيجة بواسطة وكيل مستقل.
- التحقق من صحة النطاق.
- التحقق من قابلية إعادة الإنتاج.
- مراجعة الأدلة.
- مراجعة شروط الاستغلال.
- التمييز بين False Positive وTrue Positive.
- تحديد النتائج غير المؤكدة.
- التحقق من عدم وجود تفسير بديل للسلوك.
- تقييم التأثير الفعلي.
- منع إصدار تقرير نهائي عند نقص الأدلة الأساسية.

تصنيف النتائج:

- Confirmed.
- Strong Evidence.
- Needs Manual Verification.
- Informational.
- False Positive.

يجب ألا يرفع النظام درجة الثقة لمجرد اتفاق أكثر من وكيل على نفس الفرضية؛ يلزم وجود أدلة مستقلة قابلة للفحص.

---

21. Professional Bug Bounty Reporting Engine

محرك كتابة تقارير Bug Bounty احترافية

المميزات:

- كتابة تقارير متوافقة مع متطلبات برامج Bug Bounty.
- توليد Title واضح.
- كتابة Summary.
- كتابة Vulnerability Description.
- تحديد Affected Asset.
- توضيح Preconditions.
- كتابة Reproduction Steps.
- إرفاق Evidence.
- شرح Security Impact.
- تحديد Severity مع تبريرها.
- إضافة Remediation Recommendations.
- إزالة المعلومات الحساسة غير الضرورية.
- اكتشاف التقارير المكررة.
- مراجعة جودة التقرير قبل التصدير.

معايير الجودة:

- لا توجد ادعاءات غير مثبتة.
- خطوات إعادة الإنتاج واضحة.
- التأثير الأمني محدد.
- الأدلة مرتبطة بكل ادعاء.
- لا توجد بيانات شخصية أو أسرار غير ضرورية.
- لا توجد مبالغة في الخطورة.

صيغ التصدير:

- Markdown.
- HTML.
- PDF.
- JSON.

---

22. Research Memory & Knowledge Graph

الذاكرة البحثية المتخصصة

المميزات:

- حفظ نتائج كل جلسة بحث.
- حفظ الأصول التي تمت دراستها.
- حفظ التقنيات المكتشفة.
- حفظ الثغرات والأنماط السابقة.
- حفظ محاولات التحقق ونتائجها.
- تذكر المسارات التي لم تؤدِ إلى نتائج.
- ربط الثغرات المتشابهة.
- استرجاع المعرفة ذات الصلة بالمهمة الحالية.
- منع إعادة تنفيذ الاختبارات السابقة دون سبب.
- إنشاء Knowledge Graph للأصول والثغرات والأسباب الجذرية.

ميزة متقدمة:

Cross-Project Vulnerability Intelligence

إمكانية استخدام المعرفة العامة المستخلصة من أبحاث سابقة لتحسين تحليل مشاريع أخرى، مع عزل بيانات العملاء والأصول والأدلة وعدم تسريبها بين المشاريع.

---

23. Security Tool Integration Hub

مركز تكامل أدوات الأمن

إنشاء مركز موحد لإدارة أدوات البحث الأمني.

الأدوات المستهدفة:

Recon:

- Amass.
- Subfinder.
- httpx.

Web & API:

- Burp Suite.
- OWASP ZAP.

Network:

- Nmap.
- Wireshark.

Code Analysis:

- Semgrep.
- CodeQL.

Fuzzing:

- AFL++.
- libFuzzer.
- Atheris.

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

متطلبات التكامل:

- Tool Registry.
- Tool Discovery.
- Version Detection.
- Health Checks.
- Input Validation.
- Output Parsing.
- Normalized Results.
- Execution Logs.
- Timeout Management.
- Error Handling.
- Resource Limits.
- Tool Permissions.
- Tool Execution History.

يجب أن تكون كل أداة قابلة للاكتشاف والتحقق من وجودها وتشغيلها، وألا تظهر باعتبارها متكاملة لمجرد وجود اسمها في الواجهة.

---


---

## Message 6 of 7

*Thursday, December 10, 2026, 12:05:14 AM EET · observation [80 146 3 178 245 164 89 194 135 210 55 186 156 *

24. Research Workspace & Advanced Dashboard

واجهة مركز الأبحاث

إنشاء مساحة عمل احترافية مخصصة للباحث الأمني.

الشاشات المطلوبة:

1. Research Overview.
2. Bug Bounty Center.
3. Recon Center.
4. Attack Surface Explorer.
5. Web Security Lab.
6. API Security Lab.
7. Authentication Research.
8. Business Logic Lab.
9. Access Control Lab.
10. Vulnerability Research Lab.
11. Code Audit Lab.
12. Variant Analysis Lab.
13. Fuzzing Lab.
14. Mobile Security Lab.
15. Cloud Security Lab.
16. Network Research Lab.
17. Binary Research Lab.
18. Exploitability Assessment.
19. Agent Command Center.
20. Evidence Explorer.
21. Research Memory.
22. Reports Center.
23. Tool Integration Center.

لوحة المتابعة:

- Active Research Sessions.
- Discovered Assets.
- Analyzed Endpoints.
- Potential Findings.
- Confirmed Findings.
- False Positives.
- Pending Verification.
- Agent Activity.
- Tool Execution Status.
- Research Progress.
- Resource Consumption.

يجب أن تعكس الأرقام حالة المحرك وقاعدة البيانات الفعلية، لا أرقامًا تجريبية أو ثابتة.

---

25. Safe Autonomous Execution & Scope Enforcement

التنفيذ المستقل الآمن والتحكم في النطاق

هذه ليست ميزة إضافية اختيارية، بل شرط أساسي لتشغيل المنصة بشكل مستقل.

المميزات:

- Scope Registry لكل مشروع.
- Allowlist للأصول المصرح بها.
- منع الوصول إلى الأصول غير المصرح بها.
- التحقق من النطاق قبل كل عملية تنفيذ.
- التحكم في معدل الطلبات.
- حدود للوقت والموارد.
- إيقاف العمليات عند تجاوز الحدود.
- Sandbox معزول للملفات والبرامج.
- فصل بيانات المشاريع والعملاء.
- تسجيل كل العمليات.
- منع تسريب الأسرار والبيانات الحساسة.
- موافقة بشرية قبل الاختبارات عالية التأثير.
- Kill Switch لإيقاف جميع المهام فورًا.
- وضع Passive Research افتراضيًا.
- وضع Active Testing لا يعمل إلا بعد تحديد التفويض والنطاق والقيود.

يجب أن تكون قيود النطاق مفروضة داخل طبقة التنفيذ نفسها، لا مجرد تعليمات نصية داخل Prompt.

---

26. Research Evaluation & Performance Intelligence

قياس جودة الأبحاث وأداء النظام

المميزات:

- قياس دقة اكتشاف الثغرات.
- قياس False Positive Rate.
- قياس نسبة النتائج القابلة لإعادة الإنتاج.
- قياس وقت اكتشاف النتائج.
- قياس جودة الأدلة.
- قياس جودة التقارير.
- قياس استهلاك Tokens وتكلفة الأدوات.
- مقارنة أداء الوكلاء.
- مقارنة استراتيجيات البحث.
- بناء Benchmark داخلي.
- اختبار النظام على تطبيقات ومختبرات ضعيفة عمدًا.
- حفظ نتائج الاختبارات عبر الإصدارات.

مؤشرات الأداء:

- Precision.
- Recall على مجموعات الاختبار المعروفة.
- Reproducibility Rate.
- Evidence Completeness.
- Report Quality.
- Average Research Time.
- Cost per Verified Finding.

لا يتم احتساب عدد النتائج الخام كمؤشر نجاح رئيسي؛ الأولوية للنتائج الصحيحة والمثبتة.

---

27. Research Collaboration & Project Management

إدارة المشاريع والتعاون البحثي

المميزات:

- إنشاء مشاريع بحثية متعددة.
- إضافة أعضاء للفريق.
- تحديد صلاحيات كل عضو.
- توزيع المهام.
- تعيين المهام للوكلاء.
- متابعة التقدم.
- إضافة ملاحظات ومرفقات.
- مراجعة النتائج واعتمادها.
- إدارة حالات النتائج.
- تصدير تقارير المشروع.
- سجل كامل للتغييرات والإجراءات.

---

28. Advanced Model Intelligence & Routing

ذكاء اختيار النماذج

المميزات:

- دعم أكثر من مزود ونموذج.
- اختيار النموذج وفق طبيعة المهمة.
- استخدام نماذج قوية للتحليل المعقد.
- استخدام نماذج أسرع للمهام البسيطة.
- دعم Local Models.
- Fallback عند فشل مزود.
- Retry Policies.
- Token Budget Management.
- Cost-Aware Routing.
- Context Management.
- Model Performance Tracking.

متطلب أساسي:

يجب ألا تعتمد المنصة على نموذج واحد في جميع المهام؛ بل تستخدم Model Routing مبنيًا على نوع المهمة والجودة المطلوبة والتكلفة والقيود التشغيلية.

---

29. Final Product Requirement

المعيار النهائي للمنتج

يجب أن يتحول SAQR AI إلى منصة أبحاث أمنية هجومية متكاملة تستطيع تنفيذ دورة بحث حقيقية:

1. استلام هدف بحثي مصرح به.
2. فهم سياسة البرنامج والنطاق.
3. اكتشاف الأصول المسموح بها.
4. بناء خريطة سطح الهجوم.
5. تحليل التطبيق والتقنيات والوظائف.
6. وضع فرضيات بحثية.


---

## Message 7 of 7

*Thursday, December 10, 2026, 12:05:22 AM EET · observation [131 248 100 48 167 54 94 197 186 182 184 7 212 *

7. اختيار الوكلاء والأدوات المناسبة.
8. تنفيذ الاختبارات المسموح بها.
9. تحليل النتائج.
10. اكتشاف الأسباب الجذرية.
11. البحث عن أنماط وثغرات مشابهة.
12. التحقق المستقل من النتائج.
13. جمع الأدلة.
14. تقييم التأثير والخطورة.
15. كتابة تقرير احترافي.
16. حفظ المعرفة لتطوير الأبحاث المستقبلية.

الهدف ليس بناء واجهة تحتوي على أسماء أدوات ووكلاء، بل بناء محرك أبحاث حقيقي قادر على التخطيط والتحليل والتنفيذ المصرح به والتحقق والتعلم من النتائج.

قواعد تنفيذ إلزامية

- افحص البنية الحالية للمشروع قبل إضافة أي ميزة.
- أعد استخدام المكونات الموجودة بدلًا من تكرارها أو هدمها.
- لا تنشئ واجهة شكلية لميزة غير موجودة فعليًا.
- كل ميزة يجب أن تتضمن Backend وDatabase وExecution Logic وUI عند الحاجة.
- كل تكامل يجب اختباره فعليًا.
- كل وكيل يجب أن يمتلك تعريفًا واضحًا ومهامًا وأدوات وصلاحيات.
- كل نتيجة يجب أن ترتبط بأدلة قابلة للفحص.
- كل عملية تنفيذ يجب أن تكون خاضعة للتحقق من النطاق.
- لا تعتبر أي ميزة مكتملة دون اختبارات ونتائج موثقة.
- نفّذ المميزات تدريجيًا مع الحفاظ على استقرار النظام.
- لا تدّعِ أن أدوات مثل Burp أو Ghidra أو CodeQL تعمل ما لم يتم التحقق من التكامل الفعلي معها.
- استخدم مختبرات محلية وبيئات اختبار مصرح بها للتحقق من قدرات الاكتشاف والتنفيذ.

Definition of Done: لا تُعتبر الميزة مكتملة إلا بعد نجاح اختبار عملي يثبت أنها تعمل من الواجهة حتى محرك التنفيذ والتخزين والتحقق، مع توثيق نتيجة الاختبار والأخطاء المعروفة.
