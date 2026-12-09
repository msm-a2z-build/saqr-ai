# تقرير مراجعة أمنية

**المهمة:** run-20261209-215707  
**النطاق:** Acme staging review (127.0.0.1)  
**تاريخ التقرير:** 2026-12-09 21:57 EET  
**الجهة اللي اختارت الخطوات:** scripted demo brain (no model)  
**التكلفة:** 1.2 سنت دولار  
**بصمة سلسلة الأدلة:** sha256:04cf4616ee689f5a6c47f7d7db816981bfe195515fb13a530229c07492daf386

## الملخص

الهدف: Review the security headers of the Acme staging page and report findings.

| الخطورة | العدد |
| --- | --- |
| حرجة | 0 |
| عالية | 0 |
| متوسطة | 0 |
| منخفضة | 1 |
| معلوماتية | 0 |

عدد النتائج: 1 · الحقائق: 1 · الطلبات المحفوظة: 1

## النتائج

### Missing X-Content-Type-Options

**الخطورة:** منخفضة  
**ليه مهمة:** Browsers may sniff a response as a different content type.

- The staging host does not send X-Content-Type-Options.  
  - النوع: حقيقة (مستوى الدليل: observed، الثقة: high)
  - الدليل (proof): GET http://127.0.0.1:43889/ -> 200، بصمة الجسم sha256:b464592ddea2f...
    > X-Content-Type-Options is missing on this host

## طلبات رفضها الحد

مفيش طلبات مرفوضة في التشغيل ده.


## التحقق

كل حقيقة فوق مربوطة بطلب محفوظ وله بصمة SHA-256 للجسم.
بصمة سلسلة الأدلة: sha256:04cf4616ee689f5a6c47f7d7db816981bfe195515fb13a530229c07492daf386.
تقدر تراجعها بـ nawa verify --store <path> وهيقولك أول حلقة مكسورة ورقمها.
