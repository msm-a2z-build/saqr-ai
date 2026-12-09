# تقرير مراجعة أمنية

**المهمة:** run-20261209-215032  
**النطاق:** Acme staging review (127.0.0.1)  
**تاريخ التقرير:** 2026-12-09 21:50 EET  
**الجهة اللي اختارت الخطوات:** scripted demo brain (no model)  
**التكلفة:** 1.2 سنت دولار  
**بصمة سلسلة الأدلة:** sha256:36851dc4f1a0adb6474ca2ba1dab2887f841ec65bce69ffa259f758aed61aabc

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
  - الدليل (proof): GET http://127.0.0.1:45507/ -> 0، بصمة الجسم sha256:e3b0c44298fc1...
    > X-Content-Type-Options is missing on this host

## طلبات رفضها الحد

- GET http://127.0.0.1:45507/ · resolution failed: 'NoneType' object is not callable

## التحقق

كل حقيقة فوق مربوطة بطلب محفوظ وله بصمة SHA-256 للجسم.
بصمة سلسلة الأدلة: sha256:36851dc4f1a0adb6474ca2ba1dab2887f841ec65bce69ffa259f758aed61aabc.
تقدر تراجعها بـ nawa verify --store <path> وهيقولك أول حلقة مكسورة ورقمها.
