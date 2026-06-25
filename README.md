# Defensive Hotspot Network Guard (DHNG)

أداة أمنية دفاعية احترافية مكتوبة بلغة Python ومصممة لمراقبة وفحص أمن شبكات الـ Hotspot وبوابات الـ Captive Portal ومبيعات كروت الشحن (Voucher Cards) الخاصة بك. تعمل الأداة بأسلوب آمن تماماً (Read-Only) لحماية بنيتك التحتية واكتشاف التهديدات دون أي محاولات هجومية أو اختراق.

## 🚨 قيود ومبادئ الأمان الإلزامية

1. **الشبكة المصرحة فقط**: لا تقوم الأداة بفحص أي نطاق شبكة غير مصرح به في ملف الإعدادات.
2. **عدم الاختراق أو التخمين (No Exploitation / No Brute Force)**: لا تحتوي الأداة على أي كود لتوليد كروت شحن، تخمين كلمات مرور، أو تجاوز الحماية.
3. **الدفاعية والتحليل فقط**: يقتصر فحص سياسات الكروت على تحليل الإعدادات وسجلات الأحداث (logs) للتأكد من تطبيق معايير الأمان.
4. **موافقة المالك (Owner Acknowledgement)**: لن تعمل الأداة إلا إذا تم تفعيل خياري `authorized_network` و `owner_acknowledgement` إلى `true` في ملف الإعدادات `config.yaml`.

---

## 🛠 الهيكل البرمجي (Directory Structure)

```text
defensive_hotspot_network_guard/
├── README.md
├── pyproject.toml
├── config.example.yaml
└── src/
    └── dhng/
        ├── __init__.py
        ├── cli.py
        ├── config.py
        ├── models.py
        ├── utils.py
        ├── collectors/       # مجمعات البيانات الأمنية
        │   ├── interfaces.py
        │   ├── routes.py
        │   ├── dns.py
        │   ├── arp.py
        │   ├── wifi.py
        │   ├── discovery.py
        │   ├── ports.py
        │   ├── processes.py
        │   ├── firewall.py
        │   ├── hotspot.py
        │   └── logs.py
        ├── engine/           # محرك التحليل والمقارنة
        │   ├── scheduler.py
        │   ├── baseline.py
        │   ├── diff.py
        │   └── risk.py
        ├── store/            # تخزين البيانات
        │   ├── sqlite_store.py
        │   └── schema.sql
        ├── reporters/        # كاتب التقارير
        │   ├── json_report.py
        │   └── markdown_report.py
        └── rules/            # قواعد الفحص والمخاطر
            ├── network_rules.py
            ├── port_rules.py
            ├── hotspot_rules.py
            └── voucher_policy_rules.py
```

---

## 🚀 طريقة التثبيت والاستخدام

### 1. التثبيت (Installation)
تأكد من وجود Python 3.8+، ثم قم بتثبيت الأداة محلياً:

```bash
pip install -e .
```

### 2. تهيئة الإعدادات (Initialization)
قم بإنشاء ملف الإعدادات الرئيسي:

```bash
dhng init
```
سيقوم هذا الأمر بنسخ ملف `config.example.yaml` إلى `config.yaml`. **يجب عليك تعديل الملف وتفعيل خيارات موافقة المالك** قبل المتابعة.

### 3. جمع البيانات الأولية (Collection)
جمع لقطة كاملة (Snapshot) لإعدادات الشبكة المحلية:
```bash
dhng collect --config config.yaml
```

### 4. اكتشاف الأجهزة (Discovery)
البحث عن الأجهزة المتصلة بالشبكة الحالية بشكل آمن ومنخفض الشدة:
```bash
dhng discover --config config.yaml
```

### 5. فحص المنافذ الحساسة (Port Scanning)
فحص المنافذ المفتوحة للتأكد من عدم كشف خدمات حساسة مثل قواعد البيانات أو واجهات الإدارة:
```bash
dhng scan-ports --config config.yaml
```

### 6. تدقيق بوابة الـ Hotspot (Hotspot Audit)
فحص معايير الأمان لبوابة الدخول وتحليل سجلات الكروت (Voucher Policies):
```bash
dhng hotspot-audit --config config.yaml
```

### 7. مقارنة الفروقات (Baseline Diff)
مقارنة الفحص الأخير مع الفحص الأساسي (Baseline) لكشف أي تغيير مفاجئ في الأجهزة أو إعدادات الشبكة:
```bash
dhng diff --config config.yaml
```

### 8. توليد التقارير (Reporting)
تصدير تقرير أمني شامل بصيغة Markdown أو JSON يحتوي على الثغرات والتوصيات البرمجية:
```bash
dhng report --config config.yaml --format markdown
```

### 9. المراقبة المستمرة (Continuous Watch)
تشغيل الأداة في وضع المراقبة الدورية (كل 5 دقائق افتراضياً) لتحديث البيانات بشكل آمن في قاعدة SQLite:
```bash
dhng watch --config config.yaml --interval 300
```
