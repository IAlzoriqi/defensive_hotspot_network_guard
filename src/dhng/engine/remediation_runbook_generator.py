from typing import List, Dict, Any
from dhng.models import RiskItem

def generate_remediation_runbook(risks: List[RiskItem]) -> str:
    """Generates a step-by-step, actionable cybersecurity Remediation Runbook in Arabic and English."""
    if not risks:
        return "✅ كل الأنظمة آمنة. لا توجد مخاطر تتطلب إجراءات معالجة حالياً.\nAll systems are secure. No remedial actions required."

    runbook_lines = []
    runbook_lines.append("================================================================================")
    runbook_lines.append("🛡️ DEFENSIVE SECURITY REMEDIATION RUNBOOK (دليل معالجة الثغرات الأمنية)")
    runbook_lines.append("================================================================================")
    runbook_lines.append(f"عدد الثغرات المكتشفة (Total Findings): {len(risks)}")
    runbook_lines.append(f"مستوى الخطورة العام (Overall Security Health): {max([r.severity for r in risks], default='LOW')}")
    runbook_lines.append("--------------------------------------------------------------------------------\n")

    for i, r in enumerate(risks, 1):
        # Translate severity to color/marker
        marker = "🔴" if r.severity == "CRITICAL" else "🟠" if r.severity == "HIGH" else "🟡" if r.severity == "MEDIUM" else "🟢"
        
        runbook_lines.append(f"[{i}] {marker} الثغرة: {r.title}")
        runbook_lines.append(f"    • Severity (مستوى الخطورة): {r.severity} ({r.category})")
        runbook_lines.append(f"    • Impact (الأثر): {r.description}")
        runbook_lines.append(f"    • Evidence (الدليل الفني المكتشف): {r.evidence}")
        runbook_lines.append("\n    📝 خطوات التحقق (Verification Steps):")
        
        # Customize verification based on category
        if r.category == "NETWORK":
            runbook_lines.append("      1. نفّذ الأمر 'arp -a' للتحقق من العناوين الفيزيائية المطابقة للراوتر.")
            runbook_lines.append("      2. تأكد من إعدادات سويتشات التوزيع وسجل سجلات الـ DHCP Leases.")
        elif r.category == "PORT":
            runbook_lines.append(f"      1. قم بتشغيل أداة nmap أو fping لفحص المنفذ المفتوح يدوياً من جهاز عميل.")
            runbook_lines.append(f"      2. حاول إجراء اتصال telnet/curl للتأكد من استجابة الخدمة.")
        else:
            runbook_lines.append("      1. افتح متصفح العميل واذهب لصفحة البوابة للتأكد من خيارات التشفير.")
            runbook_lines.append("      2. راجع سجلات الكروت الفاشلة (auth logs) لتحديد IP المهاجم.")

        runbook_lines.append("\n    🛠️ خطوات الإصلاح والتأمين الفوري (Mitigation/Fix Instructions):")
        runbook_lines.append(f"      1. الإجراء الأساسي الموصى به: {r.remediation}")
        
        # Add technical CLI commands for mitigation where applicable
        if "telnet" in r.title.lower() or "port 23" in r.evidence.lower():
            runbook_lines.append("         👉 CLI commands for MikroTik RouterOS:")
            runbook_lines.append("            /ip service set telnet disabled=yes")
            runbook_lines.append("            /ip service set ssh address=192.168.10.0/24 (restrict to management subnet)")
        elif "unencrypted http" in r.title.lower() or "port 80" in r.evidence.lower():
            runbook_lines.append("         👉 CLI commands to block guest access on RouterOS:")
            runbook_lines.append("            /ip firewall filter add chain=input protocol=tcp dst-port=80,443 src-address=192.168.1.0/24 action=drop comment='Block Guest to Web Admin'")
        elif "brute-force" in r.title.lower() or "guessing" in r.title.lower():
            runbook_lines.append("         👉 CLI commands to rate limit & ban voucher brute-forcing:")
            runbook_lines.append("            /ip firewall filter add chain=input protocol=tcp dst-port=80 connection-limit=10,32 action=drop comment='Rate Limit portal submissions'")
        else:
            runbook_lines.append("         👉 تأكد من تطبيق عزل شبكة الإدارة (VLAN tagging) وفصل شبكة الضيوف عن واجهات التحكم.")

        runbook_lines.append("\n    🔄 خطة التراجع في حالة حدوث مشاكل (Rollback Plan):")
        runbook_lines.append("      - قم بالاحتفاظ بنسخة احتياطية من الإعدادات (config backup) قبل أي تعديل.")
        runbook_lines.append("      - للتراجع: أعد تمكين المنافذ المغلقة بشكل مؤقت فقط من خلال كابل Console آمن ومباشر.")
        runbook_lines.append("--------------------------------------------------------------------------------\n")

    return "\n".join(runbook_lines)
