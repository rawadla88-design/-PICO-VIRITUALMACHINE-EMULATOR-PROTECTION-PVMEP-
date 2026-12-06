import os
import sys
from unicorn import *
from unicorn.x86_constants import *

# إعدادات البيئة المعزولة (16 كيلوبايت لاستيعاب الكود والمكدس Stack)
CODE_ADDRESS  = 0x1000000
CODE_SIZE     = 8 * 1024   # 8 KB للكود فقط (قراءة وتنفيذ بدون كتابة)
STACK_ADDRESS = 0x2000000
STACK_SIZE    = 8 * 1024   # 8 KB للمكدس (قراءة وكتابة بدون تنفيذ)

MAX_INSTRUCTIONS = 5000    # الحد الأقصى للتعليمات لمنع حلقات التمويه اللانهائية

class PVMEPScanner:
    def __init__(self):
        self.threat_score = 0
        self.alerts = []
        self.instruction_count = 0

    def add_alert(self, points, reason):
        self.threat_score += points
        if reason not in self.alerts:
            self.alerts.append(reason)

    # 1. مراقبة كل تعليمة برمجية
    def hook_code(self, uc, address, size, user_data):
        self.instruction_count += 1
        # كشف محاولات التمويه عبر استهلاك المعالج (Anti-Sandbox Loops)
        if self.instruction_count >= MAX_INSTRUCTIONS - 1:
            self.add_alert(40, "سلوك تمويه: حلقة تكرار طويلة لتعطيل الفحص (Sandbox Evasion)")

    # 2. اصطياد محاولات الوصول لنظام التشغيل (Syscalls / Interrupts)
    def hook_intr(self, uc, intno, user_data):
        self.add_alert(80, f"محاولة اختراق نظام: استدعاء مقاطعة نظام غير مصرح بها (INT {hex(intno)})")
        uc.emu_stop() # إيقاف المحاكاة فورًا لحماية الجهاز

    # 3. اصطياد محاولات الكتابة في منطقة الكود أو الذاكرة المحمية
    def hook_mem_invalid(self, uc, access, address, size, value, user_data):
        if access == UC_MEM_WRITE_PROT:
            self.add_alert(90, f"سلوك خبيث: محاولة تعديل الكود ذاتيًا في الذاكرة (Self-Modifying Code) عند {hex(address)}")
        elif access == UC_MEM_FETCH_PROT:
            self.add_alert(95, f"سلوك خبيث: محاولة تنفيذ كود من منطقة بيانات غير آمنة (Shellcode Execution) عند {hex(address)}")
        else:
            self.add_alert(50, f"وصول غير شرعي للذاكرة عند العنوان {hex(address)}")
        return False # إيقاف التنفيذ

    def scan_file(self, file_path):
        if not os.path.exists(file_path):
            print(f"[!] خطأ: الملف غير موجود في المسار: {file_path}")
            return

        print(f"\n[*] جاري تشغيل درع VORTEXIA PVMEP لفحص الملف: {os.path.basename(file_path)}")
        
        with open(file_path, "rb") as f:
            # قراءة أول 8 كيلوبايت من الملف للفحص الديناميكي السريع
            payload = f.read(CODE_SIZE)

        if not payload:
            print("[!] الملف فارغ.")
            return

        try:
            mu = Uc(UC_ARCH_X86, UC_MODE_32)

            # تفعيل حماية W^X: فصل الكود عن البيانات تمامًا
            mu.mem_map(CODE_ADDRESS, CODE_SIZE, UC_PROT_READ | UC_PROT_EXEC)
            mu.mem_map(STACK_ADDRESS, STACK_SIZE, UC_PROT_READ | UC_PROT_WRITE)

            # ضبط مؤشر المكدس (ESP) في منتصف مساحة المكدس
            mu.reg_write(UC_X86_REG_ESP, STACK_ADDRESS + (STACK_SIZE // 2))

            # كتابة محتوى الملف داخل البيئة المعزولة
            mu.mem_write(CODE_ADDRESS, payload)

            # تفعيل أدوات المراقبة الأمنية
            mu.hook_add(UC_HOOK_CODE, self.hook_code)
            mu.hook_add(UC_HOOK_INTR, self.hook_intr)
            mu.hook_add(UC_HOOK_MEM_INVALID, self.hook_mem_invalid)

            # بدء الفحص الديناميكي المعزول
            mu.emu_start(CODE_ADDRESS, CODE_ADDRESS + len(payload), timeout=0, count=MAX_INSTRUCTIONS)

        except UcError as e:
            # بعض الأخطاء ناتجة عن اصطياد سلوك خبيث، وبعضها بسبب انتهاء الكود
            if self.threat_score == 0:
                pass 

        self.generate_report(file_path)

    def generate_report(self, file_path):
        print("\n================ تقرير VORTEXIA PVMEP الأمني ================")
        print(f"[-] الملف المفحوص   : {os.path.basename(file_path)}")
        print(f"[-] التعليمات المنفذة : {self.instruction_count}")
        print(f"[-] مؤشر الخطورة     : {self.threat_score} / 100")

        if self.threat_score >= 70:
            status = "خطير جدًا (MALICIOUS) - يُنصح بحذف الملف فورًا"
        elif self.threat_score >= 30:
            status = "مشبوه (SUSPICIOUS) - يحتاج مراجعة قبل التشغيل"
        else:
            status = "آمن (CLEAN) - لم يتم رصد أي سلوك عدواني"

        print(f"[-] النتيجة النهائية : {status}")
        
        if self.alerts:
            print("[-] تفاصيل التهديدات المكتشفة:")
            for alert in self.alerts:
                print(f"    * [تحذير] {alert}")
        print("==============================================================\n")

# طريقة التشغيل
if __name__ == "__main__":
    scanner = PVMEPScanner()
    
    # يمكنك تمرير مسار أي ملف عبر سطر الأوامر، أو وضع مسار ملف تجريبي هنا
    if len(sys.argv) > 1:
        target_file = sys.argv[1]
    else:
        target_file = input("أدخل مسار الملف المراد فحصه (مثال: test.exe): ").strip('"')
    
    scanner.scan_file(target_file)

