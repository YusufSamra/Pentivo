# Pentivo — Clean Test Runbook (two laptops, side by side)

> الهدف: تيست كامل من الألف للياء على شبكة محلية حقيقية، من غير Tailscale ومن غير اعتماد على NVD لايف. اتبع بالترتيب.

---

## الجزء 0 — الملفات الجديدة (طبّقها الأول على ويندوز، ارفع، واعمل pull على الكالي)

حط الملفات دي مكان القديمة في `D:\Pentivo`:

| الملف | مكانه | بيعمل إيه |
|---|---|---|
| `pentest_engine/vuln_db.py` | **جديد** | قاعدة الثغرات المحلية (المصدر الأساسي) |
| `pentest_engine/cve_lookup.py` | يستبدل | محلي أولاً + NVD إثراء اختياري |
| `pentest_engine/executor.py` | يستبدل | يفرّق خيارات الموديول عن الـpayload + يتخطّى المرفوض |
| `pentest_engine/ranking_engine.py` | يستبدل | خريطة الموديولات بالـschema الجديد |
| `ai_service/decision_engine.py` | يستبدل | Azure على v1 (من غير api-version) |
| `.env.example` | يستبدل | كل المتغيرات |

بعد ما تحطهم على ويندوز:
```
git add -A
git commit -m "Rework: local vuln DB, fixed executor/payload options, Azure v1, local-net"
git push
```
وعلى الكالي:
```
cd ~/Pentivo && git pull
```
> كده الملفات متطابقة على الجهازين (مهم: `ranking_engine.py` لازم يكون نفسه على الاتنين).

---

## الجزء 1 — الشبكة (اللابين جنب بعض، شبكة واحدة مسطّحة)

الفكرة: كل الأجهزة على **نفس الشبكة المحلية** (راوتر واحد أو هوت سبوت) → سكان سريع، bind shells بتشتغل، صفر Tailscale.

1. **حط اللابتوبين على نفس الشبكة** (نفس الراوتر، أو هوت سبوت من موبايل/لابتوب).
2. **أجهزة الهدف (لاب 2):** في VirtualBox لكل VM → Settings → Network → **Bridged Adapter** (على كارت الواي فاي بتاع لاب 2). شغّلهم.
3. **الكالي (لاب 1):** سيب الكارت الحالي زي ما هو (NAT + port-forward 8001 — ده اللي ويندوز بيكلّم بيه الـAgent)، و**ضيف كارت تاني**: Adapter 2 → **Bridged Adapter** (على واي فاي لاب 1). كده الكالي يوصل للأهداف مباشرةً على الشبكة.
4. **اعرف الـsubnet:** من الكالي:
   ```
   ip -4 addr        # شوف IP الكارت الـbridged (مثلاً 192.168.1.50)
   nmap -sn 192.168.1.0/24   # (بدّل بالـsubnet بتاعك) — هيطلعلك الأهداف وIP كل واحد
   ```
5. **ظبط `.env` حسب الشبكة دي:**
   - الكالي: `ALLOWED_NETWORK_CIDR=192.168.1.0/24` (الـsubnet الحقيقي).
   - (اختياري) `SCAN_PORTS` زي ما هي — سريعة. على الشبكة المحلية تقدر كمان تعمل سكان كامل لو حبيت.

> **مهم:** `ALLOWED_NETWORK_CIDR` لازم يطابق شبكة الأهداف، وإلا المنفّذ هيرفض أي هدف (حماية).

---

## الجزء 2 — التشغيل (بالترتيب)

**على الكالي:**
```
sudo systemctl start postgresql && sudo msfdb init   # قاعدة بيانات Metasploit (مرة واحدة)
cd ~/Pentivo && source .venv/bin/activate
./start_kali.sh                                       # بيشغّل msfrpcd + الـAgent على 8001
```
**على ويندوز:**
```
cd D:\Pentivo
.venv\Scripts\activate
.\start_windows.bat                                  # الباك-إند على 8000
```
افتح `frontend/dashboard.html` → Settings → حط Backend URL (`http://127.0.0.1:8000`) + مفتاح الدخول (`PENTIVO_KEY`).

---

## الجزء 3 — تيست سريع قبل ما تبدأ (smoke tests)

اعمل الفحوصات دي الأول — كل واحدة لازم تنجح:

1. **الصحة:**
   ```
   curl.exe http://localhost:8000/health      # ويندوز (الباك-إند)
   curl http://localhost:8001/health          # الكالي (الـAgent)
   ```
2. **الذكاء (Azure) بيرد؟** (على ويندوز، venv مفعّل):
   ```
   python -c "from ai_service.decision_engine import assess_all; print(assess_all([{'host':'10.0.0.3','services':[{'port':'21','protocol':'tcp','service':'ftp','product':'vsftpd','version':'2.3.4','cves':[{'cve_id':'CVE-2011-2523','description':'vsftpd backdoor','cvss_score':9.8,'severity':'CRITICAL'}]}]}]))"
   ```
   لازم يطلع `ai_severity` و`exploitability_estimate` من غير `error`.
3. **قاعدة الثغرات المحلية شغّالة؟**
   ```
   python -c "from pentest_engine.vuln_db import lookup_local; print(lookup_local('vsftpd','2.3.4','ftp'))"
   ```
   لازم يطلع `CVE-2011-2523`.
4. **الكالي بيوصل للأهداف؟**
   ```
   nmap -sV -p 21,22,139,445,3632,6667 <target-ip>
   ```
   لازم يطلع الخدمات.

---

## الجزء 4 — التيست الكامل من الألف للياء (بالترتيب)

> ابدأ بجهاز **واحد** (Metasploitable 2) — أضمن وأسرع.

1. **Recon:** في الداشبورد حط IP الهدف (مثلاً `192.168.1.x`) → **Run recon**. استنى لحد ما يخلّص.
   - ✅ متوقّع: "Recon complete: **N** findings" (N > 0). روح تاب **Overview** تشوف الأرقام وجدول Top paths.
2. **الشجرة والقرار:** تاب **Operation** → اضغط على الهدف في الشجرة شمال → يمين تلاقي توصية الذكاء + كل الثغرات.
3. **التنفيذ (واحد واحد، سجّل النتيجة):**
   | # | الثغرة | المتوقّع |
   |---|---|---|
   | 1 | **vsftpd** `CVE-2011-2523` | root shell (أضمن — ابدأ بيه) |
   | 2 | **Samba** `CVE-2007-2447` | root shell |
   | 3 | **UnrealIRCd** `CVE-2010-2075` | user shell |
   | 4 | **distccd** `CVE-2004-2687` | user shell |
   | 5 | **Java RMI** `CVE-2011-3556` | shell (اتأكد) |
   | 6 | **Ghostcat** `CVE-2020-1938` | معلومة بس (auxiliary، مفيش session) |
   - اضغط **Exploit** على كل واحدة. أول مرة هيطلب المفتاح — حط `PENTIVO_KEY`.
   - بعد أول session، جرّب **Gather intel (post-exploit)**.
4. **Brute force:** على خدمة محتاجة باسورد (ssh/ftp/mysql) — اضغط **Brute force**. جرّب درج **Wordlist** كمان.
5. **الجراف:** تاب **Attack path** → العقد بتنوّر (دهبي=root).
6. **التقرير:** تاب **Reports** → على الجلسة اضغط **AR+EN** و**EN** و**JSON**. اتأكد إنهم بيفتحوا صح.
7. **Retest:** اعمل recon تاني (جلسة جديدة) → في Reports قارن الجلستين (القديمة → الجديدة).
8. **Ask Pentivo:** الدايرة تحت → اسأل "Summarize this session" / "What should I do next?" — لازم يرد من بياناتك الحقيقية.
9. **الأجهزة التانية:** كرّر Recon على M3 Ubuntu (ProFTPD) و M3 Windows (EternalBlue) — دول أصعب، سجّل اللي يضرب.

**لما ده يخلص بنجاح → اعمل الـtag المضمون:**
```
git add -A && git commit -m "lab-verified full chain" && git tag lab-verified && git push --tags
```

---

## الجزء 5 — لو حاجة وقعت (مرجع سريع — دي اللي قابلناها قبل كده)

| العرض | السبب | الحل |
|---|---|---|
| Recon 0 findings | كان NVD/بطء السكان | اتحل — قاعدة محلية + بورتات مركّزة |
| AI "API version not supported" | endpoint غلط (Foundry project) | `AZURE_ENDPOINT` = الدومين بس + v1 (اتحل) |
| Exploit "Invalid option LPORT" | خيار payload على الموديول | اتحل — المنفّذ بيفرّقهم |
| "Could not connect to RPC" | باسورد msfrpcd مش متطابق / SSL | اتأكد `MSF_RPC_PASSWORD` = اللي start_kali.sh بيشغّل بيه، والـclient SSL=True |
| Exploit "No session within 60s" | payload/port غلط لموديول معيّن | جرّب الموديول في `msfconsole` يدوي واظبط الإدخال في الخريطة |
| هدف مرفوض (403) | `ALLOWED_NETWORK_CIDR` مش مطابق | ظبطه على subnet الشبكة الجديدة |

---

## الجزء 6 — اختياري (بعد ما السلسلة تشتغل)

- **موديل أقوى:** في Azure AI Foundry انشر موديل أقوى (مثلاً gpt-4.1 الكامل أو gpt-5-mini)، وغيّر `AZURE_DEPLOYMENT` لاسم الـdeployment الجديد. تبديل سطر واحد — جرّب الاتنين وشوف الأحسن على نتايجك.
- **أحدث نسخ المكتبات:** `pip install -U langchain langchain-openai langchain-ollama pymetasploit3 fastapi uvicorn` — بعدها أعد التيست؛ لو حاجة بوّظت نثبّت النسخة.
- **توسيع قاعدة الثغرات:** زوّد `pentest_engine/vuln_db.py` بخدمات أكتر، وزوّد الخريطة بموديولات بعد ما تتأكد منها على اللاب.