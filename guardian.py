#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""الحارس الرقمي العربي - مساعد أمن سيبراني يعمل دون إنترنت ويشرح التهديدات بالعربية."""
import re, hashlib, socket, subprocess, ipaddress, concurrent.futures, sys
from urllib.parse import urlparse

BRANDS = ["paypal","google","facebook","whatsapp","telegram","binance","microsoft","apple","amazon","netflix"]
SUSPICIOUS_WORDS = ["login","verify","secure","account","update","confirm","free","prize","winner","urgent"]

def check_link(url):
    """يفحص رابطًا ويشرح بالعربية لماذا هو آمن أو مشبوه."""
    reasons, score = [], 0
    u = urlparse(url if "://" in url else "http://" + url)
    host = (u.hostname or "").lower()
    if u.scheme != "https":
        score += 2; reasons.append("الرابط لا يستخدم اتصالًا مشفرًا HTTPS، فبياناتك قد تُسرق في الطريق.")
    if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", host):
        score += 3; reasons.append("الرابط يستخدم أرقامًا بدل اسم موقع، وهذه علامة احتيال شائعة.")
    for b in BRANDS:
        if b in host and not host.endswith(b + ".com"):
            score += 4; reasons.append(f"الرابط يقلّد اسم {b} لكنه ليس الموقع الرسمي.")
    hits = [w for w in SUSPICIOUS_WORDS if w in url.lower()]
    if len(hits) >= 2:
        score += 2; reasons.append("الرابط مليء بكلمات إغراء وضغط مثل: " + "، ".join(hits))
    if host.count("-") >= 3 or len(host) > 35:
        score += 1; reasons.append("اسم الموقع طويل ومعقّد بشكل غير طبيعي.")
    if score >= 4:
        verdict = "خطر: هذا الرابط مشبوه جدًا، لا تضغط عليه ولا تدخل أي بيانات."
    elif score >= 2:
        verdict = "حذر: توجد علامات شك، تحقق من المصدر قبل الضغط."
    else:
        verdict = "يبدو آمنًا: لا علامات احتيال ظاهرة، لكن ابقَ يقظًا دائمًا."
        reasons = reasons or ["لا علامات احتيال معروفة في هذا الرابط."]
    return verdict, reasons

def check_password(pw):
    """يقيم قوة كلمة المرور ويشرح بالعربية، دون إرسالها لأي مكان."""
    tips, score = [], 0
    if len(pw) >= 12: score += 2
    else: tips.append("اجعلها 12 حرفًا على الأقل.")
    if re.search(r"[A-Z]", pw) and re.search(r"[a-z]", pw): score += 1
    else: tips.append("اخلط بين حروف كبيرة وصغيرة.")
    if re.search(r"\d", pw): score += 1
    else: tips.append("أضف أرقامًا.")
    if re.search(r"[^A-Za-z0-9]", pw): score += 1
    else: tips.append("أضف رمزًا مثل ! أو #.")
    if pw.lower() in ("123456","password","qwerty","111111","12345678"):
        return "ضعيفة جدًا: هذه من أشهر كلمات المرور المسربة، غيّرها فورًا.", []
    level = "قوية" if score >= 5 else "متوسطة" if score >= 3 else "ضعيفة"
    return f"قوة كلمة المرور: {level} ({score}/5). الفحص تم على جهازك فقط ولم تُرسل لأي مكان.", tips

def scan_network():
    """يكتشف أجهزة الشبكة المحلية وينبه بالعربية."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80)); ip = s.getsockname()[0]
    finally: s.close()
    net = ipaddress.ip_network(ip + "/24", strict=False)
    def ping(a):
        r = subprocess.run(["ping","-c","1","-W","1",str(a)], capture_output=True)
        return str(a) if r.returncode == 0 else None
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
        devices = [d for d in ex.map(ping, net.hosts()) if d]
    return devices

def main():
    print("=== الحارس الرقمي العربي ===")
    print("1) فحص رابط  2) فحص كلمة مرور  3) اكتشاف أجهزة الشبكة")
    choice = input("اختر رقمًا: ").strip()
    if choice == "1":
        v, r = check_link(input("الصق الرابط: ").strip())
        print("\n" + v); [print(" - " + x) for x in r]
    elif choice == "2":
        v, t = check_password(input("اكتب كلمة المرور: "))
        print("\n" + v); [print(" - " + x) for x in t]
    elif choice == "3":
        d = scan_network()
        print(f"\nالأجهزة المتصلة بشبكتك الآن: {len(d)}")
        [print(" - " + x) for x in d]
        print("إن رأيت جهازًا لا تعرفه، غيّر كلمة مرور الواي فاي فورًا.")
    else:
        print("اختيار غير صحيح.")

if __name__ == "__main__":
    main()
