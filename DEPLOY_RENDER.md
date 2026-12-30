# วิธีทำลิงก์ถาวร (Permanent URL) สำหรับ SLOTH Crypto Trader

## วิธีที่ 1: Deploy ขึ้น Render.com (ฟรี + ออนไลน์ 24/7 แม้ปิดคอมพิวเตอร์)
1. สร้าง Repository ใหม่บน GitHub แล้วอัปโหลดโฟลเดอร์ `crypto-trader` ขึ้นไป
2. เข้าเว็บ https://render.com (ล็อกอินด้วย GitHub) → กด **New +** → **Blueprint** หรือ **Web Service**
3. เลือก Repository `crypto-trader` (Render จะอ่านไฟล์ `render.yaml` ให้อัตโนมัติ)
4. กด **Deploy** รอ ~2 นาที จะได้ลิงก์ถาวร เช่น `https://sloth-crypto-trader.onrender.com` ส่งให้เพื่อนใช้ลิงก์เดิมได้ตลอด 24/7

---

## วิธีที่ 2: ใช้ลิงก์ถาวรบนเครื่องตัวเองด้วย ngrok (ฟรี)
1. สมัครบัญชีฟรีที่ https://dashboard.ngrok.com (ใช้อีเมลที่ยังไม่เคยผูกโดเมนฟรี)
2. ไปที่เมนู **Cloud Edge → Domains** → กด **New Domain** จะได้โดเมนถาวรฟรี 1 ชื่อ (เช่น `xxxx-xxxx.ngrok-free.dev`)
3. คัดลอก **Authtoken** จากเมนู **Your Authtoken** แล้วเปิด PowerShell รัน 1 ครั้ง:
   ```powershell
   & "C:\Users\Admin\.gemini\antigravity\scratch\gold-trader\bin\ngrok.exe" config add-authtoken ใส่_TOKEN_ของคุณ
   ```
4. เปิดไฟล์ `start-permanent-link.bat` แก้บรรทัด `set NGROK_DOMAIN=YOUR-DOMAIN.ngrok-free.dev` เป็นโดเมนของคุณ
5. ต่อไปนี้แค่ดับเบิลคลิก `start-permanent-link.bat` ก็จะได้ **ลิงก์เดิมทุกครั้ง** ครับ
