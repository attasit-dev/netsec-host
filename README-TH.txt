NetSec Host (โปรแกรมเสริมของ NetSec Inspector) สำหรับ Windows 10/11 และ Windows Server

ทำอะไร
- ให้ extension ตรวจสิ่งที่ browser ทำเองไม่ได้: Ping, Traceroute, TLS version/cipher/certificate,
  SMTP port 25, เปิด port TCP, สุขภาพ DNS server (serial ของทุก NS) และค้น DNS ด้วย DNS ของเครื่อง
- ทำงานเฉพาะตอน extension สั่ง ไม่เปิด port รอรับการเชื่อมต่อ ไม่ส่งข้อมูลไปที่อื่น
- โปรแกรมไฟล์เดียว netsec-host.exe เขียนด้วย Rust ไม่ต้องใช้ PowerShell เปิดเผย source ที่
  https://github.com/attasit-dev/netsec-host
- ตรวจ TLS 1.0/1.1 ได้จริงแม้ Windows เครื่องนี้ปิดไว้ (ส่ง ClientHello เอง ไม่พึ่ง Windows)

เงื่อนไขการใช้งาน
- ใช้ตรวจเฉพาะระบบที่ท่านดูแลหรือได้รับอนุญาตเท่านั้น การ scan port หรือ traceroute ระบบของผู้อื่น
  โดยไม่ได้รับอนุญาตอาจผิด พ.ร.บ. ว่าด้วยการกระทำความผิดเกี่ยวกับคอมพิวเตอร์
- ISP บางรายปิด port 25 ขาออก ผล SMTP อาจขึ้นว่าเชื่อมต่อไม่ได้
- ให้มาตามสภาพ (as is) ไม่มีการรับประกัน

ติดตั้ง (ไม่ต้องใช้ admin ติดตั้งให้ผู้ใช้ปัจจุบันเท่านั้น)
1. ติดตั้ง extension NetSec Inspector ใน Chrome หรือ Edge ก่อน
2. ดับเบิลคลิก NetSecHost-Setup.exe ถ้า Windows SmartScreen เตือน ให้กด More info > Run anyway (เพราะไฟล์ยังไม่ได้ sign)
3. ยอมรับเงื่อนไข หน้า Extension ID เว้นว่างไว้ได้ โปรแกรมจะค้นหา extension ใน Chrome / Edge ให้เอง (เพื่อความปลอดภัย จะรับเฉพาะตัวที่โหลดแบบ developer mode หรือ ID ของ Store ที่ระบุไว้ ถ้าไม่เจอ ให้คัดลอก ID จากหน้า chrome://extensions มาวาง)
4. ปิดแล้วเปิด Chrome / Edge ใหม่ หน้า "ติดตั้ง / เงื่อนไขการใช้" จะขึ้นว่า "ติดตั้งแล้ว"
ทางเลือก (ไม่ใช้ตัวติดตั้ง): แตก NetSecHost-win.zip > ดับเบิลคลิก install.bat (ค้นหา extension ให้เอง ถ้าไม่เจอจะให้วาง ID)

ถอนการติดตั้ง: Settings > Apps > NetSec Host > Uninstall (หรือ uninstall.bat ถ้าติดตั้งด้วย zip)
ไฟล์ติดตั้งไว้ที่ %LOCALAPPDATA%\NetSecHost และ registry HKCU\Software\Google\Chrome\NativeMessagingHosts\com.netsec.host
