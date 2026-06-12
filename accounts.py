"""
accounts.py
ชั้น business logic ของระบบบัญชีผู้ใช้
ทำหน้าที่เชื่อม security.py (รหัสผ่าน) เข้ากับ storage.py (เก็บข้อมูล)
แยกออกมาเป็น module เดี่ยว ๆ ตั้งแต่ EP.7 (Refactoring)

หลักการ: app.py (routes) จะเรียกใช้ฟังก์ชันในไฟล์นี้เท่านั้น
ไม่ยุ่งกับ storage หรือ security ตรง ๆ
"""

from datetime import datetime, timedelta

import security
import storage

# เกณฑ์ป้องกัน brute-force: ผิดติดกันครบเท่านี้ -> ล็อกบัญชีชั่วคราว
MAX_FAILED_ATTEMPTS = 5
LOCK_DURATION_MINUTES = 15


class AccountError(Exception):
    """error กลางของระบบบัญชี ใช้ส่งข้อความให้ผู้ใช้เห็น"""
    pass


def register_user(username: str, password: str) -> None:
    """สมัครสมาชิกใหม่"""
    username = (username or "").strip()
    if not username:
        raise AccountError("กรุณากรอกชื่อผู้ใช้")
    if not password:
        raise AccountError("กรุณากรอกรหัสผ่าน")

    users = storage.load_users()
    if username in users:
        raise AccountError("ชื่อผู้ใช้นี้ถูกใช้แล้ว")

    users[username] = {
        "password_hash": security.hash_password(password),
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "failed_attempts": 0,
        "locked_until": None,
    }
    storage.save_users(users)


def authenticate(username: str, password: str) -> bool:
    """ตรวจสอบ login ว่า username/password ถูกต้องหรือไม่

    ป้องกัน brute-force: ผิดติดกันครบ MAX_FAILED_ATTEMPTS ครั้ง จะล็อกบัญชี
    ชั่วคราว LOCK_DURATION_MINUTES นาที — ระหว่างล็อกแม้รหัสถูกก็เข้าไม่ได้
    (raise AccountError) และเมื่อ login สำเร็จจะรีเซ็ตตัวนับกลับเป็น 0
    """
    username = (username or "").strip()
    users = storage.load_users()
    user = users.get(username)
    if not user:
        return False

    # ตรวจสถานะล็อกก่อนเสมอ: ถ้ายังอยู่ในช่วงล็อก ปฏิเสธทันทีแม้รหัสจะถูก
    locked_until = user.get("locked_until")
    if locked_until:
        if datetime.now() < datetime.fromisoformat(locked_until):
            raise AccountError(
                "บัญชีถูกล็อกชั่วคราวเนื่องจากกรอกรหัสผิดหลายครั้ง "
                "กรุณาลองใหม่ภายหลัง"
            )
        # หมดเวลาล็อกแล้ว: ปลดล็อกและเริ่มนับใหม่
        user["failed_attempts"] = 0
        user["locked_until"] = None

    if security.verify_password(password, user["password_hash"]):
        # สำเร็จ -> รีเซ็ตตัวนับและสถานะล็อก
        user["failed_attempts"] = 0
        user["locked_until"] = None
        storage.save_users(users)
        return True

    # รหัสผิด -> เพิ่มตัวนับ และล็อกบัญชีถ้าถึงเกณฑ์
    user["failed_attempts"] = user.get("failed_attempts", 0) + 1
    if user["failed_attempts"] >= MAX_FAILED_ATTEMPTS:
        locked_until_dt = datetime.now() + timedelta(minutes=LOCK_DURATION_MINUTES)
        user["locked_until"] = locked_until_dt.isoformat(timespec="seconds")
    storage.save_users(users)
    return False


def change_password(username: str, old_password: str, new_password: str) -> None:
    """เปลี่ยนรหัสผ่าน: ต้องยืนยันรหัสเดิมให้ถูกก่อน"""
    username = (username or "").strip()
    users = storage.load_users()
    user = users.get(username)
    if not user:
        raise AccountError("ไม่พบผู้ใช้นี้")

    if not security.verify_password(old_password, user["password_hash"]):
        raise AccountError("รหัสผ่านเดิมไม่ถูกต้อง")

    if not new_password:
        raise AccountError("กรุณากรอกรหัสผ่านใหม่")

    user["password_hash"] = security.hash_password(new_password)
    storage.save_users(users)
