"""
test_integration.py
Integration test ของเว็บ uncle-auth — ทดสอบผ่าน Flask test client
(เหมือนเปิดเบราว์เซอร์จริง แต่ทำอัตโนมัติ)

สถานะตั้งต้น (หลังจบ EP.7): ต้องเขียวครบ 10 ตัว
รัน:  pytest -v
"""

import importlib
import os
import sys
from datetime import datetime, timedelta

import pytest

# ให้ test มองเห็น module ในโฟลเดอร์โปรเจกต์ (ขึ้นไป 1 ระดับ)
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import storage  # noqa: E402
import accounts  # noqa: E402
import app as app_module  # noqa: E402


@pytest.fixture
def client(tmp_path):
    """
    สร้าง test client ใหม่ทุกเทสต์ พร้อมไฟล์ข้อมูลชั่วคราว
    (แต่ละเทสต์เริ่มจากฐานข้อมูลว่าง ไม่ปนกัน)
    """
    test_db = tmp_path / "users.json"
    storage.DB_PATH = str(test_db)

    app_module.app.config["TESTING"] = True
    with app_module.app.test_client() as c:
        yield c


def _register(client, username, password):
    return client.post(
        "/register",
        data={"username": username, "password": password},
        follow_redirects=True,
    )


def _login(client, username, password):
    return client.post(
        "/login",
        data={"username": username, "password": password},
        follow_redirects=True,
    )


# ---------- register ----------

def test_register_new_user_succeeds(client):
    res = _register(client, "somchai", "pass1234")
    assert res.status_code == 200
    assert "สมัครสมาชิกสำเร็จ" in res.get_data(as_text=True)


def test_register_duplicate_username_fails(client):
    _register(client, "somchai", "pass1234")
    res = _register(client, "somchai", "other999")
    assert "ถูกใช้แล้ว" in res.get_data(as_text=True)


def test_register_empty_username_fails(client):
    res = _register(client, "", "pass1234")
    assert "กรุณากรอกชื่อผู้ใช้" in res.get_data(as_text=True)


def test_password_is_hashed_not_plaintext(client):
    _register(client, "somchai", "pass1234")
    users = storage.load_users()
    assert users["somchai"]["password_hash"] != "pass1234"
    assert len(users["somchai"]["password_hash"]) > 20


# ---------- login ----------

def test_login_with_correct_password_succeeds(client):
    _register(client, "somchai", "pass1234")
    res = _login(client, "somchai", "pass1234")
    assert "สวัสดี somchai" in res.get_data(as_text=True)


def test_login_with_wrong_password_fails(client):
    _register(client, "somchai", "pass1234")
    res = _login(client, "somchai", "wrongpass")
    assert "ไม่ถูกต้อง" in res.get_data(as_text=True)


def test_login_nonexistent_user_fails(client):
    res = _login(client, "ghost", "whatever1")
    assert "ไม่ถูกต้อง" in res.get_data(as_text=True)


# ---------- protected page ----------

def test_dashboard_requires_login(client):
    res = client.get("/dashboard", follow_redirects=True)
    assert "เข้าสู่ระบบ" in res.get_data(as_text=True)
    assert "สวัสดี" not in res.get_data(as_text=True)


# ---------- change password ----------

def test_change_password_with_correct_old_succeeds(client):
    _register(client, "somchai", "pass1234")
    _login(client, "somchai", "pass1234")
    res = client.post(
        "/change-password",
        data={"old_password": "pass1234", "new_password": "newpass99"},
        follow_redirects=True,
    )
    assert "เปลี่ยนรหัสผ่านสำเร็จ" in res.get_data(as_text=True)
    # login ด้วยรหัสใหม่ได้
    client.get("/logout")
    res2 = _login(client, "somchai", "newpass99")
    assert "สวัสดี somchai" in res2.get_data(as_text=True)


def test_change_password_with_wrong_old_fails(client):
    _register(client, "somchai", "pass1234")
    _login(client, "somchai", "pass1234")
    res = client.post(
        "/change-password",
        data={"old_password": "WRONG", "new_password": "newpass99"},
        follow_redirects=True,
    )
    assert "รหัสผ่านเดิมไม่ถูกต้อง" in res.get_data(as_text=True)


# ---------- account lockout (brute-force protection) ----------

def test_account_locks_after_5_failed_logins(client):
    """AC1: login ผิดติดกัน 5 ครั้ง -> ครั้งที่ 6 ถูกปฏิเสธแม้รหัสถูก
    พร้อมข้อความว่าบัญชีถูกล็อก"""
    _register(client, "somchai", "pass1234")

    for _ in range(5):
        _login(client, "somchai", "wrongpass")

    # ครั้งที่ 6 ใส่รหัสถูก แต่บัญชีถูกล็อกแล้ว -> เข้าไม่ได้
    res = _login(client, "somchai", "pass1234")
    text = res.get_data(as_text=True)
    assert "ถูกล็อก" in text
    assert "สวัสดี somchai" not in text


def test_correct_password_on_5th_attempt_succeeds(client):
    """AC2: login ผิด 4 ครั้งแล้วครั้งที่ 5 ใส่ถูก -> เข้าได้
    (ยังไม่ครบ 5 ครั้งที่ผิด จึงยังไม่ล็อก)"""
    _register(client, "somchai", "pass1234")

    for _ in range(4):
        _login(client, "somchai", "wrongpass")

    res = _login(client, "somchai", "pass1234")
    assert "สวัสดี somchai" in res.get_data(as_text=True)


def test_failed_counter_resets_after_successful_login(client):
    """AC2: login สำเร็จแล้วต้องรีเซ็ตตัวนับกลับเป็น 0
    พิสูจน์ด้วยพฤติกรรม: ผิด 4 -> ถูก (รีเซ็ต) -> ผิดอีก 1 -> ถูก ต้องยังเข้าได้
    (ถ้าไม่รีเซ็ต ตัวนับจะเป็น 5 แล้วโดนล็อก)"""
    _register(client, "somchai", "pass1234")

    for _ in range(4):
        _login(client, "somchai", "wrongpass")
    _login(client, "somchai", "pass1234")  # success -> ตัวนับควรกลับเป็น 0
    client.get("/logout")

    _login(client, "somchai", "wrongpass")  # ผิด 1 ครั้ง (ถ้ารีเซ็ตแล้วจะ = 1)
    res = _login(client, "somchai", "pass1234")
    assert "สวัสดี somchai" in res.get_data(as_text=True)


def test_account_unlocks_after_lock_duration_expires(client):
    """หลังครบเวลาล็อก (15 นาที) บัญชีต้องกลับมา login ได้ตามปกติ
    จำลองเวลาผ่านไปด้วยการตั้ง locked_until เป็นอดีต (ไม่ต้องรอจริง)"""
    _register(client, "somchai", "pass1234")
    for _ in range(5):
        _login(client, "somchai", "wrongpass")

    # ยืนยันก่อนว่าตอนนี้บัญชีถูกล็อกอยู่จริง (รหัสถูกก็เข้าไม่ได้)
    res_locked = _login(client, "somchai", "pass1234")
    assert "ถูกล็อก" in res_locked.get_data(as_text=True)

    # จำลองว่าเวลาล็อกหมดแล้ว: เลื่อน locked_until ให้เป็นอดีต
    users = storage.load_users()
    users["somchai"]["locked_until"] = (
        datetime.now() - timedelta(minutes=1)
    ).isoformat(timespec="seconds")
    storage.save_users(users)

    # ใส่รหัสถูก -> ต้องเข้าได้ และตัวนับถูกรีเซ็ตอัตโนมัติ
    res = _login(client, "somchai", "pass1234")
    assert "สวัสดี somchai" in res.get_data(as_text=True)
