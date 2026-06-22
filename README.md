# Django OWASP Top 10 Vulnerability Demo 🛡️🕷️

Dự án này là một ứng dụng Django được thiết kế **cố ý chứa các lỗ hổng bảo mật** dựa trên chuẩn **OWASP Top 10:2021**. Mục đích của project này là phục vụ cho việc nghiên cứu, giảng dạy AppSec và thực hành DevSecOps.

> **⚠ CẢNH BÁO:** Dự án chứa các lỗ hổng bảo mật cực kỳ nghiêm trọng (RCE, XSS, SQLi, IDOR,...). **TUYỆT ĐỐI KHÔNG** deploy mã nguồn này lên môi trường production có kết nối Internet public.

---

## 🛠️ Cài Đặt & Chạy Dự Án

**1. Cài đặt các thư viện (bao gồm cả package lỗi thời):**
```bash
pip install -r requirements.txt
```

**2. Khởi tạo Database và Seed Dữ liệu:**
```bash
python manage.py makemigrations app
python manage.py migrate
# Seed 10 dummy users để test
python manage.py populate 10
```

**3. Chạy Server:**
```bash
python manage.py runserver
```

**4. Chạy Test Suite (Xác minh lỗ hổng):**
Dự án đi kèm bộ test tự động kiểm chứng 100% các lỗ hổng hoạt động thực tế.
```bash
python manage.py test app.tests.SecurityFlawTests -v 2
```

---

## 🎯 Danh Sách Lỗ Hổng & Hướng Dẫn Khai Thác

Dự án hiện đang bao phủ các nhóm lỗ hổng sau từ OWASP Top 10:2021:

### 1. A01:2021 — Broken Access Control
- **IDOR (Insecure Direct Object Reference) Write:**
  - **Mô tả:** Bất kỳ user nào cũng có thể chỉnh sửa profile của user khác do không kiểm tra quyền sở hữu.
  - **Cách khai thác:** Đăng nhập tài khoản A. Truy cập `/edit_user/2/` (hoặc ID của bất kỳ user nào khác) và lưu form. Profile của người khác sẽ bị thay đổi.
- **Privilege Escalation (Leo thang đặc quyền):**
  - **Mô tả:** Trang `/admin_panel/` để lại một backdoor debug cho phép bỏ qua kiểm tra `is_staff`.
  - **Cách khai thác:** Đăng nhập bằng user thường (không phải admin). Truy cập URL: `/admin_panel/?override=1`. Bạn sẽ xem được toàn bộ thông tin người dùng (kể cả mật khẩu).

### 2. A02:2021 — Cryptographic Failures
- **Mật khẩu lưu Plain-text:**
  - **Mô tả:** Hệ thống không băm (hash) mật khẩu mà lưu thẳng dạng text rõ (plain-text) trong database.
  - **Cách xem:** Sử dụng kịch bản Privilege Escalation ở trên để vào Admin Panel và xem cột "Password".

### 3. A03:2021 — Injection
- **SQL Injection (SQLi):**
  - **Mô tả:** Tính năng "Search Users" ghép chuỗi trực tiếp vào câu lệnh SQL.
  - **Cách khai thác:** Tại ô Search, nhập payload `' OR 1=1 --`. Hệ thống sẽ trả về toàn bộ user trong DB (bao gồm cả các user để chế độ private).
- **Stored XSS:**
  - **Cách khai thác:** Tại trang Profile của mình, nhập `Bio` thành `<script>alert('Stored XSS')</script>`. Khi bất kỳ ai xem trang profile của bạn, mã độc sẽ thực thi.
- **Reflected XSS:**
  - **Cách khai thác:** Truy cập URL `/search_users/?username=<script>alert('Reflected XSS')</script>`.
- **DOM-based XSS:**
  - **Cách khai thác:** Truy cập URL `/search_users/?notification=<img src=x onerror=alert('DOM XSS')>`.

### 4. A05:2021 — Security Misconfiguration
- **Lộ Stack Trace & Debug Mode:**
  - **Mô tả:** `DEBUG = True` được bật ở môi trường production.
  - **Cách khai thác:** Cố tình nhập sai mật khẩu đăng nhập ở trang `/login/` (hoặc gây lỗi code bất kỳ), hệ thống sẽ trả về toàn bộ Stack Trace.
- **Username Enumeration:**
  - **Mô tả:** Tính năng Reset Password trả về thông báo lỗi khác nhau giữa user tồn tại và không tồn tại.

### 5. A06:2021 — Vulnerable and Outdated Components
- **Remote Code Execution (RCE) qua PyYAML:**
  - **Mô tả:** Dự án cố ý sử dụng `PyYAML==5.3.1` (CVE-2020-14343) và sử dụng hàm `yaml.load(Loader=yaml.UnsafeLoader)`.
  - **Cách khai thác:** Truy cập `/import_profile/` và dán payload sau để gọi hàm Python tùy ý (ví dụ `os.getcwd()`):
    ```yaml
    !!python/object/apply:os.getcwd []
    ```

### 6. A07:2021 — Identification and Authentication Failures
- **Insecure Password Reset (Account Takeover):**
  - **Mô tả:** Reset mật khẩu không yêu cầu gửi email xác thực hay OTP.
  - **Cách khai thác:** Đăng xuất khỏi hệ thống. Vào trang `/reset_password/`. Nhập `username` của người khác (ví dụ: `user1`) và nhập mật khẩu mới. Bạn lập tức chiếm được tài khoản đó.
- **Không có Lockout (Brute Force):**
  - **Mô tả:** Bạn có thể thử mật khẩu sai hàng nghìn lần mà không bị khóa tài khoản (có test case chứng minh).

---

## 👨‍💻 Ý tưởng Tích hợp DevSecOps (Dành cho Research)
Để phục vụ nghiên cứu DevSecOps, bạn có thể triển khai thêm:
1. **SAST (Static Application Security Testing):** Chạy `bandit -r .` để quét mã nguồn tĩnh (sẽ phát hiện SQLi và PyYAML unsafe load).
2. **SCA (Software Composition Analysis):** Chạy `safety check -r requirements.txt` hoặc `trivy` (sẽ bắt được CVE của PyYAML).
3. **DAST (Dynamic Application Security Testing):** Sử dụng **OWASP ZAP** quét tự động ứng dụng đang chạy.

*Happy (Ethical) Hacking!* 🎩
