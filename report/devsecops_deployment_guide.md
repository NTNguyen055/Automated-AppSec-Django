# 🚀 HƯỚNG DẪN TRIỂN KHAI CHI TIẾT — DEVSECOPS PIPELINE
## Đề tài: Xây dựng hệ thống DevSecOps Pipeline tích hợp AI-Assisted Vulnerability Triage cho ứng dụng Django trên AWS Cloud & Jenkins CI/CD

> **Mục tiêu tài liệu:** Cung cấp quy trình, luồng hoạt động (flow) và các bước chi tiết để triển khai toàn bộ hệ thống DevSecOps.  
> **Môi trường:** AWS Management Console (giao diện web tại https://console.aws.amazon.com), Ubuntu 22.04 LTS, Region: **ap-southeast-1 (Singapore)**  
> **Lưu ý:** Mọi thao tác với AWS đều thực hiện qua giao diện website, không dùng AWS CLI.

---

## 🏗️ KIẾN TRÚC TRIỂN KHAI & FLOW HOẠT ĐỘNG

### Luồng CI/CD (Pipeline Flow) với DockerHub

Quá trình sẽ diễn ra hoàn toàn tự động ngay khi có code mới đẩy lên nhánh `main`:

1. **Developer:** Viết code và đẩy (Git Push) lên GitHub.
2. **GitHub Webhook:** Bắn tín hiệu kích hoạt Jenkins Pipeline.
3. **Jenkins CI/CD Server:**
   - Kéo code về môi trường Jenkins.
   - Chạy SAST (Bandit) và SCA (Trivy) trực tiếp trên source code.
   - Gửi code cho SonarQube phân tích SAST chuyên sâu và đánh giá Quality Gate.
   - **Tích hợp DockerHub:** Dùng Docker để build Image cho ứng dụng Django. Đăng nhập và đẩy (Push) image mới này lên kho lưu trữ **DockerHub**.
4. **App Server (Django EC2):**
   - Jenkins SSH vào máy App.
   - Kéo (Pull) image mới nhất từ DockerHub về.
   - Khởi động lại container thông qua `docker compose`.
5. **Kiểm tra Động & Runtime (DAST/IAST):**
   - Jenkins gọi OWASP ZAP (DAST) bắn các request mang payload tấn công vào App đang chạy qua HTTPS (DuckDNS domain).
   - IAST Custom Middleware bên trong container Django bắt các payload đó, ghi nhận lỗi bảo mật runtime vào log.
   - Jenkins lấy log IAST này về máy chủ CI/CD.
6. **Báo cáo (Reports):** Jenkins tổng hợp kết quả (HTML/JSON), tải lên AWS S3 lưu trữ.

---

## 🛠️ CÁC BƯỚC THỰC HIỆN CHI TIẾT (WORKFLOW)

### GIAI ĐOẠN 0: CHUẨN BỊ TÀI KHOẢN & CÔNG CỤ

1. **Tài khoản AWS Console:**
   - Đăng nhập vào **https://console.aws.amazon.com**.
   - Chuyển Region về **ap-southeast-1 (Singapore)** ở góc trên bên phải.
   - Tạo **Key Pair** để SSH vào các EC2: Vào **EC2 → Network & Security → Key Pairs → Create key pair**, đặt tên `devsecops-key`, định dạng `.pem`. Tải file `.pem` về máy và lưu cẩn thận (chỉ tải được 1 lần).

2. **Tài khoản DockerHub:**
   - Đăng nhập tại **https://hub.docker.com**.
   - Vào **Account Settings → Security → New Access Token**, tạo 1 token đặt tên `jenkins-token`. **Lưu lại token này** (chỉ hiện 1 lần), dùng để Jenkins đăng nhập DockerHub.

3. **Tài khoản DuckDNS:**
   - Truy cập **https://www.duckdns.org**, đăng nhập bằng GitHub/Google.
   - Tạo subdomain miễn phí (VD: `app-owasp` → tạo thành `app-owasp.duckdns.org`).
   - **Lưu lại token DuckDNS** (hiển thị trên trang chủ sau khi đăng nhập).

4. **Tài khoản Google Gemini API (MỚI):**
   - Truy cập **https://aistudio.google.com/app/apikey**.
   - Đăng nhập bằng Google Account và tạo một API Key mới.
   - **Lưu lại API Key này** để Jenkins có thể gọi LLM sinh hướng dẫn sửa lỗi.

5. **GitHub Repository:**
   - Đảm bảo toàn bộ source code (bao gồm `Dockerfile`, `docker-compose.yml`, `Jenkinsfile`, thư mục `nginx/`, `scripts/ai_triage/`) đã được push lên GitHub.

---

### GIAI ĐOẠN 1: THIẾT LẬP HẠ TẦNG AWS QUA CONSOLE

#### 1.1 Tạo Security Groups (Tường lửa)
Vào **EC2 → Network & Security → Security Groups → Create security group**. Tạo lần lượt 3 nhóm:

**SG-Jenkins** (cho máy Jenkins Server):
| Loại | Giao thức | Cổng | Nguồn | Mục đích |
|---|---|---|---|---|
| Inbound | TCP | 443 | `0.0.0.0/0` | GitHub Webhook + truy cập Dashboard |
| Inbound | TCP | 22 | IP máy tính cá nhân `/32` | SSH quản trị |
| Outbound | All | All | `0.0.0.0/0` | Download tools, clone Git |

**SG-App** (cho máy Django App):
| Loại | Giao thức | Cổng | Nguồn | Mục đích |
|---|---|---|---|---|
| Inbound | TCP | 80 | `SG-Jenkins` (chọn theo SG ID) | ZAP DAST scan qua HTTP |
| Inbound | TCP | 443 | `0.0.0.0/0` | Người dùng truy cập HTTPS |
| Inbound | TCP | 22 | `SG-Jenkins` (chọn theo SG ID) | Jenkins SSH deploy |
| Outbound | All | All | `0.0.0.0/0` | Docker pull từ DockerHub |

**SG-Sonar** (cho máy SonarQube):
| Loại | Giao thức | Cổng | Nguồn | Mục đích |
|---|---|---|---|---|
| Inbound | TCP | 443 | `SG-Jenkins` (chọn theo SG ID) | sonar-scanner upload kết quả |
| Inbound | TCP | 443 | IP máy tính cá nhân `/32` | Xem dashboard SonarQube |
| Inbound | TCP | 22 | IP máy tính cá nhân `/32` | SSH quản trị |
| Outbound | All | All | `0.0.0.0/0` | |

> 💡 **Lấy IP máy tính cá nhân:** Truy cập https://checkip.amazonaws.com để lấy IP hiện tại, nhập vào ô Source theo dạng `x.x.x.x/32`.

#### 1.2 Tạo IAM Role cho Jenkins EC2
Vào **IAM → Roles → Create role**:
- **Trusted entity:** AWS service → EC2.
- **Gán policy:** Tìm và chọn `AmazonS3FullAccess` (cho phép Jenkins upload báo cáo lên S3).
- **Đặt tên role:** `JenkinsEC2Role`.

#### 1.3 Tạo S3 Bucket lưu báo cáo bảo mật
Vào **S3 → Create bucket**:
- **Bucket name:** `devsecops-reports-[tên-bạn]` (phải là tên duy nhất toàn cầu).
- **Region:** ap-southeast-1.
- **Block all public access:** Bật (giữ mặc định).
- Tạo thư mục `reports/` bên trong bucket.

#### 1.4 Khởi tạo 3 EC2 Instances
Vào **EC2 → Instances → Launch instances**. Tạo lần lượt 3 máy với cấu hình:

| Máy | Tên (Name tag) | Instance type | AMI | Storage | Security Group | IAM Role |
|---|---|---|---|---|---|---|
| Jenkins | `Jenkins-Server` | `t3.small` | Ubuntu Server 22.04 LTS | 20 GB gp3 | SG-Jenkins | JenkinsEC2Role |
| Django App | `Django-App` | `t3.micro` | Ubuntu Server 22.04 LTS | 15 GB gp3 | SG-App | *(Không cần)* |
| SonarQube | `SonarQube-Server` | `t3.medium` | Ubuntu Server 22.04 LTS | 20 GB gp3 | SG-Sonar | *(Không cần)* |

- **Key pair:** Chọn `devsecops-key` đã tạo ở bước 0.
- Mỗi máy sau khi tạo xong, cần tìm **AMI Ubuntu 22.04 LTS** bằng cách: chọn "Browse more AMIs" → tìm "ubuntu 22.04".

#### 1.5 Cấp Elastic IP (IP tĩnh)
Vào **EC2 → Network & Security → Elastic IPs → Allocate Elastic IP address** (thực hiện 3 lần):
1. Cấp 1 EIP → **Actions → Associate Elastic IP** → chọn Instance `Jenkins-Server`.
2. Cấp 1 EIP → **Actions → Associate Elastic IP** → chọn Instance `Django-App`.
3. Cấp 1 EIP → **Actions → Associate Elastic IP** → chọn Instance `SonarQube-Server`.

> ⚠️ **Lưu lại 3 địa chỉ IP tĩnh này**, dùng xuyên suốt quá trình cấu hình.

---

### GIAI ĐOẠN 2: TRIỂN KHAI DJANGO APP (DOCKER & DUCKDNS)

> Toàn bộ các bước dưới đây thực hiện bằng cách SSH vào máy `Django-App`.  
> Lệnh SSH: `ssh -i devsecops-key.pem ubuntu@<IP_DJANGO_APP>`

1. **Chuẩn bị OS:** Tạo thêm Swap 2GB để tránh tràn RAM. Cập nhật hệ thống (`apt update && apt upgrade`).
2. **Cài Docker Engine:** Cài Docker Engine và Docker Compose Plugin qua script chính thức. Thêm user `ubuntu` vào group `docker`.
3. **Kéo source code:** Clone project từ GitHub xuống thư mục `~/app`.
4. **Cấu hình môi trường:** Tạo file `.env` trong thư mục `~/app`, điền `DB_PASSWORD`, `DOMAIN_NAME` (DuckDNS domain), `APP_EC2_IP`. File này **không commit lên GitHub**.
5. **Thiết lập DuckDNS:**
   - Trỏ domain DuckDNS về Elastic IP của máy App (trực tiếp trên web DuckDNS).
   - Cài script auto-update IP chạy mỗi 5 phút qua cron để IP tự cập nhật khi restart EC2.
6. **Lấy chứng chỉ Let's Encrypt (HTTPS thật):**
   - Cài Certbot. Tạm dừng Nginx container.
   - Chạy Certbot chế độ Standalone để lấy SSL cho domain DuckDNS.
   - Thiết lập cron tự động gia hạn SSL mỗi ngày lúc 3 giờ sáng.
7. **Dựng ứng dụng:** Chạy `docker compose -f docker-compose.yml -f docker-compose.production.yml up -d`. Toàn bộ stack (PostgreSQL + Django + Nginx) sẽ khởi động trong container.
8. **Verify:** Truy cập `https://app-owasp.duckdns.org` từ trình duyệt → thấy ổ khóa xanh 🔒 là thành công.

---

### GIAI ĐOẠN 3: TRIỂN KHAI SONARQUBE SERVER

> SSH vào máy `SonarQube-Server`: `ssh -i devsecops-key.pem ubuntu@<IP_SONARQUBE>`

1. **Chuẩn bị OS:** Tạo Swap 2GB. Tăng kernel parameter `vm.max_map_count=524288` (bắt buộc để Elasticsearch hoạt động, nếu thiếu SonarQube sẽ crash ngay khi khởi động).
2. **Cài Java 17:** SonarQube yêu cầu Java 17 trở lên.
3. **Cài PostgreSQL:** Tạo database `sonarqube` và user `sonar`. SonarQube phải dùng PostgreSQL (không dùng H2 mặc định) để dữ liệu scan không bị mất khi restart.
4. **Cài SonarQube Community:** Tải bản Community 10.x, giải nén, cấu hình kết nối database trong `sonar.properties`. Tạo systemd service để chạy ngầm.
5. **Cấu hình Nginx + Self-signed SSL:** Cài Nginx, tạo chứng chỉ Self-signed bằng OpenSSL, cấu hình Nginx Reverse Proxy (port 443 → nội bộ port 9000). SonarQube không cần domain public nên Self-signed là đủ.
6. **Khởi tạo SonarQube:** Truy cập `https://<IP_SONARQUBE>` → đăng nhập (`admin/admin`) → đổi mật khẩu → tạo Project `django-owasp` → sinh **Security Token** (lưu lại, dùng để Jenkins kết nối).

---

### GIAI ĐOẠN 4: TRIỂN KHAI JENKINS CI/CD SERVER

> SSH vào máy `Jenkins-Server`: `ssh -i devsecops-key.pem ubuntu@<IP_JENKINS>`

1. **Chuẩn bị OS:** Tạo Swap 2GB. Cài Java 17.
2. **Cài Jenkins LTS:** Thêm kho chính thức của Jenkins, cài bản LTS. Cấu hình Nginx + Self-signed SSL để truy cập Jenkins qua HTTPS (port 443 → nội bộ port 8080).
3. **Thiết lập Jenkins lần đầu:** Truy cập `https://<IP_JENKINS>` → nhập Initial Admin Password → cài các plugin đề xuất → tạo Admin user.
4. **Cài công cụ bảo mật & AI:**
   - **Docker Engine:** Jenkins cần Docker để build image đẩy DockerHub và chạy ZAP container. Thêm user `jenkins` vào group `docker`.
   - **Python 3, pip & Thư viện:**
     - Cài tool SAST: `pip install bandit`
     - Cài thư viện AI: `pip install scikit-learn pandas google-generativeai jinja2`
   - **Trivy** (SCA — cài qua kho APT của Aqua Security).
   - **sonar-scanner CLI** (để gửi kết quả lên SonarQube).
5. **Cài Jenkins Plugins cần thiết (qua UI):** Vào **Manage Jenkins → Plugins → Available plugins**, cài:
   - `Git`, `GitHub`, `GitHub Integration`
   - `Pipeline`, `Blue Ocean`
   - `SSH Agent`
   - `SonarQube Scanner`
   - `HTML Publisher`
   - `Docker Pipeline`
6. **Cấu hình SonarQube trong Jenkins:** Vào **Manage Jenkins → System → SonarQube servers**, thêm server SonarQube với URL `https://<IP_SONARQUBE>` và token đã tạo.
7. **Lưu Credentials trong Jenkins:** Vào **Manage Jenkins → Credentials → (global) → Add Credentials**, tạo các secret sau:

   | ID | Loại | Nội dung |
   |---|---|---|
   | `sonarqube-token` | Secret text | Token SonarQube ở Giai đoạn 3 |
   | `s3-reports-bucket` | Secret text | Tên S3 bucket đã tạo |
   | `app-ec2-ssh-key` | SSH Username with private key | Nội dung file `devsecops-key.pem` |
   | `dockerhub-credentials` | Username with password | Username DockerHub + Access Token |
   | `gemini-api-key` | Secret text | API Key của Google Gemini (Giai đoạn 0) |

---

### GIAI ĐOẠN 5: CẤU HÌNH JENKINS PIPELINE

Tạo "Pipeline Job" trong Jenkins: **New Item → Pipeline → OK**.
- **General:** Tích chọn `GitHub project`, nhập URL repo GitHub.
- **Build Triggers:** Tích chọn `GitHub hook trigger for GITScm polling`.
- **Pipeline:** Chọn `Pipeline script from SCM` → SCM: `Git` → nhập URL repo → Branch: `main` → Script Path: `Jenkinsfile`.

Pipeline (dựa vào `Jenkinsfile`) sẽ thực thi tự động qua 9 stage:

1. **Clone Code** — Kéo phiên bản mới nhất từ nhánh `main`.
2. **SAST (Bandit)** — Quét mã tĩnh file `.py`, phát hiện pattern nguy hiểm (SQLi, Hardcoded Secret, Debug=True...).
3. **SCA (Trivy)** — Quét thư viện trong `requirements.txt`, tìm CVE đã công bố.
4. **SAST (SonarQube)** — Gửi code lên SonarQube, đợi phản hồi Quality Gate.
5. **Docker Build & Push** — Đăng nhập DockerHub bằng credentials, build image, push lên DockerHub với tag `:latest`.
6. **Deploy to Staging** — SSH vào máy App, `docker pull` image mới, `docker compose restart` để cập nhật container đang chạy.
7. **DAST (OWASP ZAP)** — Chạy ZAP container, quét mục tiêu `https://app-owasp.duckdns.org`, ghi nhận XSS/SQLi/CSRF findings.
8. **IAST (Custom Middleware)** — Lấy file log `/var/log/iast-security.log` từ máy App qua SCP.
9. **AI-Assisted Triage (MỚI)** — Tự động xử lý bằng AI:
   - Gom JSON của Bandit, Trivy, ZAP, IAST.
   - Dùng ML model (`scikit-learn`) phân tích và lọc bỏ các cảnh báo giả (False Positive).
   - Gọi Gemini API sinh hướng dẫn sửa lỗi (Remediation) cho các cảnh báo thật (True Positive).
   - Render file báo cáo `ai_report.html`.
10. **Upload S3** — Đẩy toàn bộ report gốc và report AI lên S3 Bucket theo cấu trúc `reports/YYYY-MM-DD_HH-MM-SS/`.

---

### GIAI ĐOẠN 6: KẾT NỐI GITHUB WEBHOOK (TỰ ĐỘNG HÓA)

1. Vào kho GitHub dự án → **Settings → Webhooks → Add webhook**.
2. **Payload URL:** `https://<IP_JENKINS>/github-webhook/`
3. **Content type:** `application/json`.
4. **Which events:** Chọn `Just the push event`.
5. Nhấn **Add webhook**. GitHub sẽ gửi test ping — kiểm tra màu xanh ✅ là thành công.

> Từ bây giờ, mỗi lần `git push` lên nhánh `main`, toàn bộ pipeline 9 stage sẽ chạy tự động trong vài phút.

---

## 📋 CHECKLIST XÁC NHẬN CUỐI (VERIFICATION)

| Hạng mục | Cách kiểm tra | Kết quả mong đợi |
|---|---|---|
| EC2 + Elastic IP | AWS Console → EC2 → Instances | 3 máy `Running`, có EIP gắn |
| Django App | Trình duyệt → `https://app-owasp.duckdns.org` | 🔒 Trang chủ app, ổ khóa xanh |
| SonarQube | Trình duyệt → `https://<IP_SONAR>` | Trang login SonarQube |
| Jenkins | Trình duyệt → `https://<IP_JENKINS>` | Dashboard Jenkins |
| DockerHub | hub.docker.com → Repositories | Image `django-owasp:latest` tồn tại |
| Pipeline | Jenkins → Job → Build Now | Tất cả 9 stage xanh ✅ |
| S3 Reports | AWS Console → S3 → Bucket | Thư mục `reports/` có file HTML/JSON |
