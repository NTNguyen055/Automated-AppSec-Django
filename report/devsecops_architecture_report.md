# 📋 BÁO CÁO KIẾN TRÚC HỆ THỐNG DEVSECOPS
## Đề tài: Xây dựng AppSec Pipeline tích hợp SAST/SCA/DAST/IAST trên AWS Cloud & Jenkins CI/CD

> **Ứng dụng mục tiêu (Target):** Django-Vulner-OWASP — Web app chứa lỗ hổng OWASP Top 10:2021  
> **Môi trường:** AWS Cloud (Default VPC, EC2 Ubuntu 22.04 LTS)  
> **CI/CD:** Jenkins LTS  

---

## 1. TỔNG QUAN ĐỀ TÀI

### 1.1 Mục Tiêu Nghiên Cứu
Xây dựng một hệ thống pipeline CI/CD tích hợp đầy đủ 4 phương pháp kiểm thử bảo mật ứng dụng:

| Phương pháp | Viết tắt | Định nghĩa |
|---|---|---|
| Static Application Security Testing | **SAST** | Phân tích source code tĩnh, không cần chạy chương trình |
| Software Composition Analysis | **SCA** | Quét thư viện/dependency tìm CVE đã công bố |
| Dynamic Application Security Testing | **DAST** | Tấn công ứng dụng đang chạy từ bên ngoài |
| Interactive Application Security Testing | **IAST** | Agent nhúng trong app, theo dõi runtime từ bên trong |

### 1.2 Lợi Thế Của Đề Tài
- Ứng dụng target **có sẵn "ground truth"** (biết chính xác 15+ lỗ hổng tồn tại ở đâu)
- Có thể **đo được độ chính xác thực sự** của từng tool (True Positive, False Positive Rate)
- Toàn bộ tool sử dụng đều **miễn phí / open-source**

---

## 2. KIẾN TRÚC HỆ THỐNG

### 2.1 Sơ Đồ Kiến Trúc Tổng Thể

```
┌─────────────────────────────────────────────────────────────────────────┐
│  Developer Workstation                                                   │
│  └── git push origin main                                               │
└──────────────────────────────────────┬──────────────────────────────────┘
                                        │ Webhook (HTTP POST)
                                        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                         GITHUB REPOSITORY                                │
│                    (Source code Django-Vulner-OWASP)                    │
└──────────────────────────────────────┬──────────────────────────────────┘
                                        │ Webhook trigger
                                        ▼
╔═════════════════════════════════════════════════════════════════════════╗
║                        AWS DEFAULT VPC                                  ║
║                                                                          ║
║  ┌───────────────────────────────────────────────────────────────────┐  ║
║  │          EC2 #1 — JENKINS SERVER (t3.small, 2GB RAM)              │  ║
║  │          Ubuntu 22.04 LTS │ Security Group: SG-Jenkins             │  ║
║  │                                                                    │  ║
║  │  ┌──────────┐  ┌────────┐  ┌───────────────┐  ┌───────────────┐  │  ║
║  │  │ Jenkins  │  │ Bandit │  │     Trivy     │  │  OWASP ZAP   │  │  ║
║  │  │  (CI/CD) │  │ (SAST) │  │    (SCA)      │  │   (DAST)     │  │  ║
║  │  └────┬─────┘  └───┬────┘  └──────┬────────┘  └──────┬───────┘  │  ║
║  └───────┼────────────┼──────────────┼──────────────────┼───────────┘  ║
║          │            │ reports      │ reports           │ HTTP scan     ║
║          │ deploy     └──────────────┼───────────────────┘              ║
║          │                          │                                    ║
║  ┌───────▼──────────────────────────┼──────────────────────────────┐   ║
║  │       EC2 #2 — DJANGO APP (t3.micro, 1GB RAM)                   │   ║
║  │       Ubuntu 22.04 LTS │ Security Group: SG-App                  │   ║
║  │                                                                   │   ║
║  │  ┌────────┐  ┌──────────┐  ┌─────────────┐  ┌────────────────┐  │   ║
║  │  │ Nginx  │  │ Gunicorn │  │   Django    │  │   Contrast     │  │   ║
║  │  │(Proxy) │→ │ (WSGI)   │→ │  OWASP App  │  │ Agent (IAST)  │  │   ║
║  │  └────────┘  └──────────┘  └──────┬──────┘  └────────────────┘  │   ║
║  │                                    │                              │   ║
║  │                            ┌───────▼──────┐                      │   ║
║  │                            │  PostgreSQL  │                      │   ║
║  │                            │  (local DB)  │                      │   ║
║  │                            └──────────────┘                      │   ║
║  └──────────────────────────────────────────────────────────────────┘   ║
║                                                                          ║
║  ┌──────────────────────────────────────────────────────────────────┐   ║
║  │      EC2 #3 — SONARQUBE (t3.medium, 4GB RAM)                    │   ║
║  │      Ubuntu 22.04 LTS │ Security Group: SG-Sonar                 │   ║
║  │                                                                   │   ║
║  │  ┌──────────────────────────────────────────────────────────┐    │   ║
║  │  │  SonarQube Community 10.x                                │    │   ║
║  │  │  ├── Web Server (port 9000)                              │    │   ║
║  │  │  ├── Elasticsearch (index & search code)                 │    │   ║
║  │  │  └── H2 Database (lưu kết quả scan, lịch sử)            │    │   ║
║  │  └──────────────────────────────────────────────────────────┘    │   ║
║  └──────────────────────────────────────────────────────────────────┘   ║
║                                                                          ║
║  Security Groups:                                                        ║
║  SG-Jenkins : Port 8080 ← YOUR_IP_ONLY | Port 22 ← YOUR_IP_ONLY        ║
║  SG-App     : Port 80   ← SG-Jenkins   | Port 22 ← SG-Jenkins          ║
║  SG-Sonar   : Port 9000 ← SG-Jenkins   | Port 22 ← SG-Jenkins          ║
╚═══════════════════════════════════════════════════════════════╤══════════╝
                                                                │
                                                                ▼
                                                    ┌───────────────────┐
                                                    │    AWS S3 Bucket  │
                                                    │  (Security Reports│
                                                    │   HTML/JSON/PDF)  │
                                                    └───────────────────┘
```

### 2.2 Cấu Hình EC2 Chi Tiết

| Máy chủ | Instance | RAM | Swap | Storage | IP |
|---|---|---|---|---|---|
| Jenkins Server | t3.small | 2 GB | +2 GB | 20 GB SSD | Elastic IP (tĩnh) |
| Django App | t3.micro | 1 GB | +2 GB | 15 GB SSD | Elastic IP (tĩnh) |
| SonarQube | t3.medium | 4 GB | +2 GB | 20 GB SSD | Elastic IP (tĩnh) |

### 2.3 AWS Security Groups (Firewall Rules)

```
SG-Jenkins (Jenkins Server)
├── Inbound:  TCP 8080  ← Your_Office_IP   (Jenkins Web UI)
├── Inbound:  TCP 22    ← Your_Office_IP   (SSH Management)
└── Outbound: ALL       → 0.0.0.0/0        (Download plugins, clone git)

SG-App (Django Application)
├── Inbound:  TCP 80    ← SG-Jenkins       (ZAP DAST scan)
├── Inbound:  TCP 22    ← SG-Jenkins       (Jenkins deploy via SSH)
└── Outbound: ALL       → 0.0.0.0/0

SG-Sonar (SonarQube Server)
├── Inbound:  TCP 9000  ← SG-Jenkins       (sonar-scanner upload results)
├── Inbound:  TCP 9000  ← Your_Office_IP   (Xem dashboard qua browser)
├── Inbound:  TCP 22    ← Your_Office_IP   (SSH Management)
└── Outbound: ALL       → 0.0.0.0/0
```

### 2.4 AWS IAM Roles

```
IAM Role: JenkinsEC2Role
├── Policy: S3PutReports
│   └── s3:PutObject → arn:aws:s3:::your-security-reports-bucket/*
├── Policy: S3GetArtifacts
│   └── s3:GetObject → arn:aws:s3:::your-security-reports-bucket/*
└── Policy: EC2DescribeInstances (để Jenkins biết IP của App EC2)
    └── ec2:DescribeInstances → *

IAM Role: DjangoAppEC2Role
└── Policy: S3GetStaticFiles
    └── s3:GetObject → arn:aws:s3:::your-static-files-bucket/*
```

---

## 3. GIẢI THÍCH CHI TIẾT TỪNG THÀNH PHẦN

### 3.1 GitHub Repository
**Là gì:** Kho lưu trữ toàn bộ source code Django-Vulner-OWASP.

**Vai trò trong pipeline:**
- Là **điểm khởi đầu** (trigger) của toàn bộ quá trình kiểm tra bảo mật
- Khi developer `git push` → GitHub gửi **Webhook** (HTTP POST request) đến Jenkins
- Jenkins nhận signal → tự động kích hoạt pipeline ngay lập tức
- Nguyên lý **"Shift-Left Security"**: phát hiện lỗ hổng ngay khi code được push, không đợi đến khi deploy

---

### 3.2 EC2 Jenkins Server (t3.small)
**Là gì:** Máy chủ CI/CD — "bộ não" điều phối toàn bộ pipeline bảo mật.

**Jenkins (CI/CD Orchestrator):**
- Đọc `Jenkinsfile` từ repo → thực thi từng stage theo thứ tự
- Quản lý toàn bộ lifecycle: clone code → scan → build → deploy → test → report
- Có thể trigger thủ công hoặc tự động qua webhook
- Dashboard tại `http://jenkins-ip:8080`

**Bandit — SAST:**
- Phân tích source code Python **mà không cần chạy chương trình** (static)
- Đọc trực tiếp các file `.py` và tìm pattern nguy hiểm
- Phát hiện trong project:
  - `yaml.load(Loader=yaml.UnsafeLoader)` → báo B301: Unsafe YAML load
  - `User.objects.raw(query)` với f-string → báo B608: SQL injection
  - `DEBUG = True` trong settings → báo B505: Debug enabled
  - `SECRET_KEY = 'django-insecure-...'` → báo B105: Hardcoded secret
- Chạy trong **30-60 giây**, output JSON/HTML
- **Không cần server riêng** — chạy CLI trực tiếp trên Jenkins

**Trivy — SCA:**
- Quét file `requirements.txt` để tra cứu **CVE database (NVD, OSV)**
- Mỗi package + version → kiểm tra có CVE nào khớp không
- Phát hiện trong project: `PyYAML==5.3.1` → **CVE-2020-14343 (CVSS: 9.8 Critical)**
- Chạy trong **10-20 giây**
- **Không cần server riêng** — chạy CLI trực tiếp trên Jenkins

**OWASP ZAP — DAST:**
- Tấn công ứng dụng Django App **đang chạy** từ bên ngoài, như hacker thực sự
- Gửi hàng nghìn HTTP request với payload thử nghiệm đến `http://django-app-ip`
- Phát hiện: XSS, SQL Injection, CSRF, Broken Auth — **ở tầng HTTP runtime**
- Khác với SAST: ZAP không đọc code, nó **thực sự khai thác** lỗ hổng
- Ví dụ: Gửi `GET /search_users/?username=<script>alert(1)</script>` → response chứa script chưa escape → **Reflected XSS confirmed**
- Chạy trên Jenkins EC2, target là EC2 App EC2

---

### 3.3 EC2 Django App (t3.micro)

**Nginx (Reverse Proxy):**
- Đứng trước nhận **tất cả HTTP request** từ Internet (port 80/443)
- Chuyển tiếp request đến Gunicorn để xử lý logic
- Phục vụ static files (CSS, JS, images) trực tiếp mà không qua Django → tăng hiệu năng
- Tại sao không dùng Django trực tiếp? → Django `runserver` chỉ dùng cho development, không an toàn và không hiệu quả cho production

**Gunicorn (WSGI Server):**
- Cầu nối giữa Nginx và Django
- Django cần WSGI server để xử lý đồng thời nhiều request
- Tạo nhiều **worker process** → xử lý song song
- Thay thế `python manage.py runserver` trong môi trường production

**Django App (Django-Vulner-OWASP):**
- Ứng dụng web chứa lỗ hổng cố ý — là **"target"** cho tất cả tool bảo mật
- Trong nghiên cứu: **biết trước** 15+ lỗ hổng tồn tại → đánh giá được tool nào phát hiện, tool nào bỏ sót

**PostgreSQL (local):**
- Thay thế SQLite cho môi trường giống production hơn
- Quan trọng để DAST hoạt động đúng: SQL Injection cần database thực để khai thác
- Cài trực tiếp trên cùng EC2 với Django → tiết kiệm chi phí (không cần RDS riêng)

**IAST — Custom Django Security Middleware:**
- Middleware được **đăng ký trong settings** → tự động wrap mọi request/response
- Hoạt động khác hoàn toàn với SAST và DAST:
  - SAST: Đọc code tĩnh
  - DAST: Tấn công từ ngoài vào
  - **IAST: Ngồi bên trong app, theo dõi từng dòng code được thực thi trong thời gian thực**
- Khi ZAP gửi payload SQL Injection → Middleware bắt input → ghi log *"Suspicious SQL pattern"* kèm theo Stack Trace.
- Ưu điểm: **Nhẹ, linh hoạt, kiểm soát hoàn toàn code**.

```
ZAP gửi: GET /search_users/?username=' OR 1=1--
              │
              ▼ (Middleware theo dõi bên trong runtime)
Nginx (Docker) → Gunicorn (Docker) → Django views.py line 87
              │
              ▼
IAST Middleware ghi log:
  "SQL_INJECTION DETECTED"
  "File: views.py, Line: 87"
  "Value: ' OR 1=1--"
```

---

### 3.4 EC2 SonarQube (t3.medium)
**Là gì:** Platform SAST toàn diện hơn Bandit, có giao diện web dashboard và lịch sử scan.

**Các thành phần nội bộ của SonarQube:**
- **Web Server** (port 9000): Dashboard xem kết quả, quản lý dự án
- **Elasticsearch**: Index và tìm kiếm trong code analysis results (lý do cần nhiều RAM)
- **H2 Database** (mặc định): Lưu lịch sử scan, metrics theo thời gian

**Vai trò trong pipeline:**
1. Jenkins chạy `sonar-scanner` (CLI nhẹ) trên Jenkins EC2
2. `sonar-scanner` phân tích code → gửi kết quả đến SonarQube Server
3. SonarQube lưu kết quả và hiển thị dashboard
4. Theo dõi **xu hướng**: số lỗi tăng hay giảm qua các lần commit?
5. Phân loại chi tiết: **Bug / Vulnerability / Code Smell / Security Hotspot**

**Tại sao cần t3.medium (4GB RAM)?**
- SonarQube chạy trên JVM (Java) + Elasticsearch
- Elasticsearch một mình cần **1-2GB RAM** để index
- Với t3.micro/small: SonarQube crash ngay khi khởi động do OOM (Out of Memory)

---

### 3.5 AWS S3 Bucket (Reports Storage)
**Là gì:** Object storage của AWS, lưu file với giá ~$0.023/GB/tháng.

**Vai trò:**
- Cuối mỗi pipeline run → Jenkins upload toàn bộ báo cáo lên S3:
  ```
  s3://your-bucket/reports/2024-01-15_14-30-00/
  ├── bandit-report.html      (SAST)
  ├── trivy-report.html       (SCA)
  ├── zap-report.html         (DAST)
  ├── contrast-report.json    (IAST)
  └── pipeline-summary.html   (Tổng hợp)
  ```
- Lưu theo timestamp → có lịch sử đầy đủ qua các lần build
- Có thể share public S3 link để giáo viên/hội đồng xem mà không cần SSH vào EC2

---

## 4. PIPELINE CI/CD (9 STAGES)

### 4.1 Sơ Đồ Pipeline Tổng Thể

```
git push
   │
   ▼
[Stage 1] Clone Code
   │ git clone từ GitHub
   ▼
[Stage 2] SAST — Bandit Scan
   │ bandit -r . -f html -o reports/bandit.html
   │ ❌ FAIL nếu: Critical findings > 0
   ▼
[Stage 3] SCA — Trivy Scan
   │ trivy fs . --severity HIGH,CRITICAL --format template
   │ ❌ FAIL nếu: CVSS ≥ 8.0 trong dependencies
   ▼
[Stage 4] Unit Tests — Django Security Tests
   │ python manage.py test app.tests.SecurityFlawTests
   │ ❌ FAIL nếu: bất kỳ test nào fail
   ▼
[Stage 5] SAST — SonarQube Scan
   │ sonar-scanner (gửi kết quả lên SonarQube Server)
   │ Chờ Quality Gate result
   │ ❌ FAIL nếu: Quality Gate = FAILED
   ▼
[Stage 6] Deploy to Staging (Docker)
   │ SSH vào EC2 App → docker pull your_dockerhub_user/django-owasp:latest
   │ Khởi động lại container (docker compose restart app)
   ▼
[Stage 7] DAST — OWASP ZAP Active Scan
   │ zap-full-scan.py -t https://app-owasp.duckdns.org
   │ Generate zap-report.html
   │ ⚠️ Ghi nhận findings (không FAIL để tiếp tục IAST)
   ▼
[Stage 8] IAST — Collect Middleware Findings
   │ SSH vào EC2 App → scp /var/log/iast-security.log về Jenkins
   │ Phân tích log: đếm SQL_INJECTION, XSS, PATH_TRAVERSAL
   ▼
[Stage 9] Aggregate & Report
   │ Merge tất cả reports: SAST + SCA + DAST + IAST
   │ Upload lên S3 bucket
   │ Gửi email/Slack notification
   │ ❌ FAIL nếu: tổng hợp có High/Critical chưa được fix
   ▼
[Optional Stage 10] Deploy to Production
   └── Chỉ chạy nếu branch = main VÀ tất cả gates đều PASS
```

### 4.2 Jenkinsfile Skeleton

```groovy
pipeline {
    agent { label 'jenkins-server' }

    environment {
        APP_EC2_IP      = credentials('app-ec2-ip')
        SONAR_HOST_URL  = "http://${env.SONARQUBE_EC2_IP}:9000"
        SONAR_TOKEN     = credentials('sonarqube-token')
        S3_BUCKET       = 'your-security-reports-bucket'
        AWS_REGION      = 'ap-southeast-1'
    }

    stages {
        stage('Clone') {
            steps { checkout scm }
        }
        stage('SAST - Bandit') {
            steps {
                sh '''
                  pip install bandit
                  bandit -r owasp_demo/ -f html -o reports/bandit.html || true
                  bandit -r owasp_demo/ -f json -o reports/bandit.json
                '''
                // Fail pipeline nếu có Critical
                script {
                    def report = readJSON file: 'reports/bandit.json'
                    if (report.metrics['SEVERITY.HIGH'] > 0) {
                        error "SAST: Critical security issues found!"
                    }
                }
            }
        }
        stage('SCA - Trivy') {
            steps {
                sh '''
                  trivy fs . \
                    --severity HIGH,CRITICAL \
                    --format template \
                    --template "@contrib/html.tpl" \
                    -o reports/trivy.html
                '''
            }
        }
        stage('Unit Tests') {
            steps {
                sh 'cd owasp_demo && python manage.py test app.tests -v 2'
            }
        }
        stage('SAST - SonarQube') {
            steps {
                withSonarQubeEnv('SonarQube') {
                    sh 'sonar-scanner -Dsonar.projectKey=django-owasp'
                }
                timeout(time: 5, unit: 'MINUTES') {
                    waitForQualityGate abortPipeline: false
                }
            }
        }
        stage('Build & Push Docker Image') {
            steps {
                withCredentials([usernamePassword(credentialsId: 'dockerhub-credentials', passwordVariable: 'DOCKER_PASS', usernameVariable: 'DOCKER_USER')]) {
                    sh """
                      docker login -u \$DOCKER_USER -p \$DOCKER_PASS
                      docker build -t \$DOCKER_USER/django-owasp:latest .
                      docker push \$DOCKER_USER/django-owasp:latest
                    """
                }
            }
        }
        stage('Deploy Staging') {
            steps {
                sshagent(['app-ec2-ssh-key']) {
                    withCredentials([usernamePassword(credentialsId: 'dockerhub-credentials', passwordVariable: 'DOCKER_PASS', usernameVariable: 'DOCKER_USER')]) {
                        sh """
                          ssh -o StrictHostKeyChecking=no ubuntu@${APP_EC2_IP} '
                            docker pull \$DOCKER_USER/django-owasp:latest
                            cd ~/app && docker compose up -d app
                          '
                        """
                    }
                }
            }
        }
        stage('DAST - OWASP ZAP') {
            steps {
                sh """
                  docker run --rm \
                    -v \$(pwd)/reports:/zap/wrk/:rw \
                    ghcr.io/zaproxy/zaproxy:stable \
                    zap-full-scan.py \
                    -t https://app-owasp.duckdns.org \
                    -r zap-report.html \
                    -J zap-report.json || true
                """
            }
        }
        stage('IAST - Collect Middleware Findings') {
            steps {
                sshagent(['app-ec2-ssh-key']) {
                    sh """
                      scp -o StrictHostKeyChecking=no \
                        ubuntu@${APP_EC2_IP}:/var/log/iast-security.log reports/iast-report.log || true
                    """
                }
            }
        }
        stage('Upload Reports to S3') {
            steps {
                sh """
                  aws s3 cp reports/ \
                    s3://${S3_BUCKET}/reports/\$(date +%Y-%m-%d_%H-%M-%S)/ \
                    --recursive \
                    --region ${AWS_REGION}
                """
            }
        }
    }

    post {
        always {
            publishHTML([
                reportDir: 'reports',
                reportFiles: 'bandit.html,trivy.html,zap-report.html',
                reportName: 'Security Reports'
            ])
        }
        failure {
            mail to: 'team@yourproject.com',
                 subject: "SECURITY PIPELINE FAILED: ${env.JOB_NAME}",
                 body: "Build ${env.BUILD_NUMBER} failed. Check: ${env.BUILD_URL}"
        }
    }
}
```

---

## 5. CẤU TRÚC THƯ MỤC DỰ ÁN ĐẦY ĐỦ

```
Django-Vulner-OWASP/                          ← Root của toàn bộ project
│
├── 📄 README.md                              ← Hướng dẫn setup và khai thác lỗ hổng
├── 📄 Jenkinsfile                            ← Pipeline CI/CD declarative script
├── 📄 Dockerfile                             ← Container hóa Django app
├── 📄 docker-compose.yml                     ← Local dev environment (app + db)
│
├── 📁 owasp_demo/                            ← Django project chính (Target App)
│   ├── manage.py
│   │
│   ├── 📁 owasp_demo/                        ← Django project settings
│   │   ├── settings.py                       ← Cấu hình (DEBUG=True, SECRET_KEY lộ...)
│   │   ├── urls.py                           ← Root URL routing
│   │   ├── wsgi.py
│   │   └── asgi.py
│   │
│   └── 📁 app/                               ← Django app chứa lỗ hổng
│       ├── models.py                         ← Profile (plain-text pwd), Forms
│       ├── views.py                          ← 8 views với lỗ hổng OWASP
│       ├── urls.py                           ← 12 URL routes
│       ├── admin.py
│       ├── tests.py                          ← 18 test cases xác minh lỗ hổng
│       │
│       ├── 📁 migrations/                    ← Django DB migrations
│       │
│       ├── 📁 templates/app/                 ← HTML templates
│       │   ├── base.html                     ← Base layout với navigation
│       │   ├── index.html                    ← Trang chủ
│       │   ├── login.html                    ← Đăng nhập (CSRF exempt)
│       │   ├── register.html                 ← Đăng ký (plain-text password)
│       │   ├── profile.html                  ← Profile của user
│       │   ├── user_profile.html             ← Xem profile người khác (Stored XSS)
│       │   ├── search_users.html             ← Tìm kiếm (Reflected XSS + DOM XSS)
│       │   ├── edit_user.html                ← Sửa profile người khác (IDOR Write)
│       │   ├── admin_panel.html              ← Admin panel (Privilege Escalation)
│       │   ├── import_profile.html           ← YAML import (RCE via PyYAML)
│       │   └── reset_password.html           ← Reset mật khẩu (không xác thực)
│       │
│       └── 📁 management/commands/
│           └── populate.py                   ← Seed dummy users vào DB
│
├── 📄 requirements.txt                       ← Dependencies (bao gồm PyYAML 5.3.1 lỗi thời)
│
├── 📁 infrastructure/                        ← [Cần tạo] AWS Infrastructure as Code
│   ├── 📁 terraform/
│   │   ├── main.tf                           ← Khai báo EC2, Security Groups, S3
│   │   ├── variables.tf                      ← Biến cấu hình (region, instance type...)
│   │   ├── outputs.tf                        ← Output: IP của các EC2
│   │   └── iam.tf                            ← IAM Roles và Policies
│   │
│   └── 📁 scripts/                           ← Bash scripts setup EC2
│       ├── setup_jenkins.sh                  ← Cài Jenkins + Bandit + Trivy + ZAP
│       ├── setup_sonarqube.sh                ← Cài SonarQube + Java
│       ├── setup_django_app.sh               ← Cài Nginx + Gunicorn + PostgreSQL
│       └── create_swap.sh                    ← Tạo swap file cho mọi EC2
│
├── 📁 jenkins/                               ← [Cần tạo] Jenkins configs
│   ├── plugins.txt                           ← Danh sách Jenkins plugins cần cài
│   └── casc.yaml                             ← Jenkins Configuration as Code
│
├── 📁 security-reports/                      ← [Generated] Sample báo cáo bảo mật
│   ├── sample-bandit-report.html
│   ├── sample-trivy-report.html
│   ├── sample-zap-report.html
│   └── pipeline-summary.html
│
└── 📁 docs/                                  ← [Cần tạo] Tài liệu đề tài
    ├── architecture.md                       ← File này
    ├── threat-model.md                       ← STRIDE Threat Model
    └── evaluation-results.md                 ← Kết quả đánh giá tool
```

---

## 6. CÔNG CỤ & CÔNG NGHỆ SỬ DỤNG

### 6.1 Bảng Tổng Hợp

| Danh mục | Công cụ | Phiên bản | Miễn phí? | Cài ở đâu |
|---|---|---|---|---|
| **CI/CD** | Jenkins LTS | 2.452+ | ✅ | EC2 Jenkins |
| **SAST** | Bandit | 1.7+ | ✅ | EC2 Jenkins (CLI) |
| **SAST** | SonarQube Community | 10.x | ✅ | EC2 SonarQube |
| **SCA** | Trivy | 0.50+ | ✅ | EC2 Jenkins (CLI) |
| **DAST** | OWASP ZAP | 2.15+ | ✅ | EC2 Jenkins (Docker) |
| **IAST** | Contrast Community | Latest | ✅ (limited) | EC2 Django App |
| **OS** | Ubuntu Server | 22.04 LTS | ✅ | Tất cả EC2 |
| **Web** | Nginx | 1.24+ | ✅ | EC2 App |
| **WSGI** | Gunicorn | 21+ | ✅ | EC2 App |
| **App** | Django | 4.2 LTS | ✅ | EC2 App |
| **DB** | PostgreSQL | 15+ | ✅ | EC2 App (local) |
| **Lang** | Python | 3.12 | ✅ | EC2 App |
| **IaC** | Terraform | 1.7+ | ✅ | Local machine |
| **Container** | Docker | 25+ | ✅ | EC2 Jenkins |
| **Storage** | AWS S3 | — | ~$1/tháng | AWS Cloud |
| **Network** | AWS Security Groups | — | ✅ | AWS Cloud |
| **Auth** | AWS IAM | — | ✅ | AWS Cloud |

### 6.2 So Sánh 4 Phương Pháp Kiểm Thử

| Tiêu chí | SAST | SCA | DAST | IAST |
|---|---|---|---|---|
| **Cần chạy app?** | ❌ Không | ❌ Không | ✅ Có | ✅ Có |
| **Phát hiện SQLi trong views.py** | ✅ | ❌ | ✅ | ✅ |
| **Phát hiện PyYAML CVE** | ⚠️ | ✅ | ❌ | ✅ |
| **Phát hiện XSS** | ⚠️ | ❌ | ✅ | ✅ |
| **Phát hiện IDOR** | ❌ | ❌ | ⚠️ | ✅ |
| **False Positive Rate** | Cao | Thấp | Trung bình | Rất thấp |
| **Tốc độ** | Nhanh | Rất nhanh | Chậm | Trung bình |
| **Chi phí** | Miễn phí | Miễn phí | Miễn phí | Miễn phí |
| **Cần server riêng?** | ❌ (CLI) | ❌ (CLI) | ❌ (Docker) | ❌ (Agent) |

---

## 7. CHI PHÍ ƯỚC TÍNH

### 7.1 Chi Phí Hàng Tháng (ap-southeast-1, Singapore)

| Dịch vụ | Cấu hình | Giá/giờ | Chạy 24/7 | Chạy 8h/ngày × 22 ngày |
|---|---|---|---|---|
| EC2 Jenkins | t3.small | $0.0208 | $15.2/tháng | **$3.7/tháng** |
| EC2 Django App | t3.micro | $0.0104 | $7.6/tháng | **$1.8/tháng** |
| EC2 SonarQube | t3.medium | $0.0416 | $30.4/tháng | **$7.3/tháng** |
| S3 Storage | 5GB | $0.023/GB | $1/tháng | $1/tháng |
| Elastic IP | 3 IPs | $0/attached | $0 | $0 |
| **TỔNG** | | | **~$54/tháng** | **~$13.8/tháng** |

> **💡 Mẹo tiết kiệm tối đa:** Dùng lệnh `aws ec2 stop-instances` khi kết thúc làm việc mỗi ngày. Chi phí EC2 chỉ tính khi máy đang **Running**, không tính khi **Stopped**.

### 7.2 Với AWS Free Tier (Tài khoản mới, 12 tháng đầu)

| Dịch vụ | Free Tier | Tiết kiệm |
|---|---|---|
| EC2 t3.micro | 750 giờ/tháng miễn phí | -$7.6/tháng |
| S3 Storage | 5GB miễn phí | -$1/tháng |
| **Tổng tiết kiệm** | | **~$8.6/tháng** |

---

## 8. LỊCH TRÌNH TRIỂN KHAI

```
Tuần  1-2 : Threat Modeling + Requirements Analysis
            └── Phân tích Django-Vulner-OWASP, vẽ DFD, lập ground truth

Tuần  3-4 : AWS Infrastructure Setup
            ├── Tạo 3 EC2 (Jenkins, App, SonarQube) + Security Groups
            ├── Cài đặt phần mềm trên từng máy
            └── Verify network connectivity

Tuần  5-6 : Security Tools Configuration
            ├── Cấu hình Bandit, Trivy (Jenkins EC2)
            ├── Cấu hình SonarQube + Project setup
            ├── Cấu hình OWASP ZAP (CLI mode)
            └── Cài Contrast Agent vào Django App

Tuần  7-9 : Jenkins Pipeline Development
            ├── Viết Jenkinsfile (9 stages)
            ├── Kết nối Jenkins → SonarQube
            ├── Kết nối Jenkins → S3
            └── Test toàn bộ pipeline end-to-end

Tuần 10-11: Evaluation & Measurement
            ├── Chạy pipeline nhiều lần, thu thập số liệu
            ├── Lập ma trận TP/FP/FN cho mỗi tool
            └── Phân tích điểm mạnh/yếu của từng phương pháp

Tuần 12-14: Documentation + Report + Demo
            ├── Viết luận văn/báo cáo
            ├── Tạo security dashboard tổng hợp
            └── Quay demo video pipeline chạy thực tế
```

---

## 9. KẾT QUẢ ĐÁNH GIÁ DỰ KIẾN

### 9.1 Ma Trận Phát Hiện Lỗ Hổng (Ground Truth vs Findings)

| Lỗ hổng OWASP | SAST | SCA | DAST | IAST |
|---|---|---|---|---|
| A01: IDOR Read (`user_profile`) | ❌ | ❌ | ⚠️ | ✅ |
| A01: IDOR Write (`edit_user`) | ❌ | ❌ | ⚠️ | ✅ |
| A01: Privilege Escalation (`?override=1`) | ❌ | ❌ | ❌ | ✅ |
| A02: Plain-text Password | ✅ | ❌ | ❌ | ✅ |
| A03: SQL Injection | ✅ | ❌ | ✅ | ✅ |
| A03: Stored XSS | ❌ | ❌ | ✅ | ✅ |
| A03: Reflected XSS | ❌ | ❌ | ✅ | ✅ |
| A03: DOM-based XSS | ⚠️ | ❌ | ⚠️ | ✅ |
| A05: DEBUG=True | ✅ | ❌ | ✅ | ❌ |
| A05: Stack Trace Exposure | ✅ | ❌ | ✅ | ✅ |
| A06: PyYAML CVE-2020-14343 | ⚠️ | ✅ | ❌ | ✅ |
| A07: CSRF Exempt Login | ✅ | ❌ | ✅ | ✅ |
| A07: Brute Force (No Lockout) | ❌ | ❌ | ✅ | ✅ |
| A07: Insecure Password Reset | ❌ | ❌ | ⚠️ | ✅ |
| **Coverage Rate** | **~30%** | **~7%** | **~50%** | **~93%** |

> **Kết luận nghiên cứu dự kiến:** Không có tool đơn lẻ nào phát hiện được tất cả lỗ hổng. Chỉ khi kết hợp cả 4 phương pháp (SAST + SCA + DAST + IAST) mới đạt coverage gần 100%.
