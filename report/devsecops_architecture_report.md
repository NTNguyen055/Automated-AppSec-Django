# 📋 BÁO CÁO KIẾN TRÚC HỆ THỐNG DEVSECOPS
## Đề tài: Xây dựng hệ thống DevSecOps Pipeline tích hợp AI-Assisted Vulnerability Triage cho ứng dụng Django trên AWS Cloud & Jenkins CI/CD

> **Ứng dụng mục tiêu (Target):** Django-Vulner-OWASP — Web app chứa lỗ hổng OWASP Top 10:2021  
> **Môi trường:** AWS Cloud (Default VPC, EC2 Ubuntu 22.04 LTS)  
> **CI/CD:** Jenkins LTS + Docker + DockerHub  
> **AI/ML:** Scikit-learn (ML Filter) + Google Gemini API (LLM Suggester)

---

## 1. TỔNG QUAN ĐỀ TÀI

### 1.1 Mục Tiêu Nghiên Cứu
Xây dựng hệ thống pipeline CI/CD tích hợp đầy đủ 4 phương pháp kiểm thử bảo mật ứng dụng, đồng thời bổ sung **lớp AI/ML** để nâng cao chất lượng kết quả:

| Phương pháp | Viết tắt | Định nghĩa |
|---|---|---|
| Static Application Security Testing | **SAST** | Phân tích source code tĩnh, không cần chạy chương trình |
| Software Composition Analysis | **SCA** | Quét thư viện/dependency tìm CVE đã công bố |
| Dynamic Application Security Testing | **DAST** | Tấn công ứng dụng đang chạy từ bên ngoài |
| Interactive Application Security Testing | **IAST** | Middleware nhúng trong app, theo dõi runtime từ bên trong |

**Lớp AI/ML bổ sung:**

| Bước | Tên | Mục tiêu |
|---|---|---|
| Bước 1 | **ML False Positive Filter** | Lọc cảnh báo giả (False Positive) từ công cụ bảo mật |
| Bước 2 | **LLM Remediation Suggester** | Sinh hướng dẫn sửa lỗi cụ thể theo Django framework |

### 1.2 Lợi Thế Của Đề Tài
- Ứng dụng target **có sẵn "ground truth"** (biết chính xác 15+ lỗ hổng tồn tại ở đâu) → tạo labeled dataset để train model
- Có thể **đo được độ chính xác thực sự** của từng tool và của AI filter (Precision, Recall, F1-score)
- Toàn bộ tool sử dụng đều **miễn phí / open-source**, trừ Gemini API (có Free Tier đủ dùng)
- Kết quả trực quan: so sánh ~200 findings → ~30 findings sau AI filter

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
│               (Source code Django-Vulner-OWASP + Jenkinsfile)           │
└──────────────────────────────────────┬──────────────────────────────────┘
                                        │ Webhook trigger
                                        ▼
╔═════════════════════════════════════════════════════════════════════════╗
║                        AWS DEFAULT VPC                                  ║
║                                                                          ║
║  ┌───────────────────────────────────────────────────────────────────┐  ║
║  │          EC2 #1 — JENKINS SERVER (t3.medium, 4GB RAM + Swap 2GB) │  ║
║  │          Ubuntu 22.04 LTS │ Security Group: SG-Jenkins             │  ║
║  │          Nginx SSL (:443 → Jenkins :8080 internal)                │  ║
║  │                                                                    │  ║
║  │  [Security Tools]                                                  │  ║
║  │  ┌──────────┐  ┌────────┐  ┌───────────────┐  ┌───────────────┐  │  ║
║  │  │ Jenkins  │  │ Bandit │  │     Trivy     │  │  OWASP ZAP   │  │  ║
║  │  │  (CI/CD) │  │ (SAST) │  │    (SCA)      │  │   (DAST)     │  │  ║
║  │  └────┬─────┘  └───┬────┘  └──────┬────────┘  └──────┬───────┘  │  ║
║  │       │            └──────────────┴──────────────────┘           │  ║
║  │       │            JSON Aggregation (chuẩn hóa findings)          │  ║
║  │       │                          │                                 │  ║
║  │  ╔════╪══════════════════════════╪═══════════════════╗            │  ║
║  │  ║    │    LỚP AI/ML (Phần nghiên cứu mới)           ║            │  ║
║  │  ║    │    ┌─────────────────────▼─────────────────┐ ║            │  ║
║  │  ║    │    │  Bước 1: ML False Positive Filter      │ ║            │  ║
║  │  ║    │    │  Model: Random Forest / XGBoost        │ ║            │  ║
║  │  ║    │    │  Input: CWE, severity, tool, filepath  │ ║            │  ║
║  │  ║    │    │  Output: score > 0.7 → True Positive   │ ║            │  ║
║  │  ║    │    └─────────────────────┬─────────────────┘ ║            │  ║
║  │  ║    │                          │ True Positives     ║            │  ║
║  │  ║    │    ┌─────────────────────▼─────────────────┐ ║            │  ║
║  │  ║    │    │  Bước 2: LLM Remediation Suggester     │ ║            │  ║
║  │  ║    │    │  API: Google Gemini 1.5 Flash           │ ║            │  ║
║  │  ║    │    │  Input: code snippet + CWE ID          │ ║            │  ║
║  │  ║    │    │  Output: Hướng dẫn fix Django cụ thể   │ ║            │  ║
║  │  ║    │    └─────────────────────┬─────────────────┘ ║            │  ║
║  │  ╚════╪══════════════════════════╪═══════════════════╝            │  ║
║  │       │ deploy (docker pull)     │ AI-Enhanced Report              │  ║
║  └───────┼──────────────────────────┼────────────────────────────────┘  ║
║          │                          │                                    ║
║  ┌───────▼──────────────────────────┼───────────────────────────────┐   ║
║  │       EC2 #2 — DJANGO APP (t3.micro, 1GB RAM + 2GB Swap)        │   ║
║  │       Ubuntu 22.04 LTS │ Security Group: SG-App                  │   ║
║  │       DuckDNS Domain: app-owasp.duckdns.org (Let's Encrypt SSL) │   ║
║  │                                  │                                │   ║
║  │  [Docker Compose Stack]                                           │   ║
║  │  ┌────────┐  ┌──────────┐  ┌─────────────┐  ┌────────────────┐  │   ║
║  │  │ Nginx  │  │ Gunicorn │  │   Django    │  │  Custom IAST   │  │   ║
║  │  │ (SSL)  │→ │ (WSGI)   │→ │  OWASP App  │  │  Middleware    │  │   ║
║  │  └────────┘  └──────────┘  └──────┬──────┘  └────────────────┘  │   ║
║  │                                    │                              │   ║
║  │                            ┌───────▼──────┐                      │   ║
║  │                            │  PostgreSQL  │ (Docker container)   │   ║
║  │                            └──────────────┘                      │   ║
║  └──────────────────────────────────────────────────────────────────┘   ║
║                                                                          ║
║  ┌──────────────────────────────────────────────────────────────────┐   ║
║  │      EC2 #3 — SONARQUBE (t3.medium, 4GB RAM + Swap 2GB)         │   ║
║  │      Ubuntu 22.04 LTS │ Security Group: SG-Sonar                 │   ║
║  │                                                                   │   ║
║  │  ┌──────────────────────────────────────────────────────────┐    │   ║
║  │  │  SonarQube Community 10.x                                │    │   ║
║  │  │  ├── Nginx (SSL :443 → SonarQube :9000 internal)         │    │   ║
║  │  │  ├── SonarQube Web (port 9000, internal only)            │    │   ║
║  │  │  ├── Elasticsearch (index & search code)                 │    │   ║
║  │  │  └── PostgreSQL local (lưu kết quả scan, lịch sử)       │    │   ║
║  │  └──────────────────────────────────────────────────────────┘    │   ║
║  └──────────────────────────────────────────────────────────────────┘   ║
║                                                                          ║
║  Security Groups (Nginx SSL termination — không mở port nội bộ):        ║
║  SG-Jenkins : Port 443 ← YOUR_IP + GitHub | Port 22 ← YOUR_IP          ║
║  SG-App     : Port 80 ← SG-Jenkins (ZAP) | Port 443 ← 0.0.0.0/0       ║
║  SG-Sonar   : Port 443 ← SG-Jenkins + YOUR_IP | Port 22 ← YOUR_IP     ║
╚═════════════════════════════════════════════════╤════════════════════════╝
                                                  │
                                                  ▼
                                      ┌───────────────────────┐
                                      │      AWS S3 Bucket     │
                                      │  AI-Enhanced Reports   │
                                      │  ├── bandit.json        │
                                      │  ├── trivy.json         │
                                      │  ├── zap.json           │
                                      │  ├── iast.log           │
                                      │  ├── filtered.json (AI) │
                                      │  └── report.html   (AI) │
                                      └───────────────────────┘
```

### 2.2 Cấu Hình EC2 Chi Tiết

| Máy chủ | Instance | RAM | Swap | Storage | IP |
|---|---|---|---|---|---|
| Jenkins Server | t3.small | 2 GB | +2 GB | 20 GB gp3 | Elastic IP (tĩnh) |
| Django App | t3.micro | 1 GB | +2 GB | 15 GB gp3 | Elastic IP (tĩnh) |
| SonarQube | t3.medium | 4 GB | +2 GB | 20 GB gp3 | Elastic IP (tĩnh) |

### 2.3 AWS Security Groups (Firewall Rules)

```
SG-Jenkins (Jenkins Server)
├── Inbound:  TCP 443  ← 0.0.0.0/0         (GitHub Webhook + Jenkins UI)
├── Inbound:  TCP 22   ← Your_Office_IP     (SSH Management)
└── Outbound: ALL      → 0.0.0.0/0          (Download plugins, clone git, push DockerHub)

SG-App (Django Application — Docker Stack)
├── Inbound:  TCP 80   ← SG-Jenkins         (ZAP DAST scan qua HTTP)
├── Inbound:  TCP 443  ← 0.0.0.0/0          (Người dùng truy cập HTTPS DuckDNS)
├── Inbound:  TCP 22   ← SG-Jenkins         (Jenkins SSH deploy: docker pull + restart)
└── Outbound: ALL      → 0.0.0.0/0          (Docker pull từ DockerHub)

SG-Sonar (SonarQube Server)
├── Inbound:  TCP 443  ← SG-Jenkins         (sonar-scanner upload kết quả)
├── Inbound:  TCP 443  ← Your_Office_IP     (Xem dashboard qua browser)
├── Inbound:  TCP 22   ← Your_Office_IP     (SSH Management)
└── Outbound: ALL      → 0.0.0.0/0

NOTE: Port 9000 (SonarQube internal) và port 8080 (Jenkins internal)
KHÔNG mở ra ngoài. Nginx trên từng máy làm SSL termination.
```

### 2.4 AWS IAM Roles

```
IAM Role: JenkinsEC2Role
└── Policy: AmazonS3FullAccess
    → Cho phép Jenkins upload AI-Enhanced reports lên S3 bucket
```

### 2.5 DockerHub Registry

```
DockerHub Repository: <username>/django-owasp
├── :latest   → Image mới nhất từ lần build gần nhất
└── :<build>  → Tag theo Jenkins Build Number (nếu cần rollback)

Flow:
  Jenkins EC2: docker build → docker push → DockerHub
  App EC2:     docker pull  → docker compose restart app
```

---

## 3. GIẢI THÍCH CHI TIẾT TỪNG THÀNH PHẦN

### 3.1 GitHub Repository
**Vai trò trong pipeline:**
- Là **điểm khởi đầu (trigger)** của toàn bộ quá trình kiểm tra bảo mật
- Khi developer `git push` → GitHub gửi **Webhook** (HTTP POST) đến Jenkins
- Jenkins nhận signal → tự động kích hoạt pipeline ngay lập tức
- Nguyên lý **"Shift-Left Security"**: phát hiện lỗ hổng ngay khi code được push

---

### 3.2 EC2 Jenkins Server (t3.small) — "Bộ Não" Pipeline

**Jenkins (CI/CD Orchestrator):**
- Đọc `Jenkinsfile` từ repo → thực thi 9 stage theo thứ tự
- Dashboard tại `https://jenkins-ip` (Nginx SSL termination, port 443 → 8080 internal)
- **Secrets** được lưu trong **Jenkins Credentials Store** (không hardcode trong Jenkinsfile)
- GitHub Webhook endpoint: `https://jenkins-ip/github-webhook/`

**Bandit — SAST:**
- Phân tích source code Python **mà không cần chạy chương trình** (static)
- Phát hiện: `yaml.load(Loader=yaml.UnsafeLoader)`, `User.objects.raw(f-string)`, `DEBUG=True`
- Chạy trong 30–60 giây, output JSON

**Trivy — SCA:**
- Quét `requirements.txt` tra cứu CVE database
- Phát hiện: `PyYAML==5.3.1` → **CVE-2020-14343 (CVSS: 9.8 Critical)**
- Chạy trong 10–20 giây, output JSON/HTML

**OWASP ZAP — DAST:**
- Tấn công app **đang chạy** từ bên ngoài qua domain DuckDNS (HTTPS)
- Gửi payload XSS, SQLi, CSRF đến `https://app-owasp.duckdns.org`
- Output: ZAP JSON report

**sonar-scanner CLI:**
- Gửi source code lên SonarQube Server
- Chờ Quality Gate result

---

### 3.3 Lớp AI/ML — Phần Nghiên Cứu Mới

#### 3.3.1 JSON Aggregation Layer
Script Python thu thập và chuẩn hóa output từ tất cả tool về cùng schema:
```json
{
  "finding_id": "uuid",
  "tool": "bandit",
  "cwe_id": "CWE-89",
  "owasp_category": "A03",
  "severity": "HIGH",
  "confidence": "MEDIUM",
  "file_path": "app/views.py",
  "line_number": 87,
  "code_snippet": "User.objects.raw(...)",
  "description": "..."
}
```

#### 3.3.2 Bước 1 — ML False Positive Filter
**Vấn đề:** Các tool sinh ~150–200 findings, trong đó ~80% là False Positive.  
**Giải pháp:** Binary classifier phân loại True/False Positive.

**Features đầu vào:**

| Feature | Encoding |
|---|---|
| `tool_name` | One-hot |
| `cwe_id` | One-hot (top 20 CWE) |
| `owasp_category` | One-hot |
| `severity` | Ordinal (1-3) |
| `confidence` | Ordinal (1-3) |
| `is_test_file` | Boolean |
| `is_config_file` | Boolean |
| `finding_count_same_file` | Numerical |

**Models được thử nghiệm:**
- Random Forest (baseline, giải thích được qua Feature Importance)
- XGBoost (thường cao hơn RF trên tabular data)
- Logistic Regression (simple baseline)

**Đánh giá:** Stratified K-Fold CV (k=5), metric: F1-score, AUC-ROC.  
**Dataset:** ~200 mẫu được gán nhãn từ ground truth của project.

**Output:** `filtered_findings.json` — chỉ chứa True Positives (dự kiến ~30–40 findings).

#### 3.3.3 Bước 2 — LLM Remediation Suggester
**Vấn đề:** Developer mất nhiều thời gian tự tìm cách fix sau khi biết lỗ hổng.  
**Giải pháp:** Gọi Google Gemini API để sinh hướng dẫn fix cụ thể cho Django.

**Luồng xử lý:**
```
Mỗi True Positive finding
        ↓
Prompt Engineering (System + User prompt có cấu trúc JSON)
        ↓
Gemini 1.5 Flash API call
        ↓
{
  "explanation": "...",
  "vulnerable_code": "...",
  "fixed_code": "...",     ← Django 4.2+ specific
  "reasoning": "..."
}
        ↓
Render vào HTML report
```

**Output cuối:** `ai_report.html` — báo cáo tích hợp:
- Danh sách True Positives (sau filter)
- Hướng dẫn fix Django-specific cho từng finding
- So sánh metrics: Trước/Sau AI (số findings, FP rate)

---

### 3.4 EC2 Django App (t3.micro) — Docker Stack

**Stack (docker-compose):**
- **Nginx** (port 443): SSL termination với Let's Encrypt cert từ DuckDNS domain
- **Gunicorn**: WSGI server, 2 workers
- **Django App**: Ứng dụng chứa lỗ hổng OWASP Top 10 (target để scan)
- **PostgreSQL**: Database trong container riêng
- **Custom IAST Middleware**: Nhúng trong Django, intercept request/response, ghi log patterns tấn công vào `/var/log/iast-security.log`

**Deployment Flow:**
```
Jenkins build Docker image
    → push lên DockerHub (<username>/django-owasp:latest)
    → SSH vào App EC2
    → docker pull image mới
    → docker compose restart app
    → healthcheck OK
    → ZAP bắt đầu scan
```

---

### 3.5 EC2 SonarQube (t3.medium)
- **Nginx** (port 443): SSL reverse proxy → SonarQube port 9000 nội bộ
- **SonarQube Web Server**: Dashboard, Quality Gate
- **Elasticsearch**: Index code analysis (lý do cần RAM cao: 1-2GB)
- **PostgreSQL local**: Lưu lịch sử scan (bắt buộc dùng PostgreSQL, không dùng H2 để tránh mất data khi restart)

---

### 3.6 AWS S3 Bucket — Report Storage
Cuối mỗi pipeline run → Jenkins upload báo cáo:
```
s3://devsecops-reports-bucket/reports/YYYY-MM-DD_HH-MM-SS/
├── bandit-report.json         (SAST raw)
├── trivy-report.json          (SCA raw)
├── zap-report.json            (DAST raw)
├── iast-report.log            (IAST raw)
├── filtered_findings.json     (Sau ML Filter)
└── ai_report.html             (Báo cáo cuối có AI Remediation)
```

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
   │ bandit -r owasp_demo/ → bandit-report.json
   │ ❌ FAIL nếu: Critical findings > 0
   ▼
[Stage 3] SCA — Trivy Scan
   │ trivy fs . --severity HIGH,CRITICAL → trivy-report.json
   ▼
[Stage 4] SAST — SonarQube Scan
   │ sonar-scanner → gửi lên SonarQube Server
   │ Chờ Quality Gate result
   ▼
[Stage 5] Docker Build & Push
   │ docker build -t <username>/django-owasp:latest .
   │ docker push → DockerHub
   ▼
[Stage 6] Deploy to Staging
   │ SSH vào App EC2
   │ docker pull <username>/django-owasp:latest
   │ docker compose restart app
   │ Healthcheck: curl https://app-owasp.duckdns.org
   ▼
[Stage 7] DAST — OWASP ZAP Active Scan
   │ zap-full-scan.py -t https://app-owasp.duckdns.org → zap-report.json
   │ ⚠️ Ghi nhận findings (không FAIL để tiếp tục IAST)
   ▼
[Stage 8] IAST — Collect Middleware Findings
   │ scp ubuntu@APP_IP:/var/log/iast-security.log → iast-report.log
   │ Phân tích log: đếm SQL_INJECTION, XSS, PATH_TRAVERSAL events
   ▼
[Stage 9] AI-Assisted Vulnerability Triage ← PHẦN MỚI
   │ [Bước 9a] JSON Aggregation: gom 4 reports → unified findings
   │ [Bước 9b] ML Filter: load model → score từng finding → loại FP
   │ [Bước 9c] LLM Suggester: gọi Gemini API cho mỗi True Positive
   │ [Bước 9d] Sinh ai_report.html tổng hợp
   │ [Bước 9e] Upload tất cả lên S3
   ▼
[DONE] Thông báo hoàn thành (Build số, thời gian, số findings trước/sau AI)
```

### 4.2 Jenkinsfile — Skeleton (Phần AI Stages)

```groovy
pipeline {
    agent any

    environment {
        APP_EC2_IP      = credentials('app-ec2-ip')
        SONAR_TOKEN     = credentials('sonarqube-token')
        S3_BUCKET       = credentials('s3-reports-bucket')
        APP_SSH_KEY     = credentials('app-ec2-ssh-key')
        DOCKERHUB_CREDS = credentials('dockerhub-credentials')
        GEMINI_API_KEY  = credentials('gemini-api-key')
        DOCKER_USER     = "${DOCKERHUB_CREDS_USR}"
        AWS_REGION      = 'ap-southeast-1'
    }

    stages {
        stage('Clone')          { steps { checkout scm } }

        stage('SAST - Bandit')  { steps { sh 'bandit -r owasp_demo/ -f json -o reports/bandit.json || true' } }

        stage('SCA - Trivy')    { steps { sh 'trivy fs . --format json -o reports/trivy.json || true' } }

        stage('SAST - SonarQube') {
            steps {
                withSonarQubeEnv('SonarQube') { sh 'sonar-scanner -Dsonar.projectKey=django-owasp' }
                timeout(time: 5, unit: 'MINUTES') { waitForQualityGate abortPipeline: false }
            }
        }

        stage('Docker Build & Push') {
            steps {
                sh """
                  docker login -u ${DOCKER_USER} -p ${DOCKERHUB_CREDS_PSW}
                  docker build -t ${DOCKER_USER}/django-owasp:latest .
                  docker push ${DOCKER_USER}/django-owasp:latest
                """
            }
        }

        stage('Deploy Staging') {
            steps {
                sshagent(['app-ec2-ssh-key']) {
                    sh """
                      ssh -o StrictHostKeyChecking=no ubuntu@${APP_EC2_IP} '
                        docker pull ${DOCKER_USER}/django-owasp:latest
                        cd ~/app && docker compose up -d app
                      '
                    """
                }
            }
        }

        stage('DAST - OWASP ZAP') {
            steps {
                sh """
                  docker run --rm -v \$(pwd)/reports:/zap/wrk/:rw \
                    ghcr.io/zaproxy/zaproxy:stable \
                    zap-full-scan.py -t https://app-owasp.duckdns.org \
                    -J zap-report.json || true
                """
            }
        }

        stage('IAST - Collect Middleware Findings') {
            steps {
                sshagent(['app-ec2-ssh-key']) {
                    sh """
                      scp -o StrictHostKeyChecking=no \
                        ubuntu@${APP_EC2_IP}:/var/log/iast-security.log \
                        reports/iast-report.log || true
                    """
                }
            }
        }

        stage('AI-Assisted Triage') {             // ← STAGE MỚI
            steps {
                withEnv(["GEMINI_API_KEY=${GEMINI_API_KEY}"]) {
                    sh """
                      pip install -q scikit-learn pandas google-generativeai jinja2
                      python scripts/ai_triage/aggregate.py         # Bước 9a: gom reports
                      python scripts/ai_triage/ml_filter.py         # Bước 9b: ML filter
                      python scripts/ai_triage/llm_suggester.py     # Bước 9c: Gemini API
                      python scripts/ai_triage/generate_report.py   # Bước 9d: Sinh HTML
                    """
                }
            }
        }

        stage('Upload to S3') {
            steps {
                sh """
                  aws s3 cp reports/ \
                    s3://${S3_BUCKET}/reports/\$(date +%Y-%m-%d_%H-%M-%S)/ \
                    --recursive --region ${AWS_REGION}
                """
            }
        }
    }

    post {
        always {
            publishHTML([reportDir: 'reports', reportFiles: 'ai_report.html', reportName: 'AI Security Report'])
        }
    }
}
```

---

## 5. CẤU TRÚC THƯ MỤC DỰ ÁN ĐẦY ĐỦ

```
Django-Vulner-OWASP/
│
├── 📄 Dockerfile                          ← Build image Django App
├── 📄 .dockerignore
├── 📄 docker-compose.yml                  ← Local dev stack
├── 📄 docker-compose.production.yml       ← EC2 production override
├── 📄 Jenkinsfile                         ← Pipeline 9 stages
├── 📄 requirements.txt
│
├── 📁 nginx/
│   ├── nginx.local.conf                   ← Local HTTP proxy
│   └── nginx.production.conf              ← Production HTTPS + Let's Encrypt
│
├── 📁 owasp_demo/                         ← Django project (Target App)
│   ├── manage.py
│   ├── 📁 owasp_demo/
│   │   ├── settings.py                    ← Cố ý chứa lỗi A02/A05
│   │   ├── settings_docker.py             ← Docker-specific settings
│   │   └── wsgi.py
│   └── 📁 app/
│       ├── views.py                       ← 8 views với lỗ hổng OWASP
│       ├── models.py
│       ├── tests.py                       ← 18 test cases xác minh lỗ hổng
│       ├── iast_middleware.py             ← Custom IAST Runtime Monitor
│       └── 📁 templates/app/             ← HTML templates
│
├── 📁 scripts/
│   └── 📁 ai_triage/                     ← [MỚI] AI/ML Pipeline Scripts
│       ├── aggregate.py                   ← Thu thập & chuẩn hóa JSON từ tất cả tool
│       ├── ml_filter.py                   ← Load model, score findings, lọc FP
│       ├── llm_suggester.py               ← Gọi Gemini API, sinh remediation
│       ├── generate_report.py             ← Render ai_report.html
│       └── 📁 model/
│           ├── train_model.py             ← Script train Random Forest/XGBoost
│           ├── evaluate_model.py          ← Vẽ Confusion Matrix, ROC Curve
│           └── fp_filter.pkl              ← Model đã train (pickle)
│
└── 📁 report/
    ├── research_proposal.md               ← Đề xuất nghiên cứu
    ├── devsecops_architecture_report.md   ← File này
    └── devsecops_deployment_guide.md      ← Hướng dẫn triển khai
```

---

## 6. CÔNG CỤ & CÔNG NGHỆ SỬ DỤNG

### 6.1 Bảng Tổng Hợp

| Danh mục | Công cụ | Phiên bản | Miễn phí? |
|---|---|---|---|
| **CI/CD** | Jenkins LTS | 2.452+ | ✅ |
| **SAST** | Bandit | 1.7+ | ✅ |
| **SAST** | SonarQube Community | 10.x | ✅ |
| **SCA** | Trivy | 0.50+ | ✅ |
| **DAST** | OWASP ZAP | 2.15+ | ✅ |
| **IAST** | Custom Django Middleware | — | ✅ (tự viết) |
| **Container** | Docker + DockerHub | 25+ | ✅ |
| **ML Filter** | scikit-learn (Random Forest, XGBoost) | 1.4+ | ✅ |
| **ML Utils** | pandas, numpy, imbalanced-learn | latest | ✅ |
| **LLM** | Google Gemini API (1.5 Flash) | latest | ✅ (Free Tier) |
| **Report** | Jinja2, matplotlib, seaborn | latest | ✅ |
| **OS** | Ubuntu Server | 22.04 LTS | ✅ |
| **Web** | Nginx + Let's Encrypt | 1.24+ | ✅ |
| **WSGI** | Gunicorn | 21+ | ✅ |
| **App** | Django | 4.2 LTS | ✅ |
| **DB** | PostgreSQL | 15+ | ✅ |
| **DNS** | DuckDNS | — | ✅ |
| **Storage** | AWS S3 | — | ~$1/tháng |
| **Compute** | AWS EC2 | — | ~$14/tháng |

### 6.2 So Sánh Phương Pháp Kiểm Thử

| Tiêu chí | SAST | SCA | DAST | IAST | AI Filter |
|---|---|---|---|---|---|
| **Cần chạy app?** | ❌ | ❌ | ✅ | ✅ | ❌ |
| **Phát hiện SQLi** | ✅ | ❌ | ✅ | ✅ | — |
| **Phát hiện CVE** | ⚠️ | ✅ | ❌ | ✅ | — |
| **False Positive Rate** | Cao | Thấp | Trung bình | Rất thấp | **Lọc FP** |
| **Tốc độ** | Nhanh | Rất nhanh | Chậm | Trung bình | Nhanh |

---

## 7. KẾT QUẢ ĐÁNH GIÁ DỰ KIẾN

### 7.1 Ma Trận Phát Hiện Lỗ Hổng (Ground Truth)

| Lỗ hổng OWASP | SAST | SCA | DAST | IAST | Sau AI Filter |
|---|---|---|---|---|---|
| A01: IDOR Read | ❌ | ❌ | ⚠️ | ✅ | ✅ |
| A01: IDOR Write | ❌ | ❌ | ⚠️ | ✅ | ✅ |
| A01: Privilege Escalation | ❌ | ❌ | ❌ | ✅ | ✅ |
| A02: Plain-text Password | ✅ | ❌ | ❌ | ✅ | ✅ |
| A03: SQL Injection | ✅ | ❌ | ✅ | ✅ | ✅ |
| A03: Stored XSS | ❌ | ❌ | ✅ | ✅ | ✅ |
| A03: Reflected XSS | ❌ | ❌ | ✅ | ✅ | ✅ |
| A05: DEBUG=True | ✅ | ❌ | ✅ | ❌ | ✅ |
| A06: PyYAML CVE | ⚠️ | ✅ | ❌ | ✅ | ✅ |
| A07: CSRF Exempt | ✅ | ❌ | ✅ | ✅ | ✅ |
| A07: Brute Force | ❌ | ❌ | ✅ | ✅ | ✅ |
| **FP (cảnh báo giả)** | ~100 | ~20 | ~60 | ~5 | **~5 còn sót** |

### 7.2 Kết Quả AI Filter Kỳ Vọng

| Metric | Trước AI | Sau AI | Cải thiện |
|---|---|---|---|
| Tổng findings | ~200 | ~30–40 | Giảm ~80% |
| False Positive | ~160 | ~5–10 | Giảm ~94% |
| Thời gian triage | ~2h thủ công | ~15 phút | Giảm ~87% |
| ML Precision | — | ≥ 0.85 | — |
| ML F1-score | — | ≥ 0.80 | — |

---

## 8. CHI PHÍ ƯỚC TÍNH

| Dịch vụ | Cấu hình | Chạy 8h/ngày × 22 ngày |
|---|---|---|
| EC2 Jenkins (t3.small) | $0.0208/h | ~$3.7/tháng |
| EC2 Django App (t3.micro) | $0.0104/h | ~$1.8/tháng |
| EC2 SonarQube (t3.medium) | $0.0416/h | ~$7.3/tháng |
| S3 Storage | 5GB | ~$1/tháng |
| Gemini API | Free Tier | $0/tháng |
| **TỔNG** | | **~$14/tháng** |

> 💡 Stop EC2 sau giờ làm việc để tiết kiệm chi phí tối đa.
