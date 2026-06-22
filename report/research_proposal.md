# 📄 ĐỀ XUẤT NGHIÊN CỨU (RESEARCH PROPOSAL)

## Đề tài: Xây dựng hệ thống DevSecOps Pipeline tích hợp AI-Assisted Vulnerability Triage cho ứng dụng Django trên AWS Cloud & Jenkins CI/CD

> **Loại hình:** Đồ án thực tập tốt nghiệp  
> **Lĩnh vực:** An toàn thông tin ứng dụng (Application Security) / Trí tuệ nhân tạo  
> **Ngôn ngữ lập trình chính:** Python  
> **Môi trường:** AWS Cloud, Ubuntu 22.04 LTS, Jenkins CI/CD, Docker

---

## 1. ĐẶT VẤN ĐỀ

### 1.1 Bối Cảnh
Trong quá trình phát triển phần mềm hiện đại, các lỗ hổng bảo mật ứng dụng web ngày càng trở thành mối đe dọa nghiêm trọng. Theo báo cáo của OWASP (Open Worldwide Application Security Project), các lỗ hổng như SQL Injection, Cross-Site Scripting (XSS), Broken Access Control vẫn liên tục xuất hiện trong các hệ thống thực tế, bất chấp sự phổ biến của các công cụ kiểm thử bảo mật tự động.

Phương pháp **DevSecOps** (Development + Security + Operations) ra đời nhằm tích hợp bảo mật vào mọi giai đoạn của vòng đời phát triển phần mềm. Các công cụ phân tích bảo mật tự động như SAST (Static Application Security Testing), DAST (Dynamic Application Security Testing), SCA (Software Composition Analysis) và IAST (Interactive Application Security Testing) đã được áp dụng rộng rãi trong các CI/CD pipeline.

### 1.2 Vấn Đề Tồn Tại
Tuy nhiên, thực tiễn triển khai cho thấy hai thách thức lớn:

**Thách thức 1 — Bùng nổ False Positive:**
Các công cụ bảo mật tự động thường sinh ra số lượng cảnh báo rất lớn, trong đó tỷ lệ False Positive (cảnh báo giả) có thể lên đến 70–85%. Điều này gây ra hiện tượng "Alert Fatigue" — đội ngũ kỹ thuật bị quá tải thông tin, dẫn đến bỏ sót các lỗ hổng thực sự nghiêm trọng hoặc mất thời gian xử lý các cảnh báo không có giá trị.

**Thách thức 2 — Thiếu hướng dẫn remediation cụ thể:**
Kết quả từ các công cụ thường chỉ mô tả lỗ hổng theo chuẩn CWE/CVE mang tính học thuật, không cung cấp hướng dẫn sửa lỗi cụ thể theo framework và ngôn ngữ lập trình đang được sử dụng. Developer phải tự tra cứu, tiêu tốn nhiều thời gian.

### 1.3 Khoảng Trống Nghiên Cứu
Phần lớn các nghiên cứu về DevSecOps hiện tại tập trung vào việc **tích hợp công cụ vào pipeline** mà chưa giải quyết triệt để vấn đề chất lượng kết quả sau khi công cụ hoạt động. Đặc biệt, tại Việt Nam, nghiên cứu về **ứng dụng Machine Learning vào việc lọc và phân tích kết quả kiểm thử bảo mật** vẫn còn rất hạn chế.

---

## 2. MỤC TIÊU NGHIÊN CỨU

### 2.1 Mục Tiêu Chính
Xây dựng một hệ thống **AI-Augmented DevSecOps Pipeline** hoàn chỉnh, trong đó lớp AI/ML đóng vai trò trung gian xử lý và nâng cao chất lượng kết quả từ các công cụ bảo mật truyền thống.

### 2.2 Mục Tiêu Cụ Thể

| # | Mục tiêu | Cách đo lường |
|---|---|---|
| 1 | Xây dựng pipeline CI/CD tích hợp SAST, SCA, DAST, IAST trên AWS | Pipeline chạy thành công end-to-end |
| 2 | Xây dựng ML model phân loại True/False Positive | Precision ≥ 0.85, F1-score ≥ 0.80 |
| 3 | Tích hợp LLM sinh hướng dẫn sửa lỗi cụ thể cho Django | Độ hài lòng đánh giá định tính từ giáo viên/chuyên gia |
| 4 | Giảm False Positive ≥ 70% so với khi chưa có AI filter | So sánh số findings trước/sau lọc |
| 5 | Tự động hóa toàn bộ quy trình từ code push → báo cáo | Thời gian thực thi pipeline < 15 phút |

---

## 3. PHƯƠNG PHÁP NGHIÊN CỨU

### 3.1 Tổng Quan Kiến Trúc Hệ Thống

```
┌─────────────────────────────────────────────────────────────────────┐
│                      DEVELOPER WORKSTATION                           │
│                      git push origin main                            │
└──────────────────────────────┬──────────────────────────────────────┘
                                │ GitHub Webhook
                                ▼
╔═════════════════════════════════════════════════════════════════════╗
║                         AWS DEFAULT VPC                              ║
║                                                                      ║
║  ┌─────────────────────────────────────────────────────────────┐    ║
║  │    EC2 #1 — JENKINS SERVER (t3.medium + swap 2GB)           │    ║
║  │                                                              │    ║
║  │  ┌──────────┐ ┌────────┐ ┌──────────┐ ┌────────────────┐  │    ║
║  │  │ Jenkins  │ │ Bandit │ │  Trivy   │ │   OWASP ZAP    │  │    ║
║  │  │ (CI/CD)  │ │ (SAST) │ │  (SCA)   │ │    (DAST)      │  │    ║
║  │  └────┬─────┘ └───┬────┘ └────┬─────┘ └───────┬────────┘  │    ║
║  │       │           └───────────┴───────────────┘            │    ║
║  │       │           JSON Aggregation (Chuẩn hóa findings)     │    ║
║  │       │                    │                                 │    ║
║  │  ╔════╪════════════════════╪════════════════════════╗        │    ║
║  │  ║    │    LỚP AI/ML       │                        ║        │    ║
║  │  ║    │    ┌───────────────▼─────────────────────┐ ║        │    ║
║  │  ║    │    │  Bước 1: ML False Positive Filter   │ ║        │    ║
║  │  ║    │    │  (Random Forest / XGBoost)           │ ║        │    ║
║  │  ║    │    │  → score > 0.7: True Positive ✅     │ ║        │    ║
║  │  ║    │    │  → score < 0.3: False Positive ❌    │ ║        │    ║
║  │  ║    │    └─────────────────────────────────────┘ ║        │    ║
║  │  ║    │                    │ True Positives only    ║        │    ║
║  │  ║    │    ┌───────────────▼─────────────────────┐ ║        │    ║
║  │  ║    │    │  Bước 2: LLM Remediation Suggester  │ ║        │    ║
║  │  ║    │    │  (Gemini API / GPT-4 API)            │ ║        │    ║
║  │  ║    │    │  → Sinh hướng dẫn fix Django cụ thể  │ ║        │    ║
║  │  ║    │    └─────────────────────────────────────┘ ║        │    ║
║  │  ╚════╪════════════════════════════════════════════╝        │    ║
║  │       │ deploy (Docker pull)                                 │    ║
║  └───────┼──────────────────────────────────────────────────────┘   ║
║          │                                                           ║
║  ┌───────▼─────────────────────────────────────────────────────┐   ║
║  │    EC2 #2 — DJANGO APP (t3.micro + swap 2GB)                           │   ║
║  │    Nginx → Gunicorn → Django (Docker) + IAST Middleware     │   ║
║  │    PostgreSQL (nội bộ)                                       │   ║
║  └─────────────────────────────────────────────────────────────┘   ║
║                                                                      ║
║  ┌─────────────────────────────────────────────────────────────┐   ║
║  │    EC2 #3 — SONARQUBE (t3.medium + swap 2GB)                    │   ║
║  │    SonarQube + Nginx SSL + PostgreSQL                        │   ║
║  └─────────────────────────────────────────────────────────────┘   ║
╚═════════════════════════════════════════════════════╤═══════════════╝
                                                      │
                                              ┌───────▼────────────┐
                                              │    AWS S3 Bucket   │
                                              │  AI-Enhanced Report│
                                              │  HTML / JSON / PDF │
                                              └────────────────────┘
```

---

### 3.2 Bước 1 — ML False Positive Filter

#### 3.2.1 Bài toán
Phân loại nhị phân (Binary Classification): Mỗi finding từ công cụ bảo mật được phân loại là **True Positive (1)** hoặc **False Positive (0)**.

#### 3.2.2 Xây dựng Dataset
Đây là đóng góp độc đáo của đề tài: Ứng dụng mục tiêu **Django-Vulner-OWASP** được thiết kế với **15+ lỗ hổng đã biết (ground truth)**, cho phép tạo dataset nhãn (labeled dataset) chính xác:

1. Chạy lần lượt Bandit, Trivy, OWASP ZAP và IAST Middleware → thu thập toàn bộ JSON output.
2. Với mỗi finding: đối chiếu với danh sách lỗ hổng ground truth.
3. Gán nhãn: finding trùng với lỗ hổng thật → `label=1`, ngược lại → `label=0`.
4. Kết quả ước tính: ~150–200 mẫu, tỷ lệ class imbalance ~1:4 (True:False).

Để mở rộng dataset, sử dụng thêm nguồn công khai:
- **CVEfixes** — dataset vulnerability fixes từ GitHub
- **Devign** — C/C++ vulnerability dataset (transfer learning)
- **OWASP Benchmark** — Java test suite có ground truth

#### 3.2.3 Feature Engineering
Mỗi finding được biểu diễn qua vector features:

| Feature | Loại | Ví dụ | Cách encode |
|---|---|---|---|
| `tool_name` | Categorical | "bandit", "zap" | One-hot |
| `cwe_id` | Categorical | "CWE-89", "CWE-79" | One-hot (top 20 CWE) |
| `owasp_category` | Categorical | "A03", "A01" | One-hot |
| `severity` | Ordinal | "HIGH", "MEDIUM", "LOW" | 3, 2, 1 |
| `confidence` | Ordinal | "HIGH", "MEDIUM", "LOW" | 3, 2, 1 |
| `is_test_file` | Boolean | True nếu path chứa "test" | 0/1 |
| `is_config_file` | Boolean | True nếu là settings.py | 0/1 |
| `line_number` | Numerical | 87 | Normalize |
| `finding_count_same_file` | Numerical | 3 | Count |

#### 3.2.4 Lựa Chọn Model và Thực Nghiệm
Tiến hành so sánh 3 model để phân tích:

| Model | Lý do chọn | Metric kỳ vọng |
|---|---|---|
| **Random Forest (Baseline)** | Giải thích được qua Feature Importance, phù hợp dataset nhỏ | F1 ≥ 0.75 |
| **XGBoost** | Thường vượt RF trên tabular data, xử lý class imbalance tốt | F1 ≥ 0.80 |
| **Logistic Regression** | Simple baseline để so sánh | F1 ≥ 0.65 |

**Phương pháp đánh giá:** Stratified K-Fold Cross Validation (k=5) do dataset nhỏ. Metric chính: **F1-score (weighted)** và **AUC-ROC**.

**Xử lý class imbalance:** Áp dụng SMOTE (Synthetic Minority Over-sampling) để cân bằng nhãn trước khi train.

#### 3.2.5 Tích Hợp Vào Pipeline
ML Filter được đóng gói thành Python script chạy như một Jenkins stage:
```
Stage "AI Filter" → Đọc JSON reports từ tất cả tool
                  → Trích xuất features
                  → Load model đã train (pickle file)
                  → Xuất filtered_findings.json (chỉ True Positives)
```

---

### 3.3 Bước 2 — LLM Remediation Suggester

#### 3.3.1 Bài toán
Với mỗi True Positive finding được giữ lại sau bước 1, tự động sinh ra **hướng dẫn sửa lỗi cụ thể** cho framework Django, có kèm code mẫu.

#### 3.3.2 Lựa Chọn LLM
Sử dụng **Google Gemini API** (Gemini 1.5 Flash):
- Miễn phí với quota đủ cho mục đích nghiên cứu (60 RPM, 1M TPM Free Tier).
- Chất lượng sinh code Python/Django tốt.
- SDK Python chính thức (`google-generativeai`).

#### 3.3.3 Prompt Engineering
Prompt được thiết kế theo cấu trúc chuẩn:

```
[SYSTEM]
Bạn là chuyên gia bảo mật ứng dụng web chuyên về Python Django framework.
Khi nhận được một vulnerability finding, hãy trả lời theo đúng cấu trúc JSON sau:
{
  "explanation": "Giải thích ngắn gọn tại sao đây là lỗ hổng (1-2 câu)",
  "vulnerable_code": "Đoạn code có vấn đề",
  "fixed_code": "Đoạn code đã được sửa an toàn (Django-specific)",
  "reasoning": "Tại sao cách fix này an toàn",
  "references": ["CWE link", "OWASP link"]
}
Ngôn ngữ: Tiếng Việt. Tối đa 300 từ. Code phải chạy được với Django 4.2+.

[USER]
CWE: {cwe_id}
OWASP Category: {owasp_category}
Tool phát hiện: {tool_name}
File: {file_path} — Dòng: {line_number}
Code snippet:
{code_snippet}
```

#### 3.3.4 Đánh Giá Chất Lượng Output
Đề xuất 3 tiêu chí đánh giá định tính:
1. **Correctness:** Hướng dẫn fix có giải quyết đúng lỗ hổng không?
2. **Specificity:** Có cụ thể cho Django không, hay chỉ là lời khuyên chung?
3. **Actionability:** Developer có thể áp dụng ngay không cần tìm thêm?

Đánh giá bởi ít nhất 2 chuyên gia (giáo viên hướng dẫn + 1 reviewer khác), dùng thang điểm Likert 1–5.

#### 3.3.5 Output Cuối Cùng
Mỗi True Positive tạo ra 1 entry trong báo cáo HTML cuối:

```html
<div class="finding critical">
  <h3>🔴 CWE-89 — SQL Injection | views.py:87</h3>
  <p>Phát hiện bởi: Bandit + OWASP ZAP | AI Score: 0.94</p>
  <div class="ai-remediation">
    <h4>🤖 AI Remediation (Gemini)</h4>
    <p>Giải thích: ...</p>
    <pre>Code có lỗi: ...</pre>
    <pre>Code đã fix: ...</pre>
  </div>
</div>
```

---

## 4. CÔNG NGHỆ & CÔNG CỤ SỬ DỤNG

### 4.1 Hạ Tầng & DevOps

| Công cụ | Vai trò | Chi phí |
|---|---|---|
| AWS EC2 (3 instances) | Máy chủ Jenkins, App, SonarQube | ~$14/tháng (8h/ngày) |
| AWS S3 | Lưu trữ báo cáo bảo mật | ~$1/tháng |
| Jenkins LTS | CI/CD Orchestrator | Miễn phí |
| Docker + DockerHub | Container hóa ứng dụng | Miễn phí |
| DuckDNS + Let's Encrypt | Domain + SSL miễn phí | Miễn phí |

### 4.2 Công Cụ Bảo Mật

| Công cụ | Phương pháp | Vai trò |
|---|---|---|
| Bandit | SAST | Quét lỗi Python tĩnh |
| Trivy | SCA | Quét CVE trong dependencies |
| SonarQube Community | SAST | Dashboard và Quality Gate |
| OWASP ZAP | DAST | Tấn công runtime |
| Custom Django Middleware | IAST | Ghi nhận lỗ hổng runtime |

### 4.3 AI/ML Stack

| Thư viện | Mục đích |
|---|---|
| `scikit-learn` | Random Forest, XGBoost, SMOTE, Cross Validation |
| `pandas`, `numpy` | Xử lý dữ liệu, feature engineering |
| `imbalanced-learn` | Xử lý class imbalance (SMOTE) |
| `google-generativeai` | Gọi Gemini API |
| `jinja2` | Sinh HTML report |
| `matplotlib`, `seaborn` | Vẽ biểu đồ Confusion Matrix, ROC Curve |

---

## 5. KẾ HOẠCH TRIỂN KHAI

| Tuần | Giai đoạn | Công việc cụ thể | Deliverable |
|---|---|---|---|
| 1–2 | **Hạ tầng** | Tạo EC2, Security Groups, Elastic IP, S3 trên AWS Console | 3 EC2 đang chạy |
| 3–4 | **Pipeline cơ bản** | Cài Jenkins, SonarQube, Django App (Docker). Setup GitHub Webhook | Pipeline 7 stage chạy |
| 5–6 | **Thu thập dữ liệu** | Chạy tất cả tool scan, collect JSON output, gán nhãn thủ công | Dataset ~200 mẫu |
| 7–8 | **ML Model** | Feature engineering, train Random Forest + XGBoost, đánh giá | Model với F1 ≥ 0.80 |
| 9–10 | **LLM Integration** | Prompt engineering, gọi Gemini API, đánh giá chất lượng output | LLM module hoạt động |
| 11–12 | **Tích hợp hoàn chỉnh** | Thêm AI stages vào Jenkinsfile, test end-to-end | Pipeline 9 stage hoàn chỉnh |
| 13–14 | **Đánh giá & Báo cáo** | Chạy thực nghiệm đánh giá, viết luận văn, quay demo | Báo cáo + Video demo |

---

## 6. KẾT QUẢ DỰ KIẾN

### 6.1 Đóng Góp Kỹ Thuật

| # | Đóng góp | Mô tả |
|---|---|---|
| 1 | **Hệ thống DevSecOps đầy đủ** | Pipeline 9 stage chạy trên AWS thực tế |
| 2 | **Labeled Dataset** | Dataset ~200 mẫu findings có nhãn TP/FP cho bài toán phân loại |
| 3 | **ML False Positive Filter** | Model Random Forest/XGBoost với F1 ≥ 0.80 |
| 4 | **LLM Remediation Module** | Django-specific remediation với Gemini API |
| 5 | **AI-Enhanced Report** | Báo cáo HTML tích hợp kết quả AI, có thể dùng cho production |

### 6.2 Kết Quả Đánh Giá Kỳ Vọng

| Metric | Không có AI | Có AI | Cải thiện |
|---|---|---|---|
| Tổng findings | ~200 | ~30–40 | Giảm 80% |
| False Positive rate | ~80% | ~15% | Giảm 65% |
| Thời gian triage thủ công | ~2 giờ | ~15 phút | Giảm 87% |
| Precision | — | ≥ 0.85 | — |
| F1-score | — | ≥ 0.80 | — |

### 6.3 Đóng Góp Học Thuật
- So sánh hiệu quả của 3 model ML trong bài toán phân loại vulnerability findings.
- Phân tích tác động của từng feature đến độ chính xác phân loại (Feature Importance Analysis).
- Đánh giá định tính chất lượng hướng dẫn remediation từ LLM so với tài liệu thủ công.
- Đề xuất quy trình tích hợp AI vào DevSecOps pipeline có thể tái sử dụng cho các framework khác.

---

## 7. RỦI RO & BIỆN PHÁP GIẢM THIỂU

| Rủi ro | Mức độ | Biện pháp |
|---|---|---|
| Dataset quá nhỏ → Model không hội tụ | Trung bình | Dùng K-Fold CV, augment từ dataset công khai |
| Gemini API bị rate limit | Thấp | Dùng batch processing + retry logic, cache kết quả |
| Chi phí AWS vượt ngân sách | Thấp | Stop EC2 sau giờ làm việc, dùng t3.micro Free Tier |
| SonarQube OOM trên t3.medium | Thấp | Đã cấu hình +2GB swap |
| LLM output không nhất quán | Trung bình | Dùng JSON mode của Gemini, validate schema output |

---

## 8. TÀI LIỆU THAM KHẢO

1. OWASP Top 10:2021 — https://owasp.org/Top10/
2. NIST NVD (National Vulnerability Database) — https://nvd.nist.gov/
3. Zheng et al. (2021) — "A Systematic Literature Review on False Positive in SAST Tools"
4. CVEfixes Dataset — Bhandari et al. (2021) — MSR '21
5. Devign Dataset — Zhou et al. (2019) — NeurIPS '19
6. Google Gemini API Documentation — https://ai.google.dev/docs
7. scikit-learn Documentation — https://scikit-learn.org/
8. Jenkins Pipeline Syntax — https://www.jenkins.io/doc/book/pipeline/
9. OWASP ZAP API Documentation — https://www.zaproxy.org/docs/api/
10. Bandit Documentation — https://bandit.readthedocs.io/
