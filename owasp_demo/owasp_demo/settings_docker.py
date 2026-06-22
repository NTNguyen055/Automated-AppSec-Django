"""
settings_docker.py — Settings cho môi trường Docker (local dev + EC2 production)
Kế thừa từ settings.py gốc (giữ nguyên lỗ hổng để nghiên cứu)
Override những thứ cần thiết để chạy trong container
"""
import os
from .settings import *

# ── Database: PostgreSQL từ DATABASE_URL env var ──────────────────────
# Format: postgres://user:password@host:port/dbname
DATABASE_URL = os.environ.get('DATABASE_URL', '')

if DATABASE_URL:
    import urllib.parse
    url = urllib.parse.urlparse(DATABASE_URL)
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.postgresql',
            'NAME': url.path.lstrip('/'),
            'USER': url.username,
            'PASSWORD': url.password,
            'HOST': url.hostname,
            'PORT': url.port or 5432,
        }
    }

# ── Allowed Hosts ─────────────────────────────────────────────────────
# Đọc từ env var, split bởi comma
_ALLOWED = os.environ.get('ALLOWED_HOSTS', 'localhost,127.0.0.1')
ALLOWED_HOSTS = [h.strip() for h in _ALLOWED.split(',')]

# ── Static Files ─────────────────────────────────────────────────────
STATIC_ROOT = BASE_DIR / 'staticfiles'

# ── IAST Custom Middleware ────────────────────────────────────────────
# Thêm vào đầu danh sách middleware để intercept mọi request
MIDDLEWARE.insert(0, 'app.iast_middleware.IASTSecurityMiddleware')

# ── IAST Logging ─────────────────────────────────────────────────────
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'handlers': {
        'iast_file': {
            'class': 'logging.FileHandler',
            # Docker: log vào /var/log để mount ra volume iast_logs
            'filename': '/var/log/iast-security.log',
        },
        'console': {
            'class': 'logging.StreamHandler',
        },
    },
    'loggers': {
        'iast.security': {
            'handlers': ['iast_file', 'console'],
            'level': 'WARNING',
            'propagate': False,
        },
        'django': {
            'handlers': ['console'],
            'level': 'INFO',
        },
    },
}

# ── NOTE: Giữ nguyên DEBUG=True và SECRET_KEY từ settings.py gốc ─────
# Đây là CỐ TÌNH để duy trì lỗ hổng A02/A05 cho nghiên cứu
# KHÔNG dùng file settings này cho production app thực sự
