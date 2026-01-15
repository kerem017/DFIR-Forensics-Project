# DFIR Forensics Project

## 📋 Proje Hakkında

Bu proje, kurumsal ağ ve bulut ortamlarında siber saldırı ve yetkisiz erişim olaylarını tespit etmek, incelemek ve raporlamak için geliştirilmiş kapsamlı bir **Dijital Adli Bilişim ve Olay Müdahale (DFIR)** platformudur.

### 🎯 Temel Özellikler

- **Log Toplama**: Windows Event Log, Syslog, AWS CloudTrail, Azure Activity Log, GCP Audit Log
- **Ağ Trafiği Analizi**: Paket yakalama, PCAP analizi, anomali tespiti
- **Dijital Delil Yönetimi**: Kriptografik hash hesaplama, delil zinciri (Chain of Custody)
- **Uyumluluk**: GDPR, veri egemenliği, gizlilik yönetimi
- **Raporlama**: Olay raporları, adli bilişim raporları, uyumluluk raporları

## 🏗️ Proje Yapısı

```
DFIR-Forensics-Project/
├── src/
│   ├── collectors/         # Log toplayıcılar
│   │   ├── log_collector.py       # Temel sınıf
│   │   ├── windows_collector.py   # Windows Event Log
│   │   ├── syslog_collector.py    # Linux/Unix Syslog
│   │   └── cloud_collector.py     # AWS/Azure/GCP
│   │
│   ├── analyzers/          # Analiz modülleri
│   │   ├── packet_analyzer.py     # PCAP analizi
│   │   └── traffic_monitor.py     # Gerçek zamanlı izleme
│   │
│   ├── evidence_manager/   # Delil yönetimi
│   │   ├── hash_calculator.py     # Hash hesaplama
│   │   ├── chain_of_custody.py    # Delil zinciri
│   │   └── evidence_packager.py   # Delil paketleme
│   │
│   ├── compliance/         # Uyumluluk modülleri
│   │   ├── gdpr_compliance.py     # GDPR yönetimi
│   │   ├── data_sovereignty.py    # Veri egemenliği
│   │   └── report_generator.py    # Rapor üretici
│   │
│   ├── api/               # REST API
│   │   └── main.py        # FastAPI uygulaması
│   │
│   └── utils/             # Yardımcı araçlar
│       ├── logger.py      # Loglama
│       ├── validators.py  # Doğrulama
│       └── formatters.py  # Formatlama
│
├── config/                 # Yapılandırma
│   └── settings.py
│
├── tests/                  # Testler
├── evidence/               # Delil depolama
├── logs/                   # Log dosyaları
├── reports/                # Raporlar
└── requirements.txt
```

## 🚀 Kurulum

### Gereksinimler

- Python 3.10 veya üzeri
- pip (Python paket yöneticisi)

### Adımlar

1. **Repoyu klonlayın:**
```bash
git clone https://github.com/yourusername/DFIR-Forensics-Project.git
cd DFIR-Forensics-Project
```

2. **Sanal ortam oluşturun:**
```bash
python -m venv venv

# Windows
.\venv\Scripts\activate

# Linux/macOS
source venv/bin/activate
```

3. **Bağımlılıkları yükleyin:**
```bash
pip install -r requirements.txt
```

4. **Uygulamayı başlatın:**
```bash
# API sunucusu
uvicorn src.api.main:app --reload --host 0.0.0.0 --port 8000
```

5. **API dokümantasyonuna erişin:**
- Swagger UI: http://localhost:8000/docs
- ReDoc: http://localhost:8000/redoc

## 📖 Kullanım

### API Endpoints

#### Log Toplama
```bash
# Windows loglarını topla
curl -X POST "http://localhost:8000/api/v1/logs/collect" \
  -H "Content-Type: application/json" \
  -d '{"source_type": "windows", "max_records": 100}'
```

#### Delil Yönetimi
```bash
# Yeni delil kaydet
curl -X POST "http://localhost:8000/api/v1/evidence/register" \
  -H "Content-Type: application/json" \
  -d '{
    "case_id": "CASE-2024-001",
    "description": "Suspicious login activity",
    "evidence_type": "log_file",
    "file_path": "/evidence/logs/security.evtx",
    "handler_name": "John Doe",
    "location": "SOC Lab"
  }'

# Delil zincirini doğrula
curl "http://localhost:8000/api/v1/evidence/EVD-xxx/verify"
```

#### Hash İşlemleri
```bash
# Hash hesapla
curl -X POST "http://localhost:8000/api/v1/hash/calculate" \
  -H "Content-Type: application/json" \
  -d '{"file_path": "/path/to/file", "algorithm": "sha256"}'
```

#### GDPR Uyumluluk
```bash
# Veri ihlali bildir
curl -X POST "http://localhost:8000/api/v1/gdpr/breach" \
  -H "Content-Type: application/json" \
  -d '{
    "breach_type": "unauthorized_access",
    "affected_records": 1000,
    "affected_categories": ["contact", "identification"],
    "risk_level": "high",
    "description": "Database breach detected",
    "root_cause": "SQL injection",
    "remediation_actions": ["Patch applied", "Passwords reset"]
  }'
```

### Python SDK Kullanımı

```python
from src.collectors.windows_collector import WindowsEventCollector
from src.evidence_manager.hash_calculator import HashCalculator, HashAlgorithm
from src.evidence_manager.chain_of_custody import ChainOfCustody

# Log toplama
collector = WindowsEventCollector()
collector.connect()
logs = collector.collect(filters={'num_demo_logs': 50})
print(f"Toplanan log sayısı: {len(logs)}")

# Hash hesaplama
hasher = HashCalculator()
result = hasher.calculate_file_hash("evidence.zip", HashAlgorithm.SHA256)
print(f"SHA-256: {result.hash_value}")

# Delil zinciri
custody = ChainOfCustody("evidence/chain.db")
custody.register_evidence(evidence, handler_name="Analyst", handler_title="SOC Analyst", location="Lab")
```

## 🔒 Güvenlik

- Tüm deliller SHA-256/SHA-512 ile hash'lenir
- Delil zinciri SQLite veritabanında saklanır
- GDPR uyumlu veri işleme
- 72 saat içinde ihlal bildirimi

## 📊 Desteklenen Hash Algoritmaları

| Algoritma | Uzunluk | Güvenli | Önerilen |
|-----------|---------|---------|----------|
| MD5 | 32 | ❌ | ❌ |
| SHA-1 | 40 | ❌ | ❌ |
| SHA-256 | 64 | ✅ | ✅ |
| SHA-384 | 96 | ✅ | ✅ |
| SHA-512 | 128 | ✅ | ✅ |
| SHA3-256 | 64 | ✅ | ✅ |
| SHA3-512 | 128 | ✅ | ✅ |
| BLAKE2b | 128 | ✅ | ✅ |

## 🌐 Bulut Desteği

### AWS CloudTrail
- API çağrı logları
- Güvenlik olayları
- Kimlik doğrulama olayları

### Azure Activity Log
- Kaynak değişiklikleri
- Yönetim işlemleri
- Güvenlik alertleri

### GCP Audit Log
- Admin aktiviteleri
- Veri erişim logları
- Sistem olayları

## ⚖️ GDPR Uyumluluk

- **Madde 15**: Erişim hakkı
- **Madde 16**: Düzeltme hakkı
- **Madde 17**: Silme hakkı (Unutulma hakkı)
- **Madde 18**: İşleme kısıtlaması
- **Madde 20**: Veri taşınabilirliği
- **Madde 21**: İtiraz hakkı
- **Madde 22**: Otomatik karar almaya itiraz

## 🧪 Test

```bash
# Tüm testleri çalıştır
pytest tests/ -v

# Coverage raporu
pytest tests/ --cov=src --cov-report=html
```

## 📝 Lisans

Bu proje eğitim amaçlıdır.

## 🤝 Katkıda Bulunma

1. Fork edin
2. Feature branch oluşturun (`git checkout -b feature/amazing-feature`)
3. Commit edin (`git commit -m 'Add amazing feature'`)
4. Push edin (`git push origin feature/amazing-feature`)
5. Pull Request açın

## 📞 İletişim

Sorularınız için issue açabilirsiniz.

---

⚠️ **Not**: Bu proje eğitim ve demo amaçlıdır. Üretim ortamında kullanmadan önce güvenlik değerlendirmesi yapılmalıdır.
