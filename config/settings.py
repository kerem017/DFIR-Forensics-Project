"""
DFIR Forensics Project - Yapılandırma
"""

import os
from pathlib import Path
from typing import Dict, Any, Optional
from dataclasses import dataclass, field
from enum import Enum


class Environment(str, Enum):
    """Uygulama ortamı"""
    DEVELOPMENT = "development"
    TESTING = "testing"
    PRODUCTION = "production"


@dataclass
class DatabaseConfig:
    """Veritabanı yapılandırması"""
    path: str = "evidence/chain_of_custody.db"
    echo: bool = False


@dataclass
class LoggingConfig:
    """Loglama yapılandırması"""
    level: str = "DEBUG"
    log_dir: str = "logs"
    max_bytes: int = 10 * 1024 * 1024  # 10 MB
    backup_count: int = 5
    json_format: bool = False


@dataclass
class APIConfig:
    """API yapılandırması"""
    host: str = "0.0.0.0"
    port: int = 8000
    debug: bool = True
    cors_origins: list = field(default_factory=lambda: ["*"])
    api_prefix: str = "/api/v1"


@dataclass
class CollectorConfig:
    """Log toplayıcı yapılandırması"""
    # Windows Event Log
    windows_channels: list = field(default_factory=lambda: ["Security", "Application", "System"])
    windows_max_records: int = 1000
    
    # Syslog
    syslog_path: str = "/var/log/syslog"
    syslog_port: int = 514
    
    # Cloud
    aws_region: str = "eu-west-1"
    azure_subscription_id: Optional[str] = None
    gcp_project_id: Optional[str] = None
    
    # Demo mode
    demo_mode: bool = True
    demo_records: int = 100


@dataclass
class EvidenceConfig:
    """Delil yönetimi yapılandırması"""
    evidence_dir: str = "evidence"
    default_hash_algorithm: str = "sha256"
    auto_verify: bool = True
    retention_days: int = 365 * 7  # 7 yıl


@dataclass
class ComplianceConfig:
    """Uyumluluk yapılandırması"""
    gdpr_enabled: bool = True
    gdpr_data_file: str = "evidence/gdpr_compliance.json"
    sovereignty_data_file: str = "evidence/data_sovereignty.json"
    report_dir: str = "reports"
    default_retention_days: int = 365
    breach_notification_hours: int = 72


@dataclass
class NetworkConfig:
    """Ağ analizi yapılandırması"""
    capture_interface: Optional[str] = None
    pcap_dir: str = "evidence/pcaps"
    suspicious_ports: list = field(default_factory=lambda: [
        4444, 5555, 6666, 31337, 1337,  # Backdoor ports
        23, 21, 3389,  # Risky services
        445, 139,  # SMB
        5900, 5901  # VNC
    ])
    alert_threshold: int = 100


@dataclass
class Settings:
    """Ana yapılandırma sınıfı"""
    
    # Temel ayarlar
    project_name: str = "DFIR Forensics Project"
    version: str = "1.0.0"
    environment: Environment = Environment.DEVELOPMENT
    base_dir: Path = field(default_factory=lambda: Path(__file__).parent.parent)
    
    # Alt yapılandırmalar
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    api: APIConfig = field(default_factory=APIConfig)
    collector: CollectorConfig = field(default_factory=CollectorConfig)
    evidence: EvidenceConfig = field(default_factory=EvidenceConfig)
    compliance: ComplianceConfig = field(default_factory=ComplianceConfig)
    network: NetworkConfig = field(default_factory=NetworkConfig)
    
    def __post_init__(self):
        """Başlatma sonrası işlemler"""
        # Çevre değişkenlerinden yapılandırma yükle
        self._load_from_env()
        
        # Dizinleri oluştur
        self._create_directories()
    
    def _load_from_env(self):
        """Çevre değişkenlerinden yapılandırma yükle"""
        # Ortam
        env = os.getenv("DFIR_ENV", "development")
        if env in [e.value for e in Environment]:
            self.environment = Environment(env)
        
        # API
        if os.getenv("DFIR_API_HOST"):
            self.api.host = os.getenv("DFIR_API_HOST")
        if os.getenv("DFIR_API_PORT"):
            self.api.port = int(os.getenv("DFIR_API_PORT"))
        
        # Database
        if os.getenv("DFIR_DB_PATH"):
            self.database.path = os.getenv("DFIR_DB_PATH")
        
        # Cloud credentials
        if os.getenv("AWS_DEFAULT_REGION"):
            self.collector.aws_region = os.getenv("AWS_DEFAULT_REGION")
        if os.getenv("AZURE_SUBSCRIPTION_ID"):
            self.collector.azure_subscription_id = os.getenv("AZURE_SUBSCRIPTION_ID")
        if os.getenv("GCP_PROJECT_ID"):
            self.collector.gcp_project_id = os.getenv("GCP_PROJECT_ID")
        
        # Demo mode
        if os.getenv("DFIR_DEMO_MODE"):
            self.collector.demo_mode = os.getenv("DFIR_DEMO_MODE").lower() == "true"
    
    def _create_directories(self):
        """Gerekli dizinleri oluştur"""
        directories = [
            self.base_dir / self.logging.log_dir,
            self.base_dir / self.evidence.evidence_dir,
            self.base_dir / self.compliance.report_dir,
            self.base_dir / self.network.pcap_dir
        ]
        
        for directory in directories:
            directory.mkdir(parents=True, exist_ok=True)
    
    def get_database_url(self) -> str:
        """Veritabanı URL'i döndür"""
        db_path = self.base_dir / self.database.path
        return f"sqlite:///{db_path}"
    
    def get_log_path(self, name: str) -> Path:
        """Log dosya yolu döndür"""
        return self.base_dir / self.logging.log_dir / f"{name}.log"
    
    def to_dict(self) -> Dict[str, Any]:
        """Yapılandırmayı dict olarak döndür"""
        return {
            "project_name": self.project_name,
            "version": self.version,
            "environment": self.environment.value,
            "base_dir": str(self.base_dir),
            "api": {
                "host": self.api.host,
                "port": self.api.port,
                "debug": self.api.debug
            },
            "collector": {
                "demo_mode": self.collector.demo_mode
            },
            "compliance": {
                "gdpr_enabled": self.compliance.gdpr_enabled
            }
        }


# Singleton yapılandırma instance
_settings: Optional[Settings] = None


def get_settings() -> Settings:
    """Yapılandırma instance döndür"""
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings


def reload_settings() -> Settings:
    """Yapılandırmayı yeniden yükle"""
    global _settings
    _settings = Settings()
    return _settings


# Kısayol değişkenler
settings = get_settings()
