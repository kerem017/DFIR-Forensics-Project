"""
DFIR Forensics Logger
Merkezi loglama sistemi
"""

import logging
import sys
import json
from datetime import datetime
from pathlib import Path
from typing import Optional, Dict, Any
from logging.handlers import RotatingFileHandler, TimedRotatingFileHandler


class JSONFormatter(logging.Formatter):
    """JSON formatında log formatter"""
    
    def format(self, record: logging.LogRecord) -> str:
        log_data = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno
        }
        
        # Extra alanları ekle
        if hasattr(record, 'extra_data'):
            log_data["extra"] = record.extra_data
        
        # Exception bilgisi
        if record.exc_info:
            log_data["exception"] = self.formatException(record.exc_info)
        
        return json.dumps(log_data, ensure_ascii=False)


class ForensicFormatter(logging.Formatter):
    """Adli bilişim için özel formatter"""
    
    COLORS = {
        'DEBUG': '\033[36m',      # Cyan
        'INFO': '\033[32m',       # Green
        'WARNING': '\033[33m',    # Yellow
        'ERROR': '\033[31m',      # Red
        'CRITICAL': '\033[35m',   # Magenta
        'RESET': '\033[0m'
    }
    
    def __init__(self, use_color: bool = True):
        super().__init__()
        self.use_color = use_color
        
    def format(self, record: logging.LogRecord) -> str:
        timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        level = record.levelname.ljust(8)
        
        if self.use_color:
            color = self.COLORS.get(record.levelname, '')
            reset = self.COLORS['RESET']
            formatted = f"{timestamp} | {color}{level}{reset} | {record.name} | {record.getMessage()}"
        else:
            formatted = f"{timestamp} | {level} | {record.name} | {record.getMessage()}"
        
        if record.exc_info:
            formatted += f"\n{self.formatException(record.exc_info)}"
        
        return formatted


class DFIRLogger:
    """
    DFIR için merkezi loglama sınıfı
    """
    
    def __init__(
        self,
        name: str,
        log_dir: Optional[str] = None,
        level: int = logging.DEBUG,
        console_output: bool = True,
        file_output: bool = True,
        json_format: bool = False,
        max_bytes: int = 10 * 1024 * 1024,  # 10 MB
        backup_count: int = 5
    ):
        self.name = name
        self.logger = logging.getLogger(name)
        self.logger.setLevel(level)
        self.logger.handlers = []  # Mevcut handler'ları temizle
        
        if log_dir:
            self.log_dir = Path(log_dir)
            self.log_dir.mkdir(parents=True, exist_ok=True)
        else:
            self.log_dir = Path.cwd() / "logs"
            self.log_dir.mkdir(parents=True, exist_ok=True)
        
        if console_output:
            self._add_console_handler(level, json_format)
        
        if file_output:
            self._add_file_handler(level, json_format, max_bytes, backup_count)
    
    def _add_console_handler(self, level: int, json_format: bool):
        """Konsol handler ekle"""
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(level)
        
        if json_format:
            console_handler.setFormatter(JSONFormatter())
        else:
            console_handler.setFormatter(ForensicFormatter(use_color=True))
        
        self.logger.addHandler(console_handler)
    
    def _add_file_handler(
        self,
        level: int,
        json_format: bool,
        max_bytes: int,
        backup_count: int
    ):
        """Dosya handler ekle"""
        if json_format:
            log_file = self.log_dir / f"{self.name}.json.log"
            formatter = JSONFormatter()
        else:
            log_file = self.log_dir / f"{self.name}.log"
            formatter = ForensicFormatter(use_color=False)
        
        file_handler = RotatingFileHandler(
            log_file,
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding='utf-8'
        )
        file_handler.setLevel(level)
        file_handler.setFormatter(formatter)
        
        self.logger.addHandler(file_handler)
    
    def add_audit_handler(self, audit_file: Optional[str] = None):
        """Denetim log handler ekle"""
        if audit_file:
            audit_path = Path(audit_file)
        else:
            audit_path = self.log_dir / f"{self.name}_audit.log"
        
        audit_handler = TimedRotatingFileHandler(
            audit_path,
            when='midnight',
            interval=1,
            backupCount=365,  # 1 yıl
            encoding='utf-8'
        )
        audit_handler.setLevel(logging.INFO)
        audit_handler.setFormatter(JSONFormatter())
        
        self.logger.addHandler(audit_handler)
    
    def log_evidence_action(
        self,
        action: str,
        evidence_id: str,
        handler: str,
        details: Dict[str, Any] = None
    ):
        """Delil işlemi logla"""
        extra = {
            "action_type": "EVIDENCE",
            "action": action,
            "evidence_id": evidence_id,
            "handler": handler,
            "details": details or {}
        }
        
        record = self.logger.makeRecord(
            self.name, logging.INFO, "", 0,
            f"Evidence Action: {action} on {evidence_id} by {handler}",
            None, None
        )
        record.extra_data = extra
        self.logger.handle(record)
    
    def log_security_event(
        self,
        event_type: str,
        severity: str,
        source: str,
        details: Dict[str, Any] = None
    ):
        """Güvenlik olayı logla"""
        level_map = {
            "critical": logging.CRITICAL,
            "high": logging.ERROR,
            "medium": logging.WARNING,
            "low": logging.INFO,
            "info": logging.DEBUG
        }
        
        level = level_map.get(severity.lower(), logging.INFO)
        
        extra = {
            "action_type": "SECURITY",
            "event_type": event_type,
            "severity": severity,
            "source": source,
            "details": details or {}
        }
        
        record = self.logger.makeRecord(
            self.name, level, "", 0,
            f"Security Event: {event_type} from {source} [{severity.upper()}]",
            None, None
        )
        record.extra_data = extra
        self.logger.handle(record)
    
    def log_compliance_event(
        self,
        regulation: str,
        event: str,
        status: str,
        details: Dict[str, Any] = None
    ):
        """Uyumluluk olayı logla"""
        extra = {
            "action_type": "COMPLIANCE",
            "regulation": regulation,
            "event": event,
            "status": status,
            "details": details or {}
        }
        
        record = self.logger.makeRecord(
            self.name, logging.INFO, "", 0,
            f"Compliance: [{regulation}] {event} - {status}",
            None, None
        )
        record.extra_data = extra
        self.logger.handle(record)
    
    # Standart log metodları
    def debug(self, message: str, **kwargs):
        self.logger.debug(message, **kwargs)
    
    def info(self, message: str, **kwargs):
        self.logger.info(message, **kwargs)
    
    def warning(self, message: str, **kwargs):
        self.logger.warning(message, **kwargs)
    
    def error(self, message: str, **kwargs):
        self.logger.error(message, **kwargs)
    
    def critical(self, message: str, **kwargs):
        self.logger.critical(message, **kwargs)
    
    def exception(self, message: str, **kwargs):
        self.logger.exception(message, **kwargs)


def setup_logger(
    name: str,
    log_dir: Optional[str] = None,
    level: int = logging.DEBUG,
    **kwargs
) -> DFIRLogger:
    """
    Logger kurulum yardımcı fonksiyonu
    
    Args:
        name: Logger adı
        log_dir: Log dizini
        level: Log seviyesi
        **kwargs: DFIRLogger için ek parametreler
    
    Returns:
        DFIRLogger instance
    """
    return DFIRLogger(name, log_dir, level, **kwargs)


# Varsayılan logger
default_logger = None


def get_default_logger() -> DFIRLogger:
    """Varsayılan logger'ı getir"""
    global default_logger
    if default_logger is None:
        default_logger = setup_logger("dfir_forensics")
    return default_logger
