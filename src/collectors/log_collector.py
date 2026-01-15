"""
Base Log Collector
Tüm log toplayıcılar için temel sınıf
"""

import os
import json
import hashlib
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, asdict
from pathlib import Path


@dataclass
class LogEntry:
    """Tek bir log kaydını temsil eder"""
    timestamp: str
    source: str
    event_type: str
    severity: str  # DEBUG, INFO, WARNING, ERROR, CRITICAL
    message: str
    raw_data: str
    metadata: Dict[str, Any]
    hash_value: Optional[str] = None
    
    def __post_init__(self):
        """Log kaydı oluşturulduğunda hash hesapla"""
        if not self.hash_value:
            self.hash_value = self._calculate_hash()
    
    def _calculate_hash(self) -> str:
        """Log kaydının SHA-256 hash değerini hesapla"""
        content = f"{self.timestamp}{self.source}{self.event_type}{self.message}{self.raw_data}"
        return hashlib.sha256(content.encode('utf-8')).hexdigest()
    
    def to_dict(self) -> Dict[str, Any]:
        """Log kaydını dictionary'e dönüştür"""
        return asdict(self)
    
    def to_json(self) -> str:
        """Log kaydını JSON string'e dönüştür"""
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2)


@dataclass
class CollectionMetadata:
    """Log toplama işlemi metadata'sı"""
    collection_id: str
    start_time: str
    end_time: Optional[str]
    source_type: str
    source_location: str
    collector_hostname: str
    collector_ip: str
    total_entries: int
    hash_algorithm: str = "SHA-256"
    collection_hash: Optional[str] = None


class LogCollector(ABC):
    """
    Abstract Base Class for all log collectors
    Tüm log toplayıcıların implement etmesi gereken temel arayüz
    """
    
    def __init__(self, output_dir: str = "logs", config: Optional[Dict] = None):
        """
        Log collector'ı başlat
        
        Args:
            output_dir: Logların kaydedileceği dizin
            config: Collector yapılandırması
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.config = config or {}
        self.collected_logs: List[LogEntry] = []
        self.collection_metadata: Optional[CollectionMetadata] = None
        self._is_collecting = False
        
    @abstractmethod
    def connect(self) -> bool:
        """
        Log kaynağına bağlan
        
        Returns:
            Bağlantı başarılı ise True
        """
        pass
    
    @abstractmethod
    def disconnect(self) -> bool:
        """
        Log kaynağından bağlantıyı kes
        
        Returns:
            Bağlantı kesme başarılı ise True
        """
        pass
    
    @abstractmethod
    def collect(self, start_time: Optional[datetime] = None, 
                end_time: Optional[datetime] = None,
                filters: Optional[Dict] = None) -> List[LogEntry]:
        """
        Belirtilen zaman aralığında logları topla
        
        Args:
            start_time: Başlangıç zamanı
            end_time: Bitiş zamanı
            filters: Ek filtreler
            
        Returns:
            Toplanan log kayıtları listesi
        """
        pass
    
    @abstractmethod
    def get_source_info(self) -> Dict[str, Any]:
        """
        Log kaynağı hakkında bilgi döndür
        
        Returns:
            Kaynak bilgileri dictionary'si
        """
        pass
    
    def start_collection(self, collection_id: Optional[str] = None) -> str:
        """
        Log toplama oturumunu başlat
        
        Args:
            collection_id: Opsiyonel koleksiyon ID'si
            
        Returns:
            Koleksiyon ID'si
        """
        import socket
        
        if collection_id is None:
            collection_id = f"COL-{datetime.now().strftime('%Y%m%d%H%M%S')}-{os.urandom(4).hex()}"
        
        self.collection_metadata = CollectionMetadata(
            collection_id=collection_id,
            start_time=datetime.now().isoformat(),
            end_time=None,
            source_type=self.__class__.__name__,
            source_location=str(self.config.get('source', 'unknown')),
            collector_hostname=socket.gethostname(),
            collector_ip=socket.gethostbyname(socket.gethostname()),
            total_entries=0
        )
        
        self._is_collecting = True
        self.collected_logs = []
        
        print(f"[+] Log toplama başlatıldı: {collection_id}")
        return collection_id
    
    def end_collection(self) -> CollectionMetadata:
        """
        Log toplama oturumunu sonlandır ve metadata döndür
        
        Returns:
            Koleksiyon metadata'sı
        """
        if not self._is_collecting or not self.collection_metadata:
            raise RuntimeError("Aktif bir toplama oturumu yok!")
        
        self.collection_metadata.end_time = datetime.now().isoformat()
        self.collection_metadata.total_entries = len(self.collected_logs)
        self.collection_metadata.collection_hash = self._calculate_collection_hash()
        
        self._is_collecting = False
        
        print(f"[+] Log toplama tamamlandı: {self.collection_metadata.total_entries} kayıt")
        return self.collection_metadata
    
    def _calculate_collection_hash(self) -> str:
        """Tüm koleksiyonun hash değerini hesapla"""
        combined = "".join([log.hash_value or "" for log in self.collected_logs])
        return hashlib.sha256(combined.encode('utf-8')).hexdigest()
    
    def save_to_file(self, filename: Optional[str] = None, 
                     format: str = "json") -> str:
        """
        Toplanan logları dosyaya kaydet
        
        Args:
            filename: Dosya adı (opsiyonel)
            format: Dosya formatı (json, csv, txt)
            
        Returns:
            Kaydedilen dosya yolu
        """
        if not filename:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"collected_logs_{timestamp}.{format}"
        
        filepath = self.output_dir / filename
        
        if format == "json":
            self._save_as_json(filepath)
        elif format == "csv":
            self._save_as_csv(filepath)
        else:
            self._save_as_text(filepath)
        
        # Dosya hash'ini hesapla ve kaydet
        file_hash = self._calculate_file_hash(filepath)
        hash_file = filepath.with_suffix(filepath.suffix + ".sha256")
        hash_file.write_text(f"{file_hash}  {filepath.name}")
        
        print(f"[+] Loglar kaydedildi: {filepath}")
        print(f"[+] Hash dosyası: {hash_file}")
        
        return str(filepath)
    
    def _save_as_json(self, filepath: Path):
        """JSON formatında kaydet"""
        data = {
            "metadata": asdict(self.collection_metadata) if self.collection_metadata else {},
            "logs": [log.to_dict() for log in self.collected_logs]
        }
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    
    def _save_as_csv(self, filepath: Path):
        """CSV formatında kaydet"""
        import csv
        
        if not self.collected_logs:
            return
        
        fieldnames = list(self.collected_logs[0].to_dict().keys())
        
        with open(filepath, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for log in self.collected_logs:
                row = log.to_dict()
                row['metadata'] = json.dumps(row['metadata'])
                writer.writerow(row)
    
    def _save_as_text(self, filepath: Path):
        """Text formatında kaydet"""
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(f"=== Log Collection Report ===\n")
            if self.collection_metadata:
                f.write(f"Collection ID: {self.collection_metadata.collection_id}\n")
                f.write(f"Start Time: {self.collection_metadata.start_time}\n")
                f.write(f"End Time: {self.collection_metadata.end_time}\n")
                f.write(f"Total Entries: {self.collection_metadata.total_entries}\n")
                f.write(f"Collection Hash: {self.collection_metadata.collection_hash}\n")
            f.write("=" * 50 + "\n\n")
            
            for log in self.collected_logs:
                f.write(f"[{log.timestamp}] [{log.severity}] [{log.source}]\n")
                f.write(f"  Type: {log.event_type}\n")
                f.write(f"  Message: {log.message}\n")
                f.write(f"  Hash: {log.hash_value}\n")
                f.write("-" * 40 + "\n")
    
    @staticmethod
    def _calculate_file_hash(filepath: Path) -> str:
        """Dosyanın SHA-256 hash değerini hesapla"""
        sha256_hash = hashlib.sha256()
        
        with open(filepath, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        
        return sha256_hash.hexdigest()
    
    def verify_integrity(self) -> bool:
        """
        Toplanan logların bütünlüğünü doğrula
        
        Returns:
            Bütünlük kontrolü başarılı ise True
        """
        if not self.collected_logs:
            return True
        
        current_hash = self._calculate_collection_hash()
        
        if self.collection_metadata and self.collection_metadata.collection_hash:
            is_valid = current_hash == self.collection_metadata.collection_hash
            if is_valid:
                print("[✓] Bütünlük doğrulaması başarılı")
            else:
                print("[✗] UYARI: Bütünlük doğrulaması başarısız!")
            return is_valid
        
        return True
    
    def get_statistics(self) -> Dict[str, Any]:
        """Log koleksiyonu istatistiklerini döndür"""
        if not self.collected_logs:
            return {"total": 0}
        
        severity_counts = {}
        source_counts = {}
        event_type_counts = {}
        
        for log in self.collected_logs:
            severity_counts[log.severity] = severity_counts.get(log.severity, 0) + 1
            source_counts[log.source] = source_counts.get(log.source, 0) + 1
            event_type_counts[log.event_type] = event_type_counts.get(log.event_type, 0) + 1
        
        return {
            "total": len(self.collected_logs),
            "by_severity": severity_counts,
            "by_source": source_counts,
            "by_event_type": event_type_counts,
            "collection_hash": self.collection_metadata.collection_hash if self.collection_metadata else None
        }
