"""
Chain of Custody (Delil Zinciri)
Dijital delillerin yasal geçerliliği için delil zinciri takibi
"""

import json
import os
import sqlite3
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, asdict, field
import hashlib


class CustodyAction(Enum):
    """Delil zinciri işlem türleri"""
    COLLECTED = "collected"           # İlk toplama
    ACQUIRED = "acquired"             # Dijital kopya alındı
    TRANSFERRED = "transferred"       # Transfer edildi
    ANALYZED = "analyzed"             # Analiz edildi
    STORED = "stored"                 # Depolandı
    ACCESSED = "accessed"             # Erişildi
    COPIED = "copied"                 # Kopyalandı
    MODIFIED = "modified"             # Değiştirildi (dikkat!)
    EXPORTED = "exported"             # Dışa aktarıldı
    RELEASED = "released"             # Serbest bırakıldı
    DISPOSED = "disposed"             # İmha edildi


@dataclass
class CustodyRecord:
    """Tek bir delil zinciri kaydı"""
    record_id: str
    evidence_id: str
    timestamp: str
    action: str
    handler_name: str
    handler_title: str
    handler_organization: str
    location: str
    description: str
    notes: Optional[str] = None
    hash_before: Optional[str] = None
    hash_after: Optional[str] = None
    witness_name: Optional[str] = None
    witness_title: Optional[str] = None
    digital_signature: Optional[str] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
    
    def sign(self, private_key: Optional[str] = None) -> str:
        """Kaydı dijital olarak imzala"""
        content = json.dumps({
            "record_id": self.record_id,
            "evidence_id": self.evidence_id,
            "timestamp": self.timestamp,
            "action": self.action,
            "handler_name": self.handler_name,
            "hash_before": self.hash_before,
            "hash_after": self.hash_after
        }, sort_keys=True)
        
        # Basit imza (gerçek uygulamada RSA/ECDSA kullanılmalı)
        signature = hashlib.sha256(content.encode()).hexdigest()
        self.digital_signature = signature
        return signature


@dataclass
class EvidenceItem:
    """Dijital delil öğesi"""
    evidence_id: str
    case_id: str
    description: str
    evidence_type: str  # file, disk_image, memory_dump, log, network_capture
    source_location: str
    collected_at: str
    collected_by: str
    original_hash: str
    hash_algorithm: str
    file_size: int
    file_name: str
    mime_type: Optional[str] = None
    storage_location: Optional[str] = None
    status: str = "active"
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    chain_of_custody: List[CustodyRecord] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data['chain_of_custody'] = [r.to_dict() for r in self.chain_of_custody]
        return data
    
    def verify_integrity(self, current_hash: str) -> bool:
        """Delil bütünlüğünü doğrula"""
        return self.original_hash.lower() == current_hash.lower()


class ChainOfCustody:
    """
    Chain of Custody Manager
    
    Dijital delillerin yasal geçerliliği için:
    - Kim, ne zaman, nerede, ne yaptı
    - Hash ile bütünlük kontrolü
    - Tanık bilgileri
    - Dijital imza
    """
    
    def __init__(self, db_path: str = "evidence/chain_of_custody.db",
                 organization: str = "DFIR Lab"):
        """
        Chain of Custody Manager'ı başlat
        
        Args:
            db_path: SQLite veritabanı yolu
            organization: Varsayılan organizasyon adı
        """
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.organization = organization
        self._init_database()
    
    def _init_database(self):
        """Veritabanı tablolarını oluştur"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Evidence tablosu
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS evidence (
                evidence_id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                description TEXT,
                evidence_type TEXT,
                source_location TEXT,
                collected_at TEXT,
                collected_by TEXT,
                original_hash TEXT NOT NULL,
                hash_algorithm TEXT DEFAULT 'SHA-256',
                file_size INTEGER,
                file_name TEXT,
                mime_type TEXT,
                storage_location TEXT,
                status TEXT DEFAULT 'active',
                tags TEXT,
                metadata TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Chain of Custody tablosu
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS custody_records (
                record_id TEXT PRIMARY KEY,
                evidence_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                action TEXT NOT NULL,
                handler_name TEXT NOT NULL,
                handler_title TEXT,
                handler_organization TEXT,
                location TEXT,
                description TEXT,
                notes TEXT,
                hash_before TEXT,
                hash_after TEXT,
                witness_name TEXT,
                witness_title TEXT,
                digital_signature TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id)
            )
        ''')
        
        # Audit log tablosu
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS audit_log (
                log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
                action TEXT,
                table_name TEXT,
                record_id TEXT,
                user_name TEXT,
                details TEXT
            )
        ''')
        
        conn.commit()
        conn.close()
        
        print(f"[+] Chain of Custody veritabanı hazır: {self.db_path}")
    
    def register_evidence(self, evidence: EvidenceItem,
                         handler_name: str,
                         handler_title: str = "Forensic Analyst",
                         location: str = "Lab",
                         witness_name: Optional[str] = None) -> str:
        """
        Yeni delil kaydı oluştur
        
        Args:
            evidence: EvidenceItem nesnesi
            handler_name: Delili toplayan kişi
            handler_title: Unvan
            location: Toplama lokasyonu
            witness_name: Tanık adı
            
        Returns:
            Evidence ID
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            # Evidence kaydet
            cursor.execute('''
                INSERT INTO evidence (
                    evidence_id, case_id, description, evidence_type,
                    source_location, collected_at, collected_by,
                    original_hash, hash_algorithm, file_size, file_name,
                    mime_type, storage_location, status, tags, metadata
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                evidence.evidence_id, evidence.case_id, evidence.description,
                evidence.evidence_type, evidence.source_location,
                evidence.collected_at, evidence.collected_by,
                evidence.original_hash, evidence.hash_algorithm,
                evidence.file_size, evidence.file_name, evidence.mime_type,
                evidence.storage_location, evidence.status,
                json.dumps(evidence.tags), json.dumps(evidence.metadata)
            ))
            
            # İlk custody kaydı
            custody_record = self._create_custody_record(
                evidence_id=evidence.evidence_id,
                action=CustodyAction.COLLECTED,
                handler_name=handler_name,
                handler_title=handler_title,
                location=location,
                description="Delil toplandı ve kayıt altına alındı",
                hash_after=evidence.original_hash,
                witness_name=witness_name
            )
            
            self._insert_custody_record(cursor, custody_record)
            
            # Audit log
            self._log_audit(cursor, "INSERT", "evidence", evidence.evidence_id,
                          handler_name, f"Yeni delil kaydı: {evidence.description}")
            
            conn.commit()
            
            print(f"[+] Delil kaydedildi: {evidence.evidence_id}")
            print(f"    Açıklama: {evidence.description}")
            print(f"    Hash ({evidence.hash_algorithm}): {evidence.original_hash}")
            
            return evidence.evidence_id
            
        except Exception as e:
            conn.rollback()
            raise e
        finally:
            conn.close()
    
    def add_custody_record(self, evidence_id: str,
                          action: CustodyAction,
                          handler_name: str,
                          handler_title: str,
                          location: str,
                          description: str,
                          notes: Optional[str] = None,
                          hash_before: Optional[str] = None,
                          hash_after: Optional[str] = None,
                          witness_name: Optional[str] = None,
                          witness_title: Optional[str] = None) -> CustodyRecord:
        """
        Delil zincirine yeni kayıt ekle
        
        Args:
            evidence_id: Delil ID'si
            action: İşlem türü
            handler_name: İşlemi yapan kişi
            handler_title: Unvan
            location: Lokasyon
            description: Açıklama
            notes: Notlar
            hash_before: İşlem öncesi hash
            hash_after: İşlem sonrası hash
            witness_name: Tanık adı
            witness_title: Tanık unvanı
            
        Returns:
            CustodyRecord nesnesi
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            # Delil var mı kontrol et
            cursor.execute("SELECT evidence_id FROM evidence WHERE evidence_id = ?",
                          (evidence_id,))
            if not cursor.fetchone():
                raise ValueError(f"Delil bulunamadı: {evidence_id}")
            
            record = self._create_custody_record(
                evidence_id=evidence_id,
                action=action,
                handler_name=handler_name,
                handler_title=handler_title,
                location=location,
                description=description,
                notes=notes,
                hash_before=hash_before,
                hash_after=hash_after,
                witness_name=witness_name,
                witness_title=witness_title
            )
            
            self._insert_custody_record(cursor, record)
            
            self._log_audit(cursor, "INSERT", "custody_records", record.record_id,
                          handler_name, f"Custody kaydı: {action.value}")
            
            conn.commit()
            
            print(f"[+] Custody kaydı eklendi: {action.value}")
            print(f"    Delil: {evidence_id}")
            print(f"    Handler: {handler_name}")
            
            return record
            
        except Exception as e:
            conn.rollback()
            raise e
        finally:
            conn.close()
    
    def _create_custody_record(self, evidence_id: str,
                               action: CustodyAction,
                               handler_name: str,
                               handler_title: str,
                               location: str,
                               description: str,
                               notes: Optional[str] = None,
                               hash_before: Optional[str] = None,
                               hash_after: Optional[str] = None,
                               witness_name: Optional[str] = None,
                               witness_title: Optional[str] = None) -> CustodyRecord:
        """CustodyRecord oluştur"""
        record_id = f"COC-{datetime.now().strftime('%Y%m%d%H%M%S')}-{os.urandom(4).hex()}"
        
        record = CustodyRecord(
            record_id=record_id,
            evidence_id=evidence_id,
            timestamp=datetime.now().isoformat(),
            action=action.value,
            handler_name=handler_name,
            handler_title=handler_title,
            handler_organization=self.organization,
            location=location,
            description=description,
            notes=notes,
            hash_before=hash_before,
            hash_after=hash_after,
            witness_name=witness_name,
            witness_title=witness_title
        )
        
        # Dijital imza
        record.sign()
        
        return record
    
    def _insert_custody_record(self, cursor, record: CustodyRecord):
        """Custody kaydını veritabanına ekle"""
        cursor.execute('''
            INSERT INTO custody_records (
                record_id, evidence_id, timestamp, action,
                handler_name, handler_title, handler_organization,
                location, description, notes, hash_before, hash_after,
                witness_name, witness_title, digital_signature
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            record.record_id, record.evidence_id, record.timestamp,
            record.action, record.handler_name, record.handler_title,
            record.handler_organization, record.location, record.description,
            record.notes, record.hash_before, record.hash_after,
            record.witness_name, record.witness_title, record.digital_signature
        ))
    
    def _log_audit(self, cursor, action: str, table_name: str,
                   record_id: str, user_name: str, details: str):
        """Audit log kaydı ekle"""
        cursor.execute('''
            INSERT INTO audit_log (action, table_name, record_id, user_name, details)
            VALUES (?, ?, ?, ?, ?)
        ''', (action, table_name, record_id, user_name, details))
    
    def get_evidence(self, evidence_id: str) -> Optional[EvidenceItem]:
        """Delil bilgilerini getir"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute("SELECT * FROM evidence WHERE evidence_id = ?", (evidence_id,))
        row = cursor.fetchone()
        
        if not row:
            conn.close()
            return None
        
        # Custody records
        cursor.execute('''
            SELECT * FROM custody_records 
            WHERE evidence_id = ? 
            ORDER BY timestamp
        ''', (evidence_id,))
        custody_rows = cursor.fetchall()
        
        conn.close()
        
        custody_records = [
            CustodyRecord(
                record_id=r['record_id'],
                evidence_id=r['evidence_id'],
                timestamp=r['timestamp'],
                action=r['action'],
                handler_name=r['handler_name'],
                handler_title=r['handler_title'],
                handler_organization=r['handler_organization'],
                location=r['location'],
                description=r['description'],
                notes=r['notes'],
                hash_before=r['hash_before'],
                hash_after=r['hash_after'],
                witness_name=r['witness_name'],
                witness_title=r['witness_title'],
                digital_signature=r['digital_signature']
            ) for r in custody_rows
        ]
        
        return EvidenceItem(
            evidence_id=row['evidence_id'],
            case_id=row['case_id'],
            description=row['description'],
            evidence_type=row['evidence_type'],
            source_location=row['source_location'],
            collected_at=row['collected_at'],
            collected_by=row['collected_by'],
            original_hash=row['original_hash'],
            hash_algorithm=row['hash_algorithm'],
            file_size=row['file_size'],
            file_name=row['file_name'],
            mime_type=row['mime_type'],
            storage_location=row['storage_location'],
            status=row['status'],
            tags=json.loads(row['tags']) if row['tags'] else [],
            metadata=json.loads(row['metadata']) if row['metadata'] else {},
            chain_of_custody=custody_records
        )
    
    def get_custody_chain(self, evidence_id: str) -> List[CustodyRecord]:
        """Delil zinciri geçmişini getir"""
        evidence = self.get_evidence(evidence_id)
        if evidence:
            return evidence.chain_of_custody
        return []
    
    def verify_chain_integrity(self, evidence_id: str) -> Dict[str, Any]:
        """
        Delil zinciri bütünlüğünü doğrula
        
        Returns:
            Doğrulama sonucu raporu
        """
        evidence = self.get_evidence(evidence_id)
        
        if not evidence:
            return {"valid": False, "error": "Delil bulunamadı"}
        
        report = {
            "evidence_id": evidence_id,
            "original_hash": evidence.original_hash,
            "chain_length": len(evidence.chain_of_custody),
            "issues": [],
            "valid": True
        }
        
        # Zincir sürekliliği kontrolü
        prev_hash = None
        for i, record in enumerate(evidence.chain_of_custody):
            # İmza doğrulama
            expected_sig = record.digital_signature
            record.digital_signature = None
            record.sign()
            
            if record.digital_signature != expected_sig:
                report["issues"].append(f"Kayıt {i+1}: İmza doğrulaması başarısız")
                report["valid"] = False
            
            # Hash sürekliliği
            if i > 0 and prev_hash:
                if record.hash_before and record.hash_before != prev_hash:
                    report["issues"].append(
                        f"Kayıt {i+1}: Hash sürekliliği bozulmuş"
                    )
                    report["valid"] = False
            
            prev_hash = record.hash_after or prev_hash
        
        if report["valid"]:
            print(f"[✓] Delil zinciri bütünlüğü doğrulandı: {evidence_id}")
        else:
            print(f"[✗] Delil zinciri bütünlüğü BOZULMUŞ: {evidence_id}")
            for issue in report["issues"]:
                print(f"    - {issue}")
        
        return report
    
    def generate_custody_report(self, evidence_id: str,
                               output_format: str = "text") -> str:
        """
        Delil zinciri raporu oluştur
        
        Args:
            evidence_id: Delil ID'si
            output_format: Çıktı formatı (text, json, html)
            
        Returns:
            Rapor içeriği
        """
        evidence = self.get_evidence(evidence_id)
        
        if not evidence:
            return "Delil bulunamadı"
        
        if output_format == "json":
            return json.dumps(evidence.to_dict(), indent=2, ensure_ascii=False)
        
        elif output_format == "html":
            return self._generate_html_report(evidence)
        
        else:  # text
            return self._generate_text_report(evidence)
    
    def _generate_text_report(self, evidence: EvidenceItem) -> str:
        """Text formatında rapor oluştur"""
        lines = [
            "=" * 60,
            "CHAIN OF CUSTODY REPORT / DELİL ZİNCİRİ RAPORU",
            "=" * 60,
            "",
            f"Delil ID: {evidence.evidence_id}",
            f"Dava ID: {evidence.case_id}",
            f"Açıklama: {evidence.description}",
            f"Tür: {evidence.evidence_type}",
            f"Dosya Adı: {evidence.file_name}",
            f"Dosya Boyutu: {evidence.file_size:,} bytes",
            f"Kaynak: {evidence.source_location}",
            f"Toplama Tarihi: {evidence.collected_at}",
            f"Toplayan: {evidence.collected_by}",
            "",
            "HASH BİLGİLERİ",
            "-" * 40,
            f"Algoritma: {evidence.hash_algorithm}",
            f"Orijinal Hash: {evidence.original_hash}",
            "",
            "DELİL ZİNCİRİ GEÇMİŞİ",
            "-" * 40,
        ]
        
        for i, record in enumerate(evidence.chain_of_custody, 1):
            lines.extend([
                f"\n[{i}] {record.timestamp}",
                f"    İşlem: {record.action.upper()}",
                f"    Handler: {record.handler_name} ({record.handler_title})",
                f"    Organizasyon: {record.handler_organization}",
                f"    Lokasyon: {record.location}",
                f"    Açıklama: {record.description}",
            ])
            if record.notes:
                lines.append(f"    Notlar: {record.notes}")
            if record.witness_name:
                lines.append(f"    Tanık: {record.witness_name} ({record.witness_title})")
            if record.hash_after:
                lines.append(f"    Hash (sonrası): {record.hash_after[:32]}...")
            lines.append(f"    Dijital İmza: {record.digital_signature[:32]}...")
        
        lines.extend([
            "",
            "=" * 60,
            f"Rapor Tarihi: {datetime.now().isoformat()}",
            "=" * 60
        ])
        
        return "\n".join(lines)
    
    def _generate_html_report(self, evidence: EvidenceItem) -> str:
        """HTML formatında rapor oluştur"""
        custody_rows = ""
        for i, record in enumerate(evidence.chain_of_custody, 1):
            custody_rows += f"""
            <tr>
                <td>{i}</td>
                <td>{record.timestamp}</td>
                <td><strong>{record.action.upper()}</strong></td>
                <td>{record.handler_name}<br><small>{record.handler_title}</small></td>
                <td>{record.location}</td>
                <td>{record.description}</td>
                <td><code>{(record.hash_after or '-')[:16]}...</code></td>
            </tr>
            """
        
        return f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Chain of Custody Report - {evidence.evidence_id}</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; }}
                h1 {{ color: #333; }}
                table {{ border-collapse: collapse; width: 100%; margin: 20px 0; }}
                th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
                th {{ background-color: #4CAF50; color: white; }}
                tr:nth-child(even) {{ background-color: #f2f2f2; }}
                .info-box {{ background: #f9f9f9; padding: 15px; border-left: 4px solid #4CAF50; margin: 10px 0; }}
                code {{ background: #eee; padding: 2px 6px; }}
            </style>
        </head>
        <body>
            <h1>🔗 Chain of Custody Report</h1>
            <h2>Delil Zinciri Raporu</h2>
            
            <div class="info-box">
                <h3>Delil Bilgileri</h3>
                <p><strong>Delil ID:</strong> {evidence.evidence_id}</p>
                <p><strong>Dava ID:</strong> {evidence.case_id}</p>
                <p><strong>Açıklama:</strong> {evidence.description}</p>
                <p><strong>Tür:</strong> {evidence.evidence_type}</p>
                <p><strong>Dosya:</strong> {evidence.file_name} ({evidence.file_size:,} bytes)</p>
                <p><strong>Orijinal Hash ({evidence.hash_algorithm}):</strong></p>
                <code>{evidence.original_hash}</code>
            </div>
            
            <h3>Delil Zinciri Geçmişi</h3>
            <table>
                <tr>
                    <th>#</th>
                    <th>Tarih/Saat</th>
                    <th>İşlem</th>
                    <th>Handler</th>
                    <th>Lokasyon</th>
                    <th>Açıklama</th>
                    <th>Hash</th>
                </tr>
                {custody_rows}
            </table>
            
            <p><em>Rapor oluşturma tarihi: {datetime.now().isoformat()}</em></p>
        </body>
        </html>
        """
    
    def list_all_evidence(self, case_id: Optional[str] = None) -> List[Dict]:
        """Tüm delilleri listele"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        if case_id:
            cursor.execute('''
                SELECT evidence_id, case_id, description, evidence_type, 
                       collected_at, status, original_hash
                FROM evidence WHERE case_id = ?
            ''', (case_id,))
        else:
            cursor.execute('''
                SELECT evidence_id, case_id, description, evidence_type,
                       collected_at, status, original_hash
                FROM evidence
            ''')
        
        results = [dict(row) for row in cursor.fetchall()]
        conn.close()
        
        return results
    
    def search_evidence(self, query: str) -> List[Dict]:
        """Delillerde arama yap"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT * FROM evidence 
            WHERE description LIKE ? OR file_name LIKE ? OR evidence_id LIKE ?
        ''', (f'%{query}%', f'%{query}%', f'%{query}%'))
        
        results = [dict(row) for row in cursor.fetchall()]
        conn.close()
        
        return results
