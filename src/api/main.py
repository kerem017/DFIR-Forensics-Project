"""
DFIR Forensics API
FastAPI tabanlı REST API
"""

import os
from datetime import datetime
from typing import Dict, List, Optional, Any
from pathlib import Path

from fastapi import FastAPI, HTTPException, BackgroundTasks, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, FileResponse
from pydantic import BaseModel, Field

# Proje modüllerini import et
import sys
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from src.collectors.log_collector import LogEntry
from src.collectors.windows_collector import WindowsEventCollector
from src.collectors.syslog_collector import SyslogCollector
from src.collectors.cloud_collector import AWSCloudTrailCollector, AzureActivityLogCollector, GCPAuditLogCollector
from src.evidence_manager.hash_calculator import HashCalculator, HashAlgorithm
from src.evidence_manager.chain_of_custody import ChainOfCustody, CustodyAction, EvidenceItem
from src.evidence_manager.evidence_packager import EvidencePackager
from src.analyzers.packet_analyzer import PacketAnalyzer
from src.analyzers.traffic_monitor import TrafficMonitor
from src.compliance.gdpr_compliance import GDPRCompliance, DataCategory, LegalBasis
from src.compliance.data_sovereignty import DataSovereigntyTracker, TransferMechanism
from src.compliance.report_generator import ComplianceReportGenerator


# Pydantic modelleri
class CollectionRequest(BaseModel):
    """Log toplama isteği"""
    source_type: str = Field(..., description="windows, syslog, aws, azure, gcp")
    filters: Optional[Dict[str, Any]] = None
    max_records: int = Field(default=100, ge=1, le=10000)


class EvidenceRegistration(BaseModel):
    """Delil kayıt isteği"""
    case_id: str
    description: str
    evidence_type: str
    file_path: str
    handler_name: str
    handler_title: str = "Forensic Analyst"
    location: str = "Lab"


class CustodyRecordRequest(BaseModel):
    """Delil zinciri kayıt isteği"""
    evidence_id: str
    action: str
    handler_name: str
    handler_title: str
    location: str
    description: str
    notes: Optional[str] = None
    witness_name: Optional[str] = None


class HashRequest(BaseModel):
    """Hash hesaplama isteği"""
    file_path: Optional[str] = None
    data: Optional[str] = None
    algorithm: str = "sha256"


class GDPRDataRequest(BaseModel):
    """GDPR veri kaydı isteği"""
    data_subject_id: str
    data_category: str
    data_fields: List[str]
    legal_basis: str
    purpose: str
    retention_days: int
    source: str
    recipients: Optional[List[str]] = None


class DataSubjectRequest(BaseModel):
    """Veri sahibi talebi"""
    request_type: str  # access, erasure, portability, etc.
    data_subject_id: str
    handler: str


class BreachReportRequest(BaseModel):
    """Veri ihlali bildirimi"""
    breach_type: str
    affected_records: int
    affected_categories: List[str]
    risk_level: str
    description: str
    root_cause: str
    remediation_actions: List[str]


# FastAPI uygulaması
app = FastAPI(
    title="DFIR Forensics API",
    description="""
    Dijital Adli Bilişim ve Olay Müdahale API'si
    
    ## Özellikler
    
    * **Log Toplama**: Windows, Syslog, Cloud (AWS/Azure/GCP) logları
    * **Delil Yönetimi**: Hash hesaplama, Chain of Custody
    * **Ağ Analizi**: Paket yakalama, trafik izleme
    * **Uyumluluk**: GDPR, veri egemenliği
    * **Raporlama**: Olay, adli bilişim, uyumluluk raporları
    """,
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

# CORS ayarları
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global nesneler
collectors = {}
custody_manager = None
hash_calculator = None
gdpr_manager = None
sovereignty_tracker = None
traffic_monitor = None
report_generator = None


def initialize_services():
    """Servisleri başlat"""
    global custody_manager, hash_calculator, gdpr_manager
    global sovereignty_tracker, traffic_monitor, report_generator
    
    base_dir = Path(__file__).parent.parent.parent
    
    custody_manager = ChainOfCustody(str(base_dir / "evidence" / "chain_of_custody.db"))
    hash_calculator = HashCalculator()
    gdpr_manager = GDPRCompliance(str(base_dir / "evidence" / "gdpr_compliance.json"))
    sovereignty_tracker = DataSovereigntyTracker(str(base_dir / "evidence" / "data_sovereignty.json"))
    traffic_monitor = TrafficMonitor(str(base_dir / "logs" / "traffic"))
    report_generator = ComplianceReportGenerator(str(base_dir / "reports"))


# Startup event
@app.on_event("startup")
async def startup_event():
    """Uygulama başlangıcında servisleri başlat"""
    initialize_services()
    print("[+] DFIR Forensics API başlatıldı")


# Health check
@app.get("/", tags=["System"])
async def root():
    """API durumu"""
    return {
        "status": "running",
        "service": "DFIR Forensics API",
        "version": "1.0.0",
        "timestamp": datetime.now().isoformat()
    }


@app.get("/health", tags=["System"])
async def health_check():
    """Sağlık kontrolü"""
    return {
        "status": "healthy",
        "services": {
            "custody_manager": custody_manager is not None,
            "hash_calculator": hash_calculator is not None,
            "gdpr_manager": gdpr_manager is not None,
            "traffic_monitor": traffic_monitor is not None
        }
    }


# ==================== LOG TOPLAMA ====================

@app.post("/api/v1/logs/collect", tags=["Log Collection"])
async def collect_logs(request: CollectionRequest, background_tasks: BackgroundTasks):
    """
    Log toplama işlemi başlat
    
    - **source_type**: windows, syslog, aws, azure, gcp
    - **filters**: Opsiyonel filtreler
    - **max_records**: Maksimum kayıt sayısı
    """
    try:
        collector = None
        
        if request.source_type == "windows":
            collector = WindowsEventCollector()
        elif request.source_type == "syslog":
            collector = SyslogCollector()
        elif request.source_type == "aws":
            collector = AWSCloudTrailCollector()
        elif request.source_type == "azure":
            collector = AzureActivityLogCollector()
        elif request.source_type == "gcp":
            collector = GCPAuditLogCollector()
        else:
            raise HTTPException(status_code=400, detail=f"Geçersiz kaynak türü: {request.source_type}")
        
        collector.connect()
        collection_id = collector.start_collection()
        
        filters = request.filters or {}
        filters['num_demo_logs'] = request.max_records
        
        logs = collector.collect(filters=filters)
        metadata = collector.end_collection()
        
        collector.disconnect()
        
        return {
            "collection_id": collection_id,
            "source_type": request.source_type,
            "total_logs": len(logs),
            "collection_hash": metadata.collection_hash,
            "logs": [log.to_dict() for log in logs[:50]],  # İlk 50
            "statistics": collector.get_statistics()
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/logs/sources", tags=["Log Collection"])
async def list_log_sources():
    """Desteklenen log kaynaklarını listele"""
    return {
        "sources": [
            {"id": "windows", "name": "Windows Event Log", "description": "Windows Security, Application, System logları"},
            {"id": "syslog", "name": "Syslog", "description": "Linux/Unix syslog kayıtları"},
            {"id": "aws", "name": "AWS CloudTrail", "description": "AWS API çağrıları ve güvenlik olayları"},
            {"id": "azure", "name": "Azure Activity Log", "description": "Azure kaynak aktiviteleri"},
            {"id": "gcp", "name": "GCP Audit Log", "description": "Google Cloud denetim logları"}
        ]
    }


# ==================== DELİL YÖNETİMİ ====================

@app.post("/api/v1/evidence/register", tags=["Evidence Management"])
async def register_evidence(request: EvidenceRegistration):
    """
    Yeni delil kaydı oluştur
    """
    try:
        # Hash hesapla
        file_path = Path(request.file_path)
        
        if not file_path.exists():
            # Demo modu için sahte hash
            file_hash = HashCalculator.quick_hash(f"demo_{request.file_path}_{datetime.now()}")
            file_size = 0
        else:
            hash_result = hash_calculator.calculate_file_hash(file_path, HashAlgorithm.SHA256)
            file_hash = hash_result.hash_value
            file_size = hash_result.file_size
        
        evidence_id = f"EVD-{request.case_id}-{datetime.now().strftime('%Y%m%d%H%M%S')}-{os.urandom(4).hex()}"
        
        evidence = EvidenceItem(
            evidence_id=evidence_id,
            case_id=request.case_id,
            description=request.description,
            evidence_type=request.evidence_type,
            source_location=request.file_path,
            collected_at=datetime.now().isoformat(),
            collected_by=request.handler_name,
            original_hash=file_hash,
            hash_algorithm="SHA-256",
            file_size=file_size,
            file_name=file_path.name if file_path.exists() else "unknown"
        )
        
        custody_manager.register_evidence(
            evidence=evidence,
            handler_name=request.handler_name,
            handler_title=request.handler_title,
            location=request.location
        )
        
        return {
            "evidence_id": evidence_id,
            "case_id": request.case_id,
            "original_hash": file_hash,
            "registered_at": datetime.now().isoformat()
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/evidence/{evidence_id}", tags=["Evidence Management"])
async def get_evidence(evidence_id: str):
    """Delil bilgilerini getir"""
    evidence = custody_manager.get_evidence(evidence_id)
    
    if not evidence:
        raise HTTPException(status_code=404, detail="Delil bulunamadı")
    
    return evidence.to_dict()


@app.get("/api/v1/evidence", tags=["Evidence Management"])
async def list_evidence(case_id: Optional[str] = None):
    """Delilleri listele"""
    return custody_manager.list_all_evidence(case_id)


@app.post("/api/v1/evidence/custody", tags=["Evidence Management"])
async def add_custody_record(request: CustodyRecordRequest):
    """Delil zincirine kayıt ekle"""
    try:
        action = CustodyAction(request.action)
        
        record = custody_manager.add_custody_record(
            evidence_id=request.evidence_id,
            action=action,
            handler_name=request.handler_name,
            handler_title=request.handler_title,
            location=request.location,
            description=request.description,
            notes=request.notes,
            witness_name=request.witness_name
        )
        
        return record.to_dict()
        
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/evidence/{evidence_id}/chain", tags=["Evidence Management"])
async def get_custody_chain(evidence_id: str):
    """Delil zinciri geçmişini getir"""
    chain = custody_manager.get_custody_chain(evidence_id)
    
    if not chain:
        raise HTTPException(status_code=404, detail="Delil zinciri bulunamadı")
    
    return [record.to_dict() for record in chain]


@app.get("/api/v1/evidence/{evidence_id}/verify", tags=["Evidence Management"])
async def verify_chain_integrity(evidence_id: str):
    """Delil zinciri bütünlüğünü doğrula"""
    result = custody_manager.verify_chain_integrity(evidence_id)
    return result


# ==================== HASH İŞLEMLERİ ====================

@app.post("/api/v1/hash/calculate", tags=["Hash Operations"])
async def calculate_hash(request: HashRequest):
    """Hash hesapla"""
    try:
        algo = HashAlgorithm(request.algorithm)
        
        if request.file_path:
            result = hash_calculator.calculate_file_hash(request.file_path, algo)
        elif request.data:
            result = hash_calculator.calculate_data_hash(request.data, algo)
        else:
            raise HTTPException(status_code=400, detail="file_path veya data gerekli")
        
        return result.to_dict()
        
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Geçersiz algoritma: {request.algorithm}")
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.post("/api/v1/hash/verify", tags=["Hash Operations"])
async def verify_hash(file_path: str, expected_hash: str, algorithm: str = "sha256"):
    """Hash doğrula"""
    try:
        algo = HashAlgorithm(algorithm)
        is_valid = hash_calculator.verify_file_hash(file_path, expected_hash, algo)
        
        return {
            "file_path": file_path,
            "expected_hash": expected_hash,
            "algorithm": algorithm,
            "valid": is_valid
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/hash/algorithms", tags=["Hash Operations"])
async def list_hash_algorithms():
    """Desteklenen hash algoritmalarını listele"""
    return {
        "algorithms": [
            {"id": "md5", "name": "MD5", "length": 32, "secure": False},
            {"id": "sha1", "name": "SHA-1", "length": 40, "secure": False},
            {"id": "sha256", "name": "SHA-256", "length": 64, "secure": True, "recommended": True},
            {"id": "sha384", "name": "SHA-384", "length": 96, "secure": True},
            {"id": "sha512", "name": "SHA-512", "length": 128, "secure": True},
            {"id": "sha3_256", "name": "SHA3-256", "length": 64, "secure": True},
            {"id": "sha3_512", "name": "SHA3-512", "length": 128, "secure": True},
            {"id": "blake2b", "name": "BLAKE2b", "length": 128, "secure": True}
        ]
    }


# ==================== GDPR UYUMLULUK ====================

@app.post("/api/v1/gdpr/data", tags=["GDPR Compliance"])
async def register_personal_data(request: GDPRDataRequest):
    """Kişisel veri işleme kaydı oluştur"""
    try:
        category = DataCategory(request.data_category)
        legal_basis = LegalBasis(request.legal_basis)
        
        record = gdpr_manager.register_data_processing(
            data_subject_id=request.data_subject_id,
            data_category=category,
            data_fields=request.data_fields,
            legal_basis=legal_basis,
            purpose=request.purpose,
            retention_days=request.retention_days,
            source=request.source,
            recipients=request.recipients
        )
        
        return record.to_dict()
        
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/v1/gdpr/request", tags=["GDPR Compliance"])
async def handle_data_subject_request(request: DataSubjectRequest):
    """Veri sahibi talebini işle"""
    result = gdpr_manager.handle_data_subject_request(
        request_type=request.request_type,
        data_subject_id=request.data_subject_id,
        handler=request.handler
    )
    return result


@app.post("/api/v1/gdpr/breach", tags=["GDPR Compliance"])
async def report_breach(request: BreachReportRequest):
    """Veri ihlali bildir"""
    categories = [DataCategory(c) for c in request.affected_categories]
    
    breach = gdpr_manager.report_breach(
        breach_type=request.breach_type,
        affected_records=request.affected_records,
        affected_categories=categories,
        risk_level=request.risk_level,
        description=request.description,
        root_cause=request.root_cause,
        remediation_actions=request.remediation_actions
    )
    
    return breach.to_dict()


@app.get("/api/v1/gdpr/compliance", tags=["GDPR Compliance"])
async def get_compliance_report():
    """GDPR uyumluluk raporu"""
    return gdpr_manager.generate_compliance_report()


@app.get("/api/v1/gdpr/retention", tags=["GDPR Compliance"])
async def check_retention_compliance():
    """Saklama süresi uyumluluk kontrolü"""
    return gdpr_manager.check_retention_compliance()


# ==================== VERİ EGEMENLİĞİ ====================

@app.get("/api/v1/sovereignty/map", tags=["Data Sovereignty"])
async def get_data_map():
    """Veri haritası"""
    return sovereignty_tracker.get_data_map()


@app.get("/api/v1/sovereignty/report", tags=["Data Sovereignty"])
async def get_sovereignty_report():
    """Veri egemenliği raporu"""
    return sovereignty_tracker.generate_sovereignty_report()


# ==================== TRAFİK İZLEME ====================

@app.post("/api/v1/traffic/monitor/start", tags=["Traffic Monitoring"])
async def start_traffic_monitor(duration: int = Query(default=60, ge=10, le=3600)):
    """Trafik izlemeyi başlat"""
    traffic_monitor.start_monitoring(duration=duration)
    return {"status": "started", "duration": duration}


@app.post("/api/v1/traffic/monitor/stop", tags=["Traffic Monitoring"])
async def stop_traffic_monitor():
    """Trafik izlemeyi durdur"""
    traffic_monitor.stop_monitoring()
    return {"status": "stopped"}


@app.get("/api/v1/traffic/stats", tags=["Traffic Monitoring"])
async def get_traffic_stats():
    """Trafik istatistikleri"""
    return traffic_monitor.get_current_stats()


@app.get("/api/v1/traffic/alerts", tags=["Traffic Monitoring"])
async def get_traffic_alerts(severity: Optional[str] = None, limit: int = 100):
    """Trafik alert'leri"""
    return traffic_monitor.get_alerts(severity=severity, limit=limit)


@app.post("/api/v1/traffic/simulate/{attack_type}", tags=["Traffic Monitoring"])
async def simulate_attack(attack_type: str, duration: int = 10):
    """Saldırı simülasyonu (eğitim amaçlı)"""
    traffic_monitor.simulate_attack(attack_type, duration)
    return {
        "status": "simulation_complete",
        "attack_type": attack_type,
        "alerts_generated": traffic_monitor.stats["alerts_generated"]
    }


# ==================== RAPORLAMA ====================

@app.post("/api/v1/reports/incident", tags=["Reports"])
async def generate_incident_report(
    incident_id: str,
    incident_data: Dict[str, Any],
    evidence_list: List[Dict] = [],
    format: str = "html"
):
    """Olay raporu oluştur"""
    chain = []
    for e in evidence_list:
        if e.get("evidence_id"):
            chain.extend([r.to_dict() for r in custody_manager.get_custody_chain(e["evidence_id"])])
    
    filepath = report_generator.generate_incident_report(
        incident_id=incident_id,
        incident_data=incident_data,
        evidence_list=evidence_list,
        chain_of_custody=chain,
        output_format=format
    )
    
    return {"report_path": filepath}


@app.post("/api/v1/reports/gdpr", tags=["Reports"])
async def generate_gdpr_report(format: str = "html"):
    """GDPR uyumluluk raporu oluştur"""
    compliance_data = gdpr_manager.generate_compliance_report()
    
    filepath = report_generator.generate_gdpr_compliance_report(
        compliance_data=compliance_data,
        output_format=format
    )
    
    return {"report_path": filepath}


def create_app():
    """Uygulama factory"""
    return app


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
