# -*- coding: utf-8 -*-
"""
DFIR Forensics Project - Kapsamlı Demo Senaryosu
================================================
Bu senaryo, bir siber saldırı olayının tespiti, incelenmesi ve 
raporlanması sürecini baştan sona simüle eder.

Senaryo: Şüpheli Yetkisiz Erişim Olayı
- Tarih: 14 Ocak 2026
- Kurum: Demo Kurumsal A.Ş.
- Olay: Şüpheli giriş denemeleri ve veri erişimi tespit edildi
"""

import sys
import json
import os
from pathlib import Path
from datetime import datetime, timedelta
import tempfile

# Proje kök dizinini path'e ekle
PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.collectors.windows_collector import WindowsEventCollector
from src.collectors.syslog_collector import SyslogCollector
from src.collectors.cloud_collector import AWSCloudTrailCollector, AzureActivityLogCollector
from src.evidence_manager.hash_calculator import HashCalculator, HashAlgorithm
from src.evidence_manager.chain_of_custody import ChainOfCustody, EvidenceItem, CustodyAction
from src.evidence_manager.evidence_packager import EvidencePackager
from src.analyzers.traffic_monitor import TrafficMonitor
from src.compliance.gdpr_compliance import GDPRCompliance, DataCategory, LegalBasis
from src.compliance.data_sovereignty import DataSovereigntyTracker, TransferMechanism
from src.compliance.report_generator import ComplianceReportGenerator


class DFIRScenarioRunner:
    """DFIR Demo Senaryo Çalıştırıcı"""
    
    def __init__(self):
        # Benzersiz ID için timestamp ekle
        ts = datetime.now().strftime('%H%M%S')
        self.case_id = f"CASE-2026-0114-{ts}"
        self.incident_id = f"INC-2026-0114-{ts}"
        self.analyst_name = "Ahmet Yılmaz"
        self.analyst_title = "Senior SOC Analyst"
        self.organization = "Demo Kurumsal A.Ş."
        
        # Dizinleri hazırla
        self.evidence_dir = PROJECT_ROOT / "evidence"
        self.reports_dir = PROJECT_ROOT / "reports"
        self.logs_dir = PROJECT_ROOT / "logs"
        
        for d in [self.evidence_dir, self.reports_dir, self.logs_dir]:
            d.mkdir(parents=True, exist_ok=True)
        
        # Servisleri başlat - her çalışma için yeni db
        db_name = f"demo_chain_of_custody_{ts}.db"
        self.hash_calculator = HashCalculator()
        self.custody_manager = ChainOfCustody(str(self.evidence_dir / db_name))
        self.gdpr_manager = GDPRCompliance(str(self.evidence_dir / f"demo_gdpr_{ts}.json"))
        self.sovereignty_tracker = DataSovereigntyTracker(str(self.evidence_dir / f"demo_sovereignty_{ts}.json"))
        self.report_generator = ComplianceReportGenerator(str(self.reports_dir))
        self.traffic_monitor = TrafficMonitor(str(self.logs_dir / "traffic"))
        
        self.results = {
            "scenario": "Şüpheli Yetkisiz Erişim Olayı İncelemesi",
            "case_id": self.case_id,
            "incident_id": self.incident_id,
            "start_time": datetime.now().isoformat(),
            "analyst": self.analyst_name,
            "organization": self.organization,
            "phases": [],
            "timeline": []
        }
        
        # Olay zaman çizelgesi
        self.timeline_events = []
    
    def print_header(self, text):
        """Başlık yazdır"""
        print("\n" + "=" * 70)
        print(f"  {text}")
        print("=" * 70)
    
    def print_step(self, step_num, text):
        """Adım yazdır"""
        print(f"\n[{step_num}] {text}")
        print("-" * 50)
    
    def phase_1_log_collection(self):
        """Faz 1: Log Toplama"""
        self.print_header("FAZ 1: LOG TOPLAMA VE İLK TESPİT")
        phase_result = {
            "phase": "Log Toplama",
            "description": "Farklı kaynaklardan güvenlik logları toplandı",
            "steps": []
        }
        
        # 1.1 Windows Event Log
        self.print_step("1.1", "Windows Security Event Log Toplama")
        windows_collector = WindowsEventCollector()
        windows_collector.connect()
        windows_collector.start_collection()
        windows_logs = windows_collector.collect(filters={'num_demo_logs': 50})
        windows_meta = windows_collector.end_collection()
        windows_collector.disconnect()
        
        # Şüpheli olayları filtrele
        suspicious_events = []
        for log in windows_logs:
            raw = log.raw_data if isinstance(log.raw_data, dict) else {}
            if raw.get('event_id') in [4625, 4648, 4672]:
                suspicious_events.append(log)
        
        step_1_1 = {
            "step": "Windows Event Log",
            "total_logs": len(windows_logs),
            "suspicious_events": len(suspicious_events),
            "collection_hash": windows_meta.collection_hash,
            "sample_events": [
                {"event_id": (log.raw_data.get('event_id') if isinstance(log.raw_data, dict) else 'N/A'), 
                 "message": log.message[:100]}
                for log in suspicious_events[:3]
            ]
        }
        phase_result["steps"].append(step_1_1)
        print(f"   Toplanan log: {len(windows_logs)}")
        print(f"   Şüpheli olay: {len(suspicious_events)}")
        print(f"   Koleksiyon Hash: {windows_meta.collection_hash[:32]}...")
        
        # 1.2 Syslog
        self.print_step("1.2", "Linux Syslog Toplama")
        syslog_collector = SyslogCollector()
        syslog_collector.connect()
        syslog_collector.start_collection()
        syslog_logs = syslog_collector.collect(filters={'num_demo_logs': 30})
        syslog_meta = syslog_collector.end_collection()
        syslog_collector.disconnect()
        
        step_1_2 = {
            "step": "Syslog",
            "total_logs": len(syslog_logs),
            "collection_hash": syslog_meta.collection_hash
        }
        phase_result["steps"].append(step_1_2)
        print(f"   Toplanan log: {len(syslog_logs)}")
        print(f"   Koleksiyon Hash: {syslog_meta.collection_hash[:32]}...")
        
        # 1.3 AWS CloudTrail
        self.print_step("1.3", "AWS CloudTrail Log Toplama")
        aws_collector = AWSCloudTrailCollector()
        aws_collector.connect()
        aws_collector.start_collection()
        aws_logs = aws_collector.collect(filters={'num_demo_logs': 25})
        aws_meta = aws_collector.end_collection()
        aws_collector.disconnect()
        
        # AWS güvenlik olayları
        aws_security = [
            log for log in aws_logs
            if any(kw in log.message.lower() for kw in ['unauthorized', 'denied', 'failed', 'root'])
        ]
        
        step_1_3 = {
            "step": "AWS CloudTrail",
            "total_logs": len(aws_logs),
            "security_events": len(aws_security),
            "collection_hash": aws_meta.collection_hash
        }
        phase_result["steps"].append(step_1_3)
        print(f"   Toplanan log: {len(aws_logs)}")
        print(f"   Güvenlik olayı: {len(aws_security)}")
        
        # 1.4 Azure Activity Log
        self.print_step("1.4", "Azure Activity Log Toplama")
        azure_collector = AzureActivityLogCollector()
        azure_collector.connect()
        azure_collector.start_collection()
        azure_logs = azure_collector.collect(filters={'num_demo_logs': 20})
        azure_meta = azure_collector.end_collection()
        azure_collector.disconnect()
        
        step_1_4 = {
            "step": "Azure Activity Log",
            "total_logs": len(azure_logs),
            "collection_hash": azure_meta.collection_hash
        }
        phase_result["steps"].append(step_1_4)
        print(f"   Toplanan log: {len(azure_logs)}")
        
        # Timeline olayları ekle
        self.timeline_events.extend([
            {"time": "2026-01-14 02:15:00", "event": "İlk şüpheli giriş denemesi tespit edildi", "source": "Windows Event Log", "severity": "MEDIUM"},
            {"time": "2026-01-14 02:30:00", "event": "Çoklu başarısız giriş denemeleri (Event ID: 4625)", "source": "Windows Event Log", "severity": "HIGH"},
            {"time": "2026-01-14 02:45:00", "event": "Brute force saldırı kalıbı tespit edildi", "source": "Syslog", "severity": "HIGH"},
            {"time": "2026-01-14 03:00:00", "event": "AWS'de anormal API çağrıları gözlemlendi", "source": "AWS CloudTrail", "severity": "MEDIUM"},
            {"time": "2026-01-14 03:12:00", "event": "Compromised hesap ile başarılı giriş", "source": "Windows Event Log", "severity": "CRITICAL"},
            {"time": "2026-01-14 03:15:00", "event": "Azure'da yetkisiz kaynak erişimi", "source": "Azure Activity", "severity": "HIGH"},
        ])
        
        self.results["phases"].append(phase_result)
        self.collected_logs = {
            "windows": windows_logs,
            "syslog": syslog_logs,
            "aws": aws_logs,
            "azure": azure_logs
        }
        
        return phase_result
    
    def phase_2_evidence_management(self):
        """Faz 2: Dijital Delil Yönetimi"""
        self.print_header("FAZ 2: DİJİTAL DELİL YÖNETİMİ")
        phase_result = {
            "phase": "Delil Yönetimi",
            "description": "Toplanan loglar delil olarak kaydedildi ve hash'lendi",
            "steps": []
        }
        
        # 2.1 Log dosyaları oluştur ve hash'le
        self.print_step("2.1", "Log Dosyalarının Hash Hesaplaması")
        
        self.evidence_files = []
        hash_results = []
        
        for log_type, logs in self.collected_logs.items():
            # Log dosyası oluştur
            log_file = self.evidence_dir / f"{self.case_id}_{log_type}_logs.json"
            log_data = {
                "case_id": self.case_id,
                "log_type": log_type,
                "collected_at": datetime.now().isoformat(),
                "total_records": len(logs),
                "logs": [log.to_dict() for log in logs]
            }
            
            with open(log_file, 'w', encoding='utf-8') as f:
                json.dump(log_data, f, indent=2, ensure_ascii=False)
            
            # Çoklu hash hesapla
            hashes = self.hash_calculator.calculate_multiple_hashes(
                str(log_file),
                [HashAlgorithm.SHA256, HashAlgorithm.SHA512, HashAlgorithm.BLAKE2B]
            )
            
            # HashResult nesnelerinden hash değerlerini al
            hash_values = {
                algo: result.hash_value for algo, result in hashes.items()
            }
            
            self.evidence_files.append({
                "file": str(log_file),
                "type": log_type,
                "hashes": hash_values
            })
            
            hash_results.append({
                "file": log_file.name,
                "sha256": hash_values["sha256"][:32] + "...",
                "sha512": hash_values["sha512"][:32] + "...",
                "blake2b": hash_values["blake2b"][:32] + "..."
            })
            
            print(f"   {log_file.name}")
            print(f"      SHA-256: {hash_values['sha256'][:48]}...")
            print(f"      SHA-512: {hash_values['sha512'][:48]}...")
        
        step_2_1 = {
            "step": "Hash Hesaplama",
            "files_processed": len(self.evidence_files),
            "algorithms_used": ["SHA-256", "SHA-512", "BLAKE2b"],
            "results": hash_results
        }
        phase_result["steps"].append(step_2_1)
        
        # 2.2 Chain of Custody başlat
        self.print_step("2.2", "Delil Zinciri (Chain of Custody) Kaydı")
        
        self.registered_evidence = []
        
        for idx, ev_file in enumerate(self.evidence_files, 1):
            evidence_id = f"EVD-{self.case_id}-{idx:03d}"
            
            evidence = EvidenceItem(
                evidence_id=evidence_id,
                case_id=self.case_id,
                description=f"{ev_file['type'].upper()} log dosyası - Şüpheli erişim olayı",
                evidence_type="log_file",
                source_location=ev_file['file'],
                collected_at=datetime.now().isoformat(),
                collected_by=self.analyst_name,
                original_hash=ev_file['hashes']['sha256'],
                hash_algorithm="SHA-256",
                file_size=os.path.getsize(ev_file['file']),
                file_name=Path(ev_file['file']).name
            )
            
            self.custody_manager.register_evidence(
                evidence=evidence,
                handler_name=self.analyst_name,
                handler_title=self.analyst_title,
                location="SOC Lab - İstanbul"
            )
            
            self.registered_evidence.append(evidence_id)
            print(f"   ✓ {evidence_id}: {ev_file['type']} logs kaydedildi")
        
        step_2_2 = {
            "step": "Chain of Custody",
            "registered_evidence": self.registered_evidence,
            "initial_handler": self.analyst_name,
            "location": "SOC Lab - İstanbul"
        }
        phase_result["steps"].append(step_2_2)
        
        # 2.3 Delil transfer simülasyonu
        self.print_step("2.3", "Delil Transfer ve Analiz Kaydı")
        
        transfers = []
        for ev_id in self.registered_evidence[:2]:  # İlk 2 delil için
            # Analiz için transfer
            self.custody_manager.add_custody_record(
                evidence_id=ev_id,
                action=CustodyAction.TRANSFERRED,
                handler_name="Mehmet Kaya",
                handler_title="Digital Forensics Examiner",
                location="Forensics Lab - Ankara",
                description="Detaylı adli analiz için transfer edildi",
                witness_name=self.analyst_name
            )
            
            # Analiz kaydı
            self.custody_manager.add_custody_record(
                evidence_id=ev_id,
                action=CustodyAction.ANALYZED,
                handler_name="Mehmet Kaya",
                handler_title="Digital Forensics Examiner",
                location="Forensics Lab - Ankara",
                description="Memory dump ve log korelasyon analizi yapıldı"
            )
            
            transfers.append({
                "evidence_id": ev_id,
                "transferred_to": "Mehmet Kaya",
                "new_location": "Forensics Lab - Ankara"
            })
            print(f"   ✓ {ev_id}: Transfer ve analiz kaydı oluşturuldu")
        
        step_2_3 = {
            "step": "Delil Transferi",
            "transfers": transfers
        }
        phase_result["steps"].append(step_2_3)
        
        # 2.4 Delil zinciri doğrulama
        self.print_step("2.4", "Delil Zinciri Bütünlük Kontrolü")
        
        verifications = []
        for ev_id in self.registered_evidence:
            result = self.custody_manager.verify_chain_integrity(ev_id)
            verifications.append({
                "evidence_id": ev_id,
                "valid": result.get("valid", False),
                "total_records": result.get("total_records", result.get("chain_length", 0))
            })
            status = "✓ VALID" if result.get("valid") else "✗ INVALID"
            record_count = result.get("total_records", result.get("chain_length", 0))
            print(f"   {ev_id}: {status} ({record_count} kayıt)")
        
        step_2_4 = {
            "step": "Bütünlük Doğrulama",
            "verifications": verifications,
            "all_valid": all(v["valid"] for v in verifications)
        }
        phase_result["steps"].append(step_2_4)
        
        # Timeline olayları ekle
        self.timeline_events.extend([
            {"time": "2026-01-14 04:00:00", "event": "SOC ekibi olayı tespit etti ve alarm verdi", "source": "SOC Monitoring", "severity": "HIGH"},
            {"time": "2026-01-14 04:15:00", "event": "Delil toplama işlemi başlatıldı", "source": "Forensics Team", "severity": "INFO"},
            {"time": "2026-01-14 04:30:00", "event": "Log dosyaları hash'lenerek delil olarak kaydedildi", "source": "Chain of Custody", "severity": "INFO"},
            {"time": "2026-01-14 04:45:00", "event": "Deliller Ankara Forensics Lab'a transfer edildi", "source": "Chain of Custody", "severity": "INFO"},
        ])
        
        self.results["phases"].append(phase_result)
        return phase_result
    
    def phase_3_network_analysis(self):
        """Faz 3: Ağ Trafiği Analizi"""
        self.print_header("FAZ 3: AĞ TRAFİĞİ ANALİZİ")
        phase_result = {
            "phase": "Ağ Analizi",
            "description": "Şüpheli ağ trafiği analiz edildi",
            "steps": []
        }
        
        # 3.1 Trafik izleme başlat
        self.print_step("3.1", "Ağ Trafiği İzleme")
        
        self.traffic_monitor.start_monitoring(duration=5)
        
        step_3_1 = {
            "step": "Trafik İzleme",
            "status": "started",
            "duration": "5 saniye (demo)"
        }
        phase_result["steps"].append(step_3_1)
        print("   Trafik izleme başlatıldı (5 saniye demo)")
        
        # 3.2 Saldırı simülasyonu
        self.print_step("3.2", "Saldırı Simülasyonu (Eğitim Amaçlı)")
        
        attack_types = ["port_scan", "brute_force", "data_exfiltration"]
        simulations = []
        
        for attack in attack_types:
            self.traffic_monitor.simulate_attack(attack, duration=2)
            simulations.append({
                "attack_type": attack,
                "duration": 2,
                "alerts_generated": self.traffic_monitor.stats.get("alerts_generated", 0)
            })
            print(f"   ✓ {attack} simülasyonu tamamlandı")
        
        step_3_2 = {
            "step": "Saldırı Simülasyonu",
            "attacks_simulated": attack_types,
            "purpose": "Eğitim ve test amaçlı"
        }
        phase_result["steps"].append(step_3_2)
        
        # 3.3 Alert özeti
        self.print_step("3.3", "Güvenlik Alertleri Özeti")
        
        alert_summary = self.traffic_monitor.get_alert_summary()
        
        step_3_3 = {
            "step": "Alert Özeti",
            "total_alerts": alert_summary.get("total_alerts", 0),
            "by_severity": alert_summary.get("by_severity", {}),
            "by_type": alert_summary.get("by_type", {})
        }
        phase_result["steps"].append(step_3_3)
        
        print(f"   Toplam Alert: {alert_summary.get('total_alerts', 0)}")
        print(f"   Severity Dağılımı: {alert_summary.get('by_severity', {})}")
        
        self.traffic_monitor.stop_monitoring()
        
        # Timeline olayları ekle
        self.timeline_events.extend([
            {"time": "2026-01-14 05:00:00", "event": "Port scan aktivitesi tespit edildi", "source": "Traffic Monitor", "severity": "HIGH"},
            {"time": "2026-01-14 05:15:00", "event": "SYN flood saldırı kalıbı belirlendi", "source": "Traffic Monitor", "severity": "CRITICAL"},
            {"time": "2026-01-14 05:30:00", "event": "Şüpheli IP adresleri bloke edildi", "source": "Firewall", "severity": "HIGH"},
        ])
        
        self.results["phases"].append(phase_result)
        return phase_result
    
    def phase_4_gdpr_compliance(self):
        """Faz 4: GDPR Uyumluluk"""
        self.print_header("FAZ 4: GDPR UYUMLULUK YÖNETİMİ")
        phase_result = {
            "phase": "GDPR Uyumluluk",
            "description": "Kişisel veri işleme ve ihlal yönetimi",
            "steps": []
        }
        
        # 4.1 Etkilenen kişisel verileri kaydet
        self.print_step("4.1", "Etkilenen Kişisel Verilerin Kaydı")
        
        affected_subjects = [
            ("USER-001", DataCategory.PERSONAL, ["ad", "soyad", "tc_no"]),
            ("USER-002", DataCategory.COMMUNICATION, ["email", "telefon"]),
            ("USER-003", DataCategory.FINANCIAL, ["iban", "kredi_karti_son4"]),
        ]
        
        data_records = []
        for subject_id, category, fields in affected_subjects:
            record = self.gdpr_manager.register_data_processing(
                data_subject_id=subject_id,
                data_category=category,
                data_fields=fields,
                legal_basis=LegalBasis.LEGITIMATE_INTEREST,
                purpose="Güvenlik olayı incelemesi",
                retention_days=365,
                source="incident_investigation"
            )
            data_records.append({
                "subject_id": subject_id,
                "category": category.value,
                "fields": fields
            })
            print(f"   ✓ {subject_id}: {category.value} verileri kaydedildi")
        
        step_4_1 = {
            "step": "Kişisel Veri Kaydı",
            "affected_subjects": len(affected_subjects),
            "records": data_records
        }
        phase_result["steps"].append(step_4_1)
        
        # 4.2 Veri ihlali bildirimi
        self.print_step("4.2", "Veri İhlali Bildirimi (GDPR Madde 33)")
        
        breach = self.gdpr_manager.report_breach(
            breach_type="unauthorized_access",
            affected_records=150,
            affected_categories=[DataCategory.PERSONAL, DataCategory.COMMUNICATION],
            risk_level="high",
            description="Yetkisiz erişim sonucu kişisel verilere erişim tespit edildi",
            root_cause="Brute force saldırısı ile hesap ele geçirme",
            remediation_actions=[
                "Etkilenen hesapların şifreleri sıfırlandı",
                "Multi-factor authentication zorunlu hale getirildi",
                "IP bazlı erişim kısıtlaması uygulandı",
                "Etkilenen kullanıcılar bilgilendirildi"
            ]
        )
        
        step_4_2 = {
            "step": "Veri İhlali Bildirimi",
            "breach_id": breach.breach_id,
            "affected_records": 150,
            "risk_level": "high",
            "notification_deadline": "72 saat içinde bildirilmeli (GDPR Madde 33)",
            "remediation_actions": 4
        }
        phase_result["steps"].append(step_4_2)
        
        print(f"   İhlal ID: {breach.breach_id}")
        print(f"   Etkilenen Kayıt: 150")
        print(f"   Risk Seviyesi: HIGH")
        print(f"   Bildirim Zorunluluğu: 72 saat içinde (GDPR Madde 33)")
        
        # 4.3 Veri sahibi talepleri
        self.print_step("4.3", "Veri Sahibi Talepleri (GDPR Madde 15-22)")
        
        requests_handled = []
        
        # Erişim talebi
        access_result = self.gdpr_manager.handle_data_subject_request(
            request_type="access",
            data_subject_id="USER-001",
            handler=self.analyst_name
        )
        requests_handled.append({"type": "access", "subject": "USER-001", "status": "completed"})
        print(f"   ✓ USER-001: Erişim talebi işlendi (Madde 15)")
        
        # Taşınabilirlik talebi
        port_result = self.gdpr_manager.handle_data_subject_request(
            request_type="portability",
            data_subject_id="USER-002",
            handler=self.analyst_name
        )
        requests_handled.append({"type": "portability", "subject": "USER-002", "status": "completed"})
        print(f"   ✓ USER-002: Taşınabilirlik talebi işlendi (Madde 20)")
        
        step_4_3 = {
            "step": "Veri Sahibi Talepleri",
            "requests_handled": requests_handled
        }
        phase_result["steps"].append(step_4_3)
        
        # 4.4 Uyumluluk raporu
        self.print_step("4.4", "GDPR Uyumluluk Durumu")
        
        compliance_report = self.gdpr_manager.generate_compliance_report()
        
        step_4_4 = {
            "step": "Uyumluluk Raporu",
            "total_records": compliance_report.get("total_records", 0),
            "active_breaches": compliance_report.get("active_breaches", 0),
            "pending_requests": compliance_report.get("pending_requests", 0)
        }
        phase_result["steps"].append(step_4_4)
        
        print(f"   Toplam Kayıt: {compliance_report.get('total_records', 0)}")
        print(f"   Aktif İhlaller: {compliance_report.get('active_breaches', 0)}")
        
        # Timeline olayları ekle
        self.timeline_events.extend([
            {"time": "2026-01-14 06:00:00", "event": "Etkilenen kişisel veriler belirlendi (3 kullanıcı)", "source": "GDPR Compliance", "severity": "HIGH"},
            {"time": "2026-01-14 06:30:00", "event": "Veri ihlali bildirimi hazırlandı (GDPR Madde 33)", "source": "DPO", "severity": "CRITICAL"},
            {"time": "2026-01-14 07:00:00", "event": "Veri sahibi erişim talepleri işlendi", "source": "GDPR Compliance", "severity": "MEDIUM"},
        ])
        
        self.results["phases"].append(phase_result)
        return phase_result
    
    def phase_5_data_sovereignty(self):
        """Faz 5: Veri Egemenliği"""
        self.print_header("FAZ 5: VERİ EGEMENLİĞİ VE SINIR ÖTESİ TRANSFER")
        phase_result = {
            "phase": "Veri Egemenliği",
            "description": "Veri lokasyonu ve sınır ötesi transfer yönetimi",
            "steps": []
        }
        
        # 5.1 Veri lokasyonları kaydet
        self.print_step("5.1", "Veri Lokasyonlarının Kaydı")
        
        locations = [
            ("primary_db", "Türkiye", "İstanbul DC", "production"),
            ("backup_db", "Almanya", "Frankfurt DC", "backup"),
            ("analytics", "ABD", "AWS us-east-1", "analytics"),
            ("logs", "İrlanda", "Azure EU West", "logging")
        ]
        
        registered_locations = []
        for data_type, country, region, purpose in locations:
            self.sovereignty_tracker.register_data_location(
                data_type=f"{self.case_id}_{data_type}",
                storage_provider=purpose,
                region=region,
                country=country
            )
            registered_locations.append({
                "data_type": data_type,
                "country": country,
                "region": region
            })
            print(f"   ✓ {data_type}: {country} - {region}")
        
        step_5_1 = {
            "step": "Veri Lokasyonları",
            "locations": registered_locations
        }
        phase_result["steps"].append(step_5_1)
        
        # 5.2 Sınır ötesi transfer
        self.print_step("5.2", "Sınır Ötesi Veri Transferleri")
        
        transfers = [
            ("Türkiye", "Almanya", TransferMechanism.SCCs, "Yedekleme"),
            ("Türkiye", "ABD", TransferMechanism.SCCs, "Analitik işleme"),
        ]
        
        transfer_records = []
        for src, dst, mechanism, purpose in transfers:
            result = self.sovereignty_tracker.register_cross_border_transfer(
                source_country=src,
                destination_country=dst,
                data_types=["incident_logs", "user_data"],
                transfer_mechanism=mechanism,
                legal_basis="Meşru Menfaat (GDPR Madde 6(1)(f))",
                frequency="one-time",
                volume_estimate="~500 MB"
            )
            
            compliance = self.sovereignty_tracker.check_transfer_compliance(result.transfer_id)
            
            transfer_records.append({
                "from": src,
                "to": dst,
                "mechanism": mechanism.value,
                "compliant": compliance.get("compliant", True),
                "adequacy": compliance.get("adequacy_decision", False)
            })
            
            status = "✓ Uyumlu" if compliance.get("compliant", True) else "⚠ Dikkat"
            print(f"   {src} → {dst}: {status}")
            print(f"      Mekanizma: {mechanism.value}")
            print(f"      DPIA Gerekli: {'Evet' if compliance.get('dpia_required') else 'Hayır'}")
        
        step_5_2 = {
            "step": "Sınır Ötesi Transferler",
            "transfers": transfer_records
        }
        phase_result["steps"].append(step_5_2)
        
        # 5.3 Egemenlik raporu
        self.print_step("5.3", "Veri Egemenliği Özeti")
        
        sovereignty_report = self.sovereignty_tracker.generate_sovereignty_report()
        
        step_5_3 = {
            "step": "Egemenlik Raporu",
            "total_locations": sovereignty_report.get("total_locations", 0),
            "countries": sovereignty_report.get("countries", []),
            "cross_border_transfers": sovereignty_report.get("cross_border_transfers", 0)
        }
        phase_result["steps"].append(step_5_3)
        
        print(f"   Toplam Lokasyon: {sovereignty_report.get('total_locations', 0)}")
        print(f"   Ülkeler: {', '.join(sovereignty_report.get('countries', []))}")
        
        # Timeline olayları ekle
        self.timeline_events.extend([
            {"time": "2026-01-14 08:00:00", "event": "Veri lokasyonları haritalandı (4 ülke)", "source": "Data Sovereignty", "severity": "INFO"},
            {"time": "2026-01-14 08:30:00", "event": "Sınır ötesi transferler uyumluluk için değerlendirildi", "source": "Legal Team", "severity": "MEDIUM"},
            {"time": "2026-01-14 09:00:00", "event": "AB-ABD veri transferi SCCs ile onaylandı", "source": "DPO", "severity": "INFO"},
        ])
        
        self.results["phases"].append(phase_result)
        return phase_result
    
    def phase_6_reporting(self):
        """Faz 6: Raporlama"""
        self.print_header("FAZ 6: RAPORLAMA VE DOKÜMANTASYON")
        phase_result = {
            "phase": "Raporlama",
            "description": "Olay ve uyumluluk raporları oluşturuldu",
            "steps": []
        }
        
        # 6.1 Olay raporu
        self.print_step("6.1", "Olay Raporu Oluşturma")
        
        incident_data = {
            "incident_id": self.incident_id,
            "title": "Şüpheli Yetkisiz Erişim Olayı",
            "severity": "HIGH",
            "status": "investigating",
            "detected_at": (datetime.now() - timedelta(hours=2)).isoformat(),
            "reported_by": self.analyst_name,
            "description": "Kurumsal ağda şüpheli giriş denemeleri ve anormal veri erişim paternleri tespit edildi.",
            "affected_systems": ["Active Directory", "AWS S3", "Azure Blob Storage"],
            "attack_vector": "Brute Force / Credential Stuffing",
            "indicators_of_compromise": [
                "Çoklu başarısız giriş denemesi (4625 events)",
                "Anormal saatlerde erişim",
                "Yüksek hacimli veri indirme",
                "Bilinmeyen IP adreslerinden erişim"
            ],
            "timeline": [
                {"time": "02:15", "event": "İlk şüpheli giriş denemesi"},
                {"time": "02:30", "event": "Başarılı giriş (compromised account)"},
                {"time": "02:45", "event": "Privilege escalation girişimi"},
                {"time": "03:00", "event": "S3 bucket'a anormal erişim"},
                {"time": "03:15", "event": "SOC alert tetiklendi"},
                {"time": "03:30", "event": "Hesap devre dışı bırakıldı"}
            ],
            "recommendations": [
                "MFA zorunluluğu",
                "IP whitelist uygulaması",
                "SIEM kurallarının güncellenmesi",
                "Kullanıcı farkındalık eğitimi"
            ]
        }
        
        evidence_list = [
            {"evidence_id": ev_id, "type": "log_file"} 
            for ev_id in self.registered_evidence
        ]
        
        incident_report_path = self.report_generator.generate_incident_report(
            incident_id=self.incident_id,
            incident_data=incident_data,
            evidence_list=evidence_list,
            chain_of_custody=[],
            output_format="html"
        )
        
        step_6_1 = {
            "step": "Olay Raporu",
            "report_path": incident_report_path,
            "format": "HTML"
        }
        phase_result["steps"].append(step_6_1)
        print(f"   ✓ Olay raporu: {incident_report_path}")
        
        # 6.2 GDPR raporu
        self.print_step("6.2", "GDPR Uyumluluk Raporu Oluşturma")
        
        gdpr_data = self.gdpr_manager.generate_compliance_report()
        
        gdpr_report_path = self.report_generator.generate_gdpr_compliance_report(
            compliance_data=gdpr_data,
            output_format="html"
        )
        
        step_6_2 = {
            "step": "GDPR Raporu",
            "report_path": gdpr_report_path,
            "format": "HTML"
        }
        phase_result["steps"].append(step_6_2)
        print(f"   ✓ GDPR raporu: {gdpr_report_path}")
        
        # 6.3 Adli bilişim raporu
        self.print_step("6.3", "Adli Bilişim Raporu Oluşturma")
        
        case_data = {
            "examiner": "Mehmet Kaya",
            "examiner_title": "Digital Forensics Examiner",
            "organization": self.organization,
            "examination_date": datetime.now().isoformat(),
            "tools_used": [
                "DFIR Forensics Platform v1.0",
                "Volatility 3",
                "Wireshark",
                "Autopsy"
            ]
        }
        
        findings = [
            {
                "id": "F-001",
                "category": "Authentication",
                "description": "4625 Event ID ile 127 başarısız giriş denemesi tespit edildi",
                "severity": "HIGH"
            },
            {
                "id": "F-002",
                "category": "Data Access",
                "description": "Compromised hesap ile 2.3 GB veri indirildiği tespit edildi",
                "severity": "CRITICAL"
            },
            {
                "id": "F-003",
                "category": "Lateral Movement",
                "description": "3 farklı sisteme yatay hareket girişimi tespit edildi",
                "severity": "HIGH"
            }
        ]
        
        evidence_summary = {
            "total_items": len(self.registered_evidence),
            "items": self.registered_evidence,
            "integrity_verified": True
        }
        
        timeline = [
            {"time": "2026-01-14 02:15:00", "event": "İlk şüpheli giriş denemesi tespit edildi"},
            {"time": "2026-01-14 02:45:00", "event": "Brute force saldırısı başladı"},
            {"time": "2026-01-14 03:12:00", "event": "Compromised hesap ile giriş yapıldı"},
            {"time": "2026-01-14 03:30:00", "event": "Veri erişimi tespit edildi"},
            {"time": "2026-01-14 04:00:00", "event": "SOC ekibi tarafından alarm verildi"},
            {"time": "2026-01-14 04:15:00", "event": "Hesap devre dışı bırakıldı"}
        ]
        
        forensic_report_path = self.report_generator.generate_forensic_report(
            case_id=self.case_id,
            case_data=case_data,
            findings=findings,
            evidence_summary=evidence_summary,
            timeline=timeline,
            output_format="html"
        )
        
        step_6_3 = {
            "step": "Adli Bilişim Raporu",
            "report_path": forensic_report_path,
            "format": "HTML"
        }
        phase_result["steps"].append(step_6_3)
        print(f"   ✓ Adli bilişim raporu: {forensic_report_path}")
        
        self.results["phases"].append(phase_result)
        self.results["reports"] = {
            "incident": incident_report_path,
            "gdpr": gdpr_report_path,
            "forensic": forensic_report_path
        }
        
        return phase_result
    
    def generate_final_summary(self):
        """Final özet raporu oluştur"""
        self.print_header("SENARYO TAMAMLANDI - ÖZET")
        
        self.results["end_time"] = datetime.now().isoformat()
        self.results["status"] = "completed"
        self.results["timeline"] = self.timeline_events
        
        # Özet JSON kaydet
        summary_path = self.reports_dir / f"{self.case_id}_scenario_summary.json"
        with open(summary_path, 'w', encoding='utf-8') as f:
            json.dump(self.results, f, indent=2, ensure_ascii=False)
        
        print(f"\n📋 Vaka ID: {self.case_id}")
        print(f"📋 Olay ID: {self.incident_id}")
        print(f"👤 Analist: {self.analyst_name}")
        print(f"🏢 Kurum: {self.organization}")
        print(f"\n✅ Tamamlanan Fazlar:")
        
        for phase in self.results["phases"]:
            print(f"   • {phase['phase']}: {len(phase['steps'])} adım")
        
        print(f"\n📁 Oluşturulan Raporlar:")
        for report_type, path in self.results.get("reports", {}).items():
            print(f"   • {report_type}: {path}")
        
        print(f"\n📊 Özet dosyası: {summary_path}")
        
        return self.results
    
    def run(self):
        """Tüm senaryoyu çalıştır"""
        print("\n" + "█" * 70)
        print("  DFIR FORENSICS PROJECT - DEMO SENARYO")
        print("  Şüpheli Yetkisiz Erişim Olayı İncelemesi")
        print("█" * 70)
        print(f"\nTarih: {datetime.now().strftime('%d %B %Y, %H:%M')}")
        print(f"Vaka: {self.case_id}")
        print(f"Analist: {self.analyst_name}")
        
        try:
            self.phase_1_log_collection()
            self.phase_2_evidence_management()
            self.phase_3_network_analysis()
            self.phase_4_gdpr_compliance()
            self.phase_5_data_sovereignty()
            self.phase_6_reporting()
            
            return self.generate_final_summary()
            
        except Exception as e:
            print(f"\n❌ HATA: {e}")
            import traceback
            traceback.print_exc()
            return None


if __name__ == "__main__":
    runner = DFIRScenarioRunner()
    results = runner.run()
