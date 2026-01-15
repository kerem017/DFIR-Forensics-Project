"""
GDPR Compliance
GDPR uyumluluk kontrolü ve raporlaması
"""

import json
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, asdict, field
from pathlib import Path
from enum import Enum


class DataCategory(Enum):
    """GDPR veri kategorileri"""
    PERSONAL = "personal"                    # Temel kişisel veri
    SENSITIVE = "sensitive"                  # Özel kategori (sağlık, din, vb.)
    BIOMETRIC = "biometric"                  # Biyometrik veri
    GENETIC = "genetic"                      # Genetik veri
    LOCATION = "location"                    # Konum verisi
    FINANCIAL = "financial"                  # Finansal veri
    BEHAVIORAL = "behavioral"                # Davranışsal veri
    COMMUNICATION = "communication"          # İletişim verisi
    PROFESSIONAL = "professional"            # Mesleki veri


class LegalBasis(Enum):
    """GDPR yasal dayanaklar"""
    CONSENT = "consent"                      # Açık rıza (Madde 6(1)(a))
    CONTRACT = "contract"                    # Sözleşme (Madde 6(1)(b))
    LEGAL_OBLIGATION = "legal_obligation"    # Yasal yükümlülük (Madde 6(1)(c))
    VITAL_INTEREST = "vital_interest"        # Hayati çıkar (Madde 6(1)(d))
    PUBLIC_TASK = "public_task"              # Kamu görevi (Madde 6(1)(e))
    LEGITIMATE_INTEREST = "legitimate_interest"  # Meşru menfaat (Madde 6(1)(f))


@dataclass
class PersonalDataRecord:
    """Kişisel veri kaydı"""
    record_id: str
    data_subject_id: str                     # Veri sahibi ID (pseudonymized)
    data_category: str
    data_fields: List[str]
    legal_basis: str
    purpose: str
    collected_at: str
    retention_period_days: int
    source: str
    recipients: List[str]
    cross_border_transfer: bool
    transfer_destination: Optional[str] = None
    encryption_status: bool = True
    anonymized: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict:
        return asdict(self)
    
    def is_expired(self) -> bool:
        """Saklama süresi dolmuş mu?"""
        collected = datetime.fromisoformat(self.collected_at)
        expiry = collected + timedelta(days=self.retention_period_days)
        return datetime.now() > expiry


@dataclass
class DataBreachRecord:
    """Veri ihlali kaydı"""
    breach_id: str
    discovered_at: str
    reported_at: Optional[str]
    breach_type: str                         # unauthorized_access, data_loss, etc.
    affected_records: int
    affected_categories: List[str]
    risk_level: str                          # LOW, MEDIUM, HIGH, CRITICAL
    description: str
    root_cause: str
    remediation_actions: List[str]
    notified_authority: bool
    notified_subjects: bool
    notification_details: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict:
        return asdict(self)
    
    def is_reportable(self) -> bool:
        """72 saat içinde bildirilmeli mi?"""
        return self.risk_level in ["HIGH", "CRITICAL"]


class GDPRCompliance:
    """
    GDPR Compliance Manager
    
    GDPR uyumluluk kontrolü ve raporlaması:
    - Veri envanteri yönetimi
    - Yasal dayanak kontrolü
    - Saklama süresi takibi
    - İhlal bildirimi
    - Veri sahibi hakları
    - Denetim kaydı
    """
    
    # GDPR Maddeleri referansları
    GDPR_ARTICLES = {
        "article_5": "İşleme ilkeleri",
        "article_6": "İşlemenin hukuka uygunluğu",
        "article_7": "Rıza koşulları",
        "article_9": "Özel kategoriler",
        "article_12": "Şeffaflık",
        "article_13": "Bilgilendirme (doğrudan toplama)",
        "article_14": "Bilgilendirme (dolaylı toplama)",
        "article_15": "Erişim hakkı",
        "article_16": "Düzeltme hakkı",
        "article_17": "Silme hakkı (unutulma)",
        "article_18": "İşlemenin kısıtlanması",
        "article_20": "Veri taşınabilirliği",
        "article_21": "İtiraz hakkı",
        "article_22": "Otomatik karar alma",
        "article_25": "Tasarımdan gizlilik",
        "article_30": "İşleme faaliyetleri kaydı",
        "article_32": "İşleme güvenliği",
        "article_33": "İhlal bildirimi (otorite)",
        "article_34": "İhlal bildirimi (veri sahibi)",
        "article_35": "Etki değerlendirmesi (DPIA)",
        "article_44": "Aktarım genel ilkeleri",
    }
    
    # 72 saatlik bildirim süresi (saniye)
    BREACH_NOTIFICATION_DEADLINE = 72 * 60 * 60
    
    def __init__(self, db_path: str = "evidence/gdpr_compliance.json",
                 organization: str = "Organization"):
        """
        GDPR Compliance Manager'ı başlat
        
        Args:
            db_path: Veritabanı dosya yolu
            organization: Organizasyon adı
        """
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.organization = organization
        
        # Veri yapıları
        self.data_records: List[PersonalDataRecord] = []
        self.breach_records: List[DataBreachRecord] = []
        self.consent_records: Dict[str, Dict] = {}
        self.audit_log: List[Dict] = []
        
        self._load_data()
    
    def _load_data(self):
        """Verileri yükle"""
        if self.db_path.exists():
            try:
                with open(self.db_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    # Basit yükleme - gerçek uygulamada deserialize edilmeli
                    print(f"[+] GDPR veritabanı yüklendi: {self.db_path}")
            except Exception as e:
                print(f"[!] Veritabanı yükleme hatası: {e}")
    
    def _save_data(self):
        """Verileri kaydet"""
        data = {
            "organization": self.organization,
            "last_updated": datetime.now().isoformat(),
            "data_records": [r.to_dict() for r in self.data_records],
            "breach_records": [r.to_dict() for r in self.breach_records],
            "consent_records": self.consent_records,
            "audit_log": self.audit_log[-1000:]  # Son 1000 kayıt
        }
        
        with open(self.db_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    
    def _log_audit(self, action: str, details: str, user: str = "System"):
        """Denetim kaydı ekle"""
        self.audit_log.append({
            "timestamp": datetime.now().isoformat(),
            "action": action,
            "details": details,
            "user": user
        })
    
    def register_data_processing(self,
                                data_subject_id: str,
                                data_category: DataCategory,
                                data_fields: List[str],
                                legal_basis: LegalBasis,
                                purpose: str,
                                retention_days: int,
                                source: str,
                                recipients: Optional[List[str]] = None,
                                cross_border: bool = False,
                                destination: Optional[str] = None) -> PersonalDataRecord:
        """
        Kişisel veri işleme kaydı oluştur
        
        Args:
            data_subject_id: Veri sahibi ID (pseudonymized)
            data_category: Veri kategorisi
            data_fields: İşlenen alanlar
            legal_basis: Yasal dayanak
            purpose: İşleme amacı
            retention_days: Saklama süresi (gün)
            source: Veri kaynağı
            recipients: Veri alıcıları
            cross_border: Sınır ötesi aktarım var mı
            destination: Aktarım hedefi ülke
            
        Returns:
            PersonalDataRecord nesnesi
        """
        import os
        
        record = PersonalDataRecord(
            record_id=f"PDR-{datetime.now().strftime('%Y%m%d%H%M%S')}-{os.urandom(4).hex()}",
            data_subject_id=data_subject_id,
            data_category=data_category.value,
            data_fields=data_fields,
            legal_basis=legal_basis.value,
            purpose=purpose,
            collected_at=datetime.now().isoformat(),
            retention_period_days=retention_days,
            source=source,
            recipients=recipients or [],
            cross_border_transfer=cross_border,
            transfer_destination=destination
        )
        
        self.data_records.append(record)
        self._log_audit("DATA_REGISTERED", f"Veri kaydı: {record.record_id}")
        self._save_data()
        
        print(f"[+] Veri işleme kaydı oluşturuldu: {record.record_id}")
        
        return record
    
    def record_consent(self, data_subject_id: str,
                      purpose: str,
                      consent_given: bool,
                      consent_method: str = "electronic",
                      consent_text: Optional[str] = None) -> Dict:
        """
        Rıza kaydı oluştur
        
        Args:
            data_subject_id: Veri sahibi ID
            purpose: Rıza amacı
            consent_given: Rıza verildi mi
            consent_method: Rıza alma yöntemi
            consent_text: Rıza metni
            
        Returns:
            Rıza kaydı
        """
        consent = {
            "consent_id": f"CON-{datetime.now().strftime('%Y%m%d%H%M%S')}",
            "data_subject_id": data_subject_id,
            "purpose": purpose,
            "consent_given": consent_given,
            "consent_method": consent_method,
            "consent_text": consent_text,
            "timestamp": datetime.now().isoformat(),
            "withdrawn": False,
            "withdrawn_at": None
        }
        
        key = f"{data_subject_id}_{purpose}"
        self.consent_records[key] = consent
        
        self._log_audit("CONSENT_RECORDED", 
                       f"Rıza {'verildi' if consent_given else 'verilmedi'}: {purpose}")
        self._save_data()
        
        return consent
    
    def withdraw_consent(self, data_subject_id: str, purpose: str) -> bool:
        """Rızayı geri çek"""
        key = f"{data_subject_id}_{purpose}"
        
        if key in self.consent_records:
            self.consent_records[key]["withdrawn"] = True
            self.consent_records[key]["withdrawn_at"] = datetime.now().isoformat()
            
            self._log_audit("CONSENT_WITHDRAWN", f"Rıza geri çekildi: {purpose}")
            self._save_data()
            
            print(f"[+] Rıza geri çekildi: {data_subject_id} - {purpose}")
            return True
        
        return False
    
    def report_breach(self,
                     breach_type: str,
                     affected_records: int,
                     affected_categories: List[DataCategory],
                     risk_level: str,
                     description: str,
                     root_cause: str,
                     remediation_actions: List[str]) -> DataBreachRecord:
        """
        Veri ihlali bildir
        
        GDPR Madde 33/34 uyarınca 72 saat içinde yetkili otoriteye bildirilmelidir.
        
        Args:
            breach_type: İhlal türü
            affected_records: Etkilenen kayıt sayısı
            affected_categories: Etkilenen veri kategorileri
            risk_level: Risk seviyesi
            description: İhlal açıklaması
            root_cause: Kök neden
            remediation_actions: Düzeltici önlemler
            
        Returns:
            DataBreachRecord nesnesi
        """
        import os
        
        breach = DataBreachRecord(
            breach_id=f"BRH-{datetime.now().strftime('%Y%m%d%H%M%S')}-{os.urandom(4).hex()}",
            discovered_at=datetime.now().isoformat(),
            reported_at=None,
            breach_type=breach_type,
            affected_records=affected_records,
            affected_categories=[c.value for c in affected_categories],
            risk_level=risk_level,
            description=description,
            root_cause=root_cause,
            remediation_actions=remediation_actions,
            notified_authority=False,
            notified_subjects=False
        )
        
        self.breach_records.append(breach)
        self._log_audit("BREACH_REPORTED", f"İhlal kaydı: {breach.breach_id}")
        self._save_data()
        
        # Uyarı mesajları
        print(f"\n[🚨 VERİ İHLALİ BİLDİRİLDİ]")
        print(f"    ID: {breach.breach_id}")
        print(f"    Risk: {risk_level}")
        print(f"    Etkilenen kayıt: {affected_records}")
        
        if breach.is_reportable():
            deadline = datetime.now() + timedelta(hours=72)
            print(f"\n    ⚠️ GDPR Madde 33 uyarınca {deadline.isoformat()} tarihine kadar")
            print(f"       yetkili otoriteye bildirilmelidir!")
        
        return breach
    
    def check_retention_compliance(self) -> Dict[str, Any]:
        """
        Saklama süresi uyumluluk kontrolü
        
        Returns:
            Kontrol sonuçları
        """
        results = {
            "check_time": datetime.now().isoformat(),
            "total_records": len(self.data_records),
            "expired_records": [],
            "expiring_soon": [],  # 30 gün içinde
            "compliant": 0
        }
        
        for record in self.data_records:
            if record.is_expired():
                results["expired_records"].append({
                    "record_id": record.record_id,
                    "data_subject_id": record.data_subject_id,
                    "expired_at": (datetime.fromisoformat(record.collected_at) + 
                                  timedelta(days=record.retention_period_days)).isoformat()
                })
            else:
                expiry = (datetime.fromisoformat(record.collected_at) + 
                         timedelta(days=record.retention_period_days))
                days_remaining = (expiry - datetime.now()).days
                
                if days_remaining <= 30:
                    results["expiring_soon"].append({
                        "record_id": record.record_id,
                        "days_remaining": days_remaining
                    })
                else:
                    results["compliant"] += 1
        
        # Özet
        expired_count = len(results["expired_records"])
        if expired_count > 0:
            print(f"\n[⚠️ UYARI] {expired_count} kayıt saklama süresini aşmış!")
            print(f"    GDPR Madde 5(1)(e) - Saklama süresi sınırlaması ihlali")
        
        return results
    
    def handle_data_subject_request(self,
                                   request_type: str,
                                   data_subject_id: str,
                                   handler: str) -> Dict[str, Any]:
        """
        Veri sahibi talebi işle
        
        GDPR Madde 15-22 kapsamındaki haklar:
        - access: Erişim hakkı
        - rectification: Düzeltme hakkı
        - erasure: Silme hakkı (unutulma)
        - restriction: Kısıtlama hakkı
        - portability: Taşınabilirlik hakkı
        - objection: İtiraz hakkı
        
        Args:
            request_type: Talep türü
            data_subject_id: Veri sahibi ID
            handler: Talebi işleyen kişi
            
        Returns:
            Talep sonucu
        """
        import os
        
        request_id = f"DSR-{datetime.now().strftime('%Y%m%d%H%M%S')}-{os.urandom(4).hex()}"
        
        result = {
            "request_id": request_id,
            "request_type": request_type,
            "data_subject_id": data_subject_id,
            "received_at": datetime.now().isoformat(),
            "handler": handler,
            "deadline": (datetime.now() + timedelta(days=30)).isoformat(),  # 1 ay
            "status": "processing",
            "affected_records": [],
            "actions_taken": []
        }
        
        # İlgili kayıtları bul
        subject_records = [r for r in self.data_records 
                         if r.data_subject_id == data_subject_id]
        
        if request_type == "access":
            # Madde 15 - Erişim hakkı
            result["response_data"] = [r.to_dict() for r in subject_records]
            result["actions_taken"].append("Veri kopyası hazırlandı")
            result["gdpr_article"] = "Article 15"
            
        elif request_type == "erasure":
            # Madde 17 - Silme hakkı
            for record in subject_records:
                record.anonymized = True
                result["affected_records"].append(record.record_id)
            result["actions_taken"].append(f"{len(subject_records)} kayıt anonimleştirildi")
            result["gdpr_article"] = "Article 17"
            
        elif request_type == "portability":
            # Madde 20 - Taşınabilirlik hakkı
            export_data = [r.to_dict() for r in subject_records]
            result["export_format"] = "JSON"
            result["response_data"] = export_data
            result["actions_taken"].append("Veri dışa aktarımı hazırlandı")
            result["gdpr_article"] = "Article 20"
            
        elif request_type == "rectification":
            # Madde 16 - Düzeltme hakkı
            result["actions_taken"].append("Düzeltme talebi alındı, güncelleme bekleniyor")
            result["gdpr_article"] = "Article 16"
            
        elif request_type == "restriction":
            # Madde 18 - Kısıtlama hakkı
            for record in subject_records:
                record.metadata["processing_restricted"] = True
            result["actions_taken"].append("İşleme kısıtlandı")
            result["gdpr_article"] = "Article 18"
            
        elif request_type == "objection":
            # Madde 21 - İtiraz hakkı
            result["actions_taken"].append("İtiraz kaydedildi, değerlendirme bekleniyor")
            result["gdpr_article"] = "Article 21"
        
        result["status"] = "completed"
        result["completed_at"] = datetime.now().isoformat()
        
        self._log_audit(f"DSR_{request_type.upper()}", 
                       f"Talep işlendi: {request_id}", handler)
        self._save_data()
        
        print(f"\n[+] Veri sahibi talebi işlendi")
        print(f"    Request ID: {request_id}")
        print(f"    Tür: {request_type} ({result.get('gdpr_article', 'N/A')})")
        print(f"    Etkilenen kayıt: {len(subject_records)}")
        
        return result
    
    def generate_compliance_report(self) -> Dict[str, Any]:
        """
        GDPR uyumluluk raporu oluştur
        
        Returns:
            Uyumluluk raporu
        """
        retention_check = self.check_retention_compliance()
        
        report = {
            "report_time": datetime.now().isoformat(),
            "organization": self.organization,
            "report_period": "Current Status",
            
            "summary": {
                "total_data_records": len(self.data_records),
                "total_breach_records": len(self.breach_records),
                "active_consents": sum(1 for c in self.consent_records.values() 
                                      if c["consent_given"] and not c["withdrawn"]),
                "compliance_score": self._calculate_compliance_score()
            },
            
            "data_inventory": {
                "by_category": self._group_by_category(),
                "by_legal_basis": self._group_by_legal_basis(),
                "cross_border_transfers": sum(1 for r in self.data_records 
                                             if r.cross_border_transfer)
            },
            
            "retention_compliance": retention_check,
            
            "breach_summary": {
                "total_breaches": len(self.breach_records),
                "high_risk": sum(1 for b in self.breach_records 
                               if b.risk_level in ["HIGH", "CRITICAL"]),
                "pending_notification": sum(1 for b in self.breach_records 
                                           if not b.notified_authority and b.is_reportable())
            },
            
            "recommendations": self._generate_recommendations()
        }
        
        return report
    
    def _calculate_compliance_score(self) -> float:
        """Uyumluluk skoru hesapla (0-100)"""
        score = 100.0
        
        # Süresi dolmuş kayıtlar (-5 puan her biri)
        expired = sum(1 for r in self.data_records if r.is_expired())
        score -= min(expired * 5, 30)
        
        # Bildirilmemiş ihlaller (-20 puan)
        unreported = sum(1 for b in self.breach_records 
                        if not b.notified_authority and b.is_reportable())
        score -= min(unreported * 20, 40)
        
        # Şifrelenmemiş veriler (-10 puan)
        unencrypted = sum(1 for r in self.data_records if not r.encryption_status)
        score -= min(unencrypted * 10, 20)
        
        return max(0, score)
    
    def _group_by_category(self) -> Dict[str, int]:
        """Kategoriye göre grupla"""
        groups = {}
        for record in self.data_records:
            groups[record.data_category] = groups.get(record.data_category, 0) + 1
        return groups
    
    def _group_by_legal_basis(self) -> Dict[str, int]:
        """Yasal dayanağa göre grupla"""
        groups = {}
        for record in self.data_records:
            groups[record.legal_basis] = groups.get(record.legal_basis, 0) + 1
        return groups
    
    def _generate_recommendations(self) -> List[str]:
        """Öneriler oluştur"""
        recommendations = []
        
        expired = sum(1 for r in self.data_records if r.is_expired())
        if expired > 0:
            recommendations.append(
                f"🔴 {expired} kayıt saklama süresini aşmış. GDPR Madde 5(1)(e) uyarınca silinmeli."
            )
        
        unreported = sum(1 for b in self.breach_records 
                        if not b.notified_authority and b.is_reportable())
        if unreported > 0:
            recommendations.append(
                f"🔴 {unreported} yüksek riskli ihlal bildirilmemiş. GDPR Madde 33 uyarınca 72 saat içinde bildirilmeli."
            )
        
        unencrypted = sum(1 for r in self.data_records if not r.encryption_status)
        if unencrypted > 0:
            recommendations.append(
                f"🟡 {unencrypted} kayıt şifrelenmemiş. GDPR Madde 32 uyarınca şifreleme önerilir."
            )
        
        cross_border = sum(1 for r in self.data_records if r.cross_border_transfer)
        if cross_border > 0:
            recommendations.append(
                f"🟡 {cross_border} kayıt sınır ötesi aktarıma tabi. GDPR Madde 44-49 uyumluluk kontrolü yapılmalı."
            )
        
        if not recommendations:
            recommendations.append("✅ Mevcut durumda kritik uyumluluk sorunu tespit edilmedi.")
        
        return recommendations
