"""
Data Sovereignty Tracker
Veri egemenliği ve lokasyon takibi
"""

import json
from datetime import datetime
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, asdict, field
from pathlib import Path
from enum import Enum


class DataResidency(Enum):
    """Veri yerleşim bölgeleri"""
    EU = "European Union"
    EEA = "European Economic Area"
    US = "United States"
    UK = "United Kingdom"
    TURKEY = "Turkey"
    APAC = "Asia Pacific"
    MIDDLE_EAST = "Middle East"
    OTHER = "Other"


class TransferMechanism(Enum):
    """Veri aktarım mekanizmaları"""
    ADEQUACY_DECISION = "adequacy_decision"      # Yeterlilik kararı
    SCCs = "standard_contractual_clauses"        # Standart sözleşme maddeleri
    BCRs = "binding_corporate_rules"             # Bağlayıcı kurumsal kurallar
    CONSENT = "explicit_consent"                 # Açık rıza
    CONTRACT = "contract_necessity"              # Sözleşme zorunluluğu
    PUBLIC_INTEREST = "public_interest"          # Kamu yararı
    LEGAL_CLAIMS = "legal_claims"                # Hukuki iddialar
    VITAL_INTEREST = "vital_interest"            # Hayati çıkar


@dataclass
class DataLocation:
    """Veri lokasyonu kaydı"""
    location_id: str
    data_type: str
    storage_provider: str
    region: str
    country: str
    residency: str
    data_center: Optional[str]
    encryption_at_rest: bool
    encryption_in_transit: bool
    access_controls: List[str]
    compliance_certifications: List[str]
    created_at: str
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass
class CrossBorderTransfer:
    """Sınır ötesi veri aktarımı kaydı"""
    transfer_id: str
    source_location: str
    destination_location: str
    source_country: str
    destination_country: str
    data_types: List[str]
    transfer_mechanism: str
    legal_basis: str
    started_at: str
    frequency: str                               # one_time, periodic, continuous
    volume_estimate: str
    safeguards: List[str]
    risk_assessment_done: bool
    dpia_required: bool
    dpia_completed: bool
    approved_by: Optional[str] = None
    valid_until: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict:
        return asdict(self)


class DataSovereigntyTracker:
    """
    Data Sovereignty Tracker
    
    Veri egemenliği ve lokasyon takibi:
    - Veri yerleşim konumu izleme
    - Sınır ötesi aktarım kontrolü
    - Yasal gereklilik uyumluluğu
    - Bölgesel düzenleme takibi
    """
    
    # Yeterlilik kararı olan ülkeler (GDPR)
    ADEQUACY_COUNTRIES = [
        "Argentina", "Canada", "Faroe Islands", "Guernsey", "Israel",
        "Isle of Man", "Japan", "Jersey", "New Zealand", "Republic of Korea",
        "Switzerland", "United Kingdom", "Uruguay"
    ]
    
    # Özel düzenleme gerektiren bölgeler
    SPECIAL_REGULATIONS = {
        "Russia": "Data Localization Law - Russian data must be stored in Russia",
        "China": "Cybersecurity Law - Critical data must be stored in China",
        "India": "Personal Data Protection Bill - Sensitive data localization",
        "Brazil": "LGPD - Similar to GDPR with local requirements",
        "Turkey": "KVKK - Turkish data protection law",
        "Saudi Arabia": "PDPL - Personal Data Protection Law",
        "UAE": "PDPL - Data localization for certain sectors"
    }
    
    def __init__(self, db_path: str = "evidence/data_sovereignty.json"):
        """
        Data Sovereignty Tracker'ı başlat
        
        Args:
            db_path: Veritabanı dosya yolu
        """
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        
        self.data_locations: List[DataLocation] = []
        self.transfers: List[CrossBorderTransfer] = []
        self.audit_log: List[Dict] = []
        
        self._load_data()
    
    def _load_data(self):
        """Verileri yükle"""
        if self.db_path.exists():
            try:
                with open(self.db_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    print(f"[+] Data sovereignty veritabanı yüklendi")
            except Exception as e:
                print(f"[!] Veritabanı yükleme hatası: {e}")
    
    def _save_data(self):
        """Verileri kaydet"""
        data = {
            "last_updated": datetime.now().isoformat(),
            "locations": [l.to_dict() for l in self.data_locations],
            "transfers": [t.to_dict() for t in self.transfers],
            "audit_log": self.audit_log[-500:]
        }
        
        with open(self.db_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    
    def _log_audit(self, action: str, details: str):
        """Denetim kaydı"""
        self.audit_log.append({
            "timestamp": datetime.now().isoformat(),
            "action": action,
            "details": details
        })
    
    def register_data_location(self,
                              data_type: str,
                              storage_provider: str,
                              region: str,
                              country: str,
                              data_center: Optional[str] = None,
                              encryption_at_rest: bool = True,
                              encryption_in_transit: bool = True,
                              access_controls: Optional[List[str]] = None,
                              certifications: Optional[List[str]] = None) -> DataLocation:
        """
        Veri lokasyonu kaydet
        
        Args:
            data_type: Veri türü (logs, evidence, backups, etc.)
            storage_provider: Depolama sağlayıcı (AWS, Azure, on-premise, etc.)
            region: Bölge kodu
            country: Ülke
            data_center: Veri merkezi (opsiyonel)
            encryption_at_rest: Durağan şifreleme
            encryption_in_transit: Aktarım şifrelemesi
            access_controls: Erişim kontrolleri
            certifications: Uyumluluk sertifikaları
            
        Returns:
            DataLocation nesnesi
        """
        import os
        
        # Residency belirle
        residency = self._determine_residency(country)
        
        location = DataLocation(
            location_id=f"LOC-{datetime.now().strftime('%Y%m%d%H%M%S')}-{os.urandom(4).hex()}",
            data_type=data_type,
            storage_provider=storage_provider,
            region=region,
            country=country,
            residency=residency,
            data_center=data_center,
            encryption_at_rest=encryption_at_rest,
            encryption_in_transit=encryption_in_transit,
            access_controls=access_controls or ["RBAC", "MFA"],
            compliance_certifications=certifications or [],
            created_at=datetime.now().isoformat()
        )
        
        # Özel düzenleme uyarısı
        if country in self.SPECIAL_REGULATIONS:
            print(f"\n[⚠️ UYARI] {country} için özel düzenleme:")
            print(f"    {self.SPECIAL_REGULATIONS[country]}")
        
        self.data_locations.append(location)
        self._log_audit("LOCATION_REGISTERED", f"Lokasyon: {location.location_id} ({country})")
        self._save_data()
        
        print(f"[+] Veri lokasyonu kaydedildi: {location.location_id}")
        print(f"    Ülke: {country} ({residency})")
        print(f"    Sağlayıcı: {storage_provider}")
        
        return location
    
    def _determine_residency(self, country: str) -> str:
        """Ülkeye göre residency belirle"""
        eu_countries = [
            "Austria", "Belgium", "Bulgaria", "Croatia", "Cyprus", "Czech Republic",
            "Denmark", "Estonia", "Finland", "France", "Germany", "Greece", "Hungary",
            "Ireland", "Italy", "Latvia", "Lithuania", "Luxembourg", "Malta",
            "Netherlands", "Poland", "Portugal", "Romania", "Slovakia", "Slovenia",
            "Spain", "Sweden"
        ]
        
        eea_countries = eu_countries + ["Iceland", "Liechtenstein", "Norway"]
        
        if country in eu_countries:
            return DataResidency.EU.value
        elif country in eea_countries:
            return DataResidency.EEA.value
        elif country == "United States":
            return DataResidency.US.value
        elif country == "United Kingdom":
            return DataResidency.UK.value
        elif country == "Turkey":
            return DataResidency.TURKEY.value
        elif country in ["Japan", "South Korea", "Australia", "Singapore", "Hong Kong"]:
            return DataResidency.APAC.value
        elif country in ["UAE", "Saudi Arabia", "Israel"]:
            return DataResidency.MIDDLE_EAST.value
        else:
            return DataResidency.OTHER.value
    
    def register_cross_border_transfer(self,
                                       source_country: str,
                                       destination_country: str,
                                       data_types: List[str],
                                       transfer_mechanism: TransferMechanism,
                                       legal_basis: str,
                                       frequency: str = "periodic",
                                       volume_estimate: str = "Unknown",
                                       safeguards: Optional[List[str]] = None,
                                       approved_by: Optional[str] = None) -> CrossBorderTransfer:
        """
        Sınır ötesi aktarım kaydet
        
        Args:
            source_country: Kaynak ülke
            destination_country: Hedef ülke
            data_types: Aktarılan veri türleri
            transfer_mechanism: Aktarım mekanizması
            legal_basis: Yasal dayanak
            frequency: Sıklık
            volume_estimate: Hacim tahmini
            safeguards: Koruma önlemleri
            approved_by: Onaylayan
            
        Returns:
            CrossBorderTransfer nesnesi
        """
        import os
        
        # Risk değerlendirmesi
        risk_assessment = self._assess_transfer_risk(source_country, destination_country)
        
        transfer = CrossBorderTransfer(
            transfer_id=f"TRF-{datetime.now().strftime('%Y%m%d%H%M%S')}-{os.urandom(4).hex()}",
            source_location=self._determine_residency(source_country),
            destination_location=self._determine_residency(destination_country),
            source_country=source_country,
            destination_country=destination_country,
            data_types=data_types,
            transfer_mechanism=transfer_mechanism.value,
            legal_basis=legal_basis,
            started_at=datetime.now().isoformat(),
            frequency=frequency,
            volume_estimate=volume_estimate,
            safeguards=safeguards or ["Encryption", "Access Control"],
            risk_assessment_done=True,
            dpia_required=risk_assessment["dpia_required"],
            dpia_completed=False,
            approved_by=approved_by
        )
        
        self.transfers.append(transfer)
        self._log_audit("TRANSFER_REGISTERED", 
                       f"Aktarım: {source_country} -> {destination_country}")
        self._save_data()
        
        print(f"\n[+] Sınır ötesi aktarım kaydedildi: {transfer.transfer_id}")
        print(f"    Yön: {source_country} → {destination_country}")
        print(f"    Mekanizma: {transfer_mechanism.value}")
        
        # Risk uyarıları
        if risk_assessment["warnings"]:
            print(f"\n[⚠️ UYARILAR]")
            for warning in risk_assessment["warnings"]:
                print(f"    - {warning}")
        
        if transfer.dpia_required:
            print(f"\n[📋] DPIA (Veri Koruma Etki Değerlendirmesi) gerekli!")
        
        return transfer
    
    def _assess_transfer_risk(self, source: str, destination: str) -> Dict[str, Any]:
        """Aktarım riskini değerlendir"""
        result = {
            "risk_level": "LOW",
            "dpia_required": False,
            "warnings": [],
            "recommendations": []
        }
        
        # EU'dan dışarı aktarım
        source_residency = self._determine_residency(source)
        dest_residency = self._determine_residency(destination)
        
        if source_residency in [DataResidency.EU.value, DataResidency.EEA.value]:
            if dest_residency not in [DataResidency.EU.value, DataResidency.EEA.value]:
                # Yeterlilik kararı var mı?
                if destination not in self.ADEQUACY_COUNTRIES:
                    result["risk_level"] = "HIGH"
                    result["dpia_required"] = True
                    result["warnings"].append(
                        f"{destination} için yeterlilik kararı yok. Ek koruma önlemleri gerekli."
                    )
                    result["recommendations"].append(
                        "Standart Sözleşme Maddeleri (SCCs) kullanılmalı"
                    )
        
        # Özel düzenleme olan ülkeler
        if destination in self.SPECIAL_REGULATIONS:
            result["warnings"].append(
                f"{destination}: {self.SPECIAL_REGULATIONS[destination]}"
            )
            result["risk_level"] = "MEDIUM" if result["risk_level"] == "LOW" else result["risk_level"]
        
        return result
    
    def check_transfer_compliance(self, transfer_id: str) -> Dict[str, Any]:
        """Aktarım uyumluluğunu kontrol et"""
        transfer = next((t for t in self.transfers if t.transfer_id == transfer_id), None)
        
        if not transfer:
            return {"error": "Aktarım bulunamadı"}
        
        result = {
            "transfer_id": transfer_id,
            "compliant": True,
            "issues": [],
            "recommendations": []
        }
        
        # DPIA kontrolü
        if transfer.dpia_required and not transfer.dpia_completed:
            result["compliant"] = False
            result["issues"].append("DPIA tamamlanmamış")
        
        # Onay kontrolü
        if not transfer.approved_by:
            result["issues"].append("Aktarım onayı yok")
        
        # Geçerlilik süresi
        if transfer.valid_until:
            valid_date = datetime.fromisoformat(transfer.valid_until)
            if datetime.now() > valid_date:
                result["compliant"] = False
                result["issues"].append("Aktarım geçerlilik süresi dolmuş")
        
        # Koruma önlemleri
        if len(transfer.safeguards) < 2:
            result["recommendations"].append("Ek koruma önlemleri eklenebilir")
        
        return result
    
    def get_data_map(self) -> Dict[str, Any]:
        """Veri haritası oluştur"""
        location_map = {}
        
        for loc in self.data_locations:
            country = loc.country
            if country not in location_map:
                location_map[country] = {
                    "residency": loc.residency,
                    "data_types": [],
                    "providers": [],
                    "location_count": 0
                }
            
            location_map[country]["data_types"].extend(
                [loc.data_type] if loc.data_type not in location_map[country]["data_types"] else []
            )
            if loc.storage_provider not in location_map[country]["providers"]:
                location_map[country]["providers"].append(loc.storage_provider)
            location_map[country]["location_count"] += 1
        
        # Aktarım akışları
        transfer_flows = []
        for transfer in self.transfers:
            transfer_flows.append({
                "from": transfer.source_country,
                "to": transfer.destination_country,
                "mechanism": transfer.transfer_mechanism,
                "data_types": transfer.data_types
            })
        
        return {
            "generated_at": datetime.now().isoformat(),
            "locations": location_map,
            "transfer_flows": transfer_flows,
            "total_locations": len(self.data_locations),
            "total_transfers": len(self.transfers)
        }
    
    def generate_sovereignty_report(self) -> Dict[str, Any]:
        """Veri egemenliği raporu"""
        data_map = self.get_data_map()
        
        # Uyumluluk kontrolü
        compliance_issues = []
        for transfer in self.transfers:
            check = self.check_transfer_compliance(transfer.transfer_id)
            if not check.get("compliant", True):
                compliance_issues.append({
                    "transfer_id": transfer.transfer_id,
                    "issues": check.get("issues", [])
                })
        
        report = {
            "report_time": datetime.now().isoformat(),
            "summary": {
                "total_locations": len(self.data_locations),
                "total_transfers": len(self.transfers),
                "countries_involved": len(data_map["locations"]),
                "compliance_issues": len(compliance_issues)
            },
            "data_distribution": data_map["locations"],
            "transfer_flows": data_map["transfer_flows"],
            "compliance_issues": compliance_issues,
            "regulatory_notes": [
                {
                    "country": country,
                    "regulation": reg
                }
                for country, reg in self.SPECIAL_REGULATIONS.items()
                if country in data_map["locations"]
            ],
            "recommendations": self._generate_sovereignty_recommendations(data_map)
        }
        
        return report
    
    def _generate_sovereignty_recommendations(self, data_map: Dict) -> List[str]:
        """Egemenlik önerileri"""
        recommendations = []
        
        # EU dışı depolama
        non_eu = [c for c, d in data_map["locations"].items() 
                 if d["residency"] not in [DataResidency.EU.value, DataResidency.EEA.value]]
        
        if non_eu:
            recommendations.append(
                f"EU/EEA dışında veri bulunan ülkeler: {', '.join(non_eu)}. "
                "GDPR Madde 44-49 uyumluluğunu doğrulayın."
            )
        
        # Özel düzenleme ülkeleri
        special = [c for c in data_map["locations"].keys() 
                  if c in self.SPECIAL_REGULATIONS]
        
        if special:
            recommendations.append(
                f"Özel düzenleme gerektiren ülkeler: {', '.join(special)}. "
                "Yerel mevzuat gerekliliklerini kontrol edin."
            )
        
        return recommendations
