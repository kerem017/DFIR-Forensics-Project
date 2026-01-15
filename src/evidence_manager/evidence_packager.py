"""
Evidence Packager
Delil paketleme ve arşivleme
"""

import json
import os
import shutil
import tarfile
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any

from .hash_calculator import HashCalculator, HashAlgorithm
from .chain_of_custody import ChainOfCustody, EvidenceItem, CustodyAction


class EvidencePackager:
    """
    Evidence Packager
    
    Dijital delilleri standart formatta paketler:
    - Hash doğrulaması
    - Metadata
    - Chain of custody
    - Sıkıştırma ve şifreleme
    """
    
    PACKAGE_VERSION = "1.0"
    
    def __init__(self, output_dir: str = "evidence",
                 custody_manager: Optional[ChainOfCustody] = None):
        """
        Evidence Packager'ı başlat
        
        Args:
            output_dir: Paket çıktı dizini
            custody_manager: Chain of Custody manager
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.custody = custody_manager or ChainOfCustody(
            str(self.output_dir / "chain_of_custody.db")
        )
        self.hash_calc = HashCalculator()
    
    def create_evidence_package(self,
                               source_path: str,
                               case_id: str,
                               description: str,
                               evidence_type: str,
                               handler_name: str,
                               handler_title: str = "Forensic Analyst",
                               location: str = "Lab",
                               package_format: str = "zip",
                               include_report: bool = True) -> Dict[str, Any]:
        """
        Delil paketi oluştur
        
        Args:
            source_path: Kaynak dosya/dizin yolu
            case_id: Dava ID'si
            description: Delil açıklaması
            evidence_type: Delil türü
            handler_name: Paketi oluşturan kişi
            handler_title: Unvan
            location: Lokasyon
            package_format: Paket formatı (zip, tar, tar.gz)
            include_report: Rapor dahil edilsin mi
            
        Returns:
            Paket bilgileri dictionary'si
        """
        source = Path(source_path)
        
        if not source.exists():
            raise FileNotFoundError(f"Kaynak bulunamadı: {source}")
        
        # Evidence ID oluştur
        evidence_id = f"EVD-{case_id}-{datetime.now().strftime('%Y%m%d%H%M%S')}-{os.urandom(4).hex()}"
        
        print(f"\n[*] Delil paketi oluşturuluyor...")
        print(f"    Evidence ID: {evidence_id}")
        print(f"    Kaynak: {source}")
        
        # Hash hesapla
        print("[*] Hash hesaplanıyor...")
        if source.is_file():
            hashes = self.hash_calc.calculate_multiple_hashes(source)
            file_size = source.stat().st_size
            file_name = source.name
        else:
            # Dizin için geçici arşiv oluştur ve hash'le
            temp_archive = self.output_dir / f"temp_{evidence_id}.tar"
            with tarfile.open(temp_archive, "w") as tar:
                tar.add(source, arcname=source.name)
            hashes = self.hash_calc.calculate_multiple_hashes(temp_archive)
            file_size = temp_archive.stat().st_size
            file_name = source.name
            temp_archive.unlink()
        
        primary_hash = hashes.get("sha256", list(hashes.values())[0])
        
        # Evidence kaydı oluştur
        evidence = EvidenceItem(
            evidence_id=evidence_id,
            case_id=case_id,
            description=description,
            evidence_type=evidence_type,
            source_location=str(source.absolute()),
            collected_at=datetime.now().isoformat(),
            collected_by=handler_name,
            original_hash=primary_hash.hash_value,
            hash_algorithm="SHA-256",
            file_size=file_size,
            file_name=file_name,
            metadata={
                "hashes": {k: v.hash_value for k, v in hashes.items()},
                "package_version": self.PACKAGE_VERSION
            }
        )
        
        # Chain of Custody'ye kaydet
        self.custody.register_evidence(
            evidence=evidence,
            handler_name=handler_name,
            handler_title=handler_title,
            location=location
        )
        
        # Paket dizini oluştur
        package_dir = self.output_dir / evidence_id
        package_dir.mkdir(exist_ok=True)
        
        # Delil dosyalarını kopyala
        evidence_dir = package_dir / "evidence"
        evidence_dir.mkdir(exist_ok=True)
        
        if source.is_file():
            shutil.copy2(source, evidence_dir / source.name)
        else:
            shutil.copytree(source, evidence_dir / source.name)
        
        # Metadata dosyası
        metadata = {
            "package_version": self.PACKAGE_VERSION,
            "evidence_id": evidence_id,
            "case_id": case_id,
            "description": description,
            "evidence_type": evidence_type,
            "created_at": datetime.now().isoformat(),
            "created_by": handler_name,
            "source_path": str(source.absolute()),
            "hashes": {k: v.hash_value for k, v in hashes.items()},
            "file_size": file_size,
            "file_name": file_name
        }
        
        metadata_file = package_dir / "metadata.json"
        with open(metadata_file, 'w', encoding='utf-8') as f:
            json.dump(metadata, f, indent=2, ensure_ascii=False)
        
        # Hash manifest
        manifest_file = package_dir / "hashes.txt"
        with open(manifest_file, 'w', encoding='utf-8') as f:
            f.write(f"Evidence Package Hash Manifest\n")
            f.write(f"Evidence ID: {evidence_id}\n")
            f.write(f"Created: {datetime.now().isoformat()}\n")
            f.write("=" * 50 + "\n\n")
            for algo, result in hashes.items():
                f.write(f"{algo.upper()}: {result.hash_value}\n")
        
        # Rapor oluştur
        if include_report:
            report = self.custody.generate_custody_report(evidence_id, "html")
            report_file = package_dir / "custody_report.html"
            with open(report_file, 'w', encoding='utf-8') as f:
                f.write(report)
            
            text_report = self.custody.generate_custody_report(evidence_id, "text")
            text_report_file = package_dir / "custody_report.txt"
            with open(text_report_file, 'w', encoding='utf-8') as f:
                f.write(text_report)
        
        # README
        readme = self._generate_readme(evidence_id, case_id, description)
        readme_file = package_dir / "README.txt"
        with open(readme_file, 'w', encoding='utf-8') as f:
            f.write(readme)
        
        # Paketleme
        print(f"[*] Paket oluşturuluyor ({package_format})...")
        
        if package_format == "zip":
            package_file = self._create_zip_package(package_dir, evidence_id)
        elif package_format == "tar":
            package_file = self._create_tar_package(package_dir, evidence_id, compress=False)
        else:  # tar.gz
            package_file = self._create_tar_package(package_dir, evidence_id, compress=True)
        
        # Paket hash'i
        package_hash = self.hash_calc.calculate_file_hash(package_file, HashAlgorithm.SHA256)
        
        # Hash dosyası
        hash_file = Path(str(package_file) + ".sha256")
        with open(hash_file, 'w') as f:
            f.write(f"{package_hash.hash_value}  {package_file.name}")
        
        # Custody kaydı - paketleme
        self.custody.add_custody_record(
            evidence_id=evidence_id,
            action=CustodyAction.STORED,
            handler_name=handler_name,
            handler_title=handler_title,
            location=location,
            description=f"Delil paketlendi: {package_file.name}",
            hash_before=primary_hash.hash_value,
            hash_after=package_hash.hash_value
        )
        
        # Geçici dizini temizle
        shutil.rmtree(package_dir)
        
        result = {
            "evidence_id": evidence_id,
            "package_file": str(package_file),
            "package_hash": package_hash.hash_value,
            "hash_file": str(hash_file),
            "original_hash": primary_hash.hash_value,
            "case_id": case_id,
            "file_size": package_file.stat().st_size
        }
        
        print(f"\n[✓] Delil paketi oluşturuldu!")
        print(f"    Paket: {package_file}")
        print(f"    Hash: {package_hash.hash_value}")
        
        return result
    
    def _create_zip_package(self, source_dir: Path, evidence_id: str) -> Path:
        """ZIP paketi oluştur"""
        package_file = self.output_dir / f"{evidence_id}.zip"
        
        with zipfile.ZipFile(package_file, 'w', zipfile.ZIP_DEFLATED) as zipf:
            for file_path in source_dir.rglob('*'):
                if file_path.is_file():
                    arcname = file_path.relative_to(source_dir)
                    zipf.write(file_path, arcname)
        
        return package_file
    
    def _create_tar_package(self, source_dir: Path, evidence_id: str,
                           compress: bool = True) -> Path:
        """TAR paketi oluştur"""
        ext = ".tar.gz" if compress else ".tar"
        mode = "w:gz" if compress else "w"
        package_file = self.output_dir / f"{evidence_id}{ext}"
        
        with tarfile.open(package_file, mode) as tar:
            tar.add(source_dir, arcname=evidence_id)
        
        return package_file
    
    def verify_package(self, package_path: str,
                      expected_hash: Optional[str] = None) -> Dict[str, Any]:
        """
        Delil paketini doğrula
        
        Args:
            package_path: Paket dosya yolu
            expected_hash: Beklenen hash (opsiyonel)
            
        Returns:
            Doğrulama sonucu
        """
        package_file = Path(package_path)
        
        if not package_file.exists():
            return {"valid": False, "error": "Paket dosyası bulunamadı"}
        
        result = {
            "package_file": str(package_file),
            "valid": True,
            "issues": []
        }
        
        # Paket hash kontrolü
        current_hash = self.hash_calc.calculate_file_hash(
            package_file, HashAlgorithm.SHA256
        )
        result["current_hash"] = current_hash.hash_value
        
        if expected_hash:
            if current_hash.hash_value.lower() != expected_hash.lower():
                result["valid"] = False
                result["issues"].append("Paket hash'i eşleşmiyor!")
                result["expected_hash"] = expected_hash
        
        # .sha256 dosyasını kontrol et
        hash_file = Path(str(package_file) + ".sha256")
        if hash_file.exists():
            with open(hash_file, 'r') as f:
                content = f.read().strip()
                stored_hash = content.split()[0]
                
                if current_hash.hash_value.lower() != stored_hash.lower():
                    result["valid"] = False
                    result["issues"].append("SHA256 dosyasındaki hash eşleşmiyor!")
        
        # İçerik kontrolü
        try:
            if package_file.suffix == '.zip':
                with zipfile.ZipFile(package_file, 'r') as zipf:
                    namelist = zipf.namelist()
                    result["contents"] = namelist
                    
                    # metadata.json kontrolü
                    if not any('metadata.json' in n for n in namelist):
                        result["issues"].append("metadata.json bulunamadı")
                    
                    # evidence dizini kontrolü
                    if not any('evidence/' in n for n in namelist):
                        result["issues"].append("evidence/ dizini bulunamadı")
            
            else:  # tar/tar.gz
                mode = "r:gz" if package_file.suffix == '.gz' else "r"
                with tarfile.open(package_file, mode) as tar:
                    namelist = tar.getnames()
                    result["contents"] = namelist
        
        except Exception as e:
            result["valid"] = False
            result["issues"].append(f"Paket açılamadı: {e}")
        
        if result["valid"]:
            print(f"[✓] Paket doğrulaması başarılı: {package_file.name}")
        else:
            print(f"[✗] Paket doğrulaması BAŞARISIZ: {package_file.name}")
            for issue in result["issues"]:
                print(f"    - {issue}")
        
        return result
    
    def extract_package(self, package_path: str,
                       output_dir: Optional[str] = None,
                       handler_name: str = "System") -> Dict[str, Any]:
        """
        Delil paketini çıkar
        
        Args:
            package_path: Paket dosya yolu
            output_dir: Çıktı dizini
            handler_name: İşlemi yapan kişi
            
        Returns:
            Çıkarma sonucu
        """
        package_file = Path(package_path)
        
        if not package_file.exists():
            raise FileNotFoundError(f"Paket bulunamadı: {package_file}")
        
        if output_dir:
            extract_dir = Path(output_dir)
        else:
            extract_dir = package_file.parent / package_file.stem
        
        extract_dir.mkdir(parents=True, exist_ok=True)
        
        print(f"[*] Paket çıkarılıyor: {package_file.name}")
        
        # Çıkarma öncesi hash
        before_hash = self.hash_calc.calculate_file_hash(
            package_file, HashAlgorithm.SHA256
        )
        
        # Çıkar
        if package_file.suffix == '.zip':
            with zipfile.ZipFile(package_file, 'r') as zipf:
                zipf.extractall(extract_dir)
        else:
            mode = "r:gz" if '.gz' in package_file.suffixes else "r"
            with tarfile.open(package_file, mode) as tar:
                tar.extractall(extract_dir)
        
        # Metadata oku
        metadata_file = None
        for root, dirs, files in os.walk(extract_dir):
            if 'metadata.json' in files:
                metadata_file = Path(root) / 'metadata.json'
                break
        
        result = {
            "package_file": str(package_file),
            "extract_dir": str(extract_dir),
            "package_hash": before_hash.hash_value
        }
        
        if metadata_file:
            with open(metadata_file, 'r', encoding='utf-8') as f:
                metadata = json.load(f)
                result["evidence_id"] = metadata.get("evidence_id")
                result["case_id"] = metadata.get("case_id")
                result["original_hash"] = metadata.get("hashes", {}).get("sha256")
                
                # Custody kaydı
                if result.get("evidence_id"):
                    try:
                        self.custody.add_custody_record(
                            evidence_id=result["evidence_id"],
                            action=CustodyAction.ACCESSED,
                            handler_name=handler_name,
                            handler_title="Forensic Analyst",
                            location="Lab",
                            description=f"Paket çıkarıldı: {extract_dir}",
                            hash_before=before_hash.hash_value
                        )
                    except:
                        pass  # Custody kaydı yoksa geç
        
        print(f"[✓] Paket çıkarıldı: {extract_dir}")
        
        return result
    
    def _generate_readme(self, evidence_id: str, case_id: str,
                        description: str) -> str:
        """README dosyası oluştur"""
        return f"""
DIGITAL EVIDENCE PACKAGE / DİJİTAL DELİL PAKETİ
================================================

Evidence ID: {evidence_id}
Case ID: {case_id}
Description: {description}
Created: {datetime.now().isoformat()}
Package Version: {self.PACKAGE_VERSION}

CONTENTS / İÇERİK
-----------------
- evidence/      : Orijinal delil dosyaları
- metadata.json  : Paket metadata bilgileri
- hashes.txt     : Hash değerleri
- custody_report.html : Chain of Custody raporu (HTML)
- custody_report.txt  : Chain of Custody raporu (Text)

VERIFICATION / DOĞRULAMA
------------------------
1. Paket hash değerini .sha256 dosyasıyla karşılaştırın
2. evidence/ klasöründeki dosyaları metadata.json'daki hash değerleriyle doğrulayın
3. Chain of custody raporunu inceleyin

IMPORTANT / ÖNEMLİ
------------------
- Bu paket yasal delil niteliği taşıyabilir
- Bütünlüğünü korumak için değiştirmeyin
- Tüm erişimleri kayıt altına alın
- GDPR ve ilgili mevzuata uygun işleyin

LEGAL NOTICE / YASAL UYARI
--------------------------
Bu delil paketi dijital adli bilişim standartlarına uygun
olarak hazırlanmıştır. Delil zinciri (chain of custody)
kayıtları ile birlikte yasal geçerliliği desteklenmektedir.
"""
