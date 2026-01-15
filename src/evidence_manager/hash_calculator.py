"""
Hash Calculator
Dijital delil bütünlüğü için kriptografik hash hesaplama
"""

import hashlib
import os
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, BinaryIO, Union
from dataclasses import dataclass
from datetime import datetime


class HashAlgorithm(Enum):
    """Desteklenen hash algoritmaları"""
    MD5 = "md5"           # Sadece uyumluluk için, güvenlik için önerilmez
    SHA1 = "sha1"         # Legacy sistemler için
    SHA256 = "sha256"     # Önerilen standart
    SHA384 = "sha384"     # Yüksek güvenlik
    SHA512 = "sha512"     # Maksimum güvenlik
    SHA3_256 = "sha3_256" # Yeni nesil
    SHA3_512 = "sha3_512" # Yeni nesil - maksimum
    BLAKE2B = "blake2b"   # Hızlı ve güvenli


@dataclass
class HashResult:
    """Hash hesaplama sonucu"""
    algorithm: str
    hash_value: str
    file_path: Optional[str]
    file_size: int
    calculation_time: str
    verified: bool = False
    
    def to_dict(self) -> Dict:
        return {
            "algorithm": self.algorithm,
            "hash_value": self.hash_value,
            "file_path": self.file_path,
            "file_size": self.file_size,
            "calculation_time": self.calculation_time,
            "verified": self.verified
        }


class HashCalculator:
    """
    Dijital Delil Hash Hesaplayıcı
    
    Adli bilişim standartlarına uygun hash hesaplama ve doğrulama sağlar.
    Desteklenen algoritmalar: MD5, SHA-1, SHA-256, SHA-384, SHA-512, SHA3, BLAKE2
    """
    
    # Varsayılan buffer boyutu (64KB)
    DEFAULT_BUFFER_SIZE = 65536
    
    # Adli bilişim için önerilen algoritmalar
    FORENSIC_ALGORITHMS = [HashAlgorithm.SHA256, HashAlgorithm.SHA512]
    
    def __init__(self, default_algorithm: HashAlgorithm = HashAlgorithm.SHA256,
                 buffer_size: int = DEFAULT_BUFFER_SIZE):
        """
        Hash Calculator'ı başlat
        
        Args:
            default_algorithm: Varsayılan hash algoritması
            buffer_size: Dosya okuma buffer boyutu
        """
        self.default_algorithm = default_algorithm
        self.buffer_size = buffer_size
        self.hash_log: List[HashResult] = []
    
    def _get_hasher(self, algorithm: HashAlgorithm):
        """Hash algoritması için hasher nesnesi oluştur"""
        algo_map = {
            HashAlgorithm.MD5: hashlib.md5,
            HashAlgorithm.SHA1: hashlib.sha1,
            HashAlgorithm.SHA256: hashlib.sha256,
            HashAlgorithm.SHA384: hashlib.sha384,
            HashAlgorithm.SHA512: hashlib.sha512,
            HashAlgorithm.SHA3_256: hashlib.sha3_256,
            HashAlgorithm.SHA3_512: hashlib.sha3_512,
            HashAlgorithm.BLAKE2B: hashlib.blake2b,
        }
        return algo_map[algorithm]()
    
    def calculate_file_hash(self, file_path: Union[str, Path],
                           algorithm: Optional[HashAlgorithm] = None) -> HashResult:
        """
        Dosya için hash hesapla
        
        Args:
            file_path: Dosya yolu
            algorithm: Hash algoritması (None ise varsayılan kullanılır)
            
        Returns:
            HashResult nesnesi
        """
        algorithm = algorithm or self.default_algorithm
        file_path = Path(file_path)
        
        if not file_path.exists():
            raise FileNotFoundError(f"Dosya bulunamadı: {file_path}")
        
        hasher = self._get_hasher(algorithm)
        file_size = file_path.stat().st_size
        
        start_time = datetime.now()
        
        with open(file_path, 'rb') as f:
            for chunk in iter(lambda: f.read(self.buffer_size), b''):
                hasher.update(chunk)
        
        hash_value = hasher.hexdigest()
        
        result = HashResult(
            algorithm=algorithm.value,
            hash_value=hash_value,
            file_path=str(file_path.absolute()),
            file_size=file_size,
            calculation_time=datetime.now().isoformat()
        )
        
        self.hash_log.append(result)
        
        print(f"[+] {algorithm.value.upper()}: {hash_value}")
        print(f"    Dosya: {file_path.name} ({self._format_size(file_size)})")
        
        return result
    
    def calculate_data_hash(self, data: Union[bytes, str],
                           algorithm: Optional[HashAlgorithm] = None) -> HashResult:
        """
        Veri (bytes/string) için hash hesapla
        
        Args:
            data: Hash'lenecek veri
            algorithm: Hash algoritması
            
        Returns:
            HashResult nesnesi
        """
        algorithm = algorithm or self.default_algorithm
        
        if isinstance(data, str):
            data = data.encode('utf-8')
        
        hasher = self._get_hasher(algorithm)
        hasher.update(data)
        hash_value = hasher.hexdigest()
        
        result = HashResult(
            algorithm=algorithm.value,
            hash_value=hash_value,
            file_path=None,
            file_size=len(data),
            calculation_time=datetime.now().isoformat()
        )
        
        self.hash_log.append(result)
        return result
    
    def calculate_multiple_hashes(self, file_path: Union[str, Path],
                                  algorithms: Optional[List[HashAlgorithm]] = None) -> Dict[str, HashResult]:
        """
        Tek dosya için birden fazla hash hesapla
        
        Args:
            file_path: Dosya yolu
            algorithms: Hash algoritmaları listesi
            
        Returns:
            Algoritma adı -> HashResult dictionary'si
        """
        algorithms = algorithms or self.FORENSIC_ALGORITHMS
        file_path = Path(file_path)
        
        if not file_path.exists():
            raise FileNotFoundError(f"Dosya bulunamadı: {file_path}")
        
        hashers = {algo: self._get_hasher(algo) for algo in algorithms}
        file_size = file_path.stat().st_size
        
        print(f"[*] Çoklu hash hesaplanıyor: {file_path.name}")
        
        with open(file_path, 'rb') as f:
            for chunk in iter(lambda: f.read(self.buffer_size), b''):
                for hasher in hashers.values():
                    hasher.update(chunk)
        
        results = {}
        for algo, hasher in hashers.items():
            result = HashResult(
                algorithm=algo.value,
                hash_value=hasher.hexdigest(),
                file_path=str(file_path.absolute()),
                file_size=file_size,
                calculation_time=datetime.now().isoformat()
            )
            results[algo.value] = result
            self.hash_log.append(result)
            print(f"    {algo.value.upper()}: {result.hash_value}")
        
        return results
    
    def verify_file_hash(self, file_path: Union[str, Path],
                        expected_hash: str,
                        algorithm: Optional[HashAlgorithm] = None) -> bool:
        """
        Dosya hash'ini doğrula
        
        Args:
            file_path: Dosya yolu
            expected_hash: Beklenen hash değeri
            algorithm: Hash algoritması
            
        Returns:
            Hash eşleşiyorsa True
        """
        result = self.calculate_file_hash(file_path, algorithm)
        is_valid = result.hash_value.lower() == expected_hash.lower()
        
        result.verified = is_valid
        
        if is_valid:
            print(f"[✓] Hash doğrulaması BAŞARILI")
        else:
            print(f"[✗] Hash doğrulaması BAŞARISIZ!")
            print(f"    Beklenen: {expected_hash}")
            print(f"    Hesaplanan: {result.hash_value}")
        
        return is_valid
    
    def calculate_directory_hashes(self, directory: Union[str, Path],
                                   algorithm: Optional[HashAlgorithm] = None,
                                   recursive: bool = True,
                                   pattern: str = "*") -> Dict[str, HashResult]:
        """
        Dizindeki tüm dosyalar için hash hesapla
        
        Args:
            directory: Dizin yolu
            algorithm: Hash algoritması
            recursive: Alt dizinleri dahil et
            pattern: Dosya pattern'i (glob)
            
        Returns:
            Dosya yolu -> HashResult dictionary'si
        """
        directory = Path(directory)
        
        if not directory.is_dir():
            raise NotADirectoryError(f"Dizin değil: {directory}")
        
        results = {}
        
        if recursive:
            files = directory.rglob(pattern)
        else:
            files = directory.glob(pattern)
        
        for file_path in files:
            if file_path.is_file():
                try:
                    result = self.calculate_file_hash(file_path, algorithm)
                    results[str(file_path)] = result
                except Exception as e:
                    print(f"[!] Hata ({file_path}): {e}")
        
        print(f"\n[+] Toplam {len(results)} dosya hash'lendi")
        return results
    
    def create_hash_manifest(self, directory: Union[str, Path],
                            output_file: Optional[str] = None,
                            algorithm: Optional[HashAlgorithm] = None) -> str:
        """
        Dizin için hash manifest dosyası oluştur
        
        Args:
            directory: Dizin yolu
            output_file: Çıktı dosya adı
            algorithm: Hash algoritması
            
        Returns:
            Manifest dosya yolu
        """
        import json
        
        directory = Path(directory)
        algorithm = algorithm or self.default_algorithm
        
        if not output_file:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            output_file = directory / f"hash_manifest_{timestamp}.json"
        
        hashes = self.calculate_directory_hashes(directory, algorithm)
        
        manifest = {
            "manifest_version": "1.0",
            "created_at": datetime.now().isoformat(),
            "algorithm": algorithm.value,
            "base_directory": str(directory.absolute()),
            "total_files": len(hashes),
            "files": {}
        }
        
        for file_path, result in hashes.items():
            relative_path = Path(file_path).relative_to(directory)
            manifest["files"][str(relative_path)] = {
                "hash": result.hash_value,
                "size": result.file_size
            }
        
        # Manifest'in kendi hash'i
        manifest_json = json.dumps(manifest, indent=2, ensure_ascii=False)
        manifest_hash = self.calculate_data_hash(manifest_json, algorithm)
        manifest["manifest_hash"] = manifest_hash.hash_value
        
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(manifest, f, indent=2, ensure_ascii=False)
        
        print(f"[+] Hash manifest oluşturuldu: {output_file}")
        return str(output_file)
    
    def verify_manifest(self, manifest_path: Union[str, Path]) -> Dict[str, bool]:
        """
        Hash manifest dosyasını doğrula
        
        Args:
            manifest_path: Manifest dosya yolu
            
        Returns:
            Dosya yolu -> Doğrulama sonucu dictionary'si
        """
        import json
        
        manifest_path = Path(manifest_path)
        
        with open(manifest_path, 'r', encoding='utf-8') as f:
            manifest = json.load(f)
        
        algorithm = HashAlgorithm(manifest["algorithm"])
        base_dir = Path(manifest["base_directory"])
        
        results = {}
        failed_count = 0
        
        print(f"[*] Manifest doğrulanıyor: {len(manifest['files'])} dosya")
        
        for relative_path, file_info in manifest["files"].items():
            file_path = base_dir / relative_path
            
            if not file_path.exists():
                print(f"[!] Dosya bulunamadı: {relative_path}")
                results[relative_path] = False
                failed_count += 1
                continue
            
            is_valid = self.verify_file_hash(file_path, file_info["hash"], algorithm)
            results[relative_path] = is_valid
            
            if not is_valid:
                failed_count += 1
        
        print(f"\n[{'✓' if failed_count == 0 else '✗'}] Doğrulama tamamlandı: "
              f"{len(results) - failed_count}/{len(results)} başarılı")
        
        return results
    
    def get_hash_report(self) -> Dict:
        """Hash işlemleri raporunu döndür"""
        return {
            "total_operations": len(self.hash_log),
            "algorithms_used": list(set(h.algorithm for h in self.hash_log)),
            "total_bytes_processed": sum(h.file_size for h in self.hash_log),
            "operations": [h.to_dict() for h in self.hash_log]
        }
    
    @staticmethod
    def _format_size(size: int) -> str:
        """Boyutu okunabilir formata dönüştür"""
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if size < 1024:
                return f"{size:.2f} {unit}"
            size /= 1024
        return f"{size:.2f} PB"
    
    @staticmethod
    def quick_hash(data: Union[bytes, str], algorithm: str = "sha256") -> str:
        """
        Hızlı hash hesaplama (statik metod)
        
        Args:
            data: Hash'lenecek veri
            algorithm: Algoritma adı
            
        Returns:
            Hash değeri (hex string)
        """
        if isinstance(data, str):
            data = data.encode('utf-8')
        
        hasher = hashlib.new(algorithm)
        hasher.update(data)
        return hasher.hexdigest()
