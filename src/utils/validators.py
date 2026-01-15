"""
DFIR Forensics Validators
Veri doğrulama fonksiyonları
"""

import re
import os
from pathlib import Path
from typing import Optional, List, Tuple
from ipaddress import ip_address, IPv4Address, IPv6Address


def validate_hash(hash_value: str, algorithm: str = "sha256") -> Tuple[bool, Optional[str]]:
    """
    Hash değeri doğrula
    
    Args:
        hash_value: Doğrulanacak hash
        algorithm: Hash algoritması
    
    Returns:
        (geçerli mi, hata mesajı)
    """
    hash_lengths = {
        "md5": 32,
        "sha1": 40,
        "sha256": 64,
        "sha384": 96,
        "sha512": 128,
        "sha3_256": 64,
        "sha3_512": 128,
        "blake2b": 128
    }
    
    algorithm = algorithm.lower()
    
    if algorithm not in hash_lengths:
        return False, f"Bilinmeyen algoritma: {algorithm}"
    
    expected_length = hash_lengths[algorithm]
    
    if not hash_value:
        return False, "Hash değeri boş olamaz"
    
    if len(hash_value) != expected_length:
        return False, f"{algorithm.upper()} için beklenen uzunluk {expected_length}, alınan {len(hash_value)}"
    
    # Hexadecimal kontrolü
    if not re.match(r'^[a-fA-F0-9]+$', hash_value):
        return False, "Hash değeri sadece hexadecimal karakterler içermelidir"
    
    return True, None


def validate_ip(ip_string: str) -> Tuple[bool, Optional[str], Optional[str]]:
    """
    IP adresi doğrula
    
    Args:
        ip_string: Doğrulanacak IP adresi
    
    Returns:
        (geçerli mi, IP türü (v4/v6), hata mesajı)
    """
    if not ip_string:
        return False, None, "IP adresi boş olamaz"
    
    try:
        ip = ip_address(ip_string)
        
        if isinstance(ip, IPv4Address):
            return True, "IPv4", None
        elif isinstance(ip, IPv6Address):
            return True, "IPv6", None
        
    except ValueError as e:
        return False, None, f"Geçersiz IP adresi: {str(e)}"
    
    return False, None, "Bilinmeyen IP formatı"


def validate_file_path(
    path_string: str,
    must_exist: bool = False,
    allowed_extensions: Optional[List[str]] = None,
    max_size: Optional[int] = None
) -> Tuple[bool, Optional[str]]:
    """
    Dosya yolu doğrula
    
    Args:
        path_string: Dosya yolu
        must_exist: Dosya mevcut olmalı mı
        allowed_extensions: İzin verilen uzantılar
        max_size: Maksimum dosya boyutu (bytes)
    
    Returns:
        (geçerli mi, hata mesajı)
    """
    if not path_string:
        return False, "Dosya yolu boş olamaz"
    
    # Path traversal kontrolü
    if ".." in path_string:
        return False, "Path traversal karakterleri izin verilmez"
    
    path = Path(path_string)
    
    # Geçerli yol kontrolü
    try:
        # Absolute path veya relative path kontrolü
        path.resolve()
    except (OSError, ValueError) as e:
        return False, f"Geçersiz dosya yolu: {str(e)}"
    
    # Uzantı kontrolü
    if allowed_extensions:
        ext = path.suffix.lower()
        if ext not in [e.lower() for e in allowed_extensions]:
            return False, f"İzin verilmeyen uzantı: {ext}. İzin verilenler: {allowed_extensions}"
    
    if must_exist:
        if not path.exists():
            return False, f"Dosya mevcut değil: {path_string}"
        
        if not path.is_file():
            return False, f"Yol bir dosya değil: {path_string}"
        
        # Boyut kontrolü
        if max_size:
            file_size = path.stat().st_size
            if file_size > max_size:
                return False, f"Dosya çok büyük: {file_size} bytes (max: {max_size})"
    
    return True, None


def validate_email(email: str) -> Tuple[bool, Optional[str]]:
    """
    Email adresi doğrula
    
    Args:
        email: Email adresi
    
    Returns:
        (geçerli mi, hata mesajı)
    """
    if not email:
        return False, "Email adresi boş olamaz"
    
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    
    if not re.match(pattern, email):
        return False, "Geçersiz email formatı"
    
    return True, None


def validate_case_id(case_id: str) -> Tuple[bool, Optional[str]]:
    """
    Vaka ID'si doğrula
    
    Args:
        case_id: Vaka ID'si
    
    Returns:
        (geçerli mi, hata mesajı)
    """
    if not case_id:
        return False, "Vaka ID'si boş olamaz"
    
    # Case ID formatı: CASE-YYYY-NNNN veya benzeri
    patterns = [
        r'^CASE-\d{4}-\d{4,}$',
        r'^[A-Z]{2,5}-\d{4,}$',
        r'^[A-Za-z0-9-_]{5,50}$'
    ]
    
    for pattern in patterns:
        if re.match(pattern, case_id):
            return True, None
    
    return False, "Geçersiz vaka ID formatı"


def validate_evidence_id(evidence_id: str) -> Tuple[bool, Optional[str]]:
    """
    Delil ID'si doğrula
    
    Args:
        evidence_id: Delil ID'si
    
    Returns:
        (geçerli mi, hata mesajı)
    """
    if not evidence_id:
        return False, "Delil ID'si boş olamaz"
    
    # Evidence ID formatı: EVD-CASEID-TIMESTAMP-RANDOM
    pattern = r'^EVD-[A-Za-z0-9-]+-\d{14}-[a-f0-9]+$'
    
    if re.match(pattern, evidence_id):
        return True, None
    
    # Daha esnek format
    if len(evidence_id) >= 10 and re.match(r'^[A-Za-z0-9-_]+$', evidence_id):
        return True, None
    
    return False, "Geçersiz delil ID formatı"


def validate_timestamp(timestamp_str: str) -> Tuple[bool, Optional[str]]:
    """
    Timestamp formatı doğrula
    
    Args:
        timestamp_str: Timestamp string
    
    Returns:
        (geçerli mi, hata mesajı)
    """
    from datetime import datetime
    
    formats = [
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%d/%m/%Y %H:%M:%S",
        "%m/%d/%Y %H:%M:%S"
    ]
    
    for fmt in formats:
        try:
            datetime.strptime(timestamp_str.replace('+00:00', 'Z'), fmt)
            return True, None
        except ValueError:
            continue
    
    return False, f"Geçersiz timestamp formatı: {timestamp_str}"


def validate_mac_address(mac: str) -> Tuple[bool, Optional[str]]:
    """
    MAC adresi doğrula
    
    Args:
        mac: MAC adresi
    
    Returns:
        (geçerli mi, hata mesajı)
    """
    if not mac:
        return False, "MAC adresi boş olamaz"
    
    patterns = [
        r'^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$',  # AA:BB:CC:DD:EE:FF
        r'^([0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}$',  # AA-BB-CC-DD-EE-FF
        r'^[0-9A-Fa-f]{12}$'                       # AABBCCDDEEFF
    ]
    
    for pattern in patterns:
        if re.match(pattern, mac):
            return True, None
    
    return False, "Geçersiz MAC adresi formatı"


def validate_port(port: int) -> Tuple[bool, Optional[str]]:
    """
    Port numarası doğrula
    
    Args:
        port: Port numarası
    
    Returns:
        (geçerli mi, hata mesajı)
    """
    if not isinstance(port, int):
        return False, "Port numarası integer olmalıdır"
    
    if port < 0 or port > 65535:
        return False, f"Port numarası 0-65535 arasında olmalıdır: {port}"
    
    return True, None


def sanitize_filename(filename: str) -> str:
    """
    Dosya adını güvenli hale getir
    
    Args:
        filename: Orijinal dosya adı
    
    Returns:
        Temizlenmiş dosya adı
    """
    # Tehlikeli karakterleri kaldır
    invalid_chars = '<>:"/\\|?*'
    
    for char in invalid_chars:
        filename = filename.replace(char, '_')
    
    # Başındaki ve sonundaki boşlukları temizle
    filename = filename.strip()
    
    # Birden fazla alt çizgiyi teke indir
    while '__' in filename:
        filename = filename.replace('__', '_')
    
    # Maksimum 255 karakter
    if len(filename) > 255:
        name, ext = os.path.splitext(filename)
        filename = name[:255-len(ext)] + ext
    
    return filename
