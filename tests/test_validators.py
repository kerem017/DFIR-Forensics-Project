"""
Validators Tests
"""

import pytest
import tempfile
import os
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.utils.validators import (
    validate_hash,
    validate_ip,
    validate_file_path,
    validate_email,
    validate_case_id,
    validate_evidence_id,
    validate_mac_address,
    validate_port,
    sanitize_filename
)


class TestHashValidation:
    """Hash doğrulama testleri"""
    
    def test_valid_md5(self):
        """Geçerli MD5 testi"""
        valid, error = validate_hash("d41d8cd98f00b204e9800998ecf8427e", "md5")
        assert valid == True
        assert error is None
    
    def test_valid_sha256(self):
        """Geçerli SHA-256 testi"""
        hash_value = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        valid, error = validate_hash(hash_value, "sha256")
        assert valid == True
    
    def test_invalid_length(self):
        """Geçersiz uzunluk testi"""
        valid, error = validate_hash("abc123", "sha256")
        assert valid == False
        assert "uzunluk" in error.lower()
    
    def test_invalid_characters(self):
        """Geçersiz karakter testi"""
        valid, error = validate_hash("g" * 64, "sha256")  # 'g' hex değil
        assert valid == False
    
    def test_unknown_algorithm(self):
        """Bilinmeyen algoritma testi"""
        valid, error = validate_hash("abc123", "unknown_algo")
        assert valid == False


class TestIPValidation:
    """IP adresi doğrulama testleri"""
    
    def test_valid_ipv4(self):
        """Geçerli IPv4 testi"""
        valid, ip_type, error = validate_ip("192.168.1.1")
        assert valid == True
        assert ip_type == "IPv4"
    
    def test_valid_ipv6(self):
        """Geçerli IPv6 testi"""
        valid, ip_type, error = validate_ip("::1")
        assert valid == True
        assert ip_type == "IPv6"
    
    def test_invalid_ip(self):
        """Geçersiz IP testi"""
        valid, ip_type, error = validate_ip("999.999.999.999")
        assert valid == False
    
    def test_empty_ip(self):
        """Boş IP testi"""
        valid, ip_type, error = validate_ip("")
        assert valid == False


class TestFilePathValidation:
    """Dosya yolu doğrulama testleri"""
    
    def test_valid_path(self):
        """Geçerli yol testi"""
        valid, error = validate_file_path("C:/test/file.txt")
        assert valid == True
    
    def test_path_traversal(self):
        """Path traversal testi"""
        valid, error = validate_file_path("../../../etc/passwd")
        assert valid == False
        assert "traversal" in error.lower()
    
    def test_empty_path(self):
        """Boş yol testi"""
        valid, error = validate_file_path("")
        assert valid == False
    
    def test_extension_filter(self):
        """Uzantı filtresi testi"""
        valid, error = validate_file_path("test.exe", allowed_extensions=[".txt", ".log"])
        assert valid == False


class TestEmailValidation:
    """Email doğrulama testleri"""
    
    def test_valid_email(self):
        """Geçerli email testi"""
        valid, error = validate_email("test@example.com")
        assert valid == True
    
    def test_invalid_email(self):
        """Geçersiz email testi"""
        valid, error = validate_email("invalid-email")
        assert valid == False


class TestCaseIdValidation:
    """Vaka ID doğrulama testleri"""
    
    def test_valid_case_id(self):
        """Geçerli vaka ID testi"""
        valid, error = validate_case_id("CASE-2024-0001")
        assert valid == True
    
    def test_empty_case_id(self):
        """Boş vaka ID testi"""
        valid, error = validate_case_id("")
        assert valid == False


class TestMACValidation:
    """MAC adresi doğrulama testleri"""
    
    def test_valid_mac_colon(self):
        """Geçerli MAC (iki nokta) testi"""
        valid, error = validate_mac_address("AA:BB:CC:DD:EE:FF")
        assert valid == True
    
    def test_valid_mac_dash(self):
        """Geçerli MAC (tire) testi"""
        valid, error = validate_mac_address("AA-BB-CC-DD-EE-FF")
        assert valid == True
    
    def test_invalid_mac(self):
        """Geçersiz MAC testi"""
        valid, error = validate_mac_address("invalid")
        assert valid == False


class TestPortValidation:
    """Port doğrulama testleri"""
    
    def test_valid_port(self):
        """Geçerli port testi"""
        valid, error = validate_port(8080)
        assert valid == True
    
    def test_invalid_port_high(self):
        """Çok yüksek port testi"""
        valid, error = validate_port(70000)
        assert valid == False
    
    def test_invalid_port_negative(self):
        """Negatif port testi"""
        valid, error = validate_port(-1)
        assert valid == False


class TestSanitizeFilename:
    """Dosya adı temizleme testleri"""
    
    def test_remove_invalid_chars(self):
        """Geçersiz karakter temizleme testi"""
        result = sanitize_filename('file<>:"/\\|?*.txt')
        assert '<' not in result
        assert '>' not in result
        assert ':' not in result
    
    def test_trim_whitespace(self):
        """Boşluk temizleme testi"""
        result = sanitize_filename("  file.txt  ")
        assert result == "file.txt"
