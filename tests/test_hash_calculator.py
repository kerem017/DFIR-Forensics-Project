"""
Hash Calculator Tests
"""

import pytest
import tempfile
import os
from pathlib import Path

# Test için src dizinini path'e ekle
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.evidence_manager.hash_calculator import HashCalculator, HashAlgorithm, HashResult


class TestHashCalculator:
    """HashCalculator test sınıfı"""
    
    @pytest.fixture
    def calculator(self):
        """HashCalculator fixture"""
        return HashCalculator()
    
    @pytest.fixture
    def temp_file(self):
        """Geçici test dosyası"""
        fd, path = tempfile.mkstemp()
        with os.fdopen(fd, 'w') as f:
            f.write("Test content for hashing")
        yield path
        os.unlink(path)
    
    def test_quick_hash_string(self):
        """String quick hash testi"""
        result = HashCalculator.quick_hash("test data")
        assert len(result) == 64  # SHA-256
        assert result == HashCalculator.quick_hash("test data")  # Deterministic
    
    def test_quick_hash_bytes(self):
        """Bytes quick hash testi"""
        result = HashCalculator.quick_hash(b"test data")
        assert len(result) == 64
    
    def test_calculate_data_hash_sha256(self, calculator):
        """SHA-256 data hash testi"""
        result = calculator.calculate_data_hash("test", HashAlgorithm.SHA256)
        assert isinstance(result, HashResult)
        assert len(result.hash_value) == 64
        assert result.algorithm == "sha256"
    
    def test_calculate_data_hash_sha512(self, calculator):
        """SHA-512 data hash testi"""
        result = calculator.calculate_data_hash("test", HashAlgorithm.SHA512)
        assert len(result.hash_value) == 128
    
    def test_calculate_data_hash_md5(self, calculator):
        """MD5 data hash testi"""
        result = calculator.calculate_data_hash("test", HashAlgorithm.MD5)
        assert len(result.hash_value) == 32
    
    def test_calculate_file_hash(self, calculator, temp_file):
        """Dosya hash testi"""
        result = calculator.calculate_file_hash(temp_file, HashAlgorithm.SHA256)
        assert len(result.hash_value) == 64
        assert result.file_size > 0
    
    def test_calculate_file_hash_not_found(self, calculator):
        """Olmayan dosya testi"""
        with pytest.raises(FileNotFoundError):
            calculator.calculate_file_hash("nonexistent.txt", HashAlgorithm.SHA256)
    
    def test_calculate_multiple_hashes(self, calculator, temp_file):
        """Çoklu hash testi"""
        algorithms = [HashAlgorithm.MD5, HashAlgorithm.SHA256, HashAlgorithm.SHA512]
        results = calculator.calculate_multiple_hashes(temp_file, algorithms)
        
        assert len(results) == 3
        assert "md5" in results
        assert "sha256" in results
        assert "sha512" in results
    
    def test_verify_file_hash(self, calculator, temp_file):
        """Hash doğrulama testi"""
        # Önce hash hesapla
        result = calculator.calculate_file_hash(temp_file, HashAlgorithm.SHA256)
        
        # Doğrula
        assert calculator.verify_file_hash(temp_file, result.hash_value, HashAlgorithm.SHA256)
        assert not calculator.verify_file_hash(temp_file, "invalid_hash", HashAlgorithm.SHA256)
    
    def test_hash_result_to_dict(self, calculator):
        """HashResult dict dönüşüm testi"""
        result = calculator.calculate_data_hash("test", HashAlgorithm.SHA256)
        result_dict = result.to_dict()
        
        assert "hash_value" in result_dict
        assert "algorithm" in result_dict
        assert "calculated_at" in result_dict


class TestHashAlgorithm:
    """HashAlgorithm enum testleri"""
    
    def test_all_algorithms_exist(self):
        """Tüm algoritmaların varlığı"""
        expected = ["md5", "sha1", "sha256", "sha384", "sha512", "sha3_256", "sha3_512", "blake2b"]
        for algo in expected:
            assert HashAlgorithm(algo)
    
    def test_invalid_algorithm(self):
        """Geçersiz algoritma testi"""
        with pytest.raises(ValueError):
            HashAlgorithm("invalid")
