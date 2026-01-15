"""
Chain of Custody Tests
"""

import pytest
import tempfile
import os
from pathlib import Path
from datetime import datetime

import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.evidence_manager.chain_of_custody import (
    ChainOfCustody, 
    EvidenceItem, 
    CustodyRecord, 
    CustodyAction
)


class TestChainOfCustody:
    """ChainOfCustody test sınıfı"""
    
    @pytest.fixture
    def temp_db(self):
        """Geçici veritabanı"""
        fd, path = tempfile.mkstemp(suffix='.db')
        os.close(fd)
        yield path
        os.unlink(path)
    
    @pytest.fixture
    def custody_manager(self, temp_db):
        """ChainOfCustody fixture"""
        return ChainOfCustody(temp_db)
    
    @pytest.fixture
    def sample_evidence(self):
        """Örnek delil"""
        return EvidenceItem(
            evidence_id="EVD-TEST-001",
            case_id="CASE-2024-001",
            description="Test evidence",
            evidence_type="log_file",
            source_location="/var/log/test.log",
            collected_at=datetime.now().isoformat(),
            collected_by="Test User",
            original_hash="abc123def456",
            hash_algorithm="SHA-256",
            file_size=1024,
            file_name="test.log"
        )
    
    def test_register_evidence(self, custody_manager, sample_evidence):
        """Delil kayıt testi"""
        custody_manager.register_evidence(
            evidence=sample_evidence,
            handler_name="Test User",
            handler_title="Analyst",
            location="Lab"
        )
        
        # Kaydı kontrol et
        retrieved = custody_manager.get_evidence(sample_evidence.evidence_id)
        assert retrieved is not None
        assert retrieved.evidence_id == sample_evidence.evidence_id
        assert retrieved.description == sample_evidence.description
    
    def test_add_custody_record(self, custody_manager, sample_evidence):
        """Delil zinciri kayıt ekleme testi"""
        # Önce delili kaydet
        custody_manager.register_evidence(
            evidence=sample_evidence,
            handler_name="User1",
            handler_title="Analyst",
            location="Lab1"
        )
        
        # Transfer kaydı ekle
        record = custody_manager.add_custody_record(
            evidence_id=sample_evidence.evidence_id,
            action=CustodyAction.TRANSFERRED,
            handler_name="User2",
            handler_title="Examiner",
            location="Lab2",
            description="Transferred for analysis"
        )
        
        assert record is not None
        assert record.action == CustodyAction.TRANSFERRED.value
        assert record.handler_name == "User2"
    
    def test_get_custody_chain(self, custody_manager, sample_evidence):
        """Delil zinciri geçmişi testi"""
        # Delil kaydet
        custody_manager.register_evidence(
            evidence=sample_evidence,
            handler_name="User1",
            handler_title="Analyst",
            location="Lab1"
        )
        
        # Birkaç kayıt ekle
        custody_manager.add_custody_record(
            evidence_id=sample_evidence.evidence_id,
            action=CustodyAction.TRANSFERRED,
            handler_name="User2",
            handler_title="Examiner",
            location="Lab2",
            description="Transfer"
        )
        
        custody_manager.add_custody_record(
            evidence_id=sample_evidence.evidence_id,
            action=CustodyAction.ANALYZED,
            handler_name="User2",
            handler_title="Examiner",
            location="Lab2",
            description="Examination started"
        )
        
        # Zinciri al
        chain = custody_manager.get_custody_chain(sample_evidence.evidence_id)
        
        assert len(chain) == 3  # Receive + Transfer + Examination
    
    def test_verify_chain_integrity(self, custody_manager, sample_evidence):
        """Delil zinciri bütünlük testi"""
        custody_manager.register_evidence(
            evidence=sample_evidence,
            handler_name="User1",
            handler_title="Analyst",
            location="Lab1"
        )
        
        result = custody_manager.verify_chain_integrity(sample_evidence.evidence_id)
        
        assert result["valid"] == True
        assert result["evidence_id"] == sample_evidence.evidence_id
    
    def test_evidence_not_found(self, custody_manager):
        """Olmayan delil testi"""
        evidence = custody_manager.get_evidence("NONEXISTENT")
        assert evidence is None


class TestCustodyAction:
    """CustodyAction enum testleri"""
    
    def test_all_actions(self):
        """Tüm aksiyonların varlığı"""
        expected = [
            "collected", "acquired", "transferred", "analyzed",
            "stored", "accessed", "copied", "exported", "released", "disposed"
        ]
        for action in expected:
            assert CustodyAction(action)


class TestEvidenceItem:
    """EvidenceItem testleri"""
    
    def test_to_dict(self):
        """Dict dönüşüm testi"""
        evidence = EvidenceItem(
            evidence_id="EVD-001",
            case_id="CASE-001",
            description="Test",
            evidence_type="file",
            source_location="/path",
            collected_at=datetime.now().isoformat(),
            collected_by="User",
            original_hash="hash123",
            hash_algorithm="SHA-256",
            file_size=100,
            file_name="test.txt"
        )
        
        result = evidence.to_dict()
        
        assert result["evidence_id"] == "EVD-001"
        assert result["case_id"] == "CASE-001"
        assert "collected_at" in result
