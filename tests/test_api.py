"""
API Tests
"""

import pytest
from fastapi.testclient import TestClient
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.api.main import app, initialize_services


@pytest.fixture
def client():
    """Test client fixture"""
    initialize_services()
    return TestClient(app)


class TestAPIRoot:
    """Root endpoint testleri"""
    
    def test_root_endpoint(self, client):
        """Root endpoint testi"""
        response = client.get("/")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "running"
        assert "version" in data
    
    def test_health_check(self, client):
        """Health check testi"""
        response = client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"


class TestLogSources:
    """Log kaynakları testleri"""
    
    def test_list_sources(self, client):
        """Log kaynakları listeleme testi"""
        response = client.get("/api/v1/logs/sources")
        assert response.status_code == 200
        data = response.json()
        assert "sources" in data
        assert len(data["sources"]) >= 3


class TestHashAlgorithms:
    """Hash algoritmaları testleri"""
    
    def test_list_algorithms(self, client):
        """Algoritma listeleme testi"""
        response = client.get("/api/v1/hash/algorithms")
        assert response.status_code == 200
        data = response.json()
        assert "algorithms" in data
        
        # SHA-256 önerilmeli
        sha256 = next((a for a in data["algorithms"] if a["id"] == "sha256"), None)
        assert sha256 is not None
        assert sha256["recommended"] == True


class TestLogCollection:
    """Log toplama testleri"""
    
    def test_collect_windows_logs(self, client):
        """Windows log toplama testi (demo mode)"""
        response = client.post(
            "/api/v1/logs/collect",
            json={
                "source_type": "windows",
                "max_records": 10
            }
        )
        assert response.status_code == 200
        data = response.json()
        assert "collection_id" in data
        assert data["total_logs"] > 0
    
    def test_collect_invalid_source(self, client):
        """Geçersiz kaynak testi"""
        response = client.post(
            "/api/v1/logs/collect",
            json={
                "source_type": "invalid_source",
                "max_records": 10
            }
        )
        assert response.status_code == 400


class TestHashOperations:
    """Hash işlemleri testleri"""
    
    def test_calculate_data_hash(self, client):
        """Data hash hesaplama testi"""
        response = client.post(
            "/api/v1/hash/calculate",
            json={
                "data": "test content",
                "algorithm": "sha256"
            }
        )
        assert response.status_code == 200
        data = response.json()
        assert "hash_value" in data
        assert len(data["hash_value"]) == 64
    
    def test_invalid_algorithm(self, client):
        """Geçersiz algoritma testi"""
        response = client.post(
            "/api/v1/hash/calculate",
            json={
                "data": "test",
                "algorithm": "invalid"
            }
        )
        assert response.status_code == 400
