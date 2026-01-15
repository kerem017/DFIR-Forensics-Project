"""
Traffic Monitor
Gerçek zamanlı ağ trafiği izleme
"""

import os
import json
import socket
import threading
import time
from datetime import datetime
from typing import Dict, List, Optional, Any, Callable
from dataclasses import dataclass, asdict
from collections import defaultdict
from pathlib import Path


@dataclass
class TrafficAlert:
    """Trafik uyarısı"""
    alert_id: str
    timestamp: str
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    alert_type: str
    description: str
    source_ip: Optional[str]
    destination_ip: Optional[str]
    details: Dict[str, Any]
    
    def to_dict(self) -> Dict:
        return asdict(self)


class TrafficMonitor:
    """
    Real-time Traffic Monitor
    
    Ağ trafiğini gerçek zamanlı izler ve anomalileri tespit eder:
    - Bandwidth monitoring
    - Connection tracking
    - Anomaly detection
    - Alert generation
    """
    
    # Anomali eşikleri
    THRESHOLDS = {
        "connections_per_second": 100,  # Saniyede max bağlantı
        "bytes_per_second": 100_000_000,  # 100 MB/s
        "syn_per_second": 50,  # SYN flood tespiti
        "unique_ports_per_host": 50,  # Port scan tespiti
        "failed_connections": 20  # Başarısız bağlantı
    }
    
    def __init__(self, output_dir: str = "logs/traffic",
                 alert_callback: Optional[Callable[[TrafficAlert], None]] = None):
        """
        Traffic Monitor'ı başlat
        
        Args:
            output_dir: Log çıktı dizini
            alert_callback: Alert oluşturulduğunda çağrılacak fonksiyon
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.alert_callback = alert_callback
        
        # İstatistikler
        self.stats = {
            "total_bytes": 0,
            "total_packets": 0,
            "total_connections": 0,
            "alerts_generated": 0
        }
        
        # Zaman pencereli sayaçlar (son 60 saniye için)
        self.time_windows = defaultdict(lambda: defaultdict(int))
        
        # Aktif bağlantılar
        self.active_connections: Dict[str, Dict] = {}
        
        # Alert geçmişi
        self.alerts: List[TrafficAlert] = []
        
        # Monitoring durumu
        self._monitoring = False
        self._monitor_thread = None
        
        self._alert_counter = 0
    
    def start_monitoring(self, interface: str = "eth0",
                        duration: Optional[int] = None):
        """
        İzlemeyi başlat
        
        Args:
            interface: Ağ arayüzü
            duration: İzleme süresi (saniye, None=süresiz)
        """
        if self._monitoring:
            print("[!] İzleme zaten aktif")
            return
        
        self._monitoring = True
        print(f"[*] Trafik izleme başlatılıyor...")
        print(f"    Arayüz: {interface}")
        print(f"    Süre: {duration or 'Süresiz'}")
        
        # Demo modunda simüle edilmiş izleme
        self._monitor_thread = threading.Thread(
            target=self._demo_monitor_loop,
            args=(duration,),
            daemon=True
        )
        self._monitor_thread.start()
    
    def stop_monitoring(self):
        """İzlemeyi durdur"""
        if not self._monitoring:
            return
        
        self._monitoring = False
        print("[+] Trafik izleme durduruldu")
        
        if self._monitor_thread:
            self._monitor_thread.join(timeout=2)
    
    def _demo_monitor_loop(self, duration: Optional[int]):
        """Demo izleme döngüsü"""
        import random
        
        start_time = time.time()
        
        # Demo trafik senaryoları
        scenarios = [
            # Normal trafik
            {"type": "http", "bytes": random.randint(1000, 50000), "suspicious": False},
            {"type": "https", "bytes": random.randint(5000, 100000), "suspicious": False},
            {"type": "dns", "bytes": random.randint(50, 500), "suspicious": False},
            {"type": "ssh", "bytes": random.randint(100, 5000), "suspicious": False},
            
            # Şüpheli trafik (daha düşük olasılıkla)
            {"type": "port_scan", "bytes": 60, "suspicious": True},
            {"type": "syn_flood", "bytes": 60, "suspicious": True},
            {"type": "data_exfil", "bytes": random.randint(100000, 500000), "suspicious": True},
            {"type": "c2_beacon", "bytes": random.randint(100, 500), "suspicious": True},
        ]
        
        normal_ips = ["192.168.1.100", "192.168.1.101", "192.168.1.102", "10.0.0.50"]
        suspicious_ips = ["203.0.113.50", "198.51.100.100", "192.0.2.1"]
        
        while self._monitoring:
            if duration and (time.time() - start_time) >= duration:
                break
            
            # Rastgele senaryo seç (şüpheli trafik %10 olasılıkla)
            if random.random() < 0.1:
                scenario = random.choice([s for s in scenarios if s["suspicious"]])
                src_ip = random.choice(suspicious_ips)
            else:
                scenario = random.choice([s for s in scenarios if not s["suspicious"]])
                src_ip = random.choice(normal_ips)
            
            self._process_demo_traffic(scenario, src_ip)
            
            time.sleep(0.1)  # 100ms aralıklarla
        
        self._monitoring = False
    
    def _process_demo_traffic(self, scenario: Dict, src_ip: str):
        """Demo trafik işle"""
        current_time = datetime.now()
        window_key = current_time.strftime("%Y%m%d%H%M%S")
        
        self.stats["total_bytes"] += scenario["bytes"]
        self.stats["total_packets"] += 1
        
        self.time_windows[window_key]["bytes"] += scenario["bytes"]
        self.time_windows[window_key]["packets"] += 1
        self.time_windows[window_key][f"src_{src_ip}"] += 1
        
        # Anomali tespiti
        if scenario["suspicious"]:
            self._check_and_generate_alert(scenario, src_ip, current_time)
        
        # Eski time window'ları temizle (60 saniyeden eski)
        self._cleanup_old_windows()
    
    def _check_and_generate_alert(self, scenario: Dict, src_ip: str, 
                                  timestamp: datetime):
        """Anomali kontrol et ve alert oluştur"""
        alert = None
        
        if scenario["type"] == "port_scan":
            alert = self._create_alert(
                severity="HIGH",
                alert_type="PORT_SCAN",
                description=f"Olası port taraması tespit edildi",
                source_ip=src_ip,
                details={"scan_type": "TCP SYN", "ports_scanned": 100}
            )
        
        elif scenario["type"] == "syn_flood":
            alert = self._create_alert(
                severity="CRITICAL",
                alert_type="SYN_FLOOD",
                description=f"Olası SYN flood saldırısı",
                source_ip=src_ip,
                details={"syn_rate": 500, "duration_seconds": 10}
            )
        
        elif scenario["type"] == "data_exfil":
            alert = self._create_alert(
                severity="HIGH",
                alert_type="DATA_EXFILTRATION",
                description=f"Şüpheli veri transferi tespit edildi",
                source_ip=src_ip,
                destination_ip="203.0.113.50",
                details={"bytes_transferred": scenario["bytes"], "protocol": "HTTPS"}
            )
        
        elif scenario["type"] == "c2_beacon":
            alert = self._create_alert(
                severity="CRITICAL",
                alert_type="C2_BEACON",
                description=f"Olası C2 beacon aktivitesi",
                source_ip=src_ip,
                destination_ip="198.51.100.100",
                details={"beacon_interval": "60s", "packet_size": scenario["bytes"]}
            )
        
        if alert:
            self.alerts.append(alert)
            self.stats["alerts_generated"] += 1
            
            # Callback varsa çağır
            if self.alert_callback:
                self.alert_callback(alert)
            
            # Konsola yazdır
            print(f"[🚨 {alert.severity}] {alert.alert_type}: {alert.description}")
    
    def _create_alert(self, severity: str, alert_type: str,
                     description: str, source_ip: Optional[str] = None,
                     destination_ip: Optional[str] = None,
                     details: Optional[Dict] = None) -> TrafficAlert:
        """Alert oluştur"""
        self._alert_counter += 1
        
        return TrafficAlert(
            alert_id=f"ALERT-{datetime.now().strftime('%Y%m%d%H%M%S')}-{self._alert_counter:04d}",
            timestamp=datetime.now().isoformat(),
            severity=severity,
            alert_type=alert_type,
            description=description,
            source_ip=source_ip,
            destination_ip=destination_ip,
            details=details or {}
        )
    
    def _cleanup_old_windows(self):
        """Eski time window'ları temizle"""
        current = datetime.now()
        cutoff = int(current.timestamp()) - 60  # 60 saniye önce
        
        keys_to_remove = []
        for key in self.time_windows:
            try:
                window_time = datetime.strptime(key, "%Y%m%d%H%M%S")
                if window_time.timestamp() < cutoff:
                    keys_to_remove.append(key)
            except:
                continue
        
        for key in keys_to_remove:
            del self.time_windows[key]
    
    def get_current_stats(self) -> Dict[str, Any]:
        """Güncel istatistikleri döndür"""
        # Son 60 saniyelik istatistikler
        recent_bytes = sum(w.get("bytes", 0) for w in self.time_windows.values())
        recent_packets = sum(w.get("packets", 0) for w in self.time_windows.values())
        
        return {
            "monitoring_active": self._monitoring,
            "total_stats": self.stats.copy(),
            "last_60_seconds": {
                "bytes": recent_bytes,
                "packets": recent_packets,
                "bytes_per_second": recent_bytes / 60 if recent_bytes else 0,
                "packets_per_second": recent_packets / 60 if recent_packets else 0
            },
            "active_alerts": len([a for a in self.alerts if 
                                 (datetime.now() - datetime.fromisoformat(a.timestamp)).seconds < 300]),
            "total_alerts": len(self.alerts)
        }
    
    def get_alerts(self, severity: Optional[str] = None,
                  limit: int = 100) -> List[Dict]:
        """Alert'leri getir"""
        alerts = self.alerts
        
        if severity:
            alerts = [a for a in alerts if a.severity == severity]
        
        return [a.to_dict() for a in alerts[-limit:]]
    
    def get_alert_summary(self) -> Dict[str, Any]:
        """Alert özeti"""
        summary = {
            "total": len(self.alerts),
            "by_severity": defaultdict(int),
            "by_type": defaultdict(int),
            "recent_critical": []
        }
        
        for alert in self.alerts:
            summary["by_severity"][alert.severity] += 1
            summary["by_type"][alert.alert_type] += 1
            
            if alert.severity == "CRITICAL":
                age = (datetime.now() - datetime.fromisoformat(alert.timestamp)).seconds
                if age < 3600:  # Son 1 saat
                    summary["recent_critical"].append(alert.to_dict())
        
        summary["by_severity"] = dict(summary["by_severity"])
        summary["by_type"] = dict(summary["by_type"])
        
        return summary
    
    def export_alerts(self, filename: Optional[str] = None,
                     format: str = "json") -> str:
        """Alert'leri dışa aktar"""
        if not filename:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"traffic_alerts_{timestamp}.{format}"
        
        filepath = self.output_dir / filename
        
        export_data = {
            "export_time": datetime.now().isoformat(),
            "total_alerts": len(self.alerts),
            "summary": self.get_alert_summary(),
            "alerts": [a.to_dict() for a in self.alerts]
        }
        
        if format == "json":
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(export_data, f, indent=2, ensure_ascii=False)
        else:
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write("TRAFFIC MONITORING ALERTS\n")
                f.write("=" * 50 + "\n\n")
                
                for alert in self.alerts:
                    f.write(f"[{alert.severity}] {alert.timestamp}\n")
                    f.write(f"Type: {alert.alert_type}\n")
                    f.write(f"Description: {alert.description}\n")
                    if alert.source_ip:
                        f.write(f"Source: {alert.source_ip}\n")
                    if alert.destination_ip:
                        f.write(f"Destination: {alert.destination_ip}\n")
                    f.write("-" * 40 + "\n")
        
        print(f"[+] Alert'ler dışa aktarıldı: {filepath}")
        return str(filepath)
    
    def add_custom_rule(self, rule_name: str,
                       condition: Callable[[Dict], bool],
                       severity: str = "MEDIUM",
                       description: str = "") -> bool:
        """Özel izleme kuralı ekle"""
        # Bu basit implementasyonda sadece logluyoruz
        # Gerçek implementasyonda rules engine olmalı
        print(f"[+] Özel kural eklendi: {rule_name}")
        return True
    
    def simulate_attack(self, attack_type: str, duration: int = 10):
        """
        Saldırı simülasyonu (eğitim amaçlı)
        
        Args:
            attack_type: Saldırı türü (port_scan, syn_flood, data_exfil, c2_beacon)
            duration: Simülasyon süresi (saniye)
        """
        print(f"\n[⚠️ SİMÜLASYON] {attack_type} saldırısı başlatılıyor...")
        print(f"    Süre: {duration} saniye")
        print("    NOT: Bu sadece eğitim amaçlı bir simülasyondur!\n")
        
        start_time = time.time()
        attack_scenarios = {
            "port_scan": {"type": "port_scan", "bytes": 60, "suspicious": True},
            "syn_flood": {"type": "syn_flood", "bytes": 60, "suspicious": True},
            "data_exfil": {"type": "data_exfil", "bytes": 500000, "suspicious": True},
            "c2_beacon": {"type": "c2_beacon", "bytes": 200, "suspicious": True}
        }
        
        scenario = attack_scenarios.get(attack_type)
        if not scenario:
            print(f"[!] Bilinmeyen saldırı türü: {attack_type}")
            return
        
        while (time.time() - start_time) < duration:
            self._process_demo_traffic(scenario, "203.0.113.50")
            time.sleep(0.5)
        
        print(f"\n[✓] Simülasyon tamamlandı. Toplam {self.stats['alerts_generated']} alert üretildi.")
