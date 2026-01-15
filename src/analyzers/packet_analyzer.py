"""
Packet Analyzer
Ağ paketi yakalama ve analiz
"""

import os
import json
from datetime import datetime
from typing import Dict, List, Optional, Any, Callable
from dataclasses import dataclass, asdict
from pathlib import Path
from collections import defaultdict


@dataclass
class PacketInfo:
    """Yakalanan paket bilgileri"""
    timestamp: str
    packet_id: int
    protocol: str
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    length: int
    flags: Optional[str]
    payload_preview: Optional[str]
    metadata: Dict[str, Any]
    
    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass
class ConnectionInfo:
    """Bağlantı bilgileri"""
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    packets_sent: int
    packets_received: int
    bytes_sent: int
    bytes_received: int
    first_seen: str
    last_seen: str
    flags_seen: List[str]


class PacketAnalyzer:
    """
    Network Packet Analyzer
    
    Ağ paketlerini yakalar ve analiz eder:
    - PCAP dosyası okuma
    - Canlı trafik yakalama
    - Protokol analizi
    - Anomali tespiti
    - İstatistikler
    """
    
    # Bilinen portlar
    WELL_KNOWN_PORTS = {
        20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET",
        25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
        80: "HTTP", 110: "POP3", 119: "NNTP", 123: "NTP",
        143: "IMAP", 161: "SNMP", 194: "IRC", 443: "HTTPS",
        445: "SMB", 465: "SMTPS", 514: "SYSLOG", 587: "SUBMISSION",
        636: "LDAPS", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
        1521: "ORACLE", 3306: "MYSQL", 3389: "RDP", 5432: "POSTGRESQL",
        5900: "VNC", 6379: "REDIS", 8080: "HTTP-PROXY", 8443: "HTTPS-ALT",
        27017: "MONGODB"
    }
    
    # Şüpheli portlar
    SUSPICIOUS_PORTS = {
        4444: "Metasploit default",
        5555: "Android Debug Bridge",
        6666: "IRC (often malware)",
        6667: "IRC",
        31337: "Back Orifice",
        12345: "NetBus",
        27374: "SubSeven"
    }
    
    def __init__(self, output_dir: str = "logs/network"):
        """
        Packet Analyzer'ı başlat
        
        Args:
            output_dir: Çıktı dizini
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        self.captured_packets: List[PacketInfo] = []
        self.connections: Dict[str, ConnectionInfo] = {}
        self._packet_counter = 0
        
        # Scapy/pyshark yüklü mü?
        self._scapy_available = False
        self._pyshark_available = False
        
        try:
            from scapy.all import sniff, rdpcap
            self._scapy_available = True
        except ImportError:
            pass
        
        try:
            import pyshark
            self._pyshark_available = True
        except ImportError:
            pass
    
    def analyze_pcap(self, pcap_path: str,
                    packet_filter: Optional[str] = None,
                    max_packets: int = 10000) -> Dict[str, Any]:
        """
        PCAP dosyasını analiz et
        
        Args:
            pcap_path: PCAP dosya yolu
            packet_filter: BPF filtresi
            max_packets: Maksimum paket sayısı
            
        Returns:
            Analiz sonuçları
        """
        pcap_file = Path(pcap_path)
        
        if not pcap_file.exists():
            raise FileNotFoundError(f"PCAP dosyası bulunamadı: {pcap_path}")
        
        print(f"[*] PCAP dosyası analiz ediliyor: {pcap_file.name}")
        
        if self._scapy_available:
            return self._analyze_with_scapy(pcap_path, packet_filter, max_packets)
        elif self._pyshark_available:
            return self._analyze_with_pyshark(pcap_path, packet_filter, max_packets)
        else:
            print("[!] Scapy veya PyShark yüklü değil")
            print("[*] Demo analiz sonuçları döndürülüyor...")
            return self._demo_pcap_analysis(pcap_path)
    
    def _analyze_with_scapy(self, pcap_path: str, 
                           packet_filter: Optional[str],
                           max_packets: int) -> Dict[str, Any]:
        """Scapy ile PCAP analizi"""
        from scapy.all import rdpcap, IP, TCP, UDP, ICMP, DNS, Raw
        
        packets = rdpcap(pcap_path)
        
        if packet_filter:
            # Basit filtre - daha karmaşık için BPF gerekli
            pass
        
        for i, pkt in enumerate(packets[:max_packets]):
            if IP in pkt:
                self._packet_counter += 1
                
                protocol = "OTHER"
                src_port = dst_port = None
                flags = None
                
                if TCP in pkt:
                    protocol = "TCP"
                    src_port = pkt[TCP].sport
                    dst_port = pkt[TCP].dport
                    flags = str(pkt[TCP].flags)
                elif UDP in pkt:
                    protocol = "UDP"
                    src_port = pkt[UDP].sport
                    dst_port = pkt[UDP].dport
                elif ICMP in pkt:
                    protocol = "ICMP"
                
                # Payload preview
                payload = None
                if Raw in pkt:
                    raw = bytes(pkt[Raw])[:100]
                    try:
                        payload = raw.decode('utf-8', errors='ignore')[:50]
                    except:
                        payload = raw.hex()[:50]
                
                packet_info = PacketInfo(
                    timestamp=datetime.fromtimestamp(float(pkt.time)).isoformat(),
                    packet_id=self._packet_counter,
                    protocol=protocol,
                    src_ip=pkt[IP].src,
                    dst_ip=pkt[IP].dst,
                    src_port=src_port,
                    dst_port=dst_port,
                    length=len(pkt),
                    flags=flags,
                    payload_preview=payload,
                    metadata={
                        "ttl": pkt[IP].ttl,
                        "ip_id": pkt[IP].id
                    }
                )
                
                self.captured_packets.append(packet_info)
                self._update_connection(packet_info)
        
        return self._generate_analysis_report()
    
    def _analyze_with_pyshark(self, pcap_path: str,
                             packet_filter: Optional[str],
                             max_packets: int) -> Dict[str, Any]:
        """PyShark ile PCAP analizi"""
        import pyshark
        
        cap = pyshark.FileCapture(pcap_path, display_filter=packet_filter)
        
        for i, pkt in enumerate(cap):
            if i >= max_packets:
                break
            
            try:
                self._packet_counter += 1
                
                src_ip = dst_ip = "N/A"
                src_port = dst_port = None
                protocol = pkt.highest_layer
                
                if hasattr(pkt, 'ip'):
                    src_ip = pkt.ip.src
                    dst_ip = pkt.ip.dst
                
                if hasattr(pkt, 'tcp'):
                    src_port = int(pkt.tcp.srcport)
                    dst_port = int(pkt.tcp.dstport)
                elif hasattr(pkt, 'udp'):
                    src_port = int(pkt.udp.srcport)
                    dst_port = int(pkt.udp.dstport)
                
                packet_info = PacketInfo(
                    timestamp=str(pkt.sniff_time),
                    packet_id=self._packet_counter,
                    protocol=protocol,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    length=int(pkt.length),
                    flags=None,
                    payload_preview=None,
                    metadata={}
                )
                
                self.captured_packets.append(packet_info)
                self._update_connection(packet_info)
                
            except Exception as e:
                continue
        
        cap.close()
        return self._generate_analysis_report()
    
    def _demo_pcap_analysis(self, pcap_path: str) -> Dict[str, Any]:
        """Demo PCAP analizi"""
        import random
        
        print("[*] Demo analiz verileri oluşturuluyor...")
        
        # Demo paketler
        demo_scenarios = [
            # Normal HTTP trafiği
            ("TCP", "192.168.1.100", "93.184.216.34", 52341, 80, 1200, "S"),
            ("TCP", "93.184.216.34", "192.168.1.100", 80, 52341, 60, "SA"),
            ("TCP", "192.168.1.100", "93.184.216.34", 52341, 80, 500, "PA"),
            
            # DNS sorguları
            ("UDP", "192.168.1.100", "8.8.8.8", 54321, 53, 70, None),
            ("UDP", "8.8.8.8", "192.168.1.100", 53, 54321, 150, None),
            
            # SSH oturumu
            ("TCP", "192.168.1.100", "10.0.0.50", 48765, 22, 100, "S"),
            ("TCP", "10.0.0.50", "192.168.1.100", 22, 48765, 60, "SA"),
            
            # Şüpheli trafik
            ("TCP", "192.168.1.100", "203.0.113.50", 45678, 4444, 200, "S"),
            ("TCP", "192.168.1.100", "198.51.100.100", 12345, 31337, 150, "PA"),
            
            # HTTPS
            ("TCP", "192.168.1.100", "172.217.14.99", 55555, 443, 1500, "PA"),
            
            # SMB
            ("TCP", "192.168.1.100", "192.168.1.200", 49152, 445, 800, "PA"),
            
            # RDP
            ("TCP", "10.0.0.99", "192.168.1.100", 61234, 3389, 500, "S"),
        ]
        
        base_time = datetime.now()
        
        for i in range(200):
            scenario = random.choice(demo_scenarios)
            protocol, src_ip, dst_ip, src_port, dst_port, length, flags = scenario
            
            self._packet_counter += 1
            time_offset = i * 0.01  # 10ms aralıklarla
            
            packet_info = PacketInfo(
                timestamp=(datetime.fromtimestamp(base_time.timestamp() + time_offset)).isoformat(),
                packet_id=self._packet_counter,
                protocol=protocol,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                length=length + random.randint(-50, 50),
                flags=flags,
                payload_preview=None,
                metadata={"demo": True}
            )
            
            self.captured_packets.append(packet_info)
            self._update_connection(packet_info)
        
        return self._generate_analysis_report()
    
    def capture_live(self, interface: str = "eth0",
                    duration: int = 60,
                    packet_filter: Optional[str] = None,
                    callback: Optional[Callable] = None) -> Dict[str, Any]:
        """
        Canlı trafik yakala
        
        Args:
            interface: Ağ arayüzü
            duration: Yakalama süresi (saniye)
            packet_filter: BPF filtresi
            callback: Her paket için callback fonksiyonu
            
        Returns:
            Yakalama sonuçları
        """
        if not self._scapy_available:
            print("[!] Canlı yakalama için Scapy gerekli")
            print("[*] Demo modu: Simüle edilmiş yakalama...")
            return self._demo_pcap_analysis("live_capture")
        
        from scapy.all import sniff
        
        print(f"[*] Canlı yakalama başlatılıyor...")
        print(f"    Arayüz: {interface}")
        print(f"    Süre: {duration} saniye")
        print(f"    Filtre: {packet_filter or 'Yok'}")
        
        def packet_handler(pkt):
            # Paket işleme
            if callback:
                callback(pkt)
        
        try:
            packets = sniff(
                iface=interface,
                timeout=duration,
                filter=packet_filter,
                prn=packet_handler,
                store=True
            )
            
            print(f"[+] {len(packets)} paket yakalandı")
            
            # Geçici PCAP'e kaydet ve analiz et
            temp_pcap = self.output_dir / f"capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
            from scapy.all import wrpcap
            wrpcap(str(temp_pcap), packets)
            
            return self.analyze_pcap(str(temp_pcap))
            
        except PermissionError:
            print("[!] Canlı yakalama için root/admin yetkisi gerekli")
            return {"error": "Permission denied"}
        except Exception as e:
            print(f"[!] Yakalama hatası: {e}")
            return {"error": str(e)}
    
    def _update_connection(self, packet: PacketInfo):
        """Bağlantı bilgilerini güncelle"""
        if not packet.src_port or not packet.dst_port:
            return
        
        # Bağlantı anahtarı (her iki yön için aynı)
        key1 = f"{packet.src_ip}:{packet.src_port}-{packet.dst_ip}:{packet.dst_port}"
        key2 = f"{packet.dst_ip}:{packet.dst_port}-{packet.src_ip}:{packet.src_port}"
        
        key = key1 if key1 in self.connections or key2 not in self.connections else key2
        is_outgoing = key == key1
        
        if key not in self.connections:
            self.connections[key] = ConnectionInfo(
                src_ip=packet.src_ip if is_outgoing else packet.dst_ip,
                src_port=packet.src_port if is_outgoing else packet.dst_port,
                dst_ip=packet.dst_ip if is_outgoing else packet.src_ip,
                dst_port=packet.dst_port if is_outgoing else packet.src_port,
                protocol=packet.protocol,
                packets_sent=0,
                packets_received=0,
                bytes_sent=0,
                bytes_received=0,
                first_seen=packet.timestamp,
                last_seen=packet.timestamp,
                flags_seen=[]
            )
        
        conn = self.connections[key]
        conn.last_seen = packet.timestamp
        
        if is_outgoing:
            conn.packets_sent += 1
            conn.bytes_sent += packet.length
        else:
            conn.packets_received += 1
            conn.bytes_received += packet.length
        
        if packet.flags and packet.flags not in conn.flags_seen:
            conn.flags_seen.append(packet.flags)
    
    def _generate_analysis_report(self) -> Dict[str, Any]:
        """Analiz raporu oluştur"""
        report = {
            "summary": {
                "total_packets": len(self.captured_packets),
                "total_connections": len(self.connections),
                "capture_start": self.captured_packets[0].timestamp if self.captured_packets else None,
                "capture_end": self.captured_packets[-1].timestamp if self.captured_packets else None
            },
            "protocol_distribution": self._get_protocol_distribution(),
            "top_talkers": self._get_top_talkers(),
            "port_analysis": self._get_port_analysis(),
            "suspicious_activity": self._detect_suspicious_activity(),
            "connections": [asdict(c) for c in list(self.connections.values())[:50]]
        }
        
        return report
    
    def _get_protocol_distribution(self) -> Dict[str, int]:
        """Protokol dağılımı"""
        dist = defaultdict(int)
        for pkt in self.captured_packets:
            dist[pkt.protocol] += 1
        return dict(dist)
    
    def _get_top_talkers(self, limit: int = 10) -> Dict[str, List]:
        """En çok trafik üreten IP'ler"""
        src_bytes = defaultdict(int)
        dst_bytes = defaultdict(int)
        
        for pkt in self.captured_packets:
            src_bytes[pkt.src_ip] += pkt.length
            dst_bytes[pkt.dst_ip] += pkt.length
        
        top_sources = sorted(src_bytes.items(), key=lambda x: x[1], reverse=True)[:limit]
        top_destinations = sorted(dst_bytes.items(), key=lambda x: x[1], reverse=True)[:limit]
        
        return {
            "top_sources": [{"ip": ip, "bytes": b} for ip, b in top_sources],
            "top_destinations": [{"ip": ip, "bytes": b} for ip, b in top_destinations]
        }
    
    def _get_port_analysis(self) -> Dict[str, Any]:
        """Port analizi"""
        port_counts = defaultdict(int)
        
        for pkt in self.captured_packets:
            if pkt.dst_port:
                port_counts[pkt.dst_port] += 1
        
        # Bilinen servisleri eşle
        services = {}
        for port, count in sorted(port_counts.items(), key=lambda x: x[1], reverse=True)[:20]:
            service = self.WELL_KNOWN_PORTS.get(port, "Unknown")
            if port in self.SUSPICIOUS_PORTS:
                service = f"⚠️ {self.SUSPICIOUS_PORTS[port]}"
            services[port] = {"count": count, "service": service}
        
        return services
    
    def _detect_suspicious_activity(self) -> List[Dict[str, Any]]:
        """Şüpheli aktivite tespiti"""
        suspicious = []
        
        # Şüpheli port kullanımı
        for pkt in self.captured_packets:
            if pkt.dst_port in self.SUSPICIOUS_PORTS:
                suspicious.append({
                    "type": "suspicious_port",
                    "severity": "HIGH",
                    "description": f"Şüpheli port kullanımı: {pkt.dst_port} ({self.SUSPICIOUS_PORTS[pkt.dst_port]})",
                    "source_ip": pkt.src_ip,
                    "destination_ip": pkt.dst_ip,
                    "timestamp": pkt.timestamp
                })
        
        # Port tarama tespiti (aynı kaynaktan çok fazla farklı port)
        src_ports = defaultdict(set)
        for pkt in self.captured_packets:
            if pkt.dst_port:
                src_ports[pkt.src_ip].add(pkt.dst_port)
        
        for ip, ports in src_ports.items():
            if len(ports) > 50:  # 50'den fazla farklı port
                suspicious.append({
                    "type": "port_scan",
                    "severity": "HIGH",
                    "description": f"Olası port taraması: {len(ports)} farklı port",
                    "source_ip": ip,
                    "ports_count": len(ports)
                })
        
        # SYN flood tespiti
        syn_counts = defaultdict(int)
        for pkt in self.captured_packets:
            if pkt.flags and 'S' in pkt.flags and 'A' not in pkt.flags:
                syn_counts[pkt.dst_ip] += 1
        
        for ip, count in syn_counts.items():
            if count > 100:
                suspicious.append({
                    "type": "syn_flood",
                    "severity": "CRITICAL",
                    "description": f"Olası SYN flood saldırısı: {count} SYN paketi",
                    "target_ip": ip,
                    "syn_count": count
                })
        
        return suspicious[:20]  # İlk 20 şüpheli aktivite
    
    def save_report(self, filename: Optional[str] = None,
                   format: str = "json") -> str:
        """Raporu dosyaya kaydet"""
        report = self._generate_analysis_report()
        
        if not filename:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"network_analysis_{timestamp}.{format}"
        
        filepath = self.output_dir / filename
        
        if format == "json":
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
        else:
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(self._format_text_report(report))
        
        print(f"[+] Rapor kaydedildi: {filepath}")
        return str(filepath)
    
    def _format_text_report(self, report: Dict) -> str:
        """Text formatında rapor"""
        lines = [
            "=" * 60,
            "NETWORK ANALYSIS REPORT / AĞ ANALİZ RAPORU",
            "=" * 60,
            "",
            "ÖZET",
            "-" * 40,
            f"Toplam Paket: {report['summary']['total_packets']}",
            f"Toplam Bağlantı: {report['summary']['total_connections']}",
            f"Başlangıç: {report['summary']['capture_start']}",
            f"Bitiş: {report['summary']['capture_end']}",
            "",
            "PROTOKOL DAĞILIMI",
            "-" * 40,
        ]
        
        for proto, count in report['protocol_distribution'].items():
            lines.append(f"  {proto}: {count}")
        
        lines.extend([
            "",
            "ŞÜPHELİ AKTİVİTELER",
            "-" * 40,
        ])
        
        if report['suspicious_activity']:
            for activity in report['suspicious_activity']:
                lines.append(f"  [{activity['severity']}] {activity['description']}")
        else:
            lines.append("  Şüpheli aktivite tespit edilmedi")
        
        return "\n".join(lines)
    
    def get_statistics(self) -> Dict[str, Any]:
        """İstatistikleri döndür"""
        return {
            "total_packets": len(self.captured_packets),
            "total_connections": len(self.connections),
            "protocols": self._get_protocol_distribution(),
            "total_bytes": sum(p.length for p in self.captured_packets)
        }
