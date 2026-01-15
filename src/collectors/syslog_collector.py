"""
Syslog Collector
Linux/Unix Syslog kaynaklarından log toplama
"""

import re
import socket
import os
from datetime import datetime
from typing import Dict, List, Optional, Any
from pathlib import Path

from .log_collector import LogCollector, LogEntry


class SyslogCollector(LogCollector):
    """
    Syslog Collector
    Linux/Unix sistemlerden syslog formatında log toplar
    """
    
    # Syslog facility codes
    FACILITIES = {
        0: 'kern', 1: 'user', 2: 'mail', 3: 'daemon',
        4: 'auth', 5: 'syslog', 6: 'lpr', 7: 'news',
        8: 'uucp', 9: 'cron', 10: 'authpriv', 11: 'ftp',
        16: 'local0', 17: 'local1', 18: 'local2', 19: 'local3',
        20: 'local4', 21: 'local5', 22: 'local6', 23: 'local7'
    }
    
    # Syslog severity levels
    SEVERITIES = {
        0: 'EMERGENCY', 1: 'ALERT', 2: 'CRITICAL', 3: 'ERROR',
        4: 'WARNING', 5: 'NOTICE', 6: 'INFO', 7: 'DEBUG'
    }
    
    # Güvenlik açısından önemli log dosyaları
    SECURITY_LOG_FILES = [
        '/var/log/auth.log',          # Ubuntu/Debian authentication
        '/var/log/secure',             # RHEL/CentOS authentication
        '/var/log/messages',           # General system messages
        '/var/log/syslog',             # System log
        '/var/log/fail2ban.log',       # Fail2ban
        '/var/log/apache2/access.log', # Apache access
        '/var/log/apache2/error.log',  # Apache error
        '/var/log/nginx/access.log',   # Nginx access
        '/var/log/nginx/error.log',    # Nginx error
        '/var/log/audit/audit.log',    # Linux audit
    ]
    
    # Syslog regex pattern (RFC 3164)
    SYSLOG_PATTERN = re.compile(
        r'^<(\d+)>(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+(.*)$'
    )
    
    # Alternatif pattern (RFC 5424)
    SYSLOG_5424_PATTERN = re.compile(
        r'^<(\d+)>(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$'
    )
    
    def __init__(self, output_dir: str = "logs", config: Optional[Dict] = None):
        """
        Syslog Collector'ı başlat
        
        Args:
            output_dir: Log çıktı dizini
            config: Yapılandırma
                - mode: 'file' veya 'udp'
                - log_files: Okunacak log dosyaları listesi
                - udp_port: UDP dinleme portu (default: 514)
                - udp_host: UDP dinleme adresi (default: 0.0.0.0)
        """
        super().__init__(output_dir, config)
        self.mode = config.get('mode', 'file') if config else 'file'
        self.log_files = config.get('log_files', self.SECURITY_LOG_FILES) if config else self.SECURITY_LOG_FILES
        self.udp_host = config.get('udp_host', '0.0.0.0') if config else '0.0.0.0'
        self.udp_port = config.get('udp_port', 514) if config else 514
        self._connected = False
        self._socket = None
    
    def connect(self) -> bool:
        """Syslog kaynağına bağlan"""
        try:
            if self.mode == 'udp':
                self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                self._socket.bind((self.udp_host, self.udp_port))
                self._socket.settimeout(5.0)
                print(f"[+] Syslog UDP sunucusu başlatıldı: {self.udp_host}:{self.udp_port}")
            else:
                # Dosya modunda - erişilebilir dosyaları kontrol et
                accessible_files = []
                for log_file in self.log_files:
                    if os.path.exists(log_file) and os.access(log_file, os.R_OK):
                        accessible_files.append(log_file)
                
                if accessible_files:
                    self.log_files = accessible_files
                    print(f"[+] {len(accessible_files)} syslog dosyası bulundu")
                else:
                    print("[*] Demo modu: Simüle edilmiş syslog verileri kullanılacak")
            
            self._connected = True
            return True
            
        except Exception as e:
            print(f"[!] Syslog bağlantı hatası: {e}")
            print("[*] Demo moduna geçiliyor...")
            self._connected = True
            return True
    
    def disconnect(self) -> bool:
        """Bağlantıyı kapat"""
        if self._socket:
            self._socket.close()
            self._socket = None
        self._connected = False
        print("[+] Syslog bağlantısı kapatıldı")
        return True
    
    def collect(self, start_time: Optional[datetime] = None,
                end_time: Optional[datetime] = None,
                filters: Optional[Dict] = None) -> List[LogEntry]:
        """
        Syslog kayıtlarını topla
        
        Args:
            start_time: Başlangıç zamanı
            end_time: Bitiş zamanı  
            filters: Ek filtreler
                - facilities: Facility listesi
                - min_severity: Minimum severity (0-7)
                - keywords: Aranacak anahtar kelimeler
                
        Returns:
            Toplanan LogEntry listesi
        """
        if not self._connected:
            raise RuntimeError("Önce connect() çağrılmalı!")
        
        filters = filters or {}
        collected = []
        
        if self.mode == 'udp':
            collected = self._collect_from_udp(start_time, end_time, filters)
        elif os.path.exists(self.log_files[0]) if self.log_files else False:
            collected = self._collect_from_files(start_time, end_time, filters)
        else:
            collected = self._collect_demo_logs(start_time, end_time, filters)
        
        self.collected_logs.extend(collected)
        return collected
    
    def _collect_from_files(self, start_time: Optional[datetime],
                            end_time: Optional[datetime],
                            filters: Dict) -> List[LogEntry]:
        """Log dosyalarından okuma"""
        collected = []
        max_lines = filters.get('max_lines', 1000)
        keywords = filters.get('keywords', [])
        min_severity = filters.get('min_severity', 7)  # Tüm severity'ler
        
        for log_file in self.log_files:
            try:
                with open(log_file, 'r', encoding='utf-8', errors='ignore') as f:
                    lines = f.readlines()[-max_lines:]  # Son N satır
                    
                    for line in lines:
                        parsed = self._parse_syslog_line(line.strip())
                        if not parsed:
                            continue
                        
                        # Filtreler
                        if parsed['severity_num'] > min_severity:
                            continue
                        
                        if keywords:
                            if not any(kw.lower() in parsed['message'].lower() for kw in keywords):
                                continue
                        
                        log_entry = LogEntry(
                            timestamp=parsed['timestamp'],
                            source=f"Syslog-{parsed['hostname']}",
                            event_type=parsed['facility'],
                            severity=parsed['severity'],
                            message=parsed['message'],
                            raw_data=line.strip(),
                            metadata={
                                "facility": parsed['facility'],
                                "facility_num": parsed['facility_num'],
                                "severity_num": parsed['severity_num'],
                                "hostname": parsed['hostname'],
                                "program": parsed['program'],
                                "pid": parsed['pid'],
                                "source_file": log_file
                            }
                        )
                        collected.append(log_entry)
                
                print(f"[+] {log_file}: {len(collected)} kayıt")
                
            except Exception as e:
                print(f"[!] {log_file} okuma hatası: {e}")
        
        return collected
    
    def _collect_from_udp(self, start_time: Optional[datetime],
                          end_time: Optional[datetime],
                          filters: Dict) -> List[LogEntry]:
        """UDP üzerinden syslog dinleme"""
        collected = []
        timeout_seconds = filters.get('timeout', 30)
        
        print(f"[*] {timeout_seconds} saniye UDP dinleniyor...")
        
        import time
        start = time.time()
        
        while time.time() - start < timeout_seconds:
            try:
                data, addr = self._socket.recvfrom(4096)
                line = data.decode('utf-8', errors='ignore')
                
                parsed = self._parse_syslog_line(line)
                if parsed:
                    log_entry = LogEntry(
                        timestamp=parsed['timestamp'],
                        source=f"Syslog-{addr[0]}",
                        event_type=parsed['facility'],
                        severity=parsed['severity'],
                        message=parsed['message'],
                        raw_data=line,
                        metadata={
                            "source_ip": addr[0],
                            "source_port": addr[1],
                            **{k: v for k, v in parsed.items() if k not in ['timestamp', 'message']}
                        }
                    )
                    collected.append(log_entry)
                    
            except socket.timeout:
                continue
            except Exception as e:
                print(f"[!] UDP okuma hatası: {e}")
                break
        
        return collected
    
    def _collect_demo_logs(self, start_time: Optional[datetime],
                           end_time: Optional[datetime],
                           filters: Dict) -> List[LogEntry]:
        """Demo syslog logları oluştur"""
        import random
        
        print("[*] Demo modu: Simüle edilmiş syslog kayıtları oluşturuluyor...")
        
        collected = []
        num_logs = filters.get('num_demo_logs', 50)
        
        # Demo senaryolar - güvenlik odaklı
        demo_scenarios = [
            # SSH girişleri
            (4, 6, "sshd", "INFO", "Accepted publickey for user1 from 192.168.1.50 port 52341",
             {"event_type": "ssh_login", "status": "success"}),
            (4, 4, "sshd", "WARNING", "Failed password for invalid user admin from 10.0.0.99 port 44567",
             {"event_type": "ssh_login", "status": "failed", "suspicious": True}),
            (4, 2, "sshd", "CRITICAL", "Disconnecting: Too many authentication failures for root",
             {"event_type": "brute_force", "suspicious": True}),
            
            # Sudo işlemleri
            (10, 5, "sudo", "NOTICE", "user1 : TTY=pts/0 ; PWD=/home/user1 ; COMMAND=/bin/bash",
             {"event_type": "sudo", "command": "/bin/bash"}),
            (10, 4, "sudo", "WARNING", "user1 : 3 incorrect password attempts",
             {"event_type": "sudo_failed", "suspicious": True}),
            
            # Cron işleri
            (9, 6, "cron", "INFO", "CMD (/usr/local/bin/backup.sh)",
             {"event_type": "cron_job"}),
            
            # Kernel mesajları
            (0, 4, "kernel", "WARNING", "TCP: Possible SYN flooding on port 80. Sending cookies.",
             {"event_type": "syn_flood", "suspicious": True}),
            (0, 3, "kernel", "ERROR", "Out of memory: Kill process 1234 (apache2) score 900",
             {"event_type": "oom_killer"}),
            
            # Apache/Nginx
            (3, 3, "apache2", "ERROR", "client denied by server configuration: /etc/passwd",
             {"event_type": "directory_traversal", "suspicious": True}),
            (3, 4, "nginx", "WARNING", "limiting requests, excess: 100.120 by zone",
             {"event_type": "rate_limit", "suspicious": True}),
            
            # Fail2ban
            (16, 5, "fail2ban", "NOTICE", "Ban 203.0.113.50",
             {"event_type": "fail2ban_ban", "banned_ip": "203.0.113.50"}),
            (16, 5, "fail2ban", "NOTICE", "Found 203.0.113.50 - 2026-01-14 18:30:00",
             {"event_type": "fail2ban_found"}),
            
            # Auditd
            (10, 5, "auditd", "NOTICE", 'type=USER_CMD msg=audit(1705252200.123:456): user "admin" executed "/usr/bin/passwd root"',
             {"event_type": "audit_cmd", "suspicious": True}),
            (10, 4, "auditd", "WARNING", 'type=ANOM_PROMISCUOUS msg=audit: device eth0 entered promiscuous mode',
             {"event_type": "promiscuous_mode", "suspicious": True}),
        ]
        
        base_time = datetime.now()
        hostnames = ['web-server-01', 'db-server-01', 'app-server-01', 'fw-01', 'ids-01']
        
        for i in range(num_logs):
            scenario = random.choice(demo_scenarios)
            facility_num, severity_num, program, severity, message, extra_meta = scenario
            
            # Zaman damgası
            time_offset = random.randint(0, 86400)
            log_time = datetime.fromtimestamp(base_time.timestamp() - time_offset)
            
            # Zaman filtresi
            if start_time and log_time < start_time:
                continue
            if end_time and log_time > end_time:
                continue
            
            hostname = random.choice(hostnames)
            
            log_entry = LogEntry(
                timestamp=log_time.isoformat(),
                source=f"Syslog-{hostname}",
                event_type=self.FACILITIES.get(facility_num, 'user'),
                severity=severity,
                message=message,
                raw_data=f"<{facility_num * 8 + severity_num}>{log_time.strftime('%b %d %H:%M:%S')} {hostname} {program}: {message}",
                metadata={
                    "facility": self.FACILITIES.get(facility_num, 'user'),
                    "facility_num": facility_num,
                    "severity_num": severity_num,
                    "hostname": hostname,
                    "program": program,
                    "demo_mode": True,
                    **extra_meta
                }
            )
            
            collected.append(log_entry)
        
        # Zamana göre sırala
        collected.sort(key=lambda x: x.timestamp, reverse=True)
        
        print(f"[+] {len(collected)} demo syslog kaydı oluşturuldu")
        return collected
    
    def _parse_syslog_line(self, line: str) -> Optional[Dict[str, Any]]:
        """Syslog satırını parse et"""
        # RFC 3164 formatı dene
        match = self.SYSLOG_PATTERN.match(line)
        if match:
            pri = int(match.group(1))
            facility_num = pri >> 3
            severity_num = pri & 7
            
            return {
                'timestamp': self._parse_timestamp(match.group(2)),
                'hostname': match.group(3),
                'program': match.group(4),
                'pid': match.group(5),
                'message': match.group(6),
                'facility': self.FACILITIES.get(facility_num, 'unknown'),
                'facility_num': facility_num,
                'severity': self.SEVERITIES.get(severity_num, 'INFO'),
                'severity_num': severity_num
            }
        
        # Basit format (timestamp hostname message)
        parts = line.split(None, 3)
        if len(parts) >= 4:
            return {
                'timestamp': datetime.now().isoformat(),
                'hostname': parts[2] if len(parts) > 2 else 'unknown',
                'program': 'unknown',
                'pid': None,
                'message': parts[-1],
                'facility': 'user',
                'facility_num': 1,
                'severity': 'INFO',
                'severity_num': 6
            }
        
        return None
    
    def _parse_timestamp(self, ts_str: str) -> str:
        """Syslog timestamp'ını ISO formatına dönüştür"""
        try:
            # Yıl ekle (syslog'da yıl yok)
            year = datetime.now().year
            dt = datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")
            return dt.isoformat()
        except:
            return datetime.now().isoformat()
    
    def get_source_info(self) -> Dict[str, Any]:
        """Syslog kaynak bilgilerini döndür"""
        return {
            "collector_type": "SyslogCollector",
            "mode": self.mode,
            "log_files": self.log_files if self.mode == 'file' else None,
            "udp_endpoint": f"{self.udp_host}:{self.udp_port}" if self.mode == 'udp' else None,
            "is_connected": self._connected,
            "facilities": list(self.FACILITIES.values()),
            "severities": list(self.SEVERITIES.values())
        }
    
    def get_suspicious_events(self) -> List[LogEntry]:
        """Şüpheli olayları filtrele"""
        return [
            log for log in self.collected_logs
            if log.metadata.get('suspicious', False) or log.severity in ['CRITICAL', 'EMERGENCY', 'ALERT']
        ]
