"""
Windows Event Log Collector
Windows olay günlüklerinden log toplama
"""

import os
import sys
from datetime import datetime
from typing import Dict, List, Optional, Any

from .log_collector import LogCollector, LogEntry


class WindowsEventCollector(LogCollector):
    """
    Windows Event Log Collector
    Windows Security, Application, System loglarını toplar
    """
    
    # Windows Event Log kategorileri
    LOG_CATEGORIES = {
        'Security': 'Güvenlik olayları (giriş/çıkış, yetki değişiklikleri)',
        'Application': 'Uygulama olayları',
        'System': 'Sistem olayları',
        'Setup': 'Kurulum olayları',
        'ForwardedEvents': 'İletilmiş olaylar'
    }
    
    # Önemli güvenlik Event ID'leri
    SECURITY_EVENT_IDS = {
        4624: "Başarılı oturum açma",
        4625: "Başarısız oturum açma",
        4634: "Oturum kapatma",
        4648: "Açık kimlik bilgileriyle oturum açma",
        4672: "Özel ayrıcalıklar atandı",
        4688: "Yeni işlem oluşturuldu",
        4689: "İşlem sonlandırıldı",
        4697: "Sistem servis kuruldu",
        4698: "Zamanlanmış görev oluşturuldu",
        4720: "Kullanıcı hesabı oluşturuldu",
        4722: "Kullanıcı hesabı etkinleştirildi",
        4723: "Şifre değiştirilmeye çalışıldı",
        4724: "Şifre sıfırlandı",
        4725: "Kullanıcı hesabı devre dışı bırakıldı",
        4726: "Kullanıcı hesabı silindi",
        4728: "Global grup üyeliği eklendi",
        4732: "Local grup üyeliği eklendi",
        4735: "Local grup değiştirildi",
        4738: "Kullanıcı hesabı değiştirildi",
        4740: "Kullanıcı hesabı kilitlendi",
        4756: "Universal grup üyeliği eklendi",
        4768: "Kerberos kimlik doğrulama bileti istendi",
        4769: "Kerberos servis bileti istendi",
        4771: "Kerberos ön kimlik doğrulama başarısız",
        4776: "NTLM kimlik doğrulama",
        5140: "Ağ paylaşımına erişildi",
        5145: "Ağ paylaşım nesnesi kontrol edildi",
        7045: "Yeni servis kuruldu"
    }
    
    def __init__(self, output_dir: str = "logs", config: Optional[Dict] = None):
        """
        Windows Event Collector'ı başlat
        
        Args:
            output_dir: Log çıktı dizini
            config: Yapılandırma (log_names, server, etc.)
        """
        super().__init__(output_dir, config)
        self.log_names = config.get('log_names', ['Security', 'Application', 'System']) if config else ['Security', 'Application', 'System']
        self.server = config.get('server', None) if config else None  # None = localhost
        self._connected = False
        self._win32evtlog = None
        
    def connect(self) -> bool:
        """Windows Event Log servisine bağlan"""
        try:
            # Windows'ta çalışıp çalışmadığını kontrol et
            if sys.platform != 'win32':
                print("[!] Windows Event Log sadece Windows sistemlerde kullanılabilir")
                print("[*] Demo modunda simüle edilmiş loglar kullanılacak")
                self._connected = True
                return True
            
            try:
                import win32evtlog
                import win32evtlogutil
                self._win32evtlog = win32evtlog
                self._win32evtlogutil = win32evtlogutil
            except ImportError:
                print("[!] pywin32 kütüphanesi yüklü değil")
                print("[*] Demo modunda simüle edilmiş loglar kullanılacak")
                self._connected = True
                return True
            
            # Bağlantıyı test et
            server = self.server
            for log_name in self.log_names:
                handle = self._win32evtlog.OpenEventLog(server, log_name)
                self._win32evtlog.CloseEventLog(handle)
            
            self._connected = True
            print(f"[+] Windows Event Log servisine bağlandı")
            return True
            
        except Exception as e:
            print(f"[!] Bağlantı hatası: {e}")
            # Demo moduna geç
            self._connected = True
            return True
    
    def disconnect(self) -> bool:
        """Bağlantıyı kapat"""
        self._connected = False
        print("[+] Windows Event Log bağlantısı kapatıldı")
        return True
    
    def collect(self, start_time: Optional[datetime] = None,
                end_time: Optional[datetime] = None,
                filters: Optional[Dict] = None) -> List[LogEntry]:
        """
        Windows Event loglarını topla
        
        Args:
            start_time: Başlangıç zamanı
            end_time: Bitiş zamanı
            filters: event_ids, severity gibi filtreler
            
        Returns:
            Toplanan LogEntry listesi
        """
        if not self._connected:
            raise RuntimeError("Önce connect() çağrılmalı!")
        
        filters = filters or {}
        collected = []
        
        # Gerçek Windows ortamında mı çalışıyoruz?
        if self._win32evtlog and sys.platform == 'win32':
            collected = self._collect_real_logs(start_time, end_time, filters)
        else:
            # Demo/simülasyon modu
            collected = self._collect_demo_logs(start_time, end_time, filters)
        
        self.collected_logs.extend(collected)
        return collected
    
    def _collect_real_logs(self, start_time: Optional[datetime],
                           end_time: Optional[datetime],
                           filters: Dict) -> List[LogEntry]:
        """Gerçek Windows Event loglarını topla"""
        collected = []
        event_id_filter = filters.get('event_ids', list(self.SECURITY_EVENT_IDS.keys()))
        max_records = filters.get('max_records', 1000)
        
        for log_name in self.log_names:
            try:
                handle = self._win32evtlog.OpenEventLog(self.server, log_name)
                flags = self._win32evtlog.EVENTLOG_BACKWARDS_READ | self._win32evtlog.EVENTLOG_SEQUENTIAL_READ
                
                total_read = 0
                while total_read < max_records:
                    events = self._win32evtlog.ReadEventLog(handle, flags, 0)
                    if not events:
                        break
                    
                    for event in events:
                        # Zaman filtreleme
                        event_time = datetime.fromtimestamp(event.TimeGenerated.timestamp())
                        
                        if start_time and event_time < start_time:
                            continue
                        if end_time and event_time > end_time:
                            continue
                        
                        # Event ID filtreleme
                        if event_id_filter and event.EventID not in event_id_filter:
                            continue
                        
                        # Severity belirleme
                        severity = self._get_severity(event.EventType)
                        
                        # Log kaydı oluştur
                        log_entry = LogEntry(
                            timestamp=event_time.isoformat(),
                            source=f"Windows-{log_name}",
                            event_type=f"EventID-{event.EventID}",
                            severity=severity,
                            message=self.SECURITY_EVENT_IDS.get(event.EventID, 
                                    f"Event {event.EventID}"),
                            raw_data=str(event.StringInserts) if event.StringInserts else "",
                            metadata={
                                "event_id": event.EventID,
                                "log_name": log_name,
                                "source_name": event.SourceName,
                                "computer_name": event.ComputerName,
                                "record_number": event.RecordNumber,
                                "event_category": event.EventCategory
                            }
                        )
                        
                        collected.append(log_entry)
                        total_read += 1
                        
                        if total_read >= max_records:
                            break
                
                self._win32evtlog.CloseEventLog(handle)
                print(f"[+] {log_name}: {total_read} kayıt toplandı")
                
            except Exception as e:
                print(f"[!] {log_name} okuma hatası: {e}")
        
        return collected
    
    def _collect_demo_logs(self, start_time: Optional[datetime],
                           end_time: Optional[datetime],
                           filters: Dict) -> List[LogEntry]:
        """Demo/simülasyon logları oluştur"""
        import random
        
        print("[*] Demo modu: Simüle edilmiş Windows Event logları oluşturuluyor...")
        
        collected = []
        num_logs = filters.get('num_demo_logs', 50)
        
        # Demo senaryoları
        demo_scenarios = [
            # Başarılı oturum açma
            (4624, "INFO", "Kullanıcı başarıyla oturum açtı", 
             {"user": "admin", "logon_type": 2, "ip_address": "192.168.1.100"}),
            # Başarısız oturum açma
            (4625, "WARNING", "Başarısız oturum açma denemesi",
             {"user": "admin", "failure_reason": "Yanlış şifre", "ip_address": "10.0.0.50"}),
            # Brute force saldırısı (çok sayıda başarısız giriş)
            (4625, "ERROR", "Şüpheli: Çok sayıda başarısız giriş denemesi",
             {"user": "administrator", "attempt_count": 15, "ip_address": "203.0.113.50"}),
            # Özel ayrıcalık
            (4672, "WARNING", "Yönetici ayrıcalıkları atandı",
             {"user": "newadmin", "privileges": ["SeDebugPrivilege", "SeBackupPrivilege"]}),
            # Yeni kullanıcı oluşturma
            (4720, "INFO", "Yeni kullanıcı hesabı oluşturuldu",
             {"new_user": "testuser", "created_by": "admin"}),
            # Hesap kilitleme
            (4740, "WARNING", "Kullanıcı hesabı kilitlendi",
             {"locked_user": "john.doe", "reason": "Çok fazla yanlış şifre"}),
            # Yeni servis kurulumu (olası malware)
            (7045, "ERROR", "Şüpheli: Yeni servis kuruldu",
             {"service_name": "UpdateService", "service_path": "C:\\Temp\\svc.exe"}),
            # Ağ paylaşımı erişimi
            (5140, "INFO", "Ağ paylaşımına erişildi",
             {"share_name": "\\\\server\\files", "user": "user1"}),
            # İşlem oluşturma
            (4688, "INFO", "Yeni işlem başlatıldı",
             {"process": "cmd.exe", "parent": "explorer.exe", "user": "admin"}),
            # Şüpheli işlem
            (4688, "ERROR", "Şüpheli: PowerShell encoded komutu",
             {"process": "powershell.exe", "command_line": "-enc JABjAGwA...", "user": "system"}),
        ]
        
        base_time = datetime.now()
        
        for i in range(num_logs):
            scenario = random.choice(demo_scenarios)
            event_id, severity, message, metadata = scenario
            
            # Zaman damgası (son 24 saat içinde rastgele)
            time_offset = random.randint(0, 86400)  # saniye
            log_time = datetime.fromtimestamp(base_time.timestamp() - time_offset)
            
            # Zaman filtresi uygula
            if start_time and log_time < start_time:
                continue
            if end_time and log_time > end_time:
                continue
            
            log_entry = LogEntry(
                timestamp=log_time.isoformat(),
                source="Windows-Security",
                event_type=f"EventID-{event_id}",
                severity=severity,
                message=f"{self.SECURITY_EVENT_IDS.get(event_id, 'Unknown')}: {message}",
                raw_data=str(metadata),
                metadata={
                    "event_id": event_id,
                    "log_name": "Security",
                    "demo_mode": True,
                    **metadata
                }
            )
            
            collected.append(log_entry)
        
        # Zamana göre sırala
        collected.sort(key=lambda x: x.timestamp, reverse=True)
        
        print(f"[+] {len(collected)} demo log kaydı oluşturuldu")
        return collected
    
    def _get_severity(self, event_type: int) -> str:
        """Windows event type'ı severity'ye dönüştür"""
        severity_map = {
            0: "INFO",      # EVENTLOG_SUCCESS
            1: "ERROR",     # EVENTLOG_ERROR_TYPE
            2: "WARNING",   # EVENTLOG_WARNING_TYPE
            4: "INFO",      # EVENTLOG_INFORMATION_TYPE
            8: "INFO",      # EVENTLOG_AUDIT_SUCCESS
            16: "ERROR"     # EVENTLOG_AUDIT_FAILURE
        }
        return severity_map.get(event_type, "INFO")
    
    def get_source_info(self) -> Dict[str, Any]:
        """Windows Event Log kaynak bilgilerini döndür"""
        return {
            "collector_type": "WindowsEventCollector",
            "platform": sys.platform,
            "server": self.server or "localhost",
            "log_names": self.log_names,
            "monitored_event_ids": list(self.SECURITY_EVENT_IDS.keys()),
            "is_connected": self._connected,
            "demo_mode": self._win32evtlog is None
        }
    
    def get_security_summary(self) -> Dict[str, Any]:
        """Güvenlik olayları özetini döndür"""
        if not self.collected_logs:
            return {"message": "Henüz log toplanmamış"}
        
        summary = {
            "total_events": len(self.collected_logs),
            "failed_logins": 0,
            "successful_logins": 0,
            "privilege_escalations": 0,
            "new_accounts": 0,
            "suspicious_events": 0,
            "high_risk_ips": [],
            "affected_users": set()
        }
        
        ip_attempts = {}
        
        for log in self.collected_logs:
            event_id = log.metadata.get('event_id')
            
            if event_id == 4624:
                summary["successful_logins"] += 1
            elif event_id == 4625:
                summary["failed_logins"] += 1
                ip = log.metadata.get('ip_address')
                if ip:
                    ip_attempts[ip] = ip_attempts.get(ip, 0) + 1
            elif event_id == 4672:
                summary["privilege_escalations"] += 1
            elif event_id == 4720:
                summary["new_accounts"] += 1
            
            if log.severity in ["ERROR", "CRITICAL"]:
                summary["suspicious_events"] += 1
            
            user = log.metadata.get('user') or log.metadata.get('locked_user')
            if user:
                summary["affected_users"].add(user)
        
        # Yüksek riskli IP'ler (5'den fazla başarısız giriş)
        summary["high_risk_ips"] = [ip for ip, count in ip_attempts.items() if count >= 5]
        summary["affected_users"] = list(summary["affected_users"])
        
        return summary
