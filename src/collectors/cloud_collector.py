"""
Cloud Log Collector
AWS, Azure, GCP bulut platformlarından log toplama
"""

import json
import os
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from abc import abstractmethod

from .log_collector import LogCollector, LogEntry


class CloudLogCollector(LogCollector):
    """
    Base class for cloud log collectors
    AWS, Azure, GCP için ortak arayüz sağlar
    """
    
    CLOUD_PROVIDERS = ['aws', 'azure', 'gcp']
    
    def __init__(self, provider: str, output_dir: str = "logs", config: Optional[Dict] = None):
        """
        Cloud Log Collector'ı başlat
        
        Args:
            provider: Bulut sağlayıcı (aws, azure, gcp)
            output_dir: Log çıktı dizini
            config: Sağlayıcıya özel yapılandırma
        """
        super().__init__(output_dir, config)
        
        if provider.lower() not in self.CLOUD_PROVIDERS:
            raise ValueError(f"Desteklenmeyen sağlayıcı: {provider}. Desteklenen: {self.CLOUD_PROVIDERS}")
        
        self.provider = provider.lower()
        self._connected = False
        self._client = None
    
    @abstractmethod
    def _initialize_client(self) -> Any:
        """Bulut sağlayıcı SDK istemcisini başlat"""
        pass
    
    def get_source_info(self) -> Dict[str, Any]:
        """Bulut kaynak bilgilerini döndür"""
        return {
            "collector_type": "CloudLogCollector",
            "provider": self.provider,
            "is_connected": self._connected,
            "config": {k: v for k, v in self.config.items() if 'key' not in k.lower() and 'secret' not in k.lower()}
        }


class AWSCloudTrailCollector(CloudLogCollector):
    """
    AWS CloudTrail Log Collector
    AWS API çağrılarını ve güvenlik olaylarını toplar
    """
    
    # Güvenlik açısından kritik CloudTrail olayları
    SECURITY_EVENTS = {
        'ConsoleLogin': 'AWS Console girişi',
        'CreateUser': 'IAM kullanıcı oluşturma',
        'DeleteUser': 'IAM kullanıcı silme',
        'CreateAccessKey': 'Access key oluşturma',
        'DeleteAccessKey': 'Access key silme',
        'CreateRole': 'IAM role oluşturma',
        'AttachUserPolicy': 'Kullanıcıya policy ekleme',
        'AttachRolePolicy': 'Role policy ekleme',
        'PutBucketPolicy': 'S3 bucket policy değişikliği',
        'AuthorizeSecurityGroupIngress': 'Security group kuralı ekleme',
        'CreateSecurityGroup': 'Security group oluşturma',
        'RunInstances': 'EC2 instance başlatma',
        'TerminateInstances': 'EC2 instance sonlandırma',
        'StopLogging': 'CloudTrail logging durdurma',
        'DeleteTrail': 'CloudTrail silme',
        'CreateNetworkAclEntry': 'Network ACL kuralı ekleme',
        'ModifySnapshotAttribute': 'EBS snapshot paylaşımı',
        'CreateSnapshot': 'EBS snapshot oluşturma',
        'AssumeRole': 'Role geçişi',
        'GetSecretValue': 'Secrets Manager değer okuma',
    }
    
    def __init__(self, output_dir: str = "logs", config: Optional[Dict] = None):
        """
        AWS CloudTrail Collector'ı başlat
        
        Args:
            output_dir: Log çıktı dizini
            config:
                - region: AWS bölgesi
                - access_key_id: AWS access key (opsiyonel, env var kullanılabilir)
                - secret_access_key: AWS secret key (opsiyonel)
                - trail_name: CloudTrail adı
        """
        super().__init__('aws', output_dir, config)
        self.region = config.get('region', 'us-east-1') if config else 'us-east-1'
        self.trail_name = config.get('trail_name') if config else None
    
    def _initialize_client(self) -> Any:
        """Boto3 CloudTrail istemcisini başlat"""
        try:
            import boto3
            
            session_kwargs = {'region_name': self.region}
            
            if self.config.get('access_key_id'):
                session_kwargs['aws_access_key_id'] = self.config['access_key_id']
                session_kwargs['aws_secret_access_key'] = self.config.get('secret_access_key')
            
            session = boto3.Session(**session_kwargs)
            return session.client('cloudtrail')
            
        except ImportError:
            print("[!] boto3 kütüphanesi yüklü değil")
            return None
    
    def connect(self) -> bool:
        """AWS CloudTrail'e bağlan"""
        try:
            self._client = self._initialize_client()
            
            if self._client:
                # Bağlantıyı test et
                self._client.describe_trails()
                print(f"[+] AWS CloudTrail bağlantısı başarılı (Bölge: {self.region})")
            else:
                print("[*] Demo modu: Simüle edilmiş AWS CloudTrail logları kullanılacak")
            
            self._connected = True
            return True
            
        except Exception as e:
            print(f"[!] AWS bağlantı hatası: {e}")
            print("[*] Demo moduna geçiliyor...")
            self._connected = True
            return True
    
    def disconnect(self) -> bool:
        """Bağlantıyı kapat"""
        self._client = None
        self._connected = False
        print("[+] AWS CloudTrail bağlantısı kapatıldı")
        return True
    
    def collect(self, start_time: Optional[datetime] = None,
                end_time: Optional[datetime] = None,
                filters: Optional[Dict] = None) -> List[LogEntry]:
        """
        CloudTrail olaylarını topla
        
        Args:
            start_time: Başlangıç zamanı (default: son 24 saat)
            end_time: Bitiş zamanı (default: şimdi)
            filters:
                - event_names: Filtrelenecek olay adları
                - username: Belirli kullanıcı
                - event_source: Belirli AWS servisi
                
        Returns:
            Toplanan LogEntry listesi
        """
        if not self._connected:
            raise RuntimeError("Önce connect() çağrılmalı!")
        
        filters = filters or {}
        
        if not start_time:
            start_time = datetime.utcnow() - timedelta(days=1)
        if not end_time:
            end_time = datetime.utcnow()
        
        if self._client:
            return self._collect_from_cloudtrail(start_time, end_time, filters)
        else:
            return self._collect_demo_logs(start_time, end_time, filters)
    
    def _collect_from_cloudtrail(self, start_time: datetime, end_time: datetime,
                                  filters: Dict) -> List[LogEntry]:
        """Gerçek CloudTrail olaylarını topla"""
        collected = []
        
        lookup_kwargs = {
            'StartTime': start_time,
            'EndTime': end_time,
            'MaxResults': filters.get('max_results', 50)
        }
        
        # Lookup attributes ekleme
        lookup_attributes = []
        if filters.get('event_names'):
            for event_name in filters['event_names']:
                lookup_attributes.append({
                    'AttributeKey': 'EventName',
                    'AttributeValue': event_name
                })
        if filters.get('username'):
            lookup_attributes.append({
                'AttributeKey': 'Username',
                'AttributeValue': filters['username']
            })
        
        if lookup_attributes:
            lookup_kwargs['LookupAttributes'] = lookup_attributes[:1]  # API sadece 1 kabul eder
        
        try:
            paginator = self._client.get_paginator('lookup_events')
            
            for page in paginator.paginate(**lookup_kwargs):
                for event in page.get('Events', []):
                    cloud_event = json.loads(event.get('CloudTrailEvent', '{}'))
                    
                    event_name = cloud_event.get('eventName', 'Unknown')
                    severity = self._determine_severity(event_name, cloud_event)
                    
                    log_entry = LogEntry(
                        timestamp=event['EventTime'].isoformat(),
                        source=f"AWS-CloudTrail-{self.region}",
                        event_type=event_name,
                        severity=severity,
                        message=self.SECURITY_EVENTS.get(event_name, f"AWS API: {event_name}"),
                        raw_data=json.dumps(cloud_event),
                        metadata={
                            "event_id": event.get('EventId'),
                            "event_source": cloud_event.get('eventSource'),
                            "aws_region": cloud_event.get('awsRegion'),
                            "source_ip": cloud_event.get('sourceIPAddress'),
                            "user_agent": cloud_event.get('userAgent'),
                            "user_identity": cloud_event.get('userIdentity', {}),
                            "request_parameters": cloud_event.get('requestParameters', {}),
                            "response_elements": cloud_event.get('responseElements', {}),
                            "error_code": cloud_event.get('errorCode'),
                            "error_message": cloud_event.get('errorMessage')
                        }
                    )
                    
                    collected.append(log_entry)
            
            print(f"[+] AWS CloudTrail: {len(collected)} olay toplandı")
            
        except Exception as e:
            print(f"[!] CloudTrail okuma hatası: {e}")
        
        self.collected_logs.extend(collected)
        return collected
    
    def _collect_demo_logs(self, start_time: datetime, end_time: datetime,
                           filters: Dict) -> List[LogEntry]:
        """Demo AWS CloudTrail logları oluştur"""
        import random
        
        print("[*] Demo modu: Simüle edilmiş AWS CloudTrail logları oluşturuluyor...")
        
        collected = []
        num_logs = filters.get('num_demo_logs', 50)
        
        # Demo senaryolar
        demo_scenarios = [
            # Normal aktiviteler
            ('ConsoleLogin', 'INFO', 'arn:aws:iam::123456789012:user/admin', '192.168.1.100', None),
            ('DescribeInstances', 'INFO', 'arn:aws:iam::123456789012:user/developer', '10.0.0.50', None),
            ('GetObject', 'INFO', 'arn:aws:iam::123456789012:role/LambdaRole', '10.0.0.100', None),
            
            # Şüpheli aktiviteler
            ('ConsoleLogin', 'WARNING', 'arn:aws:iam::123456789012:root', '203.0.113.50', 
             {'error_code': 'Failed', 'error_message': 'InvalidClientTokenId'}),
            ('CreateUser', 'WARNING', 'arn:aws:iam::123456789012:user/compromised', '10.0.0.200', None),
            ('CreateAccessKey', 'WARNING', 'arn:aws:iam::123456789012:user/admin', '203.0.113.100', None),
            ('AttachUserPolicy', 'ERROR', 'arn:aws:iam::123456789012:user/unknown', '192.0.2.50',
             {'policy': 'AdministratorAccess'}),
            ('AuthorizeSecurityGroupIngress', 'WARNING', 'arn:aws:iam::123456789012:user/dev', '10.0.0.50',
             {'from_port': 22, 'to_port': 22, 'cidr': '0.0.0.0/0'}),
            
            # Kritik güvenlik olayları
            ('StopLogging', 'CRITICAL', 'arn:aws:iam::123456789012:user/attacker', '203.0.113.200', None),
            ('DeleteTrail', 'CRITICAL', 'arn:aws:iam::123456789012:user/attacker', '203.0.113.200', None),
            ('ModifySnapshotAttribute', 'ERROR', 'arn:aws:iam::123456789012:user/admin', '192.168.1.100',
             {'create_volume_permission': 'all'}),
            ('GetSecretValue', 'WARNING', 'arn:aws:iam::123456789012:role/SuspiciousRole', '172.16.0.100', None),
        ]
        
        base_time = datetime.now()
        regions = ['us-east-1', 'us-west-2', 'eu-west-1', 'ap-northeast-1']
        
        for i in range(num_logs):
            scenario = random.choice(demo_scenarios)
            event_name, severity, user_arn, source_ip, extra = scenario
            
            # Zaman damgası
            time_offset = random.randint(0, 86400)
            log_time = datetime.fromtimestamp(base_time.timestamp() - time_offset)
            
            region = random.choice(regions)
            
            log_entry = LogEntry(
                timestamp=log_time.isoformat(),
                source=f"AWS-CloudTrail-{region}",
                event_type=event_name,
                severity=severity,
                message=self.SECURITY_EVENTS.get(event_name, f"AWS API: {event_name}"),
                raw_data=json.dumps({
                    "eventName": event_name,
                    "userIdentity": {"arn": user_arn},
                    "sourceIPAddress": source_ip,
                    "awsRegion": region,
                    **(extra or {})
                }),
                metadata={
                    "event_id": f"evt-{os.urandom(8).hex()}",
                    "event_source": f"{event_name.lower().split('_')[0]}.amazonaws.com",
                    "aws_region": region,
                    "source_ip": source_ip,
                    "user_identity": {"arn": user_arn},
                    "demo_mode": True,
                    **(extra or {})
                }
            )
            
            collected.append(log_entry)
        
        collected.sort(key=lambda x: x.timestamp, reverse=True)
        
        print(f"[+] {len(collected)} demo AWS CloudTrail kaydı oluşturuldu")
        self.collected_logs.extend(collected)
        return collected
    
    def _determine_severity(self, event_name: str, cloud_event: Dict) -> str:
        """Olay için severity belirle"""
        # Hata durumu
        if cloud_event.get('errorCode'):
            return 'ERROR'
        
        # Kritik güvenlik olayları
        critical_events = ['StopLogging', 'DeleteTrail', 'DeleteAccessKey']
        if event_name in critical_events:
            return 'CRITICAL'
        
        # Yüksek riskli olaylar
        high_risk = ['CreateUser', 'CreateAccessKey', 'AttachUserPolicy', 'AttachRolePolicy',
                     'AuthorizeSecurityGroupIngress', 'ModifySnapshotAttribute']
        if event_name in high_risk:
            return 'WARNING'
        
        return 'INFO'


class AzureActivityLogCollector(CloudLogCollector):
    """Azure Activity Log Collector - Demo implementasyonu"""
    
    def __init__(self, output_dir: str = "logs", config: Optional[Dict] = None):
        super().__init__('azure', output_dir, config)
        self.subscription_id = config.get('subscription_id') if config else None
    
    def _initialize_client(self) -> Any:
        print("[*] Azure SDK başlatılıyor (demo modu)...")
        return None
    
    def connect(self) -> bool:
        self._connected = True
        print("[+] Azure Activity Log bağlantısı (demo modu)")
        return True
    
    def disconnect(self) -> bool:
        self._connected = False
        return True
    
    def collect(self, start_time: Optional[datetime] = None,
                end_time: Optional[datetime] = None,
                filters: Optional[Dict] = None) -> List[LogEntry]:
        """Demo Azure logları"""
        import random
        
        collected = []
        num_logs = (filters or {}).get('num_demo_logs', 30)
        
        events = [
            ('Microsoft.Compute/virtualMachines/write', 'INFO', 'VM oluşturuldu/güncellendi'),
            ('Microsoft.Network/networkSecurityGroups/write', 'WARNING', 'NSG kuralı değişti'),
            ('Microsoft.Authorization/roleAssignments/write', 'WARNING', 'Rol ataması yapıldı'),
            ('Microsoft.KeyVault/vaults/secrets/read', 'INFO', 'Key Vault secret okundu'),
            ('Microsoft.Storage/storageAccounts/write', 'INFO', 'Storage account güncellendi'),
        ]
        
        base_time = datetime.now()
        
        for i in range(num_logs):
            event = random.choice(events)
            time_offset = random.randint(0, 86400)
            log_time = datetime.fromtimestamp(base_time.timestamp() - time_offset)
            
            log_entry = LogEntry(
                timestamp=log_time.isoformat(),
                source="Azure-ActivityLog",
                event_type=event[0],
                severity=event[1],
                message=event[2],
                raw_data="{}",
                metadata={"demo_mode": True, "subscription_id": self.subscription_id or "demo-sub"}
            )
            collected.append(log_entry)
        
        self.collected_logs.extend(collected)
        print(f"[+] {len(collected)} demo Azure Activity Log kaydı oluşturuldu")
        return collected


class GCPAuditLogCollector(CloudLogCollector):
    """GCP Audit Log Collector - Demo implementasyonu"""
    
    def __init__(self, output_dir: str = "logs", config: Optional[Dict] = None):
        super().__init__('gcp', output_dir, config)
        self.project_id = config.get('project_id') if config else None
    
    def _initialize_client(self) -> Any:
        print("[*] GCP SDK başlatılıyor (demo modu)...")
        return None
    
    def connect(self) -> bool:
        self._connected = True
        print("[+] GCP Audit Log bağlantısı (demo modu)")
        return True
    
    def disconnect(self) -> bool:
        self._connected = False
        return True
    
    def collect(self, start_time: Optional[datetime] = None,
                end_time: Optional[datetime] = None,
                filters: Optional[Dict] = None) -> List[LogEntry]:
        """Demo GCP logları"""
        import random
        
        collected = []
        num_logs = (filters or {}).get('num_demo_logs', 30)
        
        events = [
            ('compute.instances.insert', 'INFO', 'VM instance oluşturuldu'),
            ('storage.objects.create', 'INFO', 'Storage object oluşturuldu'),
            ('iam.serviceAccounts.create', 'WARNING', 'Service account oluşturuldu'),
            ('compute.firewalls.insert', 'WARNING', 'Firewall kuralı eklendi'),
            ('bigquery.datasets.update', 'INFO', 'BigQuery dataset güncellendi'),
        ]
        
        base_time = datetime.now()
        
        for i in range(num_logs):
            event = random.choice(events)
            time_offset = random.randint(0, 86400)
            log_time = datetime.fromtimestamp(base_time.timestamp() - time_offset)
            
            log_entry = LogEntry(
                timestamp=log_time.isoformat(),
                source="GCP-AuditLog",
                event_type=event[0],
                severity=event[1],
                message=event[2],
                raw_data="{}",
                metadata={"demo_mode": True, "project_id": self.project_id or "demo-project"}
            )
            collected.append(log_entry)
        
        self.collected_logs.extend(collected)
        print(f"[+] {len(collected)} demo GCP Audit Log kaydı oluşturuldu")
        return collected
