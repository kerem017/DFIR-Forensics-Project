"""
Compliance Report Generator
Uyumluluk raporları oluşturma
"""

import json
from datetime import datetime
from typing import Dict, List, Optional, Any
from pathlib import Path
from jinja2 import Template


class ComplianceReportGenerator:
    """
    Compliance Report Generator
    
    Farklı formatlarda uyumluluk raporları oluşturur:
    - PDF (HTML template üzerinden)
    - HTML
    - JSON
    - Text
    """
    
    def __init__(self, output_dir: str = "reports"):
        """
        Report Generator'ı başlat
        
        Args:
            output_dir: Rapor çıktı dizini
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
    
    def generate_incident_report(self,
                                incident_id: str,
                                incident_data: Dict[str, Any],
                                evidence_list: List[Dict],
                                chain_of_custody: List[Dict],
                                output_format: str = "html") -> str:
        """
        Olay raporu oluştur
        
        Args:
            incident_id: Olay ID'si
            incident_data: Olay verileri
            evidence_list: Delil listesi
            chain_of_custody: Delil zinciri kayıtları
            output_format: Çıktı formatı
            
        Returns:
            Rapor dosya yolu
        """
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"incident_report_{incident_id}_{timestamp}"
        
        report_data = {
            "title": "Siber Olay Raporu / Cyber Incident Report",
            "incident_id": incident_id,
            "generated_at": datetime.now().isoformat(),
            "incident": incident_data,
            "evidence": evidence_list,
            "chain_of_custody": chain_of_custody,
            "summary": self._generate_incident_summary(incident_data, evidence_list)
        }
        
        if output_format == "html":
            content = self._render_incident_html(report_data)
            filepath = self.output_dir / f"{filename}.html"
        elif output_format == "json":
            content = json.dumps(report_data, indent=2, ensure_ascii=False)
            filepath = self.output_dir / f"{filename}.json"
        else:
            content = self._render_incident_text(report_data)
            filepath = self.output_dir / f"{filename}.txt"
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(content)
        
        print(f"[+] Olay raporu oluşturuldu: {filepath}")
        return str(filepath)
    
    def generate_gdpr_compliance_report(self,
                                       compliance_data: Dict[str, Any],
                                       output_format: str = "html") -> str:
        """
        GDPR uyumluluk raporu oluştur
        
        Args:
            compliance_data: Uyumluluk verileri
            output_format: Çıktı formatı
            
        Returns:
            Rapor dosya yolu
        """
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"gdpr_compliance_report_{timestamp}"
        
        report_data = {
            "title": "GDPR Uyumluluk Raporu / GDPR Compliance Report",
            "generated_at": datetime.now().isoformat(),
            **compliance_data
        }
        
        if output_format == "html":
            content = self._render_gdpr_html(report_data)
            filepath = self.output_dir / f"{filename}.html"
        elif output_format == "json":
            content = json.dumps(report_data, indent=2, ensure_ascii=False)
            filepath = self.output_dir / f"{filename}.json"
        else:
            content = self._render_gdpr_text(report_data)
            filepath = self.output_dir / f"{filename}.txt"
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(content)
        
        print(f"[+] GDPR raporu oluşturuldu: {filepath}")
        return str(filepath)
    
    def generate_forensic_report(self,
                                case_id: str,
                                case_data: Dict[str, Any],
                                findings: List[Dict],
                                evidence_summary: Dict[str, Any],
                                timeline: List[Dict],
                                output_format: str = "html") -> str:
        """
        Adli bilişim raporu oluştur
        
        Args:
            case_id: Dava ID'si
            case_data: Dava verileri
            findings: Bulgular
            evidence_summary: Delil özeti
            timeline: Olay zaman çizelgesi
            output_format: Çıktı formatı
            
        Returns:
            Rapor dosya yolu
        """
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"forensic_report_{case_id}_{timestamp}"
        
        report_data = {
            "title": "Dijital Adli Bilişim Raporu / Digital Forensic Report",
            "case_id": case_id,
            "generated_at": datetime.now().isoformat(),
            "case": case_data,
            "findings": findings,
            "evidence_summary": evidence_summary,
            "timeline": timeline,
            "methodology": self._get_forensic_methodology()
        }
        
        if output_format == "html":
            content = self._render_forensic_html(report_data)
            filepath = self.output_dir / f"{filename}.html"
        elif output_format == "json":
            content = json.dumps(report_data, indent=2, ensure_ascii=False)
            filepath = self.output_dir / f"{filename}.json"
        else:
            content = self._render_forensic_text(report_data)
            filepath = self.output_dir / f"{filename}.txt"
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(content)
        
        print(f"[+] Adli bilişim raporu oluşturuldu: {filepath}")
        return str(filepath)
    
    def _generate_incident_summary(self, incident: Dict, evidence: List) -> Dict:
        """Olay özeti oluştur"""
        return {
            "incident_type": incident.get("type", "Unknown"),
            "severity": incident.get("severity", "Unknown"),
            "affected_systems": len(incident.get("affected_systems", [])),
            "evidence_collected": len(evidence),
            "status": incident.get("status", "Under Investigation")
        }
    
    def _get_forensic_methodology(self) -> List[str]:
        """Adli bilişim metodolojisi"""
        return [
            "1. Tanımlama: Potansiyel delillerin belirlenmesi",
            "2. Koruma: Delillerin bütünlüğünün korunması",
            "3. Toplama: Delillerin adli bilişim standartlarına uygun toplanması",
            "4. İnceleme: Hash doğrulaması ve bütünlük kontrolü",
            "5. Analiz: Delillerin sistematik analizi",
            "6. Raporlama: Bulguların belgelenmesi",
            "7. Sunum: Raporun yetkililere sunulması"
        ]
    
    def _render_incident_html(self, data: Dict) -> str:
        """Olay raporu HTML template"""
        template = Template('''
<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8">
    <title>{{ title }}</title>
    <style>
        body { font-family: 'Segoe UI', Arial, sans-serif; margin: 40px; line-height: 1.6; }
        h1 { color: #c62828; border-bottom: 3px solid #c62828; padding-bottom: 10px; }
        h2 { color: #1565c0; margin-top: 30px; }
        h3 { color: #2e7d32; }
        table { border-collapse: collapse; width: 100%; margin: 15px 0; }
        th, td { border: 1px solid #ddd; padding: 10px; text-align: left; }
        th { background-color: #1565c0; color: white; }
        tr:nth-child(even) { background-color: #f5f5f5; }
        .alert-box { background: #ffebee; border-left: 4px solid #c62828; padding: 15px; margin: 15px 0; }
        .info-box { background: #e3f2fd; border-left: 4px solid #1565c0; padding: 15px; margin: 15px 0; }
        .success-box { background: #e8f5e9; border-left: 4px solid #2e7d32; padding: 15px; margin: 15px 0; }
        .severity-critical { color: #c62828; font-weight: bold; }
        .severity-high { color: #e65100; font-weight: bold; }
        .severity-medium { color: #f9a825; font-weight: bold; }
        .severity-low { color: #2e7d32; }
        code { background: #f5f5f5; padding: 2px 6px; border-radius: 3px; }
        .hash { font-family: monospace; font-size: 0.9em; word-break: break-all; }
        .footer { margin-top: 50px; padding-top: 20px; border-top: 1px solid #ddd; font-size: 0.9em; color: #666; }
    </style>
</head>
<body>
    <h1>🚨 {{ title }}</h1>
    
    <div class="alert-box">
        <strong>Olay ID:</strong> {{ incident_id }}<br>
        <strong>Oluşturulma:</strong> {{ generated_at }}<br>
        <strong>Durum:</strong> {{ summary.status }}
    </div>
    
    <h2>📋 Olay Özeti</h2>
    <table>
        <tr><th>Özellik</th><th>Değer</th></tr>
        <tr><td>Olay Türü</td><td>{{ summary.incident_type }}</td></tr>
        <tr><td>Şiddet</td><td class="severity-{{ summary.severity|lower }}">{{ summary.severity }}</td></tr>
        <tr><td>Etkilenen Sistemler</td><td>{{ summary.affected_systems }}</td></tr>
        <tr><td>Toplanan Delil</td><td>{{ summary.evidence_collected }}</td></tr>
    </table>
    
    {% if incident %}
    <h2>📝 Olay Detayları</h2>
    <div class="info-box">
        <p><strong>Açıklama:</strong> {{ incident.description | default('N/A') }}</p>
        <p><strong>İlk Tespit:</strong> {{ incident.detected_at | default('N/A') }}</p>
        <p><strong>Etkilenen Sistemler:</strong> {{ incident.affected_systems | join(', ') if incident.affected_systems else 'N/A' }}</p>
    </div>
    {% endif %}
    
    {% if evidence %}
    <h2>🔍 Toplanan Deliller</h2>
    <table>
        <tr>
            <th>#</th>
            <th>Delil ID</th>
            <th>Tür</th>
            <th>Hash (SHA-256)</th>
            <th>Toplama Tarihi</th>
        </tr>
        {% for e in evidence %}
        <tr>
            <td>{{ loop.index }}</td>
            <td>{{ e.evidence_id | default('N/A') }}</td>
            <td>{{ e.evidence_type | default('N/A') }}</td>
            <td class="hash">{{ e.original_hash | default('N/A') }}</td>
            <td>{{ e.collected_at | default('N/A') }}</td>
        </tr>
        {% endfor %}
    </table>
    {% endif %}
    
    {% if chain_of_custody %}
    <h2>🔗 Delil Zinciri (Chain of Custody)</h2>
    <table>
        <tr>
            <th>Tarih/Saat</th>
            <th>İşlem</th>
            <th>Handler</th>
            <th>Lokasyon</th>
            <th>Açıklama</th>
        </tr>
        {% for record in chain_of_custody %}
        <tr>
            <td>{{ record.timestamp }}</td>
            <td><strong>{{ record.action | upper }}</strong></td>
            <td>{{ record.handler_name }}</td>
            <td>{{ record.location }}</td>
            <td>{{ record.description }}</td>
        </tr>
        {% endfor %}
    </table>
    {% endif %}
    
    <div class="footer">
        <p><strong>Rapor Oluşturma:</strong> {{ generated_at }}</p>
        <p><em>Bu rapor DFIR Forensics Project tarafından otomatik oluşturulmuştur.</em></p>
        <p><em>Delil bütünlüğü hash değerleri ile doğrulanabilir.</em></p>
    </div>
</body>
</html>
        ''')
        
        return template.render(**data)
    
    def _render_incident_text(self, data: Dict) -> str:
        """Olay raporu text formatı"""
        lines = [
            "=" * 70,
            f"  {data['title']}",
            "=" * 70,
            "",
            f"Olay ID: {data['incident_id']}",
            f"Oluşturulma: {data['generated_at']}",
            "",
            "OLAY ÖZETİ",
            "-" * 40,
            f"Tür: {data['summary']['incident_type']}",
            f"Şiddet: {data['summary']['severity']}",
            f"Etkilenen Sistemler: {data['summary']['affected_systems']}",
            f"Toplanan Delil: {data['summary']['evidence_collected']}",
            f"Durum: {data['summary']['status']}",
            "",
        ]
        
        if data.get('evidence'):
            lines.extend(["TOPLANAN DELİLLER", "-" * 40])
            for i, e in enumerate(data['evidence'], 1):
                lines.append(f"{i}. {e.get('evidence_id', 'N/A')} - {e.get('evidence_type', 'N/A')}")
                lines.append(f"   Hash: {e.get('original_hash', 'N/A')[:32]}...")
            lines.append("")
        
        if data.get('chain_of_custody'):
            lines.extend(["DELİL ZİNCİRİ", "-" * 40])
            for record in data['chain_of_custody']:
                lines.append(f"[{record['timestamp']}] {record['action'].upper()}")
                lines.append(f"  Handler: {record['handler_name']}")
                lines.append(f"  Açıklama: {record['description']}")
            lines.append("")
        
        lines.extend([
            "=" * 70,
            f"Rapor Tarihi: {data['generated_at']}",
            "=" * 70
        ])
        
        return "\n".join(lines)
    
    def _render_gdpr_html(self, data: Dict) -> str:
        """GDPR raporu HTML"""
        template = Template('''
<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8">
    <title>{{ title }}</title>
    <style>
        body { font-family: 'Segoe UI', Arial, sans-serif; margin: 40px; line-height: 1.6; }
        h1 { color: #1565c0; border-bottom: 3px solid #1565c0; padding-bottom: 10px; }
        h2 { color: #2e7d32; margin-top: 30px; }
        table { border-collapse: collapse; width: 100%; margin: 15px 0; }
        th, td { border: 1px solid #ddd; padding: 10px; text-align: left; }
        th { background-color: #1565c0; color: white; }
        .score-box { text-align: center; padding: 20px; margin: 20px 0; border-radius: 10px; }
        .score-good { background: #e8f5e9; color: #2e7d32; }
        .score-warning { background: #fff3e0; color: #e65100; }
        .score-bad { background: #ffebee; color: #c62828; }
        .recommendation { background: #f5f5f5; padding: 10px; margin: 5px 0; border-left: 4px solid #1565c0; }
    </style>
</head>
<body>
    <h1>📊 {{ title }}</h1>
    
    <div class="score-box {% if summary.compliance_score >= 80 %}score-good{% elif summary.compliance_score >= 50 %}score-warning{% else %}score-bad{% endif %}">
        <h2>Uyumluluk Skoru</h2>
        <h1 style="font-size: 3em;">{{ summary.compliance_score | round(1) }}%</h1>
    </div>
    
    <h2>📈 Özet İstatistikler</h2>
    <table>
        <tr><th>Metrik</th><th>Değer</th></tr>
        <tr><td>Toplam Veri Kaydı</td><td>{{ summary.total_data_records }}</td></tr>
        <tr><td>Toplam İhlal Kaydı</td><td>{{ summary.total_breach_records }}</td></tr>
        <tr><td>Aktif Rızalar</td><td>{{ summary.active_consents }}</td></tr>
    </table>
    
    {% if recommendations %}
    <h2>💡 Öneriler</h2>
    {% for rec in recommendations %}
    <div class="recommendation">{{ rec }}</div>
    {% endfor %}
    {% endif %}
    
    <p><em>Rapor Tarihi: {{ generated_at }}</em></p>
</body>
</html>
        ''')
        
        return template.render(**data)
    
    def _render_gdpr_text(self, data: Dict) -> str:
        """GDPR raporu text"""
        lines = [
            "=" * 60,
            data['title'],
            "=" * 60,
            "",
            f"Uyumluluk Skoru: {data['summary']['compliance_score']:.1f}%",
            "",
            "ÖZET",
            "-" * 40,
            f"Toplam Veri Kaydı: {data['summary']['total_data_records']}",
            f"Toplam İhlal: {data['summary']['total_breach_records']}",
            f"Aktif Rızalar: {data['summary']['active_consents']}",
            "",
        ]
        
        if data.get('recommendations'):
            lines.extend(["ÖNERİLER", "-" * 40])
            for rec in data['recommendations']:
                lines.append(f"• {rec}")
        
        return "\n".join(lines)
    
    def _render_forensic_html(self, data: Dict) -> str:
        """Adli bilişim raporu HTML"""
        template = Template('''
<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8">
    <title>{{ title }}</title>
    <style>
        body { font-family: 'Segoe UI', Arial, sans-serif; margin: 40px; line-height: 1.6; }
        h1 { color: #37474f; border-bottom: 3px solid #37474f; padding-bottom: 10px; }
        h2 { color: #1565c0; margin-top: 30px; }
        h3 { color: #2e7d32; }
        table { border-collapse: collapse; width: 100%; margin: 15px 0; }
        th, td { border: 1px solid #ddd; padding: 10px; text-align: left; }
        th { background-color: #37474f; color: white; }
        .case-box { background: #eceff1; padding: 20px; border-radius: 8px; margin: 20px 0; }
        .finding { background: #fff3e0; padding: 15px; margin: 10px 0; border-left: 4px solid #e65100; }
        .methodology { background: #e8f5e9; padding: 15px; margin: 10px 0; border-left: 4px solid #2e7d32; }
        .timeline-item { padding: 10px; margin: 5px 0; border-left: 3px solid #1565c0; background: #f5f5f5; }
    </style>
</head>
<body>
    <h1>🔬 {{ title }}</h1>
    
    <div class="case-box">
        <h3>Dava Bilgileri</h3>
        <p><strong>Dava ID:</strong> {{ case_id }}</p>
        <p><strong>Rapor Tarihi:</strong> {{ generated_at }}</p>
    </div>
    
    <h2>📋 Metodoloji</h2>
    {% for step in methodology %}
    <div class="methodology">{{ step }}</div>
    {% endfor %}
    
    {% if findings %}
    <h2>🔍 Bulgular</h2>
    {% for finding in findings %}
    <div class="finding">
        <strong>{{ finding.title | default('Bulgu') }}</strong><br>
        {{ finding.description | default('Açıklama yok') }}
    </div>
    {% endfor %}
    {% endif %}
    
    {% if timeline %}
    <h2>⏱️ Olay Zaman Çizelgesi</h2>
    {% for event in timeline %}
    <div class="timeline-item">
        <strong>{{ event.timestamp }}</strong>: {{ event.description }}
    </div>
    {% endfor %}
    {% endif %}
    
    {% if evidence_summary %}
    <h2>📦 Delil Özeti</h2>
    <table>
        <tr><th>Metrik</th><th>Değer</th></tr>
        {% for key, value in evidence_summary.items() %}
        <tr><td>{{ key }}</td><td>{{ value }}</td></tr>
        {% endfor %}
    </table>
    {% endif %}
    
    <p><em>Bu rapor dijital adli bilişim standartlarına uygun olarak hazırlanmıştır.</em></p>
</body>
</html>
        ''')
        
        return template.render(**data)
    
    def _render_forensic_text(self, data: Dict) -> str:
        """Adli bilişim raporu text"""
        lines = [
            "=" * 60,
            data['title'],
            "=" * 60,
            "",
            f"Dava ID: {data['case_id']}",
            f"Rapor Tarihi: {data['generated_at']}",
            "",
            "METODOLOJİ",
            "-" * 40,
        ]
        
        for step in data['methodology']:
            lines.append(f"  {step}")
        
        if data.get('findings'):
            lines.extend(["", "BULGULAR", "-" * 40])
            for finding in data['findings']:
                lines.append(f"• {finding.get('title', 'Bulgu')}")
                lines.append(f"  {finding.get('description', '')}")
        
        if data.get('timeline'):
            lines.extend(["", "ZAMAN ÇİZELGESİ", "-" * 40])
            for event in data['timeline']:
                lines.append(f"[{event['timestamp']}] {event['description']}")
        
        return "\n".join(lines)
