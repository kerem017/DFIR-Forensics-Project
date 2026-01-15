import json
import os
from datetime import datetime

def generate_markdown_report(json_path):
    with open(json_path, 'r', encoding='utf-8') as f:
        data = json.load(f)
    
    case_id = data.get('case_id', 'UNKNOWN')
    output_filename = f"FINAL_REPORT_{case_id}.md"
    
    md = []
    
    # Header
    md.append(f"# 🛡️ DFIR Vaka Raporu: {case_id}")
    md.append(f"**Tarih:** {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    md.append(f"**Analist:** {data.get('analyst', 'Bilinmiyor')}")
    md.append(f"**Kurum:** {data.get('organization', 'Bilinmiyor')}")
    md.append(f"**Durum:** {data.get('status', 'Unknown').upper()}")
    md.append("\n---")
    
    # Executive Summary
    md.append("\n## 📋 Yönetici Özeti")
    md.append("Bu rapor, simüle edilmiş bir siber güvenlik olayının uçtan uca incelemesini içerir.")
    md.append(f"Olay kapsamında toplam **{len(data.get('phases', []))}** faz başarıyla tamamlanmıştır.")
    
    phases = data.get('phases', [])
    
    # Phase 1: Log Collection
    p1 = next((p for p in phases if 'Log Toplama' in p.get('phase', '')), None)
    if p1:
        md.append("\n## 🔍 Faz 1: Log Toplama ve Tespiti")
        md.append("| Kaynak | Toplanan Kayıt | Hash |")
        md.append("|--------|----------------|------|")
        for step in p1.get('steps', []):
            name = step.get('step', 'Unknown').split('] ')[-1] if ']' in step.get('step', '') else step.get('step', 'Unknown')
            count = step.get('total_logs', '-')
            h = step.get('collection_hash', '')[:10] + '...' if step.get('collection_hash') else '-'
            md.append(f"| {name} | {count} | `{h}` |")

    # Phase 2: Evidence Management
    p2 = next((p for p in phases if 'Delil Yönetimi' in p.get('phase', '')), None)
    if p2:
        md.append("\n## 🔐 Faz 2: Dijital Delil Yönetimi")
        md.append("Aşağıdaki dijital deliller kayıt altına alınmış ve bütünlükleri doğrulanmıştır:")
        
        # We need to iterate steps and look for evidence lists or single evidences
        md.append("\n### Kayıtlı Deliller ve Zincir Bilgisi")
        md.append("| İşlem | Detay |")
        md.append("|-------|-------|")
        
        for step in p2.get('steps', []):
            step_name = step.get('step', '')
            if 'Hash Hesaplaması' in step_name:
                files = step.get('files', [])
                for f in files:
                    md.append(f"| Hash Hesaplama | {f.get('file', '')} (SHA256: {f.get('hashes', {}).get('sha256', '')[:10]}...) |")
            elif 'Zinciri (Chain of Custody)' in step_name:
                items = step.get('registered_items', [])
                for item in items:
                    md.append(f"| Delil Kaydı | {item.get('evidence_id')} - {item.get('description')} |")
            elif 'Transfer ve Analiz' in step_name:
                transfers = step.get('transfers', [])
                for t in transfers:
                    md.append(f"| Transfer | {t.get('evidence_id')} -> {t.get('action')} by {t.get('handler')} |")
            elif 'Bütünlük Kontrolü' in step_name:
                verifications = step.get('verifications', [])
                for v in verifications:
                    status = "✅ VALID" if v.get('is_valid') else "❌ INVALID"
                    md.append(f"| Doğrulama | {v.get('evidence_id')}: {status} |")

    # Phase 3: Traffic Analysis
    p3 = next((p for p in phases if 'Ağ Analizi' in p.get('phase', '')), None)
    if p3:
        md.append("\n## 📡 Faz 3: Ağ Trafiği Analizi")
        md.append("Ağ trafiği üzerinde yapılan analizler sonucu aşağıdaki tehditler tespit edilmiştir:")
        
        scan_step = next((s for s in p3.get('steps', []) if 'Saldırı Simülasyonu' in s.get('step', '')), None)
        if scan_step:
            alerts = scan_step.get('alerts', [])
            
            # Group alerts by severity
            high = len([a for a in alerts if a['severity'] == 'HIGH'])
            critical = len([a for a in alerts if a['severity'] == 'CRITICAL'])
            
            md.append(f"\n- **Toplam Alert:** {len(alerts)}")
            md.append(f"- **Kritik Seviye:** {critical}")
            md.append(f"- **Yüksek Seviye:** {high}")
            
            if alerts:
                md.append("\n### Tespit Edilen Son Tehditler")
                md.append("| Zaman | Tehdit Tipi | Önem | Detay |")
                md.append("|-------|-------------|------|-------|")
                for alert in alerts[-5:]: # Show last 5
                    md.append(f"| {alert.get('timestamp', '').split('T')[-1][:8]} | {alert.get('type')} | **{alert.get('severity')}** | {alert.get('payload', {}).get('dst_port', '-')} porta erişim |")

    # Phase 4: GDPR
    p4 = next((p for p in phases if 'GDPR' in p.get('phase', '')), None)
    if p4:
        md.append("\n## ⚖️ Faz 4: GDPR ve Kişisel Veri Uyumluluğu")
        
        # Breaches
        breach_step = next((s for s in p4.get('steps', []) if 'breach_id' in s), None)
        if breach_step:
            md.append("\n### 🚨 Veri İhlal Bildirimi")
            md.append(f"- **İhlal ID:** `{breach_step.get('breach_id')}`")
            md.append(f"- **Risk Seviyesi:** {breach_step.get('risk_level', '').upper()}")
            md.append(f"- **Etkilenen Kayıt:** {breach_step.get('affected_records')}")
            md.append(f"- **Mevzuat:** GDPR Madde 33 (72 saat içinde bildirim)")
        
        # DSRs
        md.append("\n### Veri Sahibi Talepleri (DSR)")
        dsr_steps = [s for s in p4.get('steps', []) if 'Veri Sahibi Talebi' in s.get('step', '')]
        for dsr in dsr_steps:
            md.append(f"- **{dsr.get('request_type', '').upper()}** Talebi: `{dsr.get('request_id')}` - İşlendi ✅")

    # Phase 5: Sovereignty
    p5 = next((p for p in phases if 'Egemenliği' in p.get('phase', '')), None)
    if p5:
        md.append("\n## 🌍 Faz 5: Veri Egemenliği ve Transferler")
        
        loc_steps = [s for s in p5.get('steps', []) if 'Lokasyon Kaydı' in s.get('step', '')]
        
        # Checking actual structure of Phase 5 steps
        # If loc_steps is empty, maybe step structure is different. Check keys if needed.
        if loc_steps:
             md.append("\n### Veri Lokasyonları")
             for step in loc_steps:
                 # The detailed locations might be inside a list in the step, or the step IS the location registration
                 # Looking at the code: self.sovereignty_tracker.register_data_location... returns a result.
                 # The 'step' object might contain 'location_id', 'country', 'provider'.
                 if 'location_id' in step:
                     md.append(f"- **{step.get('country')}**: {step.get('provider')} ({step.get('data_type', 'veri')})")
                 elif 'locations' in step:
                     for loc in step['locations']:
                         md.append(f"- **{loc.get('country')}**: {loc.get('provider')}")

        trans_steps = [s for s in p5.get('steps', []) if 'Transfer' in s.get('step', '')]
        if trans_steps:
            md.append("\n### Sınır Ötesi Transfer Uyumluluğu")
            md.append("| Kaynak | Hedef | Mekanizma | Uyumluluk |")
            md.append("|--------|-------|-----------|-----------|")
            for step in trans_steps:
                # If step itself is transfer
                if 'transfer_id' in step:
                     status = "✅ Uyumlu" if step.get('compliant') else "❌ Uyumsuz"
                     md.append(f"| {step.get('from')} | {step.get('to')} | {step.get('mechanism')} | {status} |")
                # If step contains transfers list
                elif 'transfers' in step:
                    for tr in step['transfers']:
                        status = "✅ Uyumlu" if tr.get('compliant') else "❌ Uyumsuz"
                        md.append(f"| {tr.get('from')} | {tr.get('to')} | {tr.get('mechanism')} | {status} |")

    # Timeline Section
    timeline = data.get('timeline', [])
    if timeline:
        md.append("\n## ⏱️ Olay Zaman Çizelgesi")
        md.append("Olayın kronolojik seyri aşağıda özetlenmiştir:")
        md.append("\n| Zaman | Olay | Kaynak | Önem |")
        md.append("|-------|------|--------|------|")
        for event in sorted(timeline, key=lambda x: x.get('time', '')):
            severity = event.get('severity', 'INFO')
            severity_icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "INFO": "🟢"}.get(severity, "⚪")
            md.append(f"| {event.get('time', '')} | {event.get('event', '')} | {event.get('source', '')} | {severity_icon} {severity} |")

    # Footer
    md.append("\n---")
    md.append(f"_Bu rapor {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} tarihinde otomatik olarak oluşturulmuştur._")
    
    # Write to file
    with open(output_filename, 'w', encoding='utf-8') as f:
        f.write('\n'.join(md))
    
    print(f"Rapor oluşturuldu: {os.path.abspath(output_filename)}")

if __name__ == "__main__":
    # Find the latest JSON summary file
    report_dir = "reports"
    files = [f for f in os.listdir(report_dir) if f.endswith('_scenario_summary.json')]
    if files:
        latest_file = max([os.path.join(report_dir, f) for f in files], key=os.path.getctime)
        print(f"İşleniyor: {latest_file}")
        generate_markdown_report(latest_file)
    else:
        print("Rapor dosyası bulunamadı!")
