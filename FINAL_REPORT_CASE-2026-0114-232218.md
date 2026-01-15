# 🛡️ DFIR Vaka Raporu: CASE-2026-0114-232218
**Tarih:** 2026-01-14 23:22
**Analist:** Ahmet Yılmaz
**Kurum:** Demo Kurumsal A.Ş.
**Durum:** COMPLETED

---

## 📋 Yönetici Özeti
Bu rapor, simüle edilmiş bir siber güvenlik olayının uçtan uca incelemesini içerir.
Olay kapsamında toplam **6** faz başarıyla tamamlanmıştır.

## 🔍 Faz 1: Log Toplama ve Tespiti
| Kaynak | Toplanan Kayıt | Hash |
|--------|----------------|------|
| Windows Event Log | 50 | `95970c5ca1...` |
| Syslog | 30 | `d02cc262f9...` |
| AWS CloudTrail | 25 | `743a21f44a...` |
| Azure Activity Log | 20 | `3ffb0d9a65...` |

## 🔐 Faz 2: Dijital Delil Yönetimi
Aşağıdaki dijital deliller kayıt altına alınmış ve bütünlükleri doğrulanmıştır:

### Kayıtlı Deliller ve Zincir Bilgisi
| İşlem | Detay |
|-------|-------|

## 📡 Faz 3: Ağ Trafiği Analizi
Ağ trafiği üzerinde yapılan analizler sonucu aşağıdaki tehditler tespit edilmiştir:

- **Toplam Alert:** 0
- **Kritik Seviye:** 0
- **Yüksek Seviye:** 0

## ⚖️ Faz 4: GDPR ve Kişisel Veri Uyumluluğu

### 🚨 Veri İhlal Bildirimi
- **İhlal ID:** `BRH-20260114232220-d86f3065`
- **Risk Seviyesi:** HIGH
- **Etkilenen Kayıt:** 150
- **Mevzuat:** GDPR Madde 33 (72 saat içinde bildirim)

### Veri Sahibi Talepleri (DSR)

## 🌍 Faz 5: Veri Egemenliği ve Transferler

### Sınır Ötesi Transfer Uyumluluğu
| Kaynak | Hedef | Mekanizma | Uyumluluk |
|--------|-------|-----------|-----------|
| Türkiye | Almanya | standard_contractual_clauses | ✅ Uyumlu |
| Türkiye | ABD | standard_contractual_clauses | ✅ Uyumlu |

## ⏱️ Olay Zaman Çizelgesi
Olayın kronolojik seyri aşağıda özetlenmiştir:

| Zaman | Olay | Kaynak | Önem |
|-------|------|--------|------|
| 2026-01-14 02:15:00 | İlk şüpheli giriş denemesi tespit edildi | Windows Event Log | 🟡 MEDIUM |
| 2026-01-14 02:30:00 | Çoklu başarısız giriş denemeleri (Event ID: 4625) | Windows Event Log | 🟠 HIGH |
| 2026-01-14 02:45:00 | Brute force saldırı kalıbı tespit edildi | Syslog | 🟠 HIGH |
| 2026-01-14 03:00:00 | AWS'de anormal API çağrıları gözlemlendi | AWS CloudTrail | 🟡 MEDIUM |
| 2026-01-14 03:12:00 | Compromised hesap ile başarılı giriş | Windows Event Log | 🔴 CRITICAL |
| 2026-01-14 03:15:00 | Azure'da yetkisiz kaynak erişimi | Azure Activity | 🟠 HIGH |
| 2026-01-14 04:00:00 | SOC ekibi olayı tespit etti ve alarm verdi | SOC Monitoring | 🟠 HIGH |
| 2026-01-14 04:15:00 | Delil toplama işlemi başlatıldı | Forensics Team | 🟢 INFO |
| 2026-01-14 04:30:00 | Log dosyaları hash'lenerek delil olarak kaydedildi | Chain of Custody | 🟢 INFO |
| 2026-01-14 04:45:00 | Deliller Ankara Forensics Lab'a transfer edildi | Chain of Custody | 🟢 INFO |
| 2026-01-14 05:00:00 | Port scan aktivitesi tespit edildi | Traffic Monitor | 🟠 HIGH |
| 2026-01-14 05:15:00 | SYN flood saldırı kalıbı belirlendi | Traffic Monitor | 🔴 CRITICAL |
| 2026-01-14 05:30:00 | Şüpheli IP adresleri bloke edildi | Firewall | 🟠 HIGH |
| 2026-01-14 06:00:00 | Etkilenen kişisel veriler belirlendi (3 kullanıcı) | GDPR Compliance | 🟠 HIGH |
| 2026-01-14 06:30:00 | Veri ihlali bildirimi hazırlandı (GDPR Madde 33) | DPO | 🔴 CRITICAL |
| 2026-01-14 07:00:00 | Veri sahibi erişim talepleri işlendi | GDPR Compliance | 🟡 MEDIUM |
| 2026-01-14 08:00:00 | Veri lokasyonları haritalandı (4 ülke) | Data Sovereignty | 🟢 INFO |
| 2026-01-14 08:30:00 | Sınır ötesi transferler uyumluluk için değerlendirildi | Legal Team | 🟡 MEDIUM |
| 2026-01-14 09:00:00 | AB-ABD veri transferi SCCs ile onaylandı | DPO | 🟢 INFO |

---
_Bu rapor 2026-01-14 23:22:26 tarihinde otomatik olarak oluşturulmuştur._