# KovanSec — Deception (Honeypot), Mini-SIEM & Threat Intelligence Platform

**KovanSec**, sıfır harici `pip` bağımlılığıyla (**Pure Python 3.13 + `asyncio` + `sqlite3`**) geliştirilmiş; çoklu-protokol ağ tuzaklarını (**Low & Medium Interaction Honeypot**), korelasyon tabanlı bir **Mini-SIEM** konsolunu, **Active Response (IP Kara Liste)** engelleyicisini ve ücretsiz **Tehdit İstihbaratı (GeoIP + AbuseIPDB + VirusTotal)** zenginleştirmesini tek çatıda birleştiren siber güvenlik platformudur.

---

## Mimari

```text
[ Saldırganlar / Tarayıcı Botlar / LAN Cihazları ]
       │   TCP :2222 (SSH)  |  :2121 (FTP)  |  :2323 (Telnet Shell)  |  :8080 (HTTP VPN Admin)
       ▼
┌──────────────────────────────────────────────────────────────────────┐
│ 1. Asenkron Tuzak & Active Response Motoru (kovansec/engine.py)      │
│    • Low-Interaction (SSH/FTP banner) + Medium-Interaction (HTTP/Sh) │
│    • Semaphore(50) + Timeout DoS koruması + /favicon.ico gürültü f.  │
│    • Kara listedeki IP'leri TCP seviyesinde anında reddetme          │
└──────────────────────────────────────────────────────────────────────┘
       │
       ▼
┌──────────────────────────────────────────────────────────────────────┐
│ 2. Mini-SIEM Analiz, Korelasyon & CTI (analyzer.py / threat_intel.py)│
│    • MITRE ATT&CK etiketleme (T1046, T1110, T1595.003, T1059, T1105) │
│    • Otomatik IoC çıkarımı + çoklu-tuzak yanal hareket risk skoru    │
│    • GeoIP (ip-api.com) + AbuseIPDB v2 + VirusTotal v3 (SQLite cache)│
└──────────────────────────────────────────────────────────────────────┘
       │
       ├──► 3. Kalıcı Veri & SIEM Akışı (storage.py)
       │       • SQLite (events + blocklist + threat_intel_cache)
       │       • ELK/Splunk/Wazuh uyumlu data/events.jsonl
       │
       ├──► 4. Kurumsal SIEM Konsolu & Raporlama (dashboard_server.py)
       │       • KQL-lite sorgu çubuğu, zaman çizelgesi, Triage çekmecesi
       │       • PDF/HTML Olay Müdahale Raporu + CSV (Excel) + JSON export
       │       • Canlı SOC Nöbet Simülasyonu (rastgele süreli trafik)
       │
       └──► 5. Anlık Alarm (alerts.py) → Discord / Slack Webhook & Telegram
```

---

## Öne Çıkan Özellikler

* **4 Eşzamanlı Ağ Tuzağı:** Sahte OpenSSH (`:2222`), sahte vsFTPd (`:2121`), etkileşimli sahte Linux/Router Telnet kabuğu (`:2323` — komut çalıştırmadan malware URL yakalama), sahte Kurumsal SSL-VPN Admin Paneli (`:8080`).
* **Kurumsal SIEM Arayüzü (`:8888`):**
  * **KQL-Lite Sorgu Çubuğu:** `severity:critical mitre:T1105`, `trap:http_admin score:>=80`, `status:open`.
  * **Olay Triage & Analist Notları:** `Açık` → `İnceleniyor` → `Çözüldü` / `Yanlış Alarm` iş akışı ve raporlara yansıyan inceleme notları.
  * **Active Response Kara Liste:** Tek tıkla IP engelleme ve canlı reddedilen bağlantı sayacı.
  * **Tespit Kuralları Kataloğu:** `KS-RULE-001` – `KS-RULE-006` kuralları ve anlık isabet istatistikleri.
* **Ücretsiz Tehdit İstihbaratı (CTI):**
  * **GeoIP (`ip-api.com`)** — API anahtarı gerektirmeden ülke, şehir, ISP ve ASN bilgisi.
  * **AbuseIPDB API v2** (ücretsiz 1.000 sorgu/gün) & **VirusTotal API v3** (ücretsiz 500 sorgu/gün, IP ve URL taraması).
  * **RFC 1918 kısa devre filtresi + SQLite önbellek** ile kota koruması.
* **Raporlama:** Tek tıkla yazdırılabilir/PDF **Kurumsal Olay Müdahale Raporu**, Türkçe Excel uyumlu **CSV** ve **JSON** dışa aktarma.
* **Canlı SOC Nöbet Simülasyonu:** 30 sn – 5 dk arası seçilebilir yoğunlukta rastgele saldırı akışı ile SOC L1 pratik ortamı.

---

## Hızlı Başlangıç

Hiçbir ek paket kurulumu gerekmez (Python 3.11+ yeterlidir):

```powershell
# Windows'ta tek tikla baslatmak icin:
.\KovanSec_Baslat.bat

# Veya komut satirindan:
python -m kovansec --open-browser

# Yerel agdaki baska cihazlardan (orn. Kali / Mac) gercek ag testi icin:
python -m kovansec --host 0.0.0.0 --open-browser
```

Docker ile çalıştırmak için (non-root güvenli imaj):

```bash
docker build -t kovansec .
docker run -p 2121:2121 -p 2222:2222 -p 2323:2323 -p 8080:8080 -p 8888:8888 kovansec
```

### Ücretsiz CTI API Anahtarları (İsteğe Bağlı)
GeoIP hiçbir anahtar olmadan hemen çalışır. **AbuseIPDB** ve **VirusTotal** için `.env.example` dosyasını `.env` olarak kopyalayabilir veya doğrudan SIEM ekranındaki **Tehdit İstihbaratı (CTI)** sekmesinden anahtarlarınızı girebilirsiniz.

---

## Otomatik Doğrulama

```powershell
python scripts/verify_e2e.py
```
