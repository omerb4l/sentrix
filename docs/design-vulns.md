# Sentrix — Sürüm, İşletim Sistemi ve Zafiyet Tespiti

Tarih: 30 Kasım 2026
Durum: Onaylandı
Ana tasarım: `docs/design.md`

## 1. Amaç

Ağ taraması açık portları bulduktan sonra üç soruya da cevap versin:

1. Hangi yazılım, hangi sürümle çalışıyor? Örnek: `OpenSSH 6.6.1p1`, `Apache 2.4.29`.
2. Cihazın işletim sistemi ne olabilir? Tahmin olarak gösterilir.
3. Bu sürümlerin bilinen açıkları var mı, exploit'leri aktif olarak kullanılıyor mu?
   Varsa "riskli, güncelleme gerekli" uyarısı verilir.

## 2. Hedefler / hedef olmayanlar

Hedefler:
- Banner'lardan ve HTTP `Server` başlığından ürün ve sürüm çıkarmak.
- İşletim sistemi tahmini: root ile TTL'ye göre, root olmadan banner ipuçlarına göre.
- İsteğe bağlı zafiyet sorgusu:
  - Komut modunda `--vulns` seçeneğiyle.
  - Uygulama modunda "Zafiyet ara" anahtarıyla.
  - Kaynaklar NVD ve CISA KEV.
- İnternet yoksa veya kaynaklar yanıt vermezse tarama yine tamamlanır, sadece bir uyarı gösterilir.

Hedef olmayanlar:
- Nmap seviyesinde parmak izi veritabanı.
- Aktif exploit denemesi.
- Exploit kodu indirmek.

Asla olmaması gerekenler:
- Zafiyet sorgusu yüzünden taramanın çökmesi veya donması.
- "Kesin" gibi sunulan yanlış işletim sistemi bilgisi.

## 3. Değerlendirilen yaklaşımlar

| Yol | Özet | Karar |
|---|---|---|
| **A: NVD + CISA KEV** | Resmî CVE veritabanında ürün kimliği (CPE) ile arama; CISA'nın aktif istismar listesiyle karşılaştırma | **Seçildi.** Ücretsiz, anahtarsız, resmî; Mac ve Kali'de çalışır |
| B: Vulners API | Sürüme karşılık exploit'leri doğrudan listeler | Hesap ve API anahtarı gerekir |
| C: searchsploit | Kali'deki yerel Exploit-DB | Mac'te yok |

Ön deneme: CPE ile arama OpenSSH 6.6p1 için 57 CVE, Apache 2.4.29 için 117 CVE döndürdü.
Açıklama metninde kelime araması aynı OpenSSH sürümü için yalnızca 2 sonuç verdi. Bu yüzden
CPE kullanılır.

## 4. Tasarım

### 4.1 Sürüm tespiti (`modules/fingerprint.py`)
- TCP connect taramasında zaten okunan banner kullanılır.
- Banner yoksa ve port HTTP ise (80, 443, 8000, 8008, 8080, 8443, 8888, 3000, 5000):
  - `HEAD / HTTP/1.0` gönderilir ve `Server` başlığı okunur.
  - 443 ve 8443 portlarında TLS kullanılır, sertifika doğrulaması yapılmaz.
- SYN taraması banner vermediği için açık portlara ek olarak kısa bir banner okuma yapılır.
  Bu sadece açık portlar için yapıldığından hızlıdır.
- Ayrıştırıcı, ürün ve sürümü düzenli ifade tablosuyla çıkarır ve bir CPE
  (`üretici:ürün:sürüm`) üretir:

| Ürün | Örnek banner | CPE |
|---|---|---|
| OpenSSH | `SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13` | `openbsd:openssh:6.6.1:p1` |
| Dropbear | `SSH-2.0-dropbear_2019.78` | `dropbear_ssh_project:dropbear_ssh:2019.78` |
| Apache | `Apache/2.4.29 (Ubuntu)` | `apache:http_server:2.4.29` |
| nginx | `nginx/1.18.0` | `f5:nginx:1.18.0` |
| IIS | `Microsoft-IIS/8.5` | `microsoft:internet_information_services:8.5` |
| lighttpd | `lighttpd/1.4.55` | `lighttpd:lighttpd:1.4.55` |
| vsftpd | `220 (vsFTPd 2.3.4)` | `beasts:vsftpd:2.3.4` |
| ProFTPD | `220 ProFTPD 1.3.5 Server` | `proftpd:proftpd:1.3.5` |
| Exim | `220 ... ESMTP Exim 4.92` | `exim:exim:4.92` |
| MySQL | el sıkışmadaki `5.7.33` | `oracle:mysql:5.7.33` |

- Tanınmayan ama `Ürün/1.2.3` biçiminde olan banner'lar sürüm olarak gösterilir, CPE üretilmez,
  dolayısıyla zafiyet sorgusu yapılmaz.

### 4.2 İşletim sistemi tahmini
- **Root ile:** SYN yanıtlarındaki TTL değeri yukarı yuvarlanır.
  - 64 → "Linux / macOS / BSD"
  - 128 → "Windows"
  - 255 → "ağ cihazı (router, switch)"
- **Banner ipuçları** bu tahmini kesinleştirir veya root yoksa tek kaynak olur:
  - Ubuntu, Debian, CentOS, Red Hat, FreeBSD, Raspbian → Linux veya BSD dağıtım adı
  - "Microsoft", "Win64" → Windows
- Sonuç hedef başına bir bulgu olarak gösterilir (`scan.os_guess`, önem: bilgi). Kanıt da yazılır:
  "TTL 64, SSH banner: Ubuntu".

### 4.3 Zafiyet sorgusu (`modules/vulns.py`)
- **NVD sorgusu:** NVD API 2.0'a
  `virtualMatchString=cpe:2.3:a:<üretici>:<ürün>:<sürüm>` ile istek gönderilir.
  - Her CVE için CVSS puanı alınır: önce v3.1, yoksa v3.0, yoksa v2.
- **CISA KEV:** Liste indirilir (yaklaşık 2 MB). Listede bulunan CVE'ler "aktif olarak istismar
  ediliyor" diye işaretlenir.
- **Bulgu:** Her servis için tek bir `scan.vulnerable_version` bulgusu üretilir:
  - CVE sayısı
  - en yüksek puan
  - en yüksek puanlı 3 CVE
  - KEV eşleşmesi
  - "Güncelleme gerekli" önerisi
- **Önem derecesi:**
  - KEV eşleşmesi varsa veya en yüksek puan ≥ 9.0 → kritik
  - ≥ 7.0 → yüksek
  - ≥ 4.0 → orta
  - diğerleri → düşük
- **Önbellek:** `~/.cache/sentrix/` altında tutulur.
  - NVD sonuçları ürün ve sürüm başına 7 gün saklanır.
  - KEV listesi 1 gün saklanır.
  - Önbellek, demoda internet kesilse bile önceden aranmış sonuçların görünmesini sağlar.
- **Hız sınırı:** NVD anahtarsız kullanımda 30 saniyede 5 istek kabul ediyor.
  - Sorgular sırayla, aralarında 6 saniyeyle yapılır.
  - Aynı ürün ve sürüm bir kez sorgulanır.
  - `NVD_API_KEY` ortam değişkeni varsa kullanılır ve bekleme kısalır.
- **Hata durumu:** Ağ hatası veya zaman aşımında `scan.vulns_unavailable` uyarısı gösterilir,
  tarama sonuçları etkilenmez.
- **Gizlilik:** Ağa yalnızca ürün adı ve sürüm gönderilir. Hedef IP adresi gönderilmez.

### 4.4 Arayüz
- **Komut modu:** `sentrix scan <hedef> --vulns`
- **Uygulama modu:**
  - Ağ tarama ekranına "Zafiyet ara (internet gerekir)" anahtarı eklenir.
  - Bulgu satırında sürüm görünür: `Open port 22/tcp (ssh) · OpenSSH 6.6.1p1`.
  - Zafiyet bulgusunun ayrıntı satırında CVE listesi ve öneri gösterilir.
- Tüm yeni metinler TR ve EN olarak eklenir.

## 5. Kalite
- **Testler internete çıkmaz.** NVD ve KEV yanıtları sabit örnek dosyalardan okunur.
- **Ayrıştırıcı:** Her banner örneği için test yazılır.
- **İşletim sistemi tahmini:** TTL ve banner kombinasyonları test edilir.
- **Önem eşikleri:** Kritik, yüksek, orta ve düşük sınırları test edilir.
- **Önbellek:** İkinci sorguda ağa çıkılmadığı test edilir.
- **Ağ hatası:** Uyarı verildiği ve taramanın tamamlandığı test edilir.
- **Elle doğrulama:**
  - `scanme.nmap.org` (22 ve 80) → OpenSSH 6.6.1p1 ve Apache sürümleri, Linux/Ubuntu tahmini,
    kritik zafiyet uyarısı.
  - Demo sunucu → Apache 2.4.29 zafiyet uyarısı.

## 6. Geliştiriciye bırakılanlar
- Düzenli ifadelerin tam hali, HTTP port listesinin son hali.
- CVE ayrıntı satırının biçimi.
