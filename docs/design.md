# Sentrix — Tasarım Dokümanı

Tarih: 30 Kasım 2026
Durum: Onaylandı

## 1. Amaç ve neden

Sentrix, terminalden kurulan ve kullanılan bir siber güvenlik aracıdır. Ağ tarama, web
zafiyet tespiti, şifre gücü analizi ve log incelemeyi tek bir araçta toplar.

İlk sürümün hedefi: **dört modülün de gerçekten çalışması** ve mimarinin ileride
derinleştirilebilir olması.

## 2. Hedefler

- Tek komutla kurulum: `pip install git+https://github.com/omerb4l/sentrix`
  (ileride `pip install sentrix`; PyPI'da isim boş, yayın ücretsiz). Depo public olarak yayınlanır.
- İki kullanım biçimi:
  - **Uygulama modu:** sadece `sentrix` yazınca terminalde tam ekran bir uygulama açılır.
    Klavye ve fareyle kullanılır. Gerekli bilgiler ekrandaki metin kutularına girilir.
    **Türkçe / İngilizce** dil seçeneği vardır.
  - **Komut modu:** `sentrix scan 127.0.0.1 --ports 1-1024` gibi tek satırlık komutlar.
    **Yalnızca İngilizce.**
  - İki mod da aynı modül fonksiyonlarını çağırır (iş mantığı tek yerde).
- Dört modül, hepsi temel ama gerçek çalışan seviyede:
  1. Ağ tarama
  2. Web zafiyet tespiti
  3. Şifre gücü analizi
  4. Log inceleme: C2 beacon ve anomali tespiti
- Bulgular önem derecesine göre gösterilir ve JSON olarak dışa aktarılabilir.
- İnternet olmadan bile çalışan demo: örnek log dosyaları ve yerel test hedefi pakete dahil.

## 3. Hedef olmayanlar (bu prototipte yok)

- Exploit çalıştırma, brute-force, şifre kırma.
- İşletim sistemi tespiti (yol haritasında).
- Tarayıcıda açılan web arayüzü, HTML rapor.
- Kapsamlı zafiyet tarayıcı seviyesi (OWASP ZAP / Nmap ile yarışmak).
- Makine öğrenmesi tabanlı anomali modeli (istatistiksel yöntem yeterli).

## 4. Asla olmaması gerekenler

- Demoda çökmek veya internet/üçüncü taraf hedefe bağımlı olmak.
- şablondan çıkmış gibi görünen arayüz: gradyanlar, emoji yağmuru, her yerde kutu içinde kutu,
  anlamsız renk cümbüşü. Hedef: **şık, sade, işlevsel**.
- Kullanıcıyı izinsiz hedef taramaya yönlendirmek: ağ ve web taramaları başlarken
  "yalnızca izinli hedefleri tarayın" uyarısı gösterilir.
- Şifrenin kendisini ağa göndermek (sızıntı kontrolü yalnızca SHA-1 hash'in ilk 5 karakterini
  yollar ve isteğe bağlıdır).

## 5. Kısıtlar

- Python 3.10+ (makinede 3.14 kurulu). macOS'ta geliştirilecek, Linux'ta da çalışmalı.

## 6. Değerlendirilen yaklaşımlar

| Yol | Özet | Artı / Eksi |
|---|---|---|
| **A — Seçilen** | Dört modül de temel seviyede, iki arayüz | Vizyonun tamamı görünür; her modül yüzeysel kalır |
| B | İki modül derin, ikisi iskelet | Daha az iş; prototip eksik görünür |
| C | Sadece menü + tek modül | En güvenli; aracın kapsamını göstermez |

A seçildi. Gerekçe: dört modülün de çalışması aracın tam kapsamını en iyi yansıtır ve
modüller sonradan bağımsız olarak derinleştirilebilir.

## 7. Teknik tasarım

### 7.1 Teknoloji (geliştiricinin kararı)

| Parça | Seçim | Neden |
|---|---|---|
| Dil | Python | pip ile kurulum doğal; güvenlik kütüphaneleri zengin |
| Uygulama arayüzü | Textual | Terminalde tam ekran uygulama: metin kutuları, butonlar, tablolar, sekmeler, fare desteği, CSS benzeri stil |
| Komut satırı | Typer + Rich | Alt komutlar, otomatik `--help`, renkli tablolar |
| Paket tarama | Scapy | Root ile SYN ve UDP tarama |
| HTTP | requests | Web modülü |
| Test | pytest | Çekirdek mantık testleri |
| Paketleme | pyproject.toml, `[project.scripts] sentrix = "sentrix.cli:main"` | `sentrix` komutunu kurar |

### 7.2 Klasör yapısı

```
sentrix/
  pyproject.toml
  README.md
  src/sentrix/
    cli.py            # argüman yoksa TUI'yi açar, varsa Typer komutlarını çalıştırır
    i18n.py           # TR/EN metin sözlükleri
    report.py         # Finding modeli, Rich tablo, JSON çıktısı
    tui/
      app.py          # Textual uygulaması
      screens.py      # modül ekranları
      sentrix.tcss    # stil dosyası (renk token'ları burada)
    modules/
      netscan.py
      webscan.py
      password.py
      logs.py
    data/
      common_passwords.txt
      sample_conn.csv        # içine beacon gömülmüş örnek log
      web_paths.txt
  demo/
    vulnerable_server.py     # localhost'ta zafiyetli test sunucusu
  tests/
  docs/design.md
```

Ortak veri modeli: her modül `Finding(severity, title, detail, target)` listesi döndürür.
`severity` ∈ {critical, high, medium, low, info}. Bulgu başlıkları/açıklamaları dil anahtarı
olarak tutulur. Uygulama seçili dilde, komut modu İngilizce gösterir.

### 7.3 Uygulama modu (TUI)

```
┌ sentrix ─────────────────────────────────────────── [ TR | EN ] ┐
│                │                                                │
│  Ağ Tarama   ▸ │  Hedef        [ 192.168.1.1              ]     │
│  Web Zafiyet   │  Port aralığı [ 1-1024                   ]     │
│  Şifre Gücü    │  Tür          ( ) TCP connect  (•) SYN  ( ) UDP │
│  Log Analizi   │                                                │
│  Demo Sunucu   │                      [ Taramayı başlat ]       │
│                │  ───────────────────────────────────────────── │
│                │  ÖNEM     BULGU                    HEDEF       │
│                │  yüksek   Telnet açık (23/tcp)     192.168.1.1 │
│                │  bilgi    HTTP açık (80/tcp)       192.168.1.1 │
│                │                                                │
├────────────────┴────────────────────────────────────────────────┤
│ root: evet · q çıkış · tab geçiş · ctrl+s json kaydet           │
└─────────────────────────────────────────────────────────────────┘
```

- Sol menü, sağda seçili modülün formu (metin kutuları, seçenekler, buton) ve altında
  sonuç tablosu.
- Sağ üstte TR/EN düğmesi. Seçim `~/.config/sentrix/config.json` içinde saklanır.
- Uzun işlemler arka planda çalışır, ilerleme çubuğu görünür, arayüz donmaz.
- Görsel üslup: koyu zemin, tek vurgu rengi, ince çizgiler. Renkli olan sadece önem
  dereceleri: kritik/yüksek kırmızı, orta turuncu, düşük sarı, bilgi gri.
- Alt satırda root durumu ve kısayollar görünür.

### 7.4 Komut modu (yalnızca İngilizce)

```
sentrix                                   # uygulamayı açar
sentrix scan <target> [--ports 1-1024] [--type syn|connect|udp]
sentrix web <url> [--no-probe]
sentrix password [--check-breach]         # şifre gizli sorulur
sentrix logs <file> [--format csv|zeek]
sentrix demo                              # yerel test sunucusunu başlatır
# hepsinde: --json <file>
```

### 7.5 Root ve tarama türleri

Kullanıcı kararı: tarama root ile çalışır. Uygulama şöyle davranır:

- `sudo sentrix ...` ile çalıştırılınca **SYN taraması varsayılandır**. Hızlıdır, bağlantı
  tamamlanmadığı için daha az iz bırakır. **UDP taraması** da kullanılabilir.
- Root olmadan çalıştırılırsa çökmez. Ağ tarama ekranında "Gelişmiş tarama için
  `sudo sentrix` ile çalıştırın" uyarısı çıkar ve TCP connect taramasına düşülür.
  Diğer üç modül root istemez.
- Geliştiricinin kararı: uygulamanın tamamı root'a zorlanmaz. Şifre ve log analizinin
  root ile çalışması gereksiz bir güvenlik riski olur.

### 7.6 Modüller

**Ağ tarama (`netscan`)**
- Hedef: IP, alan adı veya küçük bir CIDR (en fazla /24).
- SYN (Scapy, root), UDP (Scapy, root) veya TCP connect (thread havuzu).
- Açık portta servis adı ve kısa banner okuma (connect ile).
- Riskli açık portlar bulgu olur: Telnet 23, FTP 21, SMB 445, RDP 3389, Redis 6379,
  MongoDB 27017 vb.

**Web zafiyet (`webscan`)**
- Güvenlik başlıkları: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy.
- Çerez bayrakları: Secure, HttpOnly, SameSite.
- Sunucu sürüm ifşası (`Server`, `X-Powered-By`).
- HTTPS kullanımı ve HTTP'den yönlendirme.
- Hassas yol kontrolü: `/.git/HEAD`, `/.env`, `/backup.zip`, `/admin`, `/phpinfo.php` vb.
- Basit aktif sondalar (kapatılabilir): parametreye zararsız işaretçi eklenip yanıtta
  yansıyorsa "olası yansıyan XSS". Tek tırnak eklenince SQL hata mesajı dönüyorsa
  "olası SQL enjeksiyonu".

**Şifre gücü (`password`)**
- Uzunluk, karakter çeşitliliği, entropi.
- Yaygın şifre listesi, klavye dizileri, tekrarlar (`qwerty`, `aaaa`, `1234`).
- Tahmini kırılma süresi, 0–4 puan, somut öneriler.
- Uygulamada şifre kutusu maskelenir. Güç çubuğu yazarken anlık güncellenir.
- İsteğe bağlı sızıntı kontrolü: Have I Been Pwned k-anonimlik API'si.

**Log inceleme (`logs`)**
- Girdi: CSV (`timestamp,src_ip,dst_ip,dst_port,bytes`) ve Zeek `conn.log`.
- **Beacon tespiti:** bağlantılar (kaynak, hedef, port) üçlüsüne göre gruplanır ve ardışık
  aralıklar hesaplanır. En az 10 bağlantı ve varyasyon katsayısı 0.2'nin altındaysa
  "olası C2 beacon" bulgusu üretilir. Bayt boyutlarının benzerliği skoru yükseltir.
- **Anomaliler:** aşırı veri gönderimi (z-skoru > 3, olası sızdırma), kısa sürede çok
  sayıda porta bağlantı (port tarama izi), alışılmadık portlar ve gece saatlerinde yoğun trafik.
- `sample_conn.csv` normal trafik içine gömülü 60 sn aralıklı bir beacon ve bir port
  tarama izi içerir.

### 7.7 Hata davranışı

Geçersiz hedef, erişilemeyen URL veya bozuk log satırı aracı çökertmez. Form alanının
altında anlaşılır bir hata mesajı gösterilir. Bozuk log satırları atlanır ve sayısı
raporlanır. Ctrl+C ve `q` temiz çıkış yapar.

## 8. Demo senaryosu

1. `pip install git+https://github.com/omerb4l/sentrix` ile kurulum.
2. `sudo sentrix` ile uygulama açılır. TR/EN arasında geçiş gösterilir.
3. Log analizi `sample_conn.csv` üzerinde çalışır ve gömülü beacon yakalanır.
4. Demo sunucu başlatılır. Web taraması eksik başlıkları ve `/.env` ifşasını bulur.
5. 127.0.0.1 üzerinde SYN taraması yapılır.
6. Şifre ekranında zayıf ve güçlü şifre karşılaştırılır, güç çubuğu canlı güncellenir.
7. Aynı işlemlerden biri komut modunda (`sentrix logs ...`) tekrarlanır.

## 9. Kalite

- pytest: beacon tespiti (gömülü beacon bulunur, rastgele trafikte bulunmaz), şifre puanlama,
  log ayrıştırma, web kontrolleri (yerel test sunucusuyla), dil sözlüklerinin eksiksizliği
  (her TR anahtarının EN karşılığı var).
- Her ekranın görüntüsü alınıp kontrol edilir. Uzun hedef adı, boş sonuç ve çok sayıda
  bulgu ile ekranlar zorlanır.
- Kurulum temiz bir sanal ortamda denenir: `sentrix --help` ve `sentrix` çalışmalı.

## 10. Geliştiriciye bırakılanlar

- Eşik değerlerinin ince ayarı, örnek veriyle doğrulanarak.
- Riskli port ve hassas yol listelerinin tam içeriği.
- Vurgu renginin ve logonun ayrıntısı.
- Yaygın şifre listesinin kaynağı (açık lisanslı bir liste, ör. SecLists).
