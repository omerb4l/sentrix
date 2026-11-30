"""Turkish / English message catalogue and language preference."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from sentrix.report import Finding

LANGS = ("en", "tr")

EN: dict[str, str] = {
    # app chrome
    "app.subtitle": "network security toolkit",
    "nav.scan": "Network scan",
    "nav.web": "Web checks",
    "nav.password": "Password strength",
    "nav.logs": "Log analysis",
    "nav.demo": "Demo server",
    "common.run": "Run",
    "common.running": "Running…",
    "common.authorized_only": "Only scan systems you own or are authorized to test.",
    "common.no_findings": "No findings.",
    "common.severity": "Severity",
    "common.finding": "Finding",
    "common.target": "Target",
    "common.detail": "Detail",
    "common.summary": "{count} findings · {high} high or critical",
    "common.saved": "Report saved to {path}",
    "common.nothing_to_save": "Nothing to save yet.",
    "sev.critical": "critical",
    "sev.high": "high",
    "sev.medium": "medium",
    "sev.low": "low",
    "sev.info": "info",
    "footer.root_yes": "root: yes",
    "footer.root_no": "root: no",
    "footer.save": "save report",
    "footer.lang": "language",
    "footer.quit": "quit",
    "footer.nav": "switch",
    # errors
    "err.invalid_target": "Invalid target: {value}",
    "err.cidr_too_large": "Network too large: {value} (max /24)",
    "err.invalid_ports": "Invalid port list: {value}",
    "err.invalid_url": "Invalid URL: {value}",
    "err.file_not_found": "File not found: {value}",
    "err.empty": "This field is required.",
    "err.cannot_read": "Cannot read file: {value}",
    "err.cannot_write": "Cannot write file: {value}",
    "err.invalid_scan_type": "Unknown scan type: {value} (use auto, syn, connect or udp)",
    "err.unexpected": "Something went wrong: {value}",
    "scan.raw_no_answer": "No replies to raw packets on loopback. Re-ran with TCP connect.",
    # scan
    "scan.target": "Target",
    "scan.target_hint": "IP, hostname or network, e.g. 192.168.1.0/28",
    "scan.ports": "Ports",
    "scan.type": "Scan type",
    "scan.type.syn": "SYN",
    "scan.type.connect": "TCP connect",
    "scan.type.udp": "UDP",
    "scan.need_root": "SYN and UDP scans need root. Falling back to TCP connect. Run with sudo for advanced scans.",
    "scan.raw_failed": "Raw packet scan failed on this system. Fell back to TCP connect.",
    "scan.progress": "Scanned {done}/{total}",
    "scan.port_open.title": "Open port {port}/{proto} ({service}){version}",
    "scan.port_open.detail": "Service responded. {banner}",
    "scan.risky_port.title": "Risky service exposed: {port}/{proto} ({service}){version}",
    "scan.os_guess.title": "OS guess: {label}",
    "scan.os_guess.detail": "Evidence: {evidence}. This is an estimate; TTL values and banners can be changed.",
    "scan.vulnerable_version.title": "{product} has {count} known vulnerabilities (max CVSS {max})",
    "scan.vulnerable_version.detail": "Port {port}/{proto}. Top: {top}. {kev_text}{backport_text}Risky: update to a supported version.",
    "scan.kev_text": "Actively exploited in the wild: {kev}. ",
    "scan.backport_text": "The banner shows a distribution package ({distro}); distributions often backport fixes without changing the version, so check the installed package version before acting. ",
    "scan.kev_unavailable": "The CISA exploited-vulnerabilities list could not be loaded; 'actively exploited' marks may be missing.",
    "scan.vulns_unavailable": "Vulnerability lookup unavailable (no internet or the database did not answer). Scan results are still shown.",
    "scan.vulns_option": "Look up known vulnerabilities (needs internet)",
    "scan.vulns_running": "Looking up known vulnerabilities…",
    "scan.risky_port.detail": "This service is a frequent attack target. Close it or restrict access with a firewall. {banner}",
    # web
    "web.url": "URL",
    "web.url_hint": "e.g. http://127.0.0.1:8000",
    "web.probe": "Active probes (XSS / SQL injection)",
    "web.missing_header.title": "Missing security header: {header}",
    "web.missing_header.detail": "The response does not set {header}. Add it to harden the browser against common attacks.",
    "web.cookie_flag.title": "Cookie '{cookie}' lacks {flag}",
    "web.cookie_flag.detail": "Set the {flag} attribute on this cookie.",
    "web.server_disclosure.title": "Server version disclosed: {value}",
    "web.server_disclosure.detail": "The {header} header reveals software and version, which helps attackers pick exploits.",
    "web.no_https.title": "Site is served over plain HTTP",
    "web.no_https.detail": "Traffic can be read and modified in transit. Serve the site over HTTPS and redirect HTTP to it.",
    "web.sensitive_path.title": "Exposed path: {path}",
    "web.sensitive_path.detail": "{path} returned HTTP {status}. It may leak source code, secrets or admin access.",
    "web.xss_reflected.title": "Possible reflected XSS in '{param}'",
    "web.xss_reflected.detail": "Input from '{param}' is echoed back without encoding.",
    "web.sqli_error.title": "Possible SQL injection in '{param}'",
    "web.sqli_error.detail": "A quote in '{param}' triggered a database error message.",
    "web.unreachable.title": "Target unreachable",
    "web.unreachable.detail": "{error}",
    # password
    "pw.input": "Password",
    "pw.input_hint": "Typed locally. Never sent anywhere.",
    "pw.score.0": "Very weak",
    "pw.score.1": "Weak",
    "pw.score.2": "Fair",
    "pw.score.3": "Strong",
    "pw.score.4": "Very strong",
    "pw.summary": "{entropy} bits of entropy · time to crack: {time}",
    "pw.breach_button": "Check known breaches",
    "pw.breach_error": "Breach check failed. Check your internet connection.",
    "pw.not_breached": "Not found in known breaches.",
    "pw.empty.title": "Password is empty",
    "pw.empty.detail": "Type a password to analyse it.",
    "pw.common.title": "Password is on the common passwords list",
    "pw.common.detail": "Attackers try these first. Choose something unique.",
    "pw.keyboard_seq.title": "Contains a keyboard or number sequence",
    "pw.keyboard_seq.detail": "Sequences like qwerty or 1234 are guessed early.",
    "pw.repeat.title": "Contains repeated characters",
    "pw.repeat.detail": "Runs like aaaa add length but little strength.",
    "pw.short.title": "Shorter than 12 characters",
    "pw.short.detail": "Length is the biggest factor. Aim for 12 or more.",
    "pw.low_variety.title": "Uses few character types",
    "pw.low_variety.detail": "Mix lowercase, uppercase, digits and symbols.",
    "pw.breached.title": "Seen in {count} data breaches",
    "pw.breached.detail": "This password is public. Never use it.",
    "dur.instant": "instantly",
    "dur.seconds": "{n} seconds",
    "dur.minutes": "{n} minutes",
    "dur.hours": "{n} hours",
    "dur.days": "{n} days",
    "dur.years": "{n} years",
    "dur.centuries": "centuries",
    # logs
    "logs.path": "Log file",
    "logs.path_hint": "CSV or Zeek conn.log",
    "logs.use_sample": "Use sample log",
    "logs.skipped": "{n} malformed lines skipped.",
    "log.beacon.title": "Possible C2 beacon: {src} → {dst}:{port}",
    "log.beacon.detail": "{count} connections every ~{interval}s (variation {cv}). Score {score}.",
    "log.exfil.title": "Unusual outbound volume from {src}",
    "log.exfil.detail": "Sent {bytes} bytes, far above other hosts (z-score {z}). Possible data exfiltration.",
    "log.portscan.title": "Port scan from {src} to {dst}",
    "log.portscan.detail": "{ports} different ports contacted within {seconds}s.",
    "log.night.title": "Heavy night-time activity from {src}",
    "log.night.detail": "{pct}% of its connections happen between 00:00 and 05:00.",
    "log.unusual_port.title": "Unusual destination port {port} from {src}",
    "log.unusual_port.detail": "{count} connections to {dst}:{port}, a port no other host uses.",
    # demo
    "demo.start": "Start demo server",
    "demo.stop": "Stop demo server",
    "demo.running": "Demo server running at {url}. Scan it from the Web checks page.",
    "demo.stopped": "Demo server is stopped.",
    "demo.about": "A deliberately vulnerable web server on localhost for safe practice.",
}

TR: dict[str, str] = {
    "app.subtitle": "ağ güvenliği araç seti",
    "nav.scan": "Ağ taraması",
    "nav.web": "Web kontrolleri",
    "nav.password": "Şifre gücü",
    "nav.logs": "Log analizi",
    "nav.demo": "Demo sunucu",
    "common.run": "Başlat",
    "common.running": "Çalışıyor…",
    "common.authorized_only": "Yalnızca size ait veya test izniniz olan sistemleri tarayın.",
    "common.no_findings": "Bulgu yok.",
    "common.severity": "Önem",
    "common.finding": "Bulgu",
    "common.target": "Hedef",
    "common.detail": "Ayrıntı",
    "common.summary": "{count} bulgu · {high} yüksek veya kritik",
    "common.saved": "Rapor kaydedildi: {path}",
    "common.nothing_to_save": "Kaydedilecek sonuç yok.",
    "sev.critical": "kritik",
    "sev.high": "yüksek",
    "sev.medium": "orta",
    "sev.low": "düşük",
    "sev.info": "bilgi",
    "footer.root_yes": "root: evet",
    "footer.root_no": "root: hayır",
    "footer.save": "raporu kaydet",
    "footer.lang": "dil",
    "footer.quit": "çıkış",
    "footer.nav": "geçiş",
    "err.invalid_target": "Geçersiz hedef: {value}",
    "err.cidr_too_large": "Ağ çok büyük: {value} (en fazla /24)",
    "err.invalid_ports": "Geçersiz port listesi: {value}",
    "err.invalid_url": "Geçersiz adres: {value}",
    "err.file_not_found": "Dosya bulunamadı: {value}",
    "err.empty": "Bu alan zorunlu.",
    "err.cannot_read": "Dosya okunamadı: {value}",
    "err.cannot_write": "Dosya yazılamadı: {value}",
    "err.invalid_scan_type": "Bilinmeyen tarama türü: {value} (auto, syn, connect veya udp)",
    "err.unexpected": "Beklenmeyen bir hata oluştu: {value}",
    "scan.raw_no_answer": "Loopback'te ham paketlere yanıt gelmedi. TCP connect ile yeniden tarandı.",
    "scan.target": "Hedef",
    "scan.target_hint": "IP, alan adı veya ağ, ör. 192.168.1.0/28",
    "scan.ports": "Portlar",
    "scan.type": "Tarama türü",
    "scan.type.syn": "SYN",
    "scan.type.connect": "TCP connect",
    "scan.type.udp": "UDP",
    "scan.need_root": "SYN ve UDP taraması root ister. TCP connect ile devam ediliyor. Gelişmiş tarama için sudo ile çalıştırın.",
    "scan.raw_failed": "Ham paket taraması bu sistemde çalışmadı. TCP connect ile devam edildi.",
    "scan.progress": "Taranan {done}/{total}",
    "scan.port_open.title": "Açık port {port}/{proto} ({service}){version}",
    "scan.port_open.detail": "Servis yanıt verdi. {banner}",
    "scan.risky_port.title": "Riskli servis açık: {port}/{proto} ({service}){version}",
    "scan.os_guess.title": "İşletim sistemi tahmini: {label}",
    "scan.os_guess.detail": "Kanıt: {evidence}. Bu bir tahmindir; TTL ve banner bilgileri değiştirilebilir.",
    "scan.vulnerable_version.title": "{product} sürümünde {count} bilinen açık (en yüksek CVSS {max})",
    "scan.vulnerable_version.detail": "Port {port}/{proto}. Öne çıkanlar: {top}. {kev_text}{backport_text}Riskli: desteklenen bir sürüme güncelleyin.",
    "scan.kev_text": "Gerçek saldırılarda aktif olarak kullanılıyor: {kev}. ",
    "scan.backport_text": "Banner bir {distro} paketi gösteriyor; dağıtımlar yamaları sürüm numarasını değiştirmeden ekleyebilir, işlem yapmadan önce kurulu paket sürümünü kontrol edin. ",
    "scan.kev_unavailable": "CISA aktif istismar listesi yüklenemedi; 'aktif olarak kullanılıyor' işaretleri eksik olabilir.",
    "scan.vulns_unavailable": "Zafiyet sorgusu yapılamadı (internet yok veya veritabanı yanıt vermedi). Tarama sonuçları yine de gösteriliyor.",
    "scan.vulns_option": "Bilinen zafiyetleri ara (internet gerekir)",
    "scan.vulns_running": "Bilinen zafiyetler aranıyor…",
    "scan.risky_port.detail": "Bu servis sık saldırı hedefidir. Kapatın veya güvenlik duvarıyla erişimi kısıtlayın. {banner}",
    "web.url": "Adres",
    "web.url_hint": "ör. http://127.0.0.1:8000",
    "web.probe": "Aktif testler (XSS / SQL enjeksiyonu)",
    "web.missing_header.title": "Eksik güvenlik başlığı: {header}",
    "web.missing_header.detail": "Yanıtta {header} yok. Tarayıcıyı yaygın saldırılara karşı korumak için ekleyin.",
    "web.cookie_flag.title": "'{cookie}' çerezinde {flag} yok",
    "web.cookie_flag.detail": "Bu çereze {flag} özniteliğini ekleyin.",
    "web.server_disclosure.title": "Sunucu sürümü görünüyor: {value}",
    "web.server_disclosure.detail": "{header} başlığı yazılımı ve sürümü açık ediyor. Bu, saldırganın uygun açığı seçmesini kolaylaştırır.",
    "web.no_https.title": "Site şifresiz HTTP ile sunuluyor",
    "web.no_https.detail": "Trafik yolda okunabilir ve değiştirilebilir. HTTPS kullanın ve HTTP'yi ona yönlendirin.",
    "web.sensitive_path.title": "Açıkta kalan yol: {path}",
    "web.sensitive_path.detail": "{path} HTTP {status} döndürdü. Kaynak kodu, gizli bilgi veya yönetici erişimi sızdırabilir.",
    "web.xss_reflected.title": "'{param}' parametresinde olası yansıyan XSS",
    "web.xss_reflected.detail": "'{param}' girdisi kodlanmadan sayfaya geri yazılıyor.",
    "web.sqli_error.title": "'{param}' parametresinde olası SQL enjeksiyonu",
    "web.sqli_error.detail": "'{param}' içine eklenen tırnak bir veritabanı hatası üretti.",
    "web.unreachable.title": "Hedefe ulaşılamadı",
    "web.unreachable.detail": "{error}",
    "pw.input": "Şifre",
    "pw.input_hint": "Yalnızca bu bilgisayarda işlenir, hiçbir yere gönderilmez.",
    "pw.score.0": "Çok zayıf",
    "pw.score.1": "Zayıf",
    "pw.score.2": "Orta",
    "pw.score.3": "Güçlü",
    "pw.score.4": "Çok güçlü",
    "pw.summary": "{entropy} bit entropi · kırılma süresi: {time}",
    "pw.breach_button": "Sızıntılarda ara",
    "pw.breach_error": "Sızıntı kontrolü başarısız. İnternet bağlantınızı kontrol edin.",
    "pw.not_breached": "Bilinen sızıntılarda bulunmadı.",
    "pw.empty.title": "Şifre boş",
    "pw.empty.detail": "Analiz için bir şifre yazın.",
    "pw.common.title": "Şifre en yaygın şifreler listesinde",
    "pw.common.detail": "Saldırganlar önce bunları dener. Size özgü bir şifre seçin.",
    "pw.keyboard_seq.title": "Klavye veya sayı dizisi içeriyor",
    "pw.keyboard_seq.detail": "qwerty veya 1234 gibi diziler ilk denenenler arasındadır.",
    "pw.repeat.title": "Tekrarlanan karakterler içeriyor",
    "pw.repeat.detail": "aaaa gibi tekrarlar uzunluk katar ama gücü pek artırmaz.",
    "pw.short.title": "12 karakterden kısa",
    "pw.short.detail": "Gücü en çok uzunluk belirler. En az 12 karakter hedefleyin.",
    "pw.low_variety.title": "Az sayıda karakter türü kullanıyor",
    "pw.low_variety.detail": "Küçük harf, büyük harf, rakam ve sembolü karıştırın.",
    "pw.breached.title": "{count} veri sızıntısında görülmüş",
    "pw.breached.detail": "Bu şifre herkesin elinde. Asla kullanmayın.",
    "dur.instant": "anında",
    "dur.seconds": "{n} saniye",
    "dur.minutes": "{n} dakika",
    "dur.hours": "{n} saat",
    "dur.days": "{n} gün",
    "dur.years": "{n} yıl",
    "dur.centuries": "yüzyıllar",
    "logs.path": "Log dosyası",
    "logs.path_hint": "CSV veya Zeek conn.log",
    "logs.use_sample": "Örnek logu kullan",
    "logs.skipped": "{n} bozuk satır atlandı.",
    "log.beacon.title": "Olası C2 beacon: {src} → {dst}:{port}",
    "log.beacon.detail": "Yaklaşık her {interval} sn'de bir, toplam {count} bağlantı (değişkenlik {cv}). Skor {score}.",
    "log.exfil.title": "{src} kaynağından olağandışı veri çıkışı",
    "log.exfil.detail": "{bytes} bayt gönderdi, diğer cihazların çok üzerinde (z-skoru {z}). Olası veri sızdırma.",
    "log.portscan.title": "{src} kaynağından {dst} hedefine port taraması",
    "log.portscan.detail": "{seconds} sn içinde {ports} farklı porta bağlanıldı.",
    "log.night.title": "{src} kaynağında yoğun gece trafiği",
    "log.night.detail": "Bağlantılarının %{pct}'i 00:00 ile 05:00 arasında.",
    "log.unusual_port.title": "{src} kaynağından alışılmadık port {port}",
    "log.unusual_port.detail": "{dst}:{port} adresine {count} bağlantı. Bu portu başka hiçbir cihaz kullanmıyor.",
    "demo.start": "Demo sunucuyu başlat",
    "demo.stop": "Demo sunucuyu durdur",
    "demo.running": "Demo sunucu {url} adresinde çalışıyor. Web kontrolleri sayfasından tarayabilirsiniz.",
    "demo.stopped": "Demo sunucu durduruldu.",
    "demo.about": "Güvenle pratik yapmak için localhost'ta çalışan, bilerek zafiyetli bırakılmış bir web sunucusu.",
}

MESSAGES: dict[str, dict[str, str]] = {"en": EN, "tr": TR}


class _SafeDict(dict):
    def __missing__(self, key: str) -> str:
        return "{" + key + "}"


def t(key: str, lang: str = "en", **params: Any) -> str:
    text = MESSAGES.get(lang, EN).get(key) or EN.get(key)
    if text is None:
        return key
    return text.format_map(_SafeDict(params)).strip()


def render(f: Finding, lang: str = "en") -> tuple[str, str]:
    params = dict(f.params)
    if f.key == "scan.vulnerable_version":
        params["kev_text"] = t("scan.kev_text", lang, kev=params["kev"]) + " " if params.get("kev") else ""
        distro = params.get("distro")
        params["backport_text"] = t("scan.backport_text", lang, distro=distro) + " " if params.get("backport") else ""
    return t(f"{f.key}.title", lang, **params), t(f"{f.key}.detail", lang, **params)


def _config_path() -> Path:
    base = os.environ.get("SENTRIX_CONFIG_DIR")
    root = Path(base) if base else Path.home() / ".config" / "sentrix"
    return root / "config.json"


def load_lang() -> str:
    try:
        lang = json.loads(_config_path().read_text()).get("lang", "en")
    except (OSError, ValueError, AttributeError):
        return "en"
    return lang if lang in LANGS else "en"


def save_lang(lang: str) -> None:
    path = _config_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"lang": lang}))
    except OSError:
        pass
