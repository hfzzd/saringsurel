"""Analisis tautan (URL) di isi email, sepenuhnya offline.

URL hanya dibaca sebagai teks dari semua bagian isi (teks & HTML,
termasuk bagian lampiran yang ikut disimpan parser). Tidak ada URL
yang pernah dibuka/diakses jaringan.
"""

import html
import ipaddress
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from .header import MEREK, _mengaku_merek, _token_mengaku_merek
from .model import Temuan

# Pemendek URL dikenal: tujuan akhir tidak terlihat dari tautannya.
SHORTENER = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "s.id", "rb.gy", "shorturl.at", "tiny.cc",
    "rebrand.ly", "bl.ink", "lnkd.in", "dlvr.it", "trib.al", "v.gd",
    "clck.ru", "short.io", "t.ly", "x.co",
}

# Hosting gratisan yang sering dipakai halaman phishing sekali pakai.
HOSTING_GRATIS = {
    "blogspot.com", "wordpress.com", "github.io", "netlify.app",
    "vercel.app", "firebaseapp.com", "web.app", "weebly.com",
    "wixsite.com", "000webhostapp.com", "herokuapp.com", "glitch.me",
    "pages.dev", "sites.google.com", "repl.co", "surge.sh",
}

# Kata yang sering ditempel ke merek di domain palsu: bca-aman, amanbca,
# bcaresmi, login-bri, dan sejenisnya.
_KATA_TEMPEL = (
    "verifikasi", "indonesia", "official", "nasabah", "bantuan",
    "support", "resmi", "secure", "online", "hadiah", "gratis",
    "promo", "admin", "login", "aman", "bank", "klik", "info",
    "care", "akun", "halo", "update", "cs", "my", "mo", "ku", "e",
)

# Akhiran domain dua tingkat: domain inti bca.co.id, bukan co.id.
_AKHIRAN_DUA = {
    "co.id", "or.id", "ac.id", "go.id", "sch.id", "my.id", "web.id",
    "co.uk", "org.uk", "com.au", "co.jp", "com.br", "com.sg", "com.my",
}

_REGEX_URL = re.compile(r"(?:https?://|www\.)[^\s<>\"'\)\]\}]+", re.IGNORECASE)
_REGEX_DOMAIN = re.compile(
    r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#\s]|$)",
    re.IGNORECASE)
_SKEMA_BERBAHAYA = {"javascript", "data", "vbscript", "file", "blob"}
_SKEMA_ABAIKAN = {"mailto", "tel", "sms", "callto", "skype", "cid", "mid"}


@dataclass
class Tautan:
    """Satu URL yang ditemukan di isi email."""

    url: str
    domain: str = ""
    teks_anchor: str = ""

    def ke_dict(self):
        return {"url": self.url, "domain": self.domain,
                "teks_anchor": self.teks_anchor}


def domain_inti(domain):
    """Domain terdaftar dari host: login.bca.co.id -> bca.co.id."""
    domain = (domain or "").strip().lower().strip(".")
    if not domain:
        return ""
    try:
        ipaddress.ip_address(domain)
        return domain
    except ValueError:
        pass
    label = domain.split(".")
    if len(label) >= 3 and ".".join(label[-2:]) in _AKHIRAN_DUA:
        return ".".join(label[-3:])
    if len(label) >= 2:
        return ".".join(label[-2:])
    return domain


def _domain_dari_url(url):
    teks = url if "://" in url or ":" in url.split("/")[0] else "https://" + url
    try:
        host = urlparse(teks).hostname or ""
    except ValueError:
        return ""
    return host.lower().strip(".")


def _bersihkan_url(url):
    url = html.unescape((url or "").strip())
    # Browser membuang tab/newline/karakter kontrol dari URL, jadi
    # "java<TAB>script:..." tetap dijalankan sebagai javascript:.
    # Normalkan dengan cara yang sama sebelum memeriksa skema.
    url = "".join(c for c in url if ord(c) > 0x20 and ord(c) != 0x7F)
    # Tanda baca penutup kalimat bukan bagian URL.
    while url and url[-1] in ".,;:!?":
        url = url[:-1]
    return url


class _PengumpulAnchor(HTMLParser):
    """Kumpulkan semua alamat yang bisa dituju dari HTML email.

    Selain <a href> dan <form action>: <area href>, formaction pada
    <button>/<input> (menimpa action form), <meta refresh> (pengalihan
    otomatis), dan <base href> yang membuat href relatif menunjuk ke
    domain asing.
    """

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hasil = []       # list[(href, teks_anchor)]
        self.base = ""
        self._href = None
        self._teks = []

    def handle_starttag(self, tag, attrs):
        atribut = dict(attrs)
        if tag == "base" and atribut.get("href") and not self.base:
            self.base = atribut["href"]
        elif tag == "meta" and (atribut.get("http-equiv", "")
                                .strip().lower() == "refresh"):
            cocok = re.search(r"url\s*=\s*['\"]?([^'\"\s;]+)",
                              atribut.get("content", ""), re.IGNORECASE)
            if cocok:
                self.hasil.append((cocok.group(1), ""))
        elif tag == "a" and atribut.get("href"):
            self._href = atribut["href"]
            self._teks = []
        elif tag in ("form", "area") and (atribut.get("action")
                                          or atribut.get("href")):
            self.hasil.append((atribut.get("action")
                               or atribut.get("href"), ""))
        elif tag in ("button", "input") and atribut.get("formaction"):
            self.hasil.append((atribut["formaction"], ""))

    def handle_data(self, data):
        if self._href is not None:
            self._teks.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.hasil.append((self._href, " ".join(
                "".join(self._teks).split())))
            self._href = None
            self._teks = []


def ekstrak_tautan(surel):
    """Semua URL dari semua bagian teks & HTML, urut kemunculan.

    Tautan yang sama hanya dicatat sekali (versi ber-anchor menang).
    Fragment (#...), mailto:, dan tel: bukan tautan web, dilewati.
    """
    mentah = []  # list[(url, teks_anchor)]
    # Lampiran teks (SVG/.ics/vCard) juga bisa membawa tautan.
    for isi in list(surel.isi_teks_semua or []) + \
            list(getattr(surel, "isi_lain_semua", []) or []):
        for cocok in _REGEX_URL.finditer(isi or ""):
            mentah.append((cocok.group(0), ""))
    for isi in surel.isi_html_semua or []:
        pengumpul = _PengumpulAnchor()
        try:
            pengumpul.feed(isi or "")
            pengumpul.close()
        except Exception:
            pass
        for href, anchor in pengumpul.hasil:
            # href relatif + <base href> asing = tautan ke domain
            # base itu; selesaikan seperti browser.
            if pengumpul.base and href and not re.match(
                    r"^[a-zA-Z][a-zA-Z0-9+.-]*:", href.strip()):
                href = urljoin(pengumpul.base, href)
            mentah.append((href, anchor))
        # URL telanjang di teks terlihat HTML (di luar anchor): buang
        # blok anchor/script/style dan semua tag dulu, agar teks anchor
        # (mis. "www.bca.co.id") tidak tercatat sebagai tautan kedua
        # dan URL di atribut src tidak ikut terhitung tautan klik.
        terlihat = re.sub(r"<a\b[^>]*>.*?</a>", " ", isi or "",
                          flags=re.IGNORECASE | re.DOTALL)
        terlihat = re.sub(r"<(script|style)\b[^>]*>.*?</\1>", " ",
                          terlihat, flags=re.IGNORECASE | re.DOTALL)
        terlihat = re.sub(r"<[^>]+>", " ", terlihat)
        for cocok in _REGEX_URL.finditer(html.unescape(terlihat)):
            mentah.append((cocok.group(0), ""))

    tautan = {}
    urutan = []
    for url, anchor in mentah:
        url = _bersihkan_url(url)
        if not url or url.startswith("#"):
            continue
        skema = url.split(":", 1)[0].lower() if ":" in url else ""
        if skema in _SKEMA_ABAIKAN:
            continue
        if "://" not in url and skema not in _SKEMA_BERBAHAYA \
                and not url.lower().startswith("www."):
            continue  # path relatif dan sejenisnya
        kunci = url.lower()
        if kunci not in tautan:
            tautan[kunci] = Tautan(url=url, domain=_domain_dari_url(url),
                                   teks_anchor=anchor)
            urutan.append(kunci)
        elif anchor and not tautan[kunci].teks_anchor:
            tautan[kunci].teks_anchor = anchor
    return [tautan[k] for k in urutan]


def _jarak_edit(a, b, batas=2):
    """Jarak Levenshtein, berhenti dini bila melewati batas."""
    if abs(len(a) - len(b)) > batas:
        return batas + 1
    sebelum = list(range(len(b) + 1))
    for i, huruf_a in enumerate(a, 1):
        kini = [i]
        for j, huruf_b in enumerate(b, 1):
            kini.append(min(sebelum[j] + 1, kini[j - 1] + 1,
                            sebelum[j - 1] + (huruf_a != huruf_b)))
        if min(kini) > batas:
            return batas + 1
        sebelum = kini
    return sebelum[-1]


def _label_mengaku_merek(label, merek):
    """Label domain mengaku merek: persis, ditempel kata, atau leet."""
    label = label.lower()
    # Penggantian huruf-angka mirip: bc4, 0vo, d4na, g0pay.
    leet = label.translate(str.maketrans(
        {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"}))
    for calon in {label, leet}:
        if calon == merek or _token_mengaku_merek(calon, merek):
            return True
        # Token berstrip: bca-aman, login-bca.
        if any(bagian == merek or _token_mengaku_merek(bagian, merek)
               for bagian in calon.split("-") if bagian):
            return True
        for kata in _KATA_TEMPEL:
            if calon == merek + kata or calon == kata + merek:
                return True
    return False


def _cek_lookalike(domain, tambah):
    """Domain mirip merek tapi bukan domain resmi merek itu."""
    inti = domain_inti(domain)
    if not inti:
        return
    label_inti = inti.split(".")[0]
    label_semua = domain.split(".")
    for merek, resmi in MEREK.items():
        if any(domain == d or domain.endswith("." + d) for d in resmi):
            continue  # domain resmi (atau subdomainnya) merek ini
        # Merek sebagai subdomain domain asing: bca.evil.example,
        # bca.co.id.evil.example.
        label_sub = label_semua[:len(label_semua) - len(inti.split("."))]
        if any(_label_mengaku_merek(l, merek) for l in label_sub):
            tambah("tautan-merek-subdomain-asing", "tinggi",
                   "Merek %s jadi subdomain domain asing" % merek.upper(),
                   "Nama %s hanya subdomain; domain yang benar-benar "
                   "dituju adalah %s, bukan domain resmi %s. Subdomain "
                   "bisa ditulis bebas oleh pemilik domain asing."
                   % (merek.upper(), inti, merek.upper()),
                   domain)
            return
        # Merek ditempel kata lain / token merek di label inti:
        # bca-aman.example, bcaaman.example, klikbca-aman.example.
        token_label = [t for t in re.split(r"[^a-z0-9]+", label_inti) if t]
        ditempel = any(
            _label_mengaku_merek(t, merek) and t != merek
            for t in token_label) or (
            _label_mengaku_merek(label_inti.replace("-", ""), merek)
            and label_inti.replace("-", "") != merek)
        if ditempel:
            tambah("tautan-domain-lookalike", "tinggi",
                   "Domain mirip merek %s" % merek.upper(),
                   "Domain %s memakai nama %s yang ditempel kata lain, "
                   "tapi bukan domain resmi %s (%s). Pola khas halaman "
                   "phishing yang meniru merek."
                   % (domain, merek.upper(), merek.upper(),
                      ", ".join(resmi)),
                   domain)
            return
        # Label persis merek, tapi domainnya bukan resmi: bca.xyz.
        if label_inti == merek:
            tambah("tautan-domain-merek-lain", "sedang",
                   "Domain bernama %s tapi bukan resmi" % merek.upper(),
                   "Domain %s memakai nama %s persis, tapi domain "
                   "resmi %s adalah %s. Periksa lagi sebelum membuka."
                   % (domain, merek.upper(), merek.upper(),
                      ", ".join(resmi)),
                   domain)
            return
        # Typo 1-2 huruf dari domain resmi utuh: bcaa.co.id,
        # tokopedla.com. Dibandingkan utuh agar nama usaha lain yang
        # kebetulan mirip (brian, danamon) tidak salah tuduh.
        for domain_resmi in resmi:
            if _jarak_edit(inti, domain_resmi) <= (1 if len(inti) <= 10
                                                   else 2):
                tambah("tautan-domain-typo", "sedang",
                       "Domain mirip typo dari %s" % domain_resmi,
                       "Domain %s hanya beda 1-2 huruf dari domain "
                       "resmi %s. Typosquatting seperti ini dipakai "
                       "agar sekilas terlihat resmi."
                       % (domain, domain_resmi),
                       domain)
                return


def analisis_tautan(surel, tautan=None):
    """Periksa semua tautan; kembalikan list[Temuan] terurut tingkat."""
    if tautan is None:
        tautan = ekstrak_tautan(surel)
    temuan = []
    terlihat = set()

    def tambah(kode, tingkat, judul, penjelasan, bukti):
        kunci = (kode, bukti.lower())
        if kunci in terlihat:
            return
        terlihat.add(kunci)
        temuan.append(Temuan(kode, tingkat, judul, penjelasan,
                             bukti=bukti))

    nama_pengirim = surel.pengirim.nama if surel.pengirim else ""
    mengaku = [m for m in MEREK if _mengaku_merek(nama_pengirim, m)]

    for t in tautan:
        url, domain = t.url, t.domain
        skema = url.split(":", 1)[0].lower() if ":" in url else ""

        if skema in _SKEMA_BERBAHAYA:
            tambah("tautan-skema-berbahaya", "tinggi",
                   "Tautan memakai skema %s:" % skema,
                   "Tautan di email resmi memakai http/https. Skema "
                   "%s: bisa menjalankan skrip atau menyembunyikan "
                   "halaman di dalam tautannya sendiri." % skema,
                   url[:120])
            continue

        # Teks anchor berupa domain/URL lain dari tujuan sebenarnya.
        if t.teks_anchor and domain:
            cocok = _REGEX_DOMAIN.search(t.teks_anchor)
            if cocok:
                domain_anchor = cocok.group(1).lower().strip(".")
                if domain_inti(domain_anchor) != domain_inti(domain):
                    tambah("tautan-anchor-beda", "tinggi",
                           "Teks tautan beda dari tujuan sebenarnya",
                           "Teks yang terlihat menyebut %s, tapi "
                           "tautannya menuju %s. Yang menentukan "
                           "tujuan adalah alamat di balik teksnya, "
                           "bukan teksnya."
                           % (domain_anchor, domain),
                           "%s -> %s" % (t.teks_anchor[:80], url[:120]))

        if not domain:
            continue

        # Userinfo menyembunyikan host: https://bca.co.id@evil.example/
        try:
            parsed = urlparse(url if "://" in url else "https://" + url)
        except ValueError:
            parsed = None
        if parsed is not None and parsed.username:
            tambah("tautan-userinfo", "sedang",
                   "Tautan memakai tanda @ untuk menyembunyikan host",
                   "Bagian sebelum @ (%s) bukan alamat tujuannya; "
                   "host sebenarnya adalah %s."
                   % (parsed.username, domain),
                   url[:120])

        try:
            ipaddress.ip_address(domain)
            tambah("tautan-host-ip", "sedang",
                   "Tautan menuju alamat IP langsung",
                   "Tautan resmi memakai nama domain. Alamat IP "
                   "mentah (%s) menyembunyikan pemilik halamannya."
                   % domain,
                   url[:120])
        except ValueError:
            pass

        if any(label.startswith("xn--") for label in domain.split(".")):
            tambah("tautan-punycode", "sedang",
                   "Domain tautan memakai punycode (xn--)",
                   "Domain %s adalah punycode: bentuk aslinya memakai "
                   "huruf non-Latin yang bisa terlihat mirip nama "
                   "resmi. Periksa dengan sangat hati-hati." % domain,
                   domain)

        if domain_inti(domain) in SHORTENER:
            tambah("tautan-shortener", "sedang",
                   "Tautan dipendekkan (%s)" % domain_inti(domain),
                   "Pemendek URL menyembunyikan tujuan akhir. Email "
                   "resmi biasanya menulis alamat tujuannya terang-"
                   "terangan; jangan klik sebelum tahu tujuannya.",
                   url[:120])

        _cek_lookalike(domain, tambah)

        # Hosting gratisan + mengaku merek: halaman sekali pakai.
        inti = domain_inti(domain)
        if (inti in HOSTING_GRATIS or domain in HOSTING_GRATIS) and (
                mengaku or any(_mengaku_merek(t.teks_anchor, m)
                               for m in MEREK)):
            tambah("tautan-hosting-gratis-merek", "sedang",
                   "Tautan merek menuju hosting gratisan",
                   "Email mengaku %s tapi tautannya menuju %s, "
                   "hosting gratisan yang bisa dibuat siapa saja "
                   "dalam hitungan menit."
                   % ((mengaku[0].upper() if mengaku else "merek resmi"),
                      domain),
                   url[:120])

    urutan = {"tinggi": 0, "sedang": 1, "rendah": 2}
    temuan.sort(key=lambda t: urutan.get(t.tingkat, 3))
    return temuan
