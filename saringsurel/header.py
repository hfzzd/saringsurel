"""Analisis header dan hasil autentikasi (SPF/DKIM/DMARC).

Semua pemeriksaan offline: yang dibaca hanya header yang sudah ada di
berkas .eml. Hasil Authentication-Results adalah catatan server penerima
saat email datang — SaringSurel menafsirkannya, bukan memverifikasi ulang
ke DNS.
"""

import re
import unicodedata
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

from .model import Temuan
from .parser import domain_message_id

# Merek yang sering dipalsukan + domain resminya (sebagian; diperluas Day-2
# bersama analisis tautan lookalike).
MEREK = {
    "bca": ["bca.co.id", "klikbca.com"],
    "bri": ["bri.co.id"],
    "mandiri": ["bankmandiri.co.id", "mandiri.co.id"],
    "bni": ["bni.co.id"],
    "ovo": ["ovo.id"],
    "dana": ["dana.id"],
    "gopay": ["gopay.co.id", "gojek.com"],
    "shopee": ["shopee.co.id", "shopee.com"],
    "tokopedia": ["tokopedia.com"],
    "pln": ["pln.co.id"],
    "telkomsel": ["telkomsel.com"],
    "microsoft": ["microsoft.com", "outlook.com"],
    "google": ["google.com", "gmail.com"],
    "paypal": ["paypal.com"],
    "apple": ["apple.com", "icloud.com"],
    "netflix": ["netflix.com"],
}

DOMAIN_FREEMAIL = {
    "gmail.com", "yahoo.com", "yahoo.co.id", "outlook.com", "hotmail.com",
    "live.com", "icloud.com", "proton.me", "protonmail.com", "aol.com",
    "mail.com", "yandex.com", "zoho.com",
}


def _domain_resmi(domain, resmi):
    return any(domain == d or domain.endswith("." + d) for d in resmi)


def _domain_sama(a, b):
    """Sama persis, atau satu subdomain dari yang lain (mail.x vs x)."""
    if not a or not b:
        return False
    return a == b or a.endswith("." + b) or b.endswith("." + a)


# Properti pendamping tiap mekanisme: domain yang sebenarnya diautentikasi.
# SPF mengautentikasi smtp.mailfrom (atau smtp.helo), DKIM header.d,
# DMARC header.from. Hasil "pass" hanya berarti bila domain itu selaras
# dengan domain From.
_PROPERTI_DOMAIN = {
    "spf": ("smtp.mailfrom", "smtp.helo"),
    "dkim": ("header.d",),
    "dmarc": ("header.from",),
}


def _domain_dari_nilai(nilai):
    """Normalkan nilai properti (domain/alamat/<alamat>) menjadi domain."""
    nilai = (nilai or "").strip().strip('"').strip("<>").strip().lower()
    if "@" in nilai:
        nilai = nilai.rsplit("@", 1)[1]
    return nilai.strip(".").strip()


def _parse_autentikasi_detail(daftar_mentah):
    """Hasil spf/dkim/dmarc + domain pendampingnya.

    Mengembalikan dict {mekanisme: (nilai, domain_pendamping)}; domain
    pendamping kosong bila properti pendamping tidak tercatat. Hasil
    pertama yang ditemukan dipakai.
    """
    detail = {}
    for mentah in daftar_mentah or []:
        cocok_semua = list(re.finditer(
            r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", mentah, re.IGNORECASE))
        for i, cocok in enumerate(cocok_semua):
            mekanisme = cocok.group(1).lower()
            if mekanisme in detail:
                continue
            # Properti pendamping ada setelah hasil, sampai ";" berikutnya
            # atau mekanisme berikutnya.
            akhir = (cocok_semua[i + 1].start()
                     if i + 1 < len(cocok_semua) else len(mentah))
            potongan = mentah[cocok.end():akhir].split(";", 1)[0]
            domain = ""
            for properti in _PROPERTI_DOMAIN[mekanisme]:
                cocok_prop = re.search(
                    r"\b%s\s*=\s*\"?([^\"\s;()]+)\"?"
                    % re.escape(properti), potongan, re.IGNORECASE)
                if cocok_prop:
                    domain = _domain_dari_nilai(cocok_prop.group(1))
                    break
            detail[mekanisme] = (cocok.group(2).lower(), domain)
    return detail


def parse_autentikasi(daftar_mentah):
    """Ambil hasil spf/dkim/dmarc dari Authentication-Results.

    Mengembalikan dict {"spf": "pass"|"fail"|..., ...}; hanya mekanisme
    yang benar-benar tercatat. Hasil pertama yang ditemukan dipakai.
    """
    return {mekanisme: nilai for mekanisme, (nilai, _domain)
            in _parse_autentikasi_detail(daftar_mentah).items()}


def _cek_autentikasi(surel, temuan):
    if not surel.autentikasi:
        temuan.append(Temuan(
            "auth-tidak-ada", "rendah",
            "Tidak ada catatan Authentication-Results",
            "Server penerima tidak mencatat hasil SPF/DKIM/DMARC di berkas "
            "ini, jadi keaslian pengirim tidak bisa dinilai dari header. "
            "Ini wajar untuk email internal lama, tapi patut waspada bila "
            "isinya meminta data atau uang."))
        return
    detail = _parse_autentikasi_detail(surel.autentikasi)
    nama = {"spf": "SPF", "dkim": "DKIM", "dmarc": "DMARC"}
    if not detail:
        temuan.append(Temuan(
            "auth-tanpa-hasil", "rendah",
            "Authentication-Results tanpa hasil SPF/DKIM/DMARC",
            "Header Authentication-Results ada, tapi isinya tidak memuat "
            "hasil SPF, DKIM, maupun DMARC (misalnya hanya arc=pass), "
            "jadi tetap tidak ada bukti autentikasi pengirim. Setara "
            "tidak ada catatan autentikasi sama sekali.",
            bukti="; ".join(surel.autentikasi)))
        return
    domain_from = surel.pengirim.domain
    for mekanisme in ("spf", "dkim", "dmarc"):
        if mekanisme not in detail:
            continue
        nilai, domain_pendamping = detail[mekanisme]
        if nilai == "pass":
            # "pass" milik domain lain bukan bukti pengirim ini asli:
            # yang diautentikasi domain pendampingnya, bukan From-nya.
            if not domain_pendamping:
                # "pass" tanpa domain pendamping tidak bisa diverifikasi
                # keselarasan-nya dengan From; jangan dianggap bersih.
                temuan.append(Temuan(
                    "auth-%s-tanpa-domain" % mekanisme, "rendah",
                    "%s lolos tanpa domain pendamping" % nama[mekanisme],
                    "Hasil %s memang \"pass\", tapi catatan server tidak "
                    "menyebut domain yang diautentikasi, jadi keselarasan "
                    "dengan domain pengirim %s tidak bisa diverifikasi."
                    % (nama[mekanisme], domain_from or "(tidak terbaca)"),
                    bukti="%s=pass tanpa domain pendamping" % mekanisme))
            elif (domain_from
                    and not _domain_sama(domain_pendamping, domain_from)):
                temuan.append(Temuan(
                    "auth-%s-domain-lain" % mekanisme, "tinggi",
                    "%s lolos untuk domain lain" % nama[mekanisme],
                    "Hasil %s memang \\\"pass\\\", tapi untuk domain %s, "
                    "bukan domain pengirim %s. Autentikasi domain lain "
                    "tidak membuktikan email ini benar dari %s — pola "
                    "ini dipakai untuk menyamar seolah terautentikasi."
                    % (nama[mekanisme], domain_pendamping, domain_from,
                       domain_from),
                    bukti="%s=pass untuk %s, From %s"
                          % (mekanisme, domain_pendamping, domain_from)))
            continue
        if nilai in ("fail", "hardfail"):
            temuan.append(Temuan(
                "auth-%s-gagal" % mekanisme, "tinggi",
                "%s gagal" % nama[mekanisme],
                "Pemeriksaan %s oleh server penerima hasilnya gagal — "
                "pengirim tidak terbukti berhak memakai domain ini. "
                "Tanda kuat pemalsuan pengirim (spoofing)." % nama[mekanisme],
                bukti="%s=%s" % (mekanisme, nilai)))
        elif nilai in ("softfail", "neutral", "none", "temperror", "permerror"):
            temuan.append(Temuan(
                "auth-%s-lemah" % mekanisme, "sedang",
                "%s tidak meyakinkan (%s)" % (nama[mekanisme], nilai),
                "Hasil %s bukan \"pass\", jadi domain pengirim belum "
                "terbukti asli. Jangan langsung percaya isi emailnya."
                % nama[mekanisme],
                bukti="%s=%s" % (mekanisme, nilai)))


# Afiks yang sering ditempel ke nama merek untuk menyamar: "BankBCA",
# "klikBCA", "BRImo", "MandiriOnline", "haloBCA", "OVOIndonesia",
# "DANAku". Pencocokan harus persis merek setelah afiks/angka dibuang --
# substring mentah akan salah menuduh nama orang/usaha lain ("Brian"
# mengandung "bri", "Danamon" mengandung "dana"). Afiks saja ("Halo",
# "Indonesia") bukan mengaku merek.
_AFIKS_MEREK = ("indonesia", "official", "support", "online", "resmi",
                "admin", "bank", "halo", "klik", "info", "care", "cs",
                "my", "mo", "ku", "e")

# Huruf Kiril/Yunani yang bentuknya mirip Latin (homoglyph): "B\u0421A"
# dengan \u0421 Kiril terlihat persis "BCA" di mata manusia, tapi beda
# codepoint sehingga lolos pencocokan ASCII biasa. Kunci huruf kecil;
# nama dinormalkan ke huruf kecil dulu sebelum dipetakan.
_PETA_MIRIP = {
    # Kiril: а е о р с х у к м н т в і ј ѕ һ
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u043a": "k",
    "\u043c": "m", "\u043d": "h", "\u0442": "t", "\u0432": "b",
    "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u04bb": "h",
    "\u0434": "d",
    # Yunani: α ε ι κ ν ο ρ τ υ χ ω
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k",
    "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t",
    "\u03c5": "u", "\u03c7": "x", "\u03c9": "w",
}

# Karakter tak terlihat yang bisa diselipkan di tengah nama merek.
_TANPA_LEBAR = dict.fromkeys(map(ord, "\u200b\u200c\u200d\ufeff\u00ad"), None)


def _normalisasi_nama(nama):
    """NFKC + buang zero-width + petakan homoglyph ke Latin + kecil."""
    teks = unicodedata.normalize("NFKC", nama or "")
    teks = teks.translate(_TANPA_LEBAR).lower()
    return "".join(_PETA_MIRIP.get(huruf, huruf) for huruf in teks)


def _varian_token(token):
    """Semua sisa token setelah afiks/angka awal-akhir dibuang bertahap."""
    terlihat = {token}
    antre = [token]
    while antre:
        kini = antre.pop()
        calon = []
        tanpa_angka = kini.strip("0123456789")
        if tanpa_angka and tanpa_angka != kini:
            calon.append(tanpa_angka)
        for afiks in _AFIKS_MEREK:
            if kini.startswith(afiks) and len(kini) > len(afiks):
                calon.append(kini[len(afiks):])
            if kini.endswith(afiks) and len(kini) > len(afiks):
                calon.append(kini[:-len(afiks)])
        for sisa in calon:
            if sisa not in terlihat:
                terlihat.add(sisa)
                antre.append(sisa)
    return terlihat


def _token_mengaku_merek(token, merek):
    """True bila token persis merek, boleh ditempel afiks/angka.

    "BCA123" dan "BRI2026" mengaku merek; "Brian2026" tidak (sisanya
    "brian", bukan "bri").
    """
    return merek in _varian_token(token)


def _mengaku_merek(nama, merek):
    """Nama tampilan mengaku merek, termasuk yang ditempel/dipisah-pisah.

    Nama dinormalkan dulu (NFKC, zero-width, homoglyph Kiril/Yunani),
    lalu token diperiksa satu-satu ("CS BCA Resmi") dan gabungannya
    juga ("B.C.A" -> "bca", "Bank BCA" -> "bankbca").
    """
    token = re.findall(r"[a-z0-9]+", _normalisasi_nama(nama))
    if any(_token_mengaku_merek(t, merek) for t in token):
        return True
    return bool(token) and _token_mengaku_merek("".join(token), merek)


def _cek_alamat(surel, temuan):
    pengirim = surel.pengirim
    if not pengirim.alamat:
        temuan.append(Temuan(
            "pengirim-kosong", "tinggi",
            "Header From tidak terbaca",
            "Email tanpa alamat pengirim yang jelas tidak wajar untuk "
            "email resmi. Perlakukan isinya sebagai mencurigakan."))
        return

    # SEMUA alamat Return-Path/Reply-To diperiksa: alamat pertama yang
    # resmi tidak boleh menyembunyikan alamat kedua milik penipu.
    for daftar, tunggal, kode, judul, penjelasan in (
            (surel.return_path_semua, surel.return_path, "return-path-beda",
             "Return-Path berbeda domain dengan From",
             "Balasan gagal-kirim (bounce) diarahkan ke domain lain dari "
             "pengirim yang tampil. Bisa sah untuk layanan kirim massal, "
             "tapi juga pola umum email palsu."),
            (surel.balas_ke_semua, surel.balas_ke, "reply-to-beda",
             "Reply-To berbeda domain dengan From",
             "Kalau kamu membalas, balasanmu pergi ke domain lain, bukan "
             "ke pengirim yang tampil. Penipu memakai ini untuk menerima "
             "balasan korban tanpa menguasai domain aslinya.")):
        alamat_semua = daftar or ([tunggal] if tunggal.alamat else [])
        beda = sorted({a.domain for a in alamat_semua
                       if a.alamat and not _domain_sama(a.domain,
                                                        pengirim.domain)})
        if beda:
            temuan.append(Temuan(
                kode, "sedang", judul, penjelasan,
                bukti="From %s, %s %s" % (
                    pengirim.domain,
                    "Return-Path" if kode == "return-path-beda" else "Reply-To",
                    ", ".join(beda))))

    # Nama tampilan menyebut merek, tapi domainnya bukan domain resmi.
    nama = pengirim.nama.lower()
    for merek, resmi in MEREK.items():
        if _mengaku_merek(nama, merek) and not _domain_resmi(
                pengirim.domain, resmi):
            temuan.append(Temuan(
                "nama-merek-domain-asing", "tinggi",
                "Nama pengirim mengaku %s, domainnya bukan resmi"
                % merek.upper(),
                "Nama tampilan bisa ditulis bebas oleh pengirim; yang "
                "menentukan asal email adalah domainnya. Domain %s bukan "
                "domain resmi %s." % (pengirim.domain, merek.upper()),
                bukti=str(pengirim)))
            break

    # Nama tampilan berupa alamat email lain (trik menyembunyikan alamat asli).
    cocok = re.search(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", pengirim.nama)
    if cocok and not _domain_sama(cocok.group(1).lower(), pengirim.domain):
        temuan.append(Temuan(
            "nama-berupa-email-lain", "tinggi",
            "Nama tampilan berisi alamat email lain",
            "Nama pengirim ditulis menyerupai alamat email resmi supaya "
            "terlihat meyakinkan, padahal alamat aslinya berbeda.",
            bukti=str(pengirim)))

    if pengirim.domain in DOMAIN_FREEMAIL and any(
            _mengaku_merek(nama, m) for m in MEREK):
        # Sudah tertangkap temuan merek di atas bila domain bukan resmi;
        # temuan ini hanya penegas konteks freemail bila belum ada.
        if not any(t.kode == "nama-merek-domain-asing" for t in temuan):
            temuan.append(Temuan(
                "merek-dari-freemail", "sedang",
                "Mengaku merek resmi dari email gratisan",
                "Perusahaan resmi tidak mengirim pemberitahuan penting "
                "dari alamat email gratisan.",
                bukti=str(pengirim)))


def _cek_lainnya(surel, temuan, sekarang):
    if not surel.diterima:
        temuan.append(Temuan(
            "received-tidak-ada", "rendah",
            "Tidak ada header Received",
            "Jejak perjalanan email antar-server tidak tercatat. Wajar "
            "untuk berkas hasil ekspor tertentu, tapi mengurangi bahan "
            "untuk menilai asal email."))

    domain_mid = domain_message_id(surel.message_id)
    if domain_mid and surel.pengirim.domain and not _domain_sama(
            domain_mid, surel.pengirim.domain):
        temuan.append(Temuan(
            "message-id-beda", "rendah",
            "Domain Message-ID berbeda dengan From",
            "Message-ID biasanya dibuat server pengirim dari domainnya "
            "sendiri. Perbedaan ini bisa sah (layanan kirim pihak "
            "ketiga), tapi menambah keraguan.",
            bukti="Message-ID @%s, From %s" % (domain_mid, surel.pengirim.domain)))

    if not surel.tanggal:
        temuan.append(Temuan(
            "tanggal-tidak-ada", "rendah",
            "Tidak ada header Date",
            "Email resmi hampir selalu punya tanggal kirim. Ketiadaannya "
            "menandakan email dibuat alat yang tidak rapi."))
    else:
        try:
            tanggal = parsedate_to_datetime(surel.tanggal)
        except (TypeError, ValueError):
            tanggal = None
        if tanggal is None:
            temuan.append(Temuan(
                "tanggal-tidak-valid", "rendah",
                "Header Date tidak valid",
                "Tanggal kirim tidak bisa dibaca sebagai tanggal yang sah.",
                bukti=surel.tanggal))
        else:
            if tanggal.tzinfo is None:
                tanggal = tanggal.replace(tzinfo=timezone.utc)
            if tanggal > sekarang + timedelta(days=1):
                temuan.append(Temuan(
                    "tanggal-masa-depan", "sedang",
                    "Tanggal kirim di masa depan",
                    "Tanggal email lebih dari sehari di depan waktu "
                    "sekarang — jam server pengirim salah, atau header "
                    "diutak-atik.",
                    bukti=surel.tanggal))


def analisis_header(surel, sekarang=None):
    """Jalankan semua pemeriksaan header; kembalikan list[Temuan]."""
    if sekarang is None:
        sekarang = datetime.now(timezone.utc)
    temuan = []
    _cek_autentikasi(surel, temuan)
    _cek_alamat(surel, temuan)
    _cek_lainnya(surel, temuan, sekarang)
    urutan = {"tinggi": 0, "sedang": 1, "rendah": 2}
    temuan.sort(key=lambda t: urutan.get(t.tingkat, 3))
    return temuan
