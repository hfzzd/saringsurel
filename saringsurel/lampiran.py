"""Analisis lampiran email, sepenuhnya offline (Day-3).

Lampiran hanya dibaca sebagai bytes di memori: tidak pernah
dijalankan, tidak diekstrak ke disk, dan arsip hanya didaftar nama
isinya (tanpa dekompresi) agar aman dari zip bomb.
"""

import io
import ipaddress
import re
import tarfile
import zipfile

from .header import MEREK, _mengaku_merek
from .model import Temuan
from .tautan import SHORTENER, _cek_lookalike, _domain_dari_url, domain_inti

# Ekstensi yang bisa menjalankan kode / memasang program.
EKST_BERBAHAYA = {
    "exe", "scr", "bat", "cmd", "com", "pif", "msi", "dll", "jar",
    "js", "jse", "vbs", "vbe", "ps1", "sh", "hta", "cpl", "reg",
    "lnk", "iso", "img", "dmg", "apk", "deb", "rpm", "run", "ws",
    "wsh", "msc", "gadget", "application", "xbap", "scf", "inf",
    # Add-in/modul/query yang menjalankan kode di aplikasi lain,
    # catatan OneNote yang bisa membawa berkas tertanam, bantuan
    # HTML terkompilasi, citra disk virtual, pustaka pencarian
    # Windows, dan paket aplikasi Windows.
    "xll", "one", "chm", "iqy", "slk", "vhd", "vhdx",
    "library-ms", "search-ms", "msix", "appx", "appxbundle",
    "psm1", "psd1",
}
# Format Office yang memang membawa makro (.xlsb biner Excel juga
# bisa membawa makro walau namanya tidak berakhiran m).
EKST_MAKRO = {"docm", "xlsm", "pptm", "xltm", "potm", "ppam",
              "xlam", "sldm", "dotm", "xlsb"}
EKST_ARSIP = {"zip", "rar", "7z", "tar", "gz", "bz2", "xz"}
# Halaman HTML terlampir: halaman login palsu yang bekerja offline.
# .mhtml/.mht adalah halaman arsip, diperlakukan sama.
EKST_HTML = {"html", "htm", "shtml", "xhtml", "mhtml", "mht"}
TIPE_HTML = {"text/html", "application/xhtml+xml",
             "multipart/related"}
# Berkas pintasan: sekali klik langsung membuka URL di dalamnya.
EKST_PINTASAN = {"url", "webloc", "website"}
TIPE_PINTASAN = {"application/x-mswinurl", "text/x-url",
                 "application/x-webloc"}
# Ekstensi "jinak" yang sering dipakai menyamar di ekstensi ganda.
_EKST_SAMARAN = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
                 "jpg", "jpeg", "png", "gif", "txt", "rtf", "csv"}
# Karakter arah teks / tak terlihat untuk menyamarkan nama berkas.
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]")

# Tanda tangan awal berkas (magic bytes) -> keluarga isi sebenarnya.
_MAGIC = [
    (b"MZ", "program Windows (EXE/DLL)"),
    (b"\x7fELF", "program Linux (ELF)"),
    (b"%PDF", "PDF"),
    (b"PK\x03\x04", "arsip ZIP / Office modern"),
    (b"Rar!", "arsip RAR"),
    (b"7z\xbc\xaf\x27\x1c", "arsip 7z"),
    (b"\x1f\x8b", "arsip gzip"),
    (b"\x89PNG", "gambar PNG"),
    (b"\xff\xd8\xff", "gambar JPEG"),
    (b"GIF8", "gambar GIF"),
    (b"\xd0\xcf\x11\xe0", "dokumen Office lama (OLE)"),
]
# Keluarga yang wajar untuk tiap ekstensi jinak.
_KELUARGA_WAJAR = {
    "pdf": {"PDF"},
    "png": {"gambar PNG"}, "jpg": {"gambar JPEG"},
    "jpeg": {"gambar JPEG"}, "gif": {"gambar GIF"},
    "docx": {"arsip ZIP / Office modern"},
    "xlsx": {"arsip ZIP / Office modern"},
    "pptx": {"arsip ZIP / Office modern"},
    "zip": {"arsip ZIP / Office modern"},
    "rar": {"arsip RAR"}, "7z": {"arsip 7z"}, "gz": {"arsip gzip"},
    "doc": {"dokumen Office lama (OLE)", "arsip ZIP / Office modern"},
    "xls": {"dokumen Office lama (OLE)", "arsip ZIP / Office modern"},
    "ppt": {"dokumen Office lama (OLE)", "arsip ZIP / Office modern"},
}
_MAKRO_ZIP = ("vbaproject.bin", "vbaprojectsignature.bin")


def _keluarga_magic(data):
    for tanda, keluarga in _MAGIC:
        if data.startswith(tanda):
            return keluarga
    return ""


def _ekstensi(nama_bersih):
    bagian = nama_bersih.rsplit(".", 1)
    return bagian[1].lower() if len(bagian) == 2 and bagian[1] else ""


def _nama_isi_zip(data):
    """Daftar nama isi zip TANPA mengekstrak isinya ke disk.

    Mengembalikan (nama_isi, ada_terenkripsi), atau None bila zip
    rusak/tidak terbaca — beda dari zip kosong yang sah ([]).
    """
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as arsip:
            info = arsip.infolist()[:1000]
            return ([i.filename for i in info],
                    any(i.flag_bits & 0x1 for i in info))
    except Exception:
        return None


def _nama_isi_tar(data):
    """Daftar nama isi tar (termasuk .tar.gz dll) tanpa ekstrak.

    None bila rusak/tidak terbaca.
    """
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as arsip:
            return arsip.getnames()[:1000]
    except Exception:
        return None


def _berbahaya_dalam_arsip(nama_isi):
    """Nama isi arsip yang berbahaya bila diekstrak lalu dibuka."""
    return [i for i in nama_isi
            if _ekstensi(i.strip().rstrip(". "))
            in EKST_BERBAHAYA | EKST_HTML | EKST_PINTASAN | EKST_MAKRO]


def _zip_bersarang_berbahaya(data):
    """Isi berbahaya di zip bersarang satu level: [(zip_dalam, [nama])].

    Hanya entri .zip berukuran wajar dan tidak terenkripsi yang
    dibaca (di memori, dibatasi 10 MiB) untuk mendaftar nama
    isinya; tidak ada yang diekstrak ke disk atau dijalankan.
    """
    hasil = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as arsip:
            for info in arsip.infolist()[:1000]:
                if not info.filename.lower().endswith(".zip"):
                    continue
                if info.flag_bits & 0x1 or info.file_size > 10 * 1024 * 1024:
                    hasil.append((info.filename, None))
                    continue
                try:
                    dalam = _nama_isi_zip(arsip.read(info))
                except Exception:
                    dalam = None
                if dalam is None:
                    hasil.append((info.filename, None))
                else:
                    berbahaya = _berbahaya_dalam_arsip(dalam[0])
                    if berbahaya:
                        hasil.append((info.filename, berbahaya))
    except Exception:
        return []
    return hasil


# Token PDF yang menjalankan kode / membuka berkas lain. Token hanya
# terlihat bila tidak di dalam stream terkompresi, jadi ketiadaannya
# bukan jaminan bersih — tapi keberadaannya tanda bahaya nyata.
_TOKEN_PDF = [
    (rb"/JavaScript", "tinggi", "JavaScript tertanam"),
    (rb"/JS(?=[\s/<>\[\](){}%])", "tinggi", "JavaScript tertanam"),
    (rb"/Launch(?=[\s/<>\[\](){}%])", "tinggi",
     "menjalankan program lain (/Launch)"),
    (rb"/OpenAction(?=[\s/<>\[\](){}%])", "sedang",
     "aksi otomatis saat dibuka (/OpenAction)"),
    (rb"/AA(?=[\s/<>\[\](){}%])", "sedang",
     "aksi otomatis tambahan (/AA)"),
    (rb"/EmbeddedFiles?(?=[\s/<>\[\](){}%])", "sedang",
     "berkas tertanam (/EmbeddedFile)"),
]
# Penanda makro di dokumen Office lama (OLE): nama stream VBA.
_PENANDA_MAKRO_OLE = (b"_VBA_PROJECT", b"Macros/VBA")
_REGEX_URL_PINTASAN = re.compile(
    r"(?:https?|file|javascript|data):[^\s<>\"']+", re.IGNORECASE)


def _pemicu_html(data):
    """Sinyal halaman HTML aktif di isi berkas, apa pun ekstensinya.

    Mengembalikan daftar label pemicu (kolom password, formulir,
    skrip, meta refresh). Di .mhtml tanda "=" bisa terkode
    quoted-printable (=3D), jadi pola menerima bentuk itu juga.
    """
    teks = (data or b"").decode("utf-8", "replace").lower()
    pemicu = []
    if re.search(r"type\s*=(?:3d)?\s*[\"']?password", teks):
        pemicu.append("kolom password")
    if "<form" in teks:
        pemicu.append("formulir")
    if "<script" in teks:
        pemicu.append("skrip")
    if re.search(r"http-equiv\s*=(?:3d)?\s*[\"']?refresh", teks):
        pemicu.append("pengalihan otomatis (meta refresh)")
    return pemicu


def _url_mencurigakan(url):
    """URL pintasan mencurigakan: lookalike merek, shortener, IP, dll."""
    skema = url.split(":", 1)[0].lower()
    if skema not in ("http", "https"):
        return True
    domain = _domain_dari_url(url)
    if not domain:
        return True
    if domain_inti(domain) in SHORTENER:
        return True
    if any(label.startswith("xn--") for label in domain.split(".")):
        return True
    try:
        ipaddress.ip_address(domain)
        return True
    except ValueError:
        pass
    tertangkap = []
    _cek_lookalike(domain, lambda *args: tertangkap.append(args))
    return bool(tertangkap)


def analisis_lampiran(surel):
    """Periksa semua lampiran + email terlampir; list[Temuan]."""
    temuan = []

    def tambah(kode, tingkat, judul, penjelasan, bukti=""):
        temuan.append(Temuan(kode, tingkat, judul, penjelasan,
                             bukti=bukti))

    for lamp in surel.lampiran or []:
        nama = lamp.nama or "(tanpa nama)"
        bersih = nama.strip().rstrip(". ")
        ekst = _ekstensi(bersih)
        keluarga = _keluarga_magic(lamp.data or b"")
        # Logo/gambar inline yang wajar bukan lampiran sungguhan.
        inline_wajar = lamp.inline and ekst in ("png", "jpg", "jpeg",
                                                "gif", "webp", "bmp")
        if _BIDI.search(nama):
            tambah("lampiran-nama-bidi", "tinggi",
                   "Nama lampiran memakai karakter penyamaran",
                   "Nama %r mengandung karakter arah-teks/tak "
                   "terlihat (mis. U+202E) yang bisa membalik "
                   "tampilan ekstensi, sehingga berkas program "
                   "terlihat seperti dokumen." % nama, nama)
        if nama.strip() != bersih and ekst in EKST_BERBAHAYA:
            tambah("lampiran-ekstensi-tersembunyi", "tinggi",
                   "Ekstensi berbahaya disembunyikan di akhir nama",
                   "Nama %r diakhiri titik/spasi agar ekstensi "
                   "berbahayanya (.%s) tidak terlihat sekilas."
                   % (nama, ekst), nama)
        bagian_nama = [b.strip() for b in bersih.lower().split(".")]
        if len(bagian_nama) >= 3 and bagian_nama[-2] in _EKST_SAMARAN \
                and ekst in EKST_BERBAHAYA | EKST_MAKRO:
            tambah("lampiran-ekstensi-ganda", "tinggi",
                   "Lampiran memakai ekstensi ganda menyamar",
                   "Nama %r terlihat seperti berkas .%s, tapi "
                   "ekstensi sebenarnya .%s yang bisa menjalankan "
                   "kode." % (nama, bagian_nama[-2], ekst), nama)
        elif ekst in EKST_BERBAHAYA and not inline_wajar:
            tambah("lampiran-berbahaya", "tinggi",
                   "Lampiran berupa program/skrip (.%s)" % ekst,
                   "Lampiran %r berekstensi .%s yang bisa menjalankan "
                   "kode di komputermu. Email resmi hampir tidak "
                   "pernah mengirim berkas seperti ini."
                   % (nama, ekst), nama)
        if ekst in EKST_MAKRO:
            tambah("lampiran-makro", "tinggi",
                   "Lampiran Office bermakro (.%s)" % ekst,
                   "Format .%s memang membawa makro yang bisa "
                   "menjalankan kode saat dokumen dibuka. Minta "
                   "pengirim mengirim versi tanpa makro (.docx/"
                   ".xlsx/.pdf)." % ekst, nama)
        if ekst == "svg" or lamp.tipe == "image/svg+xml":
            teks = (lamp.data or b"").decode("utf-8", "replace").lower()
            if "<script" in teks or "javascript:" in teks or \
                    re.search(r"\son\w+\s*=", teks):
                tambah("lampiran-svg-skrip", "tinggi",
                       "Lampiran SVG berisi skrip",
                       "Berkas gambar %r berisi <script>/penangan "
                       "kejadian; SVG seperti ini bisa menjalankan "
                       "kode saat dibuka di browser." % nama, nama)
        data = lamp.data or b""
        # Halaman HTML terlampir dinilai dari ekstensi/isi, BUKAN
        # tipe MIME yang diklaim: login-bca.html bertipe
        # application/octet-stream tetap halaman login palsu.
        # Isi HTML aktif juga tertangkap walau ekstensinya jinak
        # (mis. gambar.png berisi form password); SVG dikecualikan
        # karena sudah dinilai aturan SVG tersendiri di atas.
        mengaku_html = ekst in EKST_HTML or lamp.tipe in TIPE_HTML
        pemicu = _pemicu_html(data)
        # Di ekstensi jinak hanya sinyal kuat yang dihitung, agar
        # berkas teks berisi contoh kode HTML tidak salah tuduh.
        pemicu_kuat = ("kolom password" in pemicu
                       or "pengalihan otomatis (meta refresh)" in pemicu
                       or ("formulir" in pemicu and "skrip" in pemicu)
                       or ("skrip" in pemicu and ekst not in
                           ("txt", "md", "csv", "json", "xml")))
        menyamar_html = (not mengaku_html and pemicu_kuat
                         and ekst != "svg"
                         and lamp.tipe != "image/svg+xml")
        if mengaku_html or menyamar_html:
            if pemicu:
                tambah("lampiran-html-berbahaya", "tinggi",
                       "Lampiran HTML berisi %s" % ", ".join(pemicu),
                       "Berkas %r %sberisi %s. Pola khas halaman "
                       "login palsu yang bekerja offline: dibuka "
                       "dari email, lalu meminta kredensialmu."
                       % (nama,
                          "menyamar sebagai berkas biasa, tapi isinya "
                          "halaman HTML yang " if menyamar_html else
                          "adalah halaman HTML terlampir yang ",
                          ", ".join(pemicu)),
                       nama)
            else:
                tambah("lampiran-html", "sedang",
                       "Lampiran berupa halaman HTML",
                       "Berkas %r adalah halaman HTML terlampir. "
                       "Halaman seperti ini bisa meniru tampilan "
                       "resmi dan meminta data saat dibuka; email "
                       "resmi jarang melampirkan halaman HTML." % nama,
                       nama)
        # Berkas pintasan (.url/.webloc): sekali klik membuka URL di
        # dalamnya, jadi URL-nya dinilai di sini dan ikut dipindai
        # analisis tautan lewat isi teks lampiran (parser).
        if ekst in EKST_PINTASAN or lamp.tipe in TIPE_PINTASAN:
            teks = data.decode("utf-8", "replace")
            url_dalam = _REGEX_URL_PINTASAN.findall(teks)
            if not url_dalam:
                tambah("lampiran-pintasan", "rendah",
                       "Lampiran berkas pintasan (.%s)" % (ekst or "?"),
                       "Berkas %r adalah pintasan, tapi URL tujuannya "
                       "tidak terbaca. Jangan klik pintasan dari "
                       "email yang tidak kamu harapkan." % nama, nama)
            else:
                url = url_dalam[0].rstrip(".,;:!?")
                curiga = _url_mencurigakan(url)
                tambah("lampiran-pintasan",
                       "tinggi" if curiga else "sedang",
                       "Lampiran pintasan menuju %s"
                       % (_domain_dari_url(url) or url[:60]),
                       "Berkas %r adalah pintasan yang sekali klik "
                       "membuka %s%s. Email resmi menulis tautannya "
                       "di isi email, bukan menyembunyikannya di "
                       "berkas pintasan."
                       % (nama, url[:120],
                          " — alamat itu mencurigakan/menyerupai merek "
                          "resmi" if curiga else ""),
                       url[:120])
        # PDF berisi token aktif: JavaScript, aksi otomatis, /Launch.
        if ekst == "pdf" or lamp.tipe == "application/pdf" \
                or keluarga == "PDF":
            ditemukan = []
            tingkat_pdf = "sedang"
            for pola, tingkat, label in _TOKEN_PDF:
                if re.search(pola, data) and label not in ditemukan:
                    ditemukan.append(label)
                    if tingkat == "tinggi":
                        tingkat_pdf = "tinggi"
            if ditemukan:
                tambah("lampiran-pdf-aktif", tingkat_pdf,
                       "PDF berisi %s" % ", ".join(ditemukan),
                       "Berkas %r bukan PDF pasif: di dalamnya ada %s. "
                       "PDF tagihan/dokumen resmi tidak perlu "
                       "menjalankan kode atau membuka berkas lain "
                       "saat dibuka." % (nama, ", ".join(ditemukan)),
                       nama)
        # Makro tersembunyi di Office lama (OLE): .doc/.xls/.ppt
        # berformat OLE yang membawa stream VBA.
        if keluarga == "dokumen Office lama (OLE)" or \
                ekst in ("doc", "xls", "ppt"):
            if any(penanda in data for penanda in _PENANDA_MAKRO_OLE):
                tambah("lampiran-makro-ole", "tinggi",
                       "Dokumen Office lama berisi makro tersembunyi",
                       "Berkas %r berformat Office lama (OLE) dan di "
                       "dalamnya ada penanda makro VBA. Makro bisa "
                       "menjalankan kode saat dokumen dibuka; minta "
                       "pengirim mengirim versi .docx/.pdf tanpa "
                       "makro." % nama, nama)
        # RTF dengan objek OLE tertanam: vektor exploit klasik.
        if ekst == "rtf" or data.lstrip().startswith(b"{\\rtf"):
            if b"\\objdata" in data or b"\\objemb" in data:
                tingkat_rtf = "tinggi" if b"\\objdata" in data \
                    else "sedang"
                tambah("lampiran-rtf-objek", tingkat_rtf,
                       "RTF berisi objek tertanam",
                       "Berkas %r berisi objek OLE tertanam "
                       "(\\objdata/\\objemb). Dokumen RTF biasa tidak "
                       "membutuhkannya; objek seperti ini dipakai "
                       "untuk menyusupkan exploit/program." % nama,
                       nama)
        # Isi sebenarnya vs ekstensi yang diklaim.
        if keluarga and ekst in _KELUARGA_WAJAR and \
                keluarga not in _KELUARGA_WAJAR[ekst]:
            tingkat = "tinggi" if "program" in keluarga else "sedang"
            tambah("lampiran-isi-beda-ekstensi", tingkat,
                   "Isi lampiran tidak sesuai ekstensinya",
                   "%r mengaku .%s, tapi tanda tangan isinya adalah "
                   "%s. Penyamaran seperti ini dipakai agar berkas "
                   "berbahaya terlihat seperti dokumen/gambar."
                   % (nama, ekst, keluarga), nama)
        # Program menyamar di ekstensi jinak apa pun (mis. video.mp4
        # berisi MZ): bukan hanya ekstensi di _KELUARGA_WAJAR.
        # Ekstensi berbahaya/makro dan tanpa nama sudah punya
        # temuan sendiri di atas/bawah, jadi tidak didobel.
        elif keluarga and "program" in keluarga and ekst \
                and ekst not in EKST_BERBAHAYA | EKST_MAKRO:
            tambah("lampiran-isi-program", "tinggi",
                   "Lampiran berisi program menyamar sebagai .%s" % ekst,
                   "%r mengaku berkas .%s, tapi tanda tangan isinya "
                   "adalah %s. Program yang menyamar seperti ini "
                   "bisa berjalan bila dibuka/diganti namanya; "
                   "jangan buka lampiran ini."
                   % (nama, ekst, keluarga), nama)
        if nama == "(tanpa nama)" or not ekst:
            if keluarga and "program" in keluarga or \
                    lamp.tipe in ("application/x-msdownload",
                                  "application/x-executable"):
                tambah("lampiran-tanpa-nama-program", "tinggi",
                       "Lampiran tanpa nama berisi program",
                       "Lampiran tanpa nama/ekstensi ternyata %s "
                       "(tipe %s)." % (keluarga or "program", lamp.tipe),
                       lamp.tipe)
        # Makro / program di dalam arsip & Office modern: cukup
        # daftar nama isinya, tanpa mengekstrak ke disk.
        if keluarga == "arsip ZIP / Office modern" and lamp.data:
            terbaca = _nama_isi_zip(lamp.data)
            if terbaca is None:
                tambah("lampiran-arsip-tidak-terbaca", "rendah",
                       "Isi arsip tidak bisa diperiksa",
                       "Arsip %r rusak atau formatnya tidak terbaca, "
                       "jadi isinya tidak bisa diperiksa. Itu bukan "
                       "tanda aman — jangan ekstrak lampiran yang "
                       "tidak kamu harapkan." % nama, nama)
            else:
                isi_zip, terenkripsi = terbaca
                rendah = [i.lower() for i in isi_zip]
                if any(i.endswith(_MAKRO_ZIP) for i in rendah):
                    tambah("lampiran-makro-tersembunyi", "tinggi",
                           "Dokumen berisi makro tersembunyi",
                           "%r berekstensi .%s (seharusnya tanpa makro) "
                           "tapi di dalamnya ada vbaProject.bin, yaitu "
                           "makro Office yang bisa menjalankan kode."
                           % (nama, ekst or "?"), nama)
                # Isi arsip berbahaya bukan cuma program: halaman
                # HTML dan berkas pintasan di dalam zip sama-sama
                # jebakan sekali klik setelah diekstrak.
                berbahaya = _berbahaya_dalam_arsip(isi_zip)
                if berbahaya and ekst in EKST_ARSIP:
                    tambah("lampiran-arsip-berisi-program", "tinggi",
                           "Arsip berisi berkas berbahaya",
                           "Arsip %r berisi berkas program/halaman "
                           "berbahaya: %s. Jangan ekstrak lalu buka "
                           "isinya."
                           % (nama, ", ".join(berbahaya[:5])),
                           ", ".join(berbahaya[:5]))
                if terenkripsi:
                    tambah("lampiran-arsip-tidak-terbaca", "rendah",
                           "Isi arsip terenkripsi, tidak bisa diperiksa penuh",
                           "Sebagian isi %r terenkripsi, jadi isinya "
                           "tidak bisa diperiksa penuh. Arsip "
                           "terenkripsi dari email tak dikenal pola "
                           "klasik menyembunyikan program berbahaya "
                           "dari pemindai." % nama, nama)
                # Zip di dalam zip: program bisa disembunyikan satu
                # level lebih dalam dari daftar nama terluar.
                if ekst in EKST_ARSIP:
                    for zip_dalam, isi_dalam in \
                            _zip_bersarang_berbahaya(lamp.data):
                        if isi_dalam is None:
                            tambah("lampiran-arsip-tidak-terbaca",
                                   "rendah",
                                   "Isi arsip bersarang tidak bisa diperiksa",
                                   "Di dalam %r ada arsip %r yang "
                                   "rusak/terenkripsi/terlalu besar, "
                                   "jadi isinya tidak bisa diperiksa. "
                                   "Itu bukan tanda aman."
                                   % (nama, zip_dalam), zip_dalam)
                        else:
                            tambah("lampiran-arsip-berisi-program",
                                   "tinggi",
                                   "Arsip bersarang berisi berkas berbahaya",
                                   "Di dalam %r ada arsip %r yang "
                                   "berisi berkas berbahaya: %s. "
                                   "Jangan ekstrak lalu buka isinya."
                                   % (nama, zip_dalam,
                                      ", ".join(isi_dalam[:5])),
                                   "%s: %s" % (zip_dalam,
                                               ", ".join(isi_dalam[:5])))
        # Arsip tar: daftar namanya dibaca tanpa ekstrak.
        nama_rendah = bersih.lower()
        if ekst in ("tar", "tgz") or nama_rendah.endswith(
                (".tar.gz", ".tar.bz2", ".tar.xz")):
            isi_tar = _nama_isi_tar(lamp.data) if lamp.data else None
            if isi_tar is None:
                tambah("lampiran-arsip-tidak-terbaca", "rendah",
                       "Isi arsip tidak bisa diperiksa",
                       "Arsip %r rusak atau formatnya tidak terbaca, "
                       "jadi isinya tidak bisa diperiksa. Itu bukan "
                       "tanda aman — jangan ekstrak lampiran yang "
                       "tidak kamu harapkan." % nama, nama)
            else:
                berbahaya = _berbahaya_dalam_arsip(isi_tar)
                if berbahaya:
                    tambah("lampiran-arsip-berisi-program", "tinggi",
                           "Arsip berisi berkas berbahaya",
                           "Arsip %r berisi berkas program/halaman "
                           "berbahaya: %s. Jangan ekstrak lalu buka "
                           "isinya."
                           % (nama, ", ".join(berbahaya[:5])),
                           ", ".join(berbahaya[:5]))
        # RAR/7z tidak bisa didaftar isinya dengan pustaka standar:
        # katakan terus terang, jangan diam-diam dianggap bersih.
        if keluarga in ("arsip RAR", "arsip 7z") or (
                ekst in ("rar", "7z")
                and keluarga != "arsip ZIP / Office modern"):
            tambah("lampiran-arsip-tidak-terbaca", "rendah",
                   "Isi arsip tidak bisa diperiksa",
                   "Arsip %r berformat RAR/7z yang isinya tidak bisa "
                   "diperiksa alat ini. Itu bukan tanda aman — "
                   "program berbahaya sering disembunyikan di arsip "
                   "seperti ini; jangan ekstrak lampiran yang tidak "
                   "kamu harapkan." % nama, nama)
        if lamp.terpotong:
            tambah("lampiran-sangat-besar", "rendah",
                   "Lampiran sangat besar, analisis sebagian",
                   "%r berukuran %d byte; hanya bagian awalnya yang "
                   "diperiksa demi keamanan memori."
                   % (nama, lamp.ukuran), nama)

    # Email di dalam email: pengirim dalamnya tidak boleh lolos.
    for dalam in getattr(surel, "surel_dalam", []) or []:
        pengirim = dalam.get("pengirim")
        tambah("lampiran-email-dalam", "rendah",
               "Ada email terlampir di dalam email ini",
               "Email terlampir dari %s (subjek: %s). Periksa "
               "pengirim aslinya, bukan hanya pengirim luar."
               % (pengirim, dalam.get("subjek") or "(tanpa subjek)"),
               str(pengirim))
        if pengirim and pengirim.nama:
            for merek, resmi in MEREK.items():
                if _mengaku_merek(pengirim.nama, merek) and not any(
                        pengirim.domain == d
                        or pengirim.domain.endswith("." + d)
                        for d in resmi):
                    tambah("lampiran-email-dalam-merek", "tinggi",
                           "Email terlampir mengaku %s dari domain asing"
                           % merek.upper(),
                           "Pengirim email terlampir bernama %r tapi "
                           "alamatnya %s, bukan domain resmi %s (%s)."
                           % (pengirim.nama, pengirim.alamat,
                              merek.upper(), ", ".join(resmi)),
                           str(pengirim))
                    break

    urutan = {"tinggi": 0, "sedang": 1, "rendah": 2}
    temuan.sort(key=lambda t: urutan.get(t.tingkat, 3))
    return temuan
