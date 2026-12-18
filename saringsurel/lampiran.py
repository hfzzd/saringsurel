"""Analisis lampiran email, sepenuhnya offline (Day-3).

Lampiran hanya dibaca sebagai bytes di memori: tidak pernah
dijalankan, tidak diekstrak ke disk, dan arsip hanya didaftar nama
isinya (tanpa dekompresi) agar aman dari zip bomb.
"""

import io
import re
import zipfile

from .header import MEREK, _mengaku_merek
from .model import Temuan

# Ekstensi yang bisa menjalankan kode / memasang program.
EKST_BERBAHAYA = {
    "exe", "scr", "bat", "cmd", "com", "pif", "msi", "dll", "jar",
    "js", "jse", "vbs", "vbe", "ps1", "sh", "hta", "cpl", "reg",
    "lnk", "iso", "img", "dmg", "apk", "deb", "rpm", "run", "ws",
    "wsh", "msc", "gadget", "application", "xbap", "scf", "inf",
}
# Format Office yang memang membawa makro.
EKST_MAKRO = {"docm", "xlsm", "pptm", "xltm", "potm", "ppam",
              "xlam", "sldm", "dotm"}
EKST_ARSIP = {"zip", "rar", "7z", "tar", "gz", "bz2", "xz"}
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
    """Daftar nama isi zip TANPA mengekstrak/mendekompresi isinya."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as arsip:
            return [i.filename for i in arsip.infolist()[:1000]]
    except Exception:
        return []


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
        # daftar nama isinya, tanpa dekompresi.
        if keluarga == "arsip ZIP / Office modern" and lamp.data:
            isi_zip = _nama_isi_zip(lamp.data)
            rendah = [i.lower() for i in isi_zip]
            if any(i.endswith(_MAKRO_ZIP) for i in rendah):
                tambah("lampiran-makro-tersembunyi", "tinggi",
                       "Dokumen berisi makro tersembunyi",
                       "%r berekstensi .%s (seharusnya tanpa makro) "
                       "tapi di dalamnya ada vbaProject.bin, yaitu "
                       "makro Office yang bisa menjalankan kode."
                       % (nama, ekst or "?"), nama)
            berbahaya = [i for i in isi_zip
                         if _ekstensi(i.strip().rstrip(". "))
                         in EKST_BERBAHAYA]
            if berbahaya and ekst in EKST_ARSIP:
                tambah("lampiran-arsip-berisi-program", "tinggi",
                       "Arsip berisi program",
                       "Arsip %r berisi berkas program: %s. Jangan "
                       "ekstrak dan jalankan isinya."
                       % (nama, ", ".join(berbahaya[:5])),
                       ", ".join(berbahaya[:5]))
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
