"""Laporan Markdown hasil periksa, aman ditempel ke mana pun.

Semua teks yang berasal dari email (subjek, pengirim, nama berkas,
teks anchor, URL, bukti temuan) di-escape sebelum masuk laporan:
laporan tentang email phishing tidak boleh ikut membawa tautan
aktif, tabel yang bisa dirusak nama berkas, atau karakter
penyamaran (bidi/zero-width/kontrol) dari emailnya sendiri.
URL ditulis sebagai teks ter-escape, BUKAN tautan Markdown klik.
"""

import re

from .header import parse_autentikasi
from .model import skor_risiko, tingkat_risiko

# Karakter yang harus di-escape agar teks email tampil apa adanya:
# penanda tautan/penekanan/kode/tabel/HTML Markdown.
_KARAKTER_ESCAPE = "\\`*_{}[]()#+-.!|<>~"
# Karakter penyamaran & kontrol: bidi (U+202A-202E, U+2066-2069),
# zero-width (U+200B-200F, U+FEFF), dan kontrol C0/C1.
_BUANG = re.compile(
    "[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff"
    "\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def bersihkan_teks(teks):
    """Satu baris teks bersih: kontrol/bidi/zero-width dibuang.

    Baris baru/tab jadi spasi. Dipakai laporan Markdown dan ekspor
    CSV agar teks dari email tidak membawa karakter penyamaran.
    """
    teks = str(teks if teks is not None else "")
    teks = teks.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return _BUANG.sub("", teks)


def escape_markdown(teks):
    """Escape satu teks dari email agar aman di Markdown/HTML.

    Baris baru/tab jadi spasi (satu nilai = satu baris/sel tabel),
    karakter kontrol/bidi/zero-width dibuang, lalu karakter
    Markdown/HTML di-escape dengan backslash.
    """
    teks = bersihkan_teks(teks)
    hasil = []
    for huruf in teks:
        if huruf in _KARAKTER_ESCAPE:
            hasil.append("\\")
        hasil.append(huruf)
    return "".join(hasil).strip()


def buat_laporan_markdown(surel, temuan, tautan=None):
    """Laporan Markdown dari hasil periksa satu surel."""
    skor = skor_risiko(temuan)
    e = escape_markdown
    baris = ["# Laporan SaringSurel", ""]
    baris.append("- **Pengirim:** %s" % e(surel.pengirim))
    if surel.penerima:
        baris.append("- **Penerima:** %s"
                     % ", ".join(e(p) for p in surel.penerima))
    if surel.balas_ke.alamat:
        baris.append("- **Reply-To:** %s" % e(surel.balas_ke))
    baris.append("- **Subjek:** %s" % (e(surel.subjek) or "(tanpa subjek)"))
    if surel.tanggal:
        baris.append("- **Tanggal:** %s" % e(surel.tanggal))
    auth = parse_autentikasi(surel.autentikasi)
    if auth:
        baris.append("- **Autentikasi:** " + ", ".join(
            "%s=%s" % (k.upper(), e(auth[k]))
            for k in ("spf", "dkim", "dmarc") if k in auth))
    else:
        baris.append("- **Autentikasi:** (tidak tercatat)")
    baris.append("- **Skor risiko:** %d/100 (%s)"
                 % (skor, tingkat_risiko(skor)))
    baris.append("")

    baris.append("## Lampiran (%d)" % len(surel.lampiran))
    baris.append("")
    if surel.lampiran:
        baris.append("| Nama | Tipe | Ukuran (byte) | Inline | SHA-256 |")
        baris.append("| --- | --- | ---: | --- | --- |")
        for lamp in surel.lampiran:
            baris.append("| %s | %s | %d | %s | %s |" % (
                e(lamp.nama), e(lamp.tipe), lamp.ukuran,
                "ya" if lamp.inline else "tidak",
                e(lamp.sha256) or "-"))
    else:
        baris.append("Tidak ada lampiran.")
    baris.append("")

    tautan = tautan or []
    baris.append("## Tautan (%d)" % len(tautan))
    baris.append("")
    if tautan:
        for t in tautan:
            keterangan = e(t.domain) or "tanpa domain"
            if t.teks_anchor and t.teks_anchor != t.url:
                keterangan += ", teks anchor: %s" % e(t.teks_anchor)
            # URL sebagai teks ter-escape, bukan tautan klik.
            baris.append("- %s (%s)" % (e(t.url), keterangan))
    else:
        baris.append("Tidak ada tautan.")
    baris.append("")

    baris.append("## Temuan (%d)" % len(temuan))
    baris.append("")
    if not temuan:
        baris.append("Tidak ada temuan pada header, isi, tautan, dan "
                     "lampiran. Skor rendah bukan jaminan aman — "
                     "tetap periksa pengirim dan tujuan tautannya "
                     "sebelum bertindak, dan jangan buka lampiran "
                     "yang tidak kamu harapkan.")
    for t in temuan:
        baris.append("### [%s] %s" % (e(t.tingkat.upper()), e(t.judul)))
        baris.append("")
        baris.append(e(t.penjelasan))
        if t.bukti:
            baris.append("")
            baris.append("Bukti: %s" % e(t.bukti))
        baris.append("")
    baris.append("---")
    baris.append("Dibuat SaringSurel secara offline dari berkas .eml; "
                 "tidak ada URL yang dibuka dan tidak ada data yang "
                 "dikirim ke mana pun.")
    return "\n".join(baris) + "\n"
