"""Mode batch: periksa satu folder berisi berkas .eml (Day-4).

Hanya berkas .eml (tidak peka huruf besar/kecil) langsung di folder
itu yang diperiksa, urut nama agar hasil deterministik. Symlink
yang menunjuk keluar folder tidak diikuti. Berkas rusak/bukan
email menjadi baris galat, bukan membuat batch berhenti. Ada batas
jumlah dan ukuran berkas agar folder raksasa tidak menghabiskan
memori/waktu. Semua tetap offline.
"""

import csv
import os

from .header import analisis_header
from .isi import analisis_isi
from .lampiran import analisis_lampiran
from .laporan import bersihkan_teks
from .model import skor_risiko, tingkat_risiko
from .parser import parse_berkas
from .tautan import analisis_tautan, ekstrak_tautan

MAKS_BERKAS = 500
MAKS_UKURAN_BERKAS = 50 * 1024 * 1024  # 50 MiB per berkas .eml

KOLOM_CSV = [
    "berkas", "pengirim", "subjek", "tanggal", "skor_risiko",
    "tingkat_risiko", "jumlah_temuan", "temuan_tinggi",
    "temuan_sedang", "temuan_rendah", "kode_temuan",
    "jumlah_lampiran", "jumlah_tautan", "status", "galat",
]


def analisis_surel(surel):
    """Seluruh analisis satu surel: (temuan terurut, tautan)."""
    tautan = ekstrak_tautan(surel)
    temuan = (analisis_header(surel) + analisis_isi(surel)
              + analisis_tautan(surel, tautan)
              + analisis_lampiran(surel))
    urutan = {"tinggi": 0, "sedang": 1, "rendah": 2}
    temuan.sort(key=lambda t: urutan.get(t.tingkat, 3))
    return temuan, tautan


def kumpulkan_berkas(folder):
    """Path .eml di folder, urut nama, tanpa mengikuti symlink keluar.

    Mengembalikan (daftar_path, jumlah_dilewati). ValueError bila
    folder tidak ada/bukan folder.
    """
    if not os.path.isdir(folder):
        raise ValueError("folder tidak ditemukan: %s" % folder)
    akar = os.path.realpath(folder)
    hasil = []
    dilewati = 0
    for nama in sorted(os.listdir(folder), key=str.lower):
        if not nama.lower().endswith(".eml"):
            continue
        path = os.path.join(folder, nama)
        nyata = os.path.realpath(path)
        # Symlink (atau path) yang keluar dari folder tidak diikuti;
        # subfolder juga tidak dijelajahi.
        if os.path.dirname(nyata) != akar or not os.path.isfile(nyata):
            dilewati += 1
            continue
        hasil.append(path)
    return hasil, dilewati


def _baris_galat(nama, galat):
    return {
        "berkas": nama, "pengirim": "", "subjek": "", "tanggal": "",
        "skor_risiko": "", "tingkat_risiko": "",
        "jumlah_temuan": 0, "temuan_tinggi": 0, "temuan_sedang": 0,
        "temuan_rendah": 0, "kode_temuan": "", "jumlah_lampiran": 0,
        "jumlah_tautan": 0, "status": "galat", "galat": str(galat),
    }


def periksa_satu(path):
    """Satu baris hasil batch untuk satu berkas .eml."""
    nama = os.path.basename(path)
    try:
        ukuran = os.path.getsize(path)
        if ukuran > MAKS_UKURAN_BERKAS:
            return _baris_galat(
                nama, "berkas terlalu besar (%d byte, batas %d byte)"
                % (ukuran, MAKS_UKURAN_BERKAS))
        surel = parse_berkas(path)
    except (OSError, ValueError) as galat:
        return _baris_galat(nama, galat)
    temuan, tautan = analisis_surel(surel)
    skor = skor_risiko(temuan)
    hitung = {"tinggi": 0, "sedang": 0, "rendah": 0}
    for t in temuan:
        if t.tingkat in hitung:
            hitung[t.tingkat] += 1
    return {
        "berkas": nama,
        "pengirim": str(surel.pengirim),
        "subjek": surel.subjek or "",
        "tanggal": surel.tanggal or "",
        "skor_risiko": skor,
        "tingkat_risiko": tingkat_risiko(skor),
        "jumlah_temuan": len(temuan),
        "temuan_tinggi": hitung["tinggi"],
        "temuan_sedang": hitung["sedang"],
        "temuan_rendah": hitung["rendah"],
        "kode_temuan": ";".join(t.kode for t in temuan),
        "jumlah_lampiran": len(surel.lampiran),
        "jumlah_tautan": len(tautan),
        "status": "ok",
        "galat": "",
    }


def periksa_folder(folder):
    """Periksa semua .eml di folder: (daftar_baris, jumlah_dilewati).

    Berkas melebihi MAKS_BERKAS tidak diperiksa dan dihitung
    sebagai dilewati agar batasnya terlihat, bukan diam-diam.
    """
    berkas, dilewati = kumpulkan_berkas(folder)
    if len(berkas) > MAKS_BERKAS:
        dilewati += len(berkas) - MAKS_BERKAS
        berkas = berkas[:MAKS_BERKAS]
    return [periksa_satu(p) for p in berkas], dilewati


def sel_csv_aman(nilai):
    """Sel CSV aman dari formula injection spreadsheet.

    Teks dari email (subjek/pengirim/nama berkas) yang diawali
    = + - @ (setelah whitespace Unicode apa pun, termasuk NBSP)
    bisa dijalankan Excel/Sheets
    sebagai rumus, jadi diberi awalan apostrof. Karakter
    kontrol/bidi dibuang seperti laporan Markdown.
    """
    teks = bersihkan_teks(nilai)
    if teks.lstrip()[:1] in ("=", "+", "-", "@", "|", "%"):
        teks = "'" + teks
    return teks


def tulis_csv(baris_list, tujuan):
    """Tulis baris batch sebagai CSV ke file object teks."""
    penulis = csv.writer(tujuan)
    penulis.writerow(KOLOM_CSV)
    for baris in baris_list:
        penulis.writerow([sel_csv_aman(baris.get(kolom, ""))
                          if isinstance(baris.get(kolom, ""), str)
                          else baris.get(kolom, "")
                          for kolom in KOLOM_CSV])


def tampil_batch(baris_list, dilewati=0):
    """Ringkasan teks hasil batch, satu baris per berkas.

    Nama berkas/subjek/pesan galat dari email dibersihkan dulu
    (kontrol ANSI, newline, bidi dibuang) agar tidak bisa
    menyuntik terminal atau memalsukan baris ringkasan.
    """
    baris = []
    for hasil in baris_list:
        if hasil["status"] == "galat":
            baris.append("%s: GALAT — %s"
                         % (bersihkan_teks(hasil["berkas"]),
                            bersihkan_teks(hasil["galat"])))
        else:
            baris.append(
                "%s: skor %d/100 (%s), %d temuan "
                "(%d tinggi, %d sedang, %d rendah), "
                "%d lampiran, %d tautan — %s"
                % (bersihkan_teks(hasil["berkas"]),
                   hasil["skor_risiko"],
                   hasil["tingkat_risiko"], hasil["jumlah_temuan"],
                   hasil["temuan_tinggi"], hasil["temuan_sedang"],
                   hasil["temuan_rendah"], hasil["jumlah_lampiran"],
                   hasil["jumlah_tautan"],
                   bersihkan_teks(hasil["subjek"])
                   or "(tanpa subjek)"))
    ok = [b for b in baris_list if b["status"] == "ok"]
    tinggi = [b for b in ok if b["tingkat_risiko"] == "tinggi"]
    galat = len(baris_list) - len(ok)
    baris.append("")
    baris.append("Total: %d berkas diperiksa, %d risiko tinggi, "
                 "%d galat%s."
                 % (len(baris_list), len(tinggi), galat,
                    ", %d dilewati" % dilewati if dilewati else ""))
    return "\n".join(baris)
