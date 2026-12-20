"""CLI SaringSurel.

Perintah:
    saringsurel periksa berkas.eml [--json | --markdown]
    saringsurel batch FOLDER [--csv berkas.csv] [--json]

Pemeriksaan menggabungkan analisis header/autentikasi, isi, tautan,
dan lampiran. Keluaran teks/JSON/Markdown menyertakan lampiran
(nama, tipe, ukuran, inline, SHA-256). Mode batch memeriksa semua
.eml langsung di satu folder dan bisa mengekspor ringkasannya
sebagai CSV.

Semua teks dari email/nama berkas di keluaran teks biasa dibersihkan
dulu (kontrol ANSI, newline, bidi dibuang) agar email phishing
tidak bisa menyuntik terminal atau memalsukan baris ringkasan.
JSON tetap data terstruktur; json.dumps meng-escape kontrol.

Kode keluar periksa: 0 = risiko rendah/sedang, 1 = risiko tinggi
(skor >= 50), 2 = berkas tidak bisa dibaca / bukan .eml.
Kode keluar batch: 1 = ada email risiko tinggi, 0 = ada yang
berhasil diperiksa dan tidak ada risiko tinggi, 2 = folder tidak
valid / tidak ada .eml / semua berkas galat / gagal menulis CSV.
"""

import argparse
import json
import sys

from . import __version__
from .batch import periksa_folder, tampil_batch, tulis_csv
from .header import parse_autentikasi
from .laporan import bersihkan_teks, buat_laporan_markdown
from .model import skor_risiko, tingkat_risiko
from .parser import parse_berkas

# analisis_surel diimpor di sini agar perintah periksa dan batch
# memakai logika gabungan yang sama persis (tanpa duplikasi).
from .batch import analisis_surel  # noqa: E402

LABEL_TINGKAT = {"tinggi": "TINGGI", "sedang": "SEDANG", "rendah": "rendah"}


def hasil_periksa(surel, temuan, tautan=None):
    skor = skor_risiko(temuan)
    return {
        "pengirim": surel.pengirim.ke_dict(),
        "penerima": [p.ke_dict() for p in surel.penerima],
        "balas_ke": surel.balas_ke.ke_dict() if surel.balas_ke.alamat else None,
        "return_path": (surel.return_path.ke_dict()
                        if surel.return_path.alamat else None),
        "subjek": surel.subjek,
        "tanggal": surel.tanggal,
        "autentikasi": parse_autentikasi(surel.autentikasi),
        "jumlah_lampiran": len(surel.lampiran),
        "lampiran": [l.ke_dict() for l in surel.lampiran],
        "jumlah_tautan": len(tautan or []),
        "tautan": [t.ke_dict() for t in tautan or []],
        "skor_risiko": skor,
        "tingkat_risiko": tingkat_risiko(skor),
        "temuan": [t.ke_dict() for t in temuan],
    }


def tampil_teks(surel, temuan, tautan=None):
    hasil = hasil_periksa(surel, temuan, tautan)
    b = bersihkan_teks
    baris = []
    baris.append("Pengirim : %s" % b(surel.pengirim))
    if surel.penerima:
        baris.append("Penerima : %s"
                     % ", ".join(b(p) for p in surel.penerima))
    if surel.balas_ke.alamat:
        baris.append("Reply-To : %s" % b(surel.balas_ke))
    baris.append("Subjek   : %s" % (b(surel.subjek) or "(tanpa subjek)"))
    if surel.tanggal:
        baris.append("Tanggal  : %s" % b(surel.tanggal))
    auth = hasil["autentikasi"]
    if auth:
        baris.append("Autentikasi: " + ", ".join(
            "%s=%s" % (k.upper(), b(auth[k]))
            for k in ("spf", "dkim", "dmarc") if k in auth))
    else:
        baris.append("Autentikasi: (tidak tercatat)")
    if surel.lampiran:
        baris.append("Lampiran : %d berkas" % len(surel.lampiran))
        for l in surel.lampiran:
            keterangan = "%s, %d byte" % (b(l.tipe), l.ukuran)
            if l.inline:
                keterangan += ", inline"
            baris.append("  - %s (%s)" % (b(l.nama), keterangan))
            if l.sha256:
                baris.append("    sha256: %s" % b(l.sha256))
    else:
        baris.append("Lampiran : tidak ada")
    if tautan:
        baris.append("Tautan   : %d ditemukan" % len(tautan))
        for t in tautan:
            keterangan = b(t.domain) or "tanpa domain"
            if t.teks_anchor and t.teks_anchor != t.url:
                keterangan += ', teks "%s"' % b(t.teks_anchor)[:60]
            baris.append("  - %s (%s)" % (b(t.url), keterangan))
    else:
        baris.append("Tautan   : tidak ada")
    baris.append("")
    baris.append("Skor risiko: %d/100 (%s)"
                 % (hasil["skor_risiko"], hasil["tingkat_risiko"]))
    if not temuan:
        baris.append("Tidak ada temuan pada header, isi, tautan, dan "
                     "lampiran. Skor rendah bukan jaminan aman — "
                     "tetap periksa pengirim dan tujuan tautannya "
                     "sebelum bertindak, dan jangan buka lampiran "
                     "yang tidak kamu harapkan.")
    for t in temuan:
        baris.append("")
        baris.append("[%s] %s" % (LABEL_TINGKAT.get(t.tingkat, b(t.tingkat)),
                                  b(t.judul)))
        baris.append("  %s" % b(t.penjelasan))
        if t.bukti:
            baris.append("  Bukti: %s" % b(t.bukti))
    return "\n".join(baris)


def buat_parser():
    parser = argparse.ArgumentParser(
        prog="saringsurel",
        description="Analisis email phishing offline dari berkas .eml, "
                    "berbahasa Indonesia. Tidak ada data yang dikirim "
                    "ke mana pun.")
    parser.add_argument("--version", action="version",
                        version="SaringSurel %s" % __version__)
    sub = parser.add_subparsers(dest="perintah")

    p_periksa = sub.add_parser(
        "periksa",
        help="periksa satu berkas .eml (header + isi + tautan + lampiran)")
    p_periksa.add_argument("berkas", help="path berkas .eml")
    p_periksa.add_argument("--json", action="store_true",
                           help="keluaran JSON untuk diolah program lain")
    p_periksa.add_argument("--markdown", action="store_true",
                           help="keluaran laporan Markdown (teks email "
                                "di-escape, URL bukan tautan klik)")

    p_batch = sub.add_parser(
        "batch",
        help="periksa semua berkas .eml langsung di satu folder")
    p_batch.add_argument("folder", help="folder berisi berkas .eml")
    p_batch.add_argument("--csv", metavar="BERKAS",
                         help="tulis ringkasan batch sebagai CSV "
                              "ke berkas ini")
    p_batch.add_argument("--json", action="store_true",
                         help="keluaran JSON untuk diolah program lain")
    return parser


def _main_periksa(args):
    if args.json and args.markdown:
        print("Pilih salah satu saja ya: --json atau --markdown, "
              "tidak bisa dua-duanya sekaligus.", file=sys.stderr)
        return 2
    try:
        surel = parse_berkas(args.berkas)
    except FileNotFoundError:
        print("Berkas tidak ditemukan: %s" % bersihkan_teks(args.berkas),
              file=sys.stderr)
        return 2
    except (OSError, ValueError) as galat:
        print("Tidak bisa memeriksa %s: %s"
              % (bersihkan_teks(args.berkas), bersihkan_teks(galat)),
              file=sys.stderr)
        return 2

    temuan, tautan = analisis_surel(surel)
    if args.json:
        print(json.dumps(hasil_periksa(surel, temuan, tautan),
                         ensure_ascii=False, indent=2))
    elif args.markdown:
        print(buat_laporan_markdown(surel, temuan, tautan), end="")
    else:
        print(tampil_teks(surel, temuan, tautan))
    return 1 if skor_risiko(temuan) >= 50 else 0


def _main_batch(args):
    try:
        baris_list, dilewati = periksa_folder(args.folder)
    except (OSError, ValueError):
        print("Folder tidak bisa diperiksa: %s — pastikan foldernya "
              "ada dan berupa folder ya."
              % bersihkan_teks(args.folder), file=sys.stderr)
        return 2
    if not baris_list:
        print("Tidak ada berkas .eml di folder %s. Taruh berkas .eml "
              "langsung di folder itu (subfolder tidak dijelajahi) "
              "lalu coba lagi ya." % bersihkan_teks(args.folder),
              file=sys.stderr)
        return 2

    if args.csv:
        try:
            with open(args.csv, "w", encoding="utf-8",
                      newline="") as tujuan:
                tulis_csv(baris_list, tujuan)
        except OSError as galat:
            print("Gagal menulis CSV ke %s: %s"
                  % (bersihkan_teks(args.csv), bersihkan_teks(galat)),
                  file=sys.stderr)
            return 2

    ok = [b for b in baris_list if b["status"] == "ok"]
    if args.json:
        print(json.dumps({
            "folder": args.folder,
            "total": len(baris_list),
            "berhasil": len(ok),
            "galat": len(baris_list) - len(ok),
            "dilewati": dilewati,
            "risiko_tinggi": sum(
                1 for b in ok if b["skor_risiko"] >= 50),
            "hasil": baris_list,
        }, ensure_ascii=False, indent=2))
    else:
        print(tampil_batch(baris_list, dilewati))
        if args.csv:
            print("CSV ditulis ke: %s" % bersihkan_teks(args.csv))

    if not ok:
        print("Semua berkas gagal diperiksa — periksa lagi apakah "
              "isinya benar-benar email .eml ya.", file=sys.stderr)
        return 2
    if any(b["skor_risiko"] >= 50 for b in ok):
        return 1
    return 0


def main(argv=None):
    parser = buat_parser()
    args = parser.parse_args(argv)
    if args.perintah == "periksa":
        return _main_periksa(args)
    if args.perintah == "batch":
        return _main_batch(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
