"""CLI SaringSurel.

Perintah:
    saringsurel periksa berkas.eml [--json | --markdown]

Pemeriksaan menggabungkan analisis header/autentikasi, isi, tautan,
dan lampiran (Day-3). Keluaran teks/JSON/Markdown menyertakan
lampiran (nama, tipe, ukuran, inline, SHA-256).

Kode keluar: 0 = risiko rendah/sedang, 1 = risiko tinggi (skor >= 50),
2 = berkas tidak bisa dibaca / bukan .eml.
"""

import argparse
import json
import sys

from . import __version__
from .header import analisis_header, parse_autentikasi
from .isi import analisis_isi
from .lampiran import analisis_lampiran
from .laporan import buat_laporan_markdown
from .model import skor_risiko, tingkat_risiko
from .parser import parse_berkas
from .tautan import analisis_tautan, ekstrak_tautan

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
    baris = []
    baris.append("Pengirim : %s" % surel.pengirim)
    if surel.penerima:
        baris.append("Penerima : %s" % ", ".join(str(p) for p in surel.penerima))
    if surel.balas_ke.alamat:
        baris.append("Reply-To : %s" % surel.balas_ke)
    baris.append("Subjek   : %s" % (surel.subjek or "(tanpa subjek)"))
    if surel.tanggal:
        baris.append("Tanggal  : %s" % surel.tanggal)
    auth = hasil["autentikasi"]
    if auth:
        baris.append("Autentikasi: " + ", ".join(
            "%s=%s" % (k.upper(), auth[k]) for k in ("spf", "dkim", "dmarc")
            if k in auth))
    else:
        baris.append("Autentikasi: (tidak tercatat)")
    if surel.lampiran:
        baris.append("Lampiran : %d berkas" % len(surel.lampiran))
        for l in surel.lampiran:
            keterangan = "%s, %d byte" % (l.tipe, l.ukuran)
            if l.inline:
                keterangan += ", inline"
            baris.append("  - %s (%s)" % (l.nama, keterangan))
            if l.sha256:
                baris.append("    sha256: %s" % l.sha256)
    else:
        baris.append("Lampiran : tidak ada")
    if tautan:
        baris.append("Tautan   : %d ditemukan" % len(tautan))
        for t in tautan:
            keterangan = t.domain or "tanpa domain"
            if t.teks_anchor and t.teks_anchor != t.url:
                keterangan += ', teks "%s"' % t.teks_anchor[:60]
            baris.append("  - %s (%s)" % (t.url, keterangan))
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
        baris.append("[%s] %s" % (LABEL_TINGKAT.get(t.tingkat, t.tingkat),
                                  t.judul))
        baris.append("  %s" % t.penjelasan)
        if t.bukti:
            baris.append("  Bukti: %s" % t.bukti)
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
    return parser


def main(argv=None):
    parser = buat_parser()
    args = parser.parse_args(argv)
    if args.perintah != "periksa":
        parser.print_help()
        return 2
    if args.json and args.markdown:
        print("Pilih salah satu saja ya: --json atau --markdown, "
              "tidak bisa dua-duanya sekaligus.", file=sys.stderr)
        return 2
    try:
        surel = parse_berkas(args.berkas)
    except FileNotFoundError:
        print("Berkas tidak ditemukan: %s" % args.berkas, file=sys.stderr)
        return 2
    except (OSError, ValueError) as galat:
        print("Tidak bisa memeriksa %s: %s" % (args.berkas, galat),
              file=sys.stderr)
        return 2

    tautan = ekstrak_tautan(surel)
    temuan = (analisis_header(surel) + analisis_isi(surel)
              + analisis_tautan(surel, tautan)
              + analisis_lampiran(surel))
    urutan = {"tinggi": 0, "sedang": 1, "rendah": 2}
    temuan.sort(key=lambda t: urutan.get(t.tingkat, 3))
    if args.json:
        print(json.dumps(hasil_periksa(surel, temuan, tautan),
                         ensure_ascii=False, indent=2))
    elif args.markdown:
        print(buat_laporan_markdown(surel, temuan, tautan), end="")
    else:
        print(tampil_teks(surel, temuan, tautan))
    return 1 if skor_risiko(temuan) >= 50 else 0


if __name__ == "__main__":
    sys.exit(main())
