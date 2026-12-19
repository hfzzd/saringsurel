"""Parser berkas .eml menjadi model Surel (stdlib email saja).

Tidak ada jaringan dan tidak ada eksekusi apa pun: berkas hanya dibaca.
Isi lampiran disimpan di memori dengan batas ukuran untuk analisis
Day-3 (magic bytes, hash SHA-256, makro Office); tidak pernah
dieksekusi atau diekstrak ke disk.
"""

import re
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses

from .model import Alamat, Lampiran, Surel

# Batas isi lampiran yang disimpan di memori (10 MiB). Lampiran lebih
# besar tetap dicatat ukuran aslinya dan ditandai terpotong.
BATAS_DATA_LAMPIRAN = 10 * 1024 * 1024

# Tipe/ekstensi teks yang bisa membawa tautan atau skrip walau bukan
# text/plain / text/html: SVG bisa berisi <script> dan tautan, .ics
# dan vCard bisa berisi URL, berkas pintasan .url/.webloc isinya URL
# tujuan klik.
_TIPE_TEKS_LAIN = {"image/svg+xml", "text/calendar",
                   "text/x-vcard", "text/vcard",
                   "application/x-mswinurl", "text/x-url",
                   "application/x-webloc"}
_EKST_TEKS_LAIN = (".svg", ".ics", ".vcf", ".url", ".webloc",
                   ".website")
# Lampiran HTML yang tipenya disamarkan (mis. octet-stream) tetap
# halaman HTML: isinya masuk analisis tautan berdasarkan ekstensi.
_EKST_HTML = (".html", ".htm", ".shtml", ".xhtml", ".mhtml", ".mht")
# Isi HTML aktif yang menyamar di ekstensi jinak (mis. gambar.png
# berisi form password) juga harus masuk analisis tautan.
_PENANDA_HTML_ISI = (b"<form", b"<script", b"http-equiv")


def _alamat_dari(nilai):
    """Ubah satu header alamat menjadi Alamat (kosong bila tidak ada)."""
    if not nilai:
        return Alamat()
    pasangan = getaddresses([str(nilai)])
    if not pasangan:
        return Alamat()
    nama, alamat = pasangan[0]
    return Alamat(nama=(nama or "").strip(), alamat=(alamat or "").strip().lower())


def _daftar_alamat(nilai_list):
    hasil = []
    for nilai in nilai_list or []:
        for nama, alamat in getaddresses([str(nilai)]):
            if alamat or nama:
                hasil.append(
                    Alamat(nama=(nama or "").strip(),
                           alamat=(alamat or "").strip().lower()))
    return hasil


def _teks_bagian(bagian):
    try:
        isi = bagian.get_content()
    except Exception:
        payload = bagian.get_payload(decode=True) or b""
        isi = payload.decode("utf-8", "replace")
    return isi if isinstance(isi, str) else ""


def parse_bytes(data):
    """Parse bytes .eml menjadi Surel. ValueError bila bukan email."""
    if not data or not data.strip():
        raise ValueError("berkas kosong, bukan berkas .eml")
    pesan = BytesParser(policy=policy.default).parsebytes(data)
    header = [(str(k), str(v)) for k, v in pesan.items()]
    if not header:
        raise ValueError("tidak ada header email yang terbaca, bukan berkas .eml")

    surel = Surel(
        pengirim=_alamat_dari(pesan.get("From")),
        penerima=_daftar_alamat(pesan.get_all("To", [])),
        balas_ke=_alamat_dari(pesan.get("Reply-To")),
        balas_ke_semua=_daftar_alamat(pesan.get_all("Reply-To", [])),
        return_path=_alamat_dari(pesan.get("Return-Path")),
        return_path_semua=_daftar_alamat(pesan.get_all("Return-Path", [])),
        subjek=str(pesan.get("Subject", "") or "").strip(),
        tanggal=str(pesan.get("Date", "") or "").strip(),
        message_id=str(pesan.get("Message-ID", "") or "").strip(),
        diterima=[str(v).strip() for v in pesan.get_all("Received", [])],
        autentikasi=[str(v).strip()
                     for v in pesan.get_all("Authentication-Results", [])],
        header=header,
    )

    if pesan.is_multipart():
        for bagian in pesan.walk():
            tipe = bagian.get_content_type()
            if tipe == "message/rfc822":
                # Email terlampir: catat sebagai lampiran dan simpan
                # pengirim/subjek dalamnya. Isi dalamnya tetap
                # dijelajahi walk() di bawah seperti biasa.
                muatan = bagian.get_payload()
                dalam = muatan[0] if isinstance(muatan, list) and muatan \
                    else None
                try:
                    ukuran = len(bagian.as_bytes())
                except Exception:
                    ukuran = 0
                surel.lampiran.append(Lampiran(
                    nama=bagian.get_filename() or "(email terlampir)",
                    tipe=tipe, ukuran=ukuran))
                if dalam is not None:
                    surel.surel_dalam.append({
                        "pengirim": _alamat_dari(dalam.get("From")),
                        "subjek": str(dalam.get("Subject", "") or "").strip(),
                    })
                continue
            if bagian.is_multipart():
                continue
            nama = bagian.get_filename()
            disposisi = str(bagian.get("Content-Disposition", "") or "")
            disposisi = disposisi.lower()
            inline = ("attachment" not in disposisi and (
                "inline" in disposisi
                or bagian.get("Content-ID") is not None))
            if nama or "attachment" in disposisi:
                payload = bagian.get_payload(decode=True) or b""
                surel.lampiran.append(Lampiran(
                    nama=nama or "(tanpa nama)",
                    tipe=tipe,
                    ukuran=len(payload),
                    data=payload[:BATAS_DATA_LAMPIRAN],
                    inline=inline,
                    terpotong=len(payload) > BATAS_DATA_LAMPIRAN,
                ))
                if tipe in _TIPE_TEKS_LAIN or (nama or "").lower() \
                        .rstrip(". ").endswith(_EKST_TEKS_LAIN):
                    surel.isi_lain_semua.append(
                        payload[:BATAS_DATA_LAMPIRAN]
                        .decode("utf-8", "replace"))
                isi_awal = payload[:BATAS_DATA_LAMPIRAN].lower()
                if tipe != "text/html" and (
                        (nama or "").lower().rstrip(". ")
                        .endswith(_EKST_HTML)
                        or (tipe != "image/svg+xml"
                            and any(p in isi_awal
                                    for p in _PENANDA_HTML_ISI))):
                    surel.isi_html_semua.append(
                        payload[:BATAS_DATA_LAMPIRAN]
                        .decode("utf-8", "replace"))
            # Bagian teks/HTML SELALU juga disimpan sebagai isi, walau
            # ber-filename/attachment (mis. info.html berisi tautan
            # phishing): tetap tercatat sebagai lampiran di atas, tapi
            # isinya tidak boleh lolos dari analisis isi/tautan.
            # Simpan SEMUA bagian: analisis tidak boleh melewatkan
            # bagian berikutnya yang mungkin dirender klien.
            if tipe == "text/plain":
                surel.isi_teks_semua.append(_teks_bagian(bagian))
            elif tipe == "text/html":
                surel.isi_html_semua.append(_teks_bagian(bagian))
    else:
        if pesan.get_content_type() == "text/html":
            surel.isi_html_semua.append(_teks_bagian(pesan))
        else:
            surel.isi_teks_semua.append(_teks_bagian(pesan))
    if surel.isi_teks_semua:
        surel.isi_teks = surel.isi_teks_semua[0]
    if surel.isi_html_semua:
        surel.isi_html = surel.isi_html_semua[0]

    return surel


def parse_berkas(path):
    """Baca dan parse berkas .eml dari disk."""
    with open(path, "rb") as berkas:
        return parse_bytes(berkas.read())


def domain_message_id(message_id):
    """Ambil domain dari Message-ID <...@domain>, kosong bila tidak ada."""
    cocok = re.search(r"@([A-Za-z0-9.\-]+)", message_id or "")
    return cocok.group(1).lower().strip(".") if cocok else ""
