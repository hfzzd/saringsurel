"""Parser berkas .eml menjadi model Surel (stdlib email saja).

Tidak ada jaringan dan tidak ada eksekusi apa pun: berkas hanya dibaca.
Isi lampiran tidak disimpan pada Day-1, hanya metadata-nya; analisis
lampiran yang lebih dalam menyusul Day-3.
"""

import re
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses

from .model import Alamat, Lampiran, Surel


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
            if bagian.is_multipart():
                continue
            nama = bagian.get_filename()
            disposisi = str(bagian.get("Content-Disposition", "") or "")
            if nama or "attachment" in disposisi.lower():
                payload = bagian.get_payload(decode=True) or b""
                surel.lampiran.append(Lampiran(
                    nama=nama or "(tanpa nama)",
                    tipe=bagian.get_content_type(),
                    ukuran=len(payload),
                ))
            # Bagian teks/HTML SELALU juga disimpan sebagai isi, walau
            # ber-filename/attachment (mis. info.html berisi tautan
            # phishing): tetap tercatat sebagai lampiran di atas, tapi
            # isinya tidak boleh lolos dari analisis isi/tautan.
            # Simpan SEMUA bagian: analisis tidak boleh melewatkan
            # bagian berikutnya yang mungkin dirender klien.
            if bagian.get_content_type() == "text/plain":
                surel.isi_teks_semua.append(_teks_bagian(bagian))
            elif bagian.get_content_type() == "text/html":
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
