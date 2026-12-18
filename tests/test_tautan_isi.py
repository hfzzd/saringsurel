"""Unit test analisis tautan & isi SaringSurel (Day-2).

Termasuk regresi audit pagi 18 Des 2026 persis contohnya: merek
huruf mirip Unicode/angka/afiks halo-indonesia-ku tertangkap tanpa
salah tuduh nama mirip, tautan di bagian HTML lampiran ikut
dipindai, dan peringatan sah soal OTP bukan permintaan data.
"""

import contextlib
import io
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone

from saringsurel.cli import main
from saringsurel.header import analisis_header
from saringsurel.isi import analisis_isi
from saringsurel.model import skor_risiko
from saringsurel.parser import parse_bytes
from saringsurel.tautan import analisis_tautan, ekstrak_tautan

SEKARANG = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
AUTH_GMAIL = ("mx.example.com; spf=pass smtp.mailfrom=gmail.com; "
              "dkim=pass header.d=gmail.com; "
              "dmarc=pass header.from=gmail.com")


def buat_surel(isi="Halo.", subjek="Info",
               pengirim="Seseorang <seseorang@example.com>",
               tipe="text/plain; charset=utf-8", tambahan=""):
    baris = ["From: %s" % pengirim, "To: nasabah@example.com",
             "Subject: %s" % subjek]
    if tambahan:
        baris.append(tambahan)
    baris += ["Content-Type: %s" % tipe, "", isi]
    return parse_bytes(("\r\n".join(baris) + "\r\n").encode("utf-8"))


def buat_multipart(bagian):
    """bagian: list[(header_bagian, isi)] -> Surel multipart/mixed."""
    potongan = ["From: Seseorang <seseorang@example.com>",
                "To: nasabah@example.com", "Subject: Info",
                "MIME-Version: 1.0",
                'Content-Type: multipart/mixed; boundary="BATAS"', ""]
    for header, isi in bagian:
        potongan += ["--BATAS", header, "", isi]
    potongan += ["--BATAS--", ""]
    return parse_bytes("\r\n".join(potongan).encode("utf-8"))


def kode_tautan(surel):
    return {t.kode: t for t in analisis_tautan(surel)}


def kode_isi(surel):
    return {t.kode: t for t in analisis_isi(surel)}


class TestTautan(unittest.TestCase):
    def test_anchor_beda_dari_tujuan_tinggi(self):
        surel = buat_surel(
            '<a href="https://evil.example/login">www.bca.co.id</a>',
            tipe="text/html; charset=utf-8")
        temuan = kode_tautan(surel)
        self.assertEqual(temuan["tautan-anchor-beda"].tingkat, "tinggi")
        self.assertIn("bca.co.id", temuan["tautan-anchor-beda"].bukti)

    def test_anchor_subdomain_resmi_bukan_mismatch(self):
        # Regresi audit pagi 18 Des: www.bca.co.id -> login.bca.co.id
        # masih domain inti yang sama, bukan anchor mismatch.
        surel = buat_surel(
            '<a href="https://login.bca.co.id/">www.bca.co.id</a>',
            tipe="text/html; charset=utf-8")
        self.assertEqual(analisis_tautan(surel), [])

    def test_merek_subdomain_domain_asing_tinggi(self):
        for url in ("https://bca.evil.example/login",
                    "https://bca.co.id.evil.example/login"):
            with self.subTest(url=url):
                temuan = kode_tautan(buat_surel(url))
                kode = "tautan-merek-subdomain-asing"
                self.assertEqual(temuan[kode].tingkat, "tinggi")

    def test_merek_ditempel_di_domain_tinggi(self):
        for url in ("https://bca-aman.example/verifikasi",
                    "https://klikbca.example/",
                    "https://bcaaman.example/",
                    "https://bcaresmi.example/"):
            with self.subTest(url=url):
                temuan = kode_tautan(buat_surel(url))
                self.assertEqual(
                    temuan["tautan-domain-lookalike"].tingkat, "tinggi")

    def test_domain_typo_merek_sedang(self):
        for url in ("https://bcaa.co.id/", "https://tokopedla.com/"):
            with self.subTest(url=url):
                temuan = kode_tautan(buat_surel(url))
                self.assertEqual(
                    temuan["tautan-domain-typo"].tingkat, "sedang")

    def test_domain_resmi_dan_subdomainnya_bersih(self):
        surel = buat_surel("https://www.bca.co.id/ dan "
                           "https://login.bca.co.id/masuk")
        self.assertEqual(analisis_tautan(surel), [])

    def test_shortener_sedang(self):
        for url in ("https://bit.ly/abc123", "https://s.id/xyz"):
            with self.subTest(url=url):
                temuan = kode_tautan(buat_surel(url))
                self.assertEqual(
                    temuan["tautan-shortener"].tingkat, "sedang")

    def test_host_ip_sedang(self):
        temuan = kode_tautan(buat_surel("http://203.0.113.10/login"))
        self.assertEqual(temuan["tautan-host-ip"].tingkat, "sedang")

    def test_punycode_sedang(self):
        temuan = kode_tautan(buat_surel("https://xn--bca-2ya.example/"))
        self.assertEqual(temuan["tautan-punycode"].tingkat, "sedang")

    def test_skema_javascript_tinggi(self):
        surel = buat_surel('<a href="javascript:alert(1)">klik</a>',
                           tipe="text/html; charset=utf-8")
        temuan = kode_tautan(surel)
        self.assertEqual(
            temuan["tautan-skema-berbahaya"].tingkat, "tinggi")

    def test_url_tanda_at_menyembunyikan_host(self):
        temuan = kode_tautan(
            buat_surel("https://bca.co.id@evil.example/"))
        self.assertEqual(temuan["tautan-userinfo"].tingkat, "sedang")
        self.assertIn("evil.example", temuan["tautan-userinfo"].bukti)

    def test_tautan_html_kedua_tetap_tertangkap(self):
        surel = buat_multipart([
            ("Content-Type: text/html; charset=utf-8",
             "<p>Halo, ini info biasa.</p>"),
            ("Content-Type: text/html; charset=utf-8",
             '<p><a href="https://bca-aman.example/verifikasi">'
             "Verifikasi</a></p>"),
        ])
        self.assertIn("tautan-domain-lookalike", kode_tautan(surel))

    def test_tautan_html_lampiran_tetap_tertangkap(self):
        # Regresi audit pagi 18 Des: bagian text/html ber-filename /
        # attachment (info.html) tetap ikut dipindai tautannya.
        surel = buat_multipart([
            ("Content-Type: text/html; charset=utf-8",
             "<p>Halo, ini info biasa.</p>"),
            ('Content-Type: text/html; charset=utf-8; name="info.html"\r\n'
             'Content-Disposition: attachment; filename="info.html"',
             '<p><a href="https://bca-aman.example/verifikasi">'
             "Verifikasi</a></p>"),
        ])
        self.assertEqual([l.nama for l in surel.lampiran], ["info.html"])
        temuan = kode_tautan(surel)
        self.assertEqual(
            temuan["tautan-domain-lookalike"].tingkat, "tinggi")
        self.assertIn("bca-aman.example",
                      [t.domain for t in ekstrak_tautan(surel)])


class TestIsi(unittest.TestCase):
    def test_urgensi_indonesia(self):
        surel = buat_surel(
            "Akun Anda akan diblokir. Verifikasi sekarang, klik tautan "
            "berikut dalam 1x24 jam!")
        temuan = kode_isi(surel)
        self.assertEqual(temuan["isi-urgensi"].tingkat, "tinggi")

    def test_urgensi_inggris(self):
        surel = buat_surel(
            "Your account has been suspended. Verify now, act now!")
        temuan = kode_isi(surel)
        self.assertEqual(temuan["isi-urgensi"].tingkat, "tinggi")

    def test_permintaan_otp_pin_tinggi(self):
        for isi in ("Masukkan kode OTP Anda sekarang.",
                    "Kirimkan PIN dan password Anda untuk verifikasi.",
                    "Please enter your PIN and security code."):
            with self.subTest(isi=isi):
                temuan = kode_isi(buat_surel(isi))
                self.assertEqual(
                    temuan["isi-minta-data-sensitif"].tingkat, "tinggi")

    def test_peringatan_otp_bukan_permintaan(self):
        # Regresi audit pagi 18 Des: peringatan sah tidak boleh jadi
        # temuan permintaan data sensitif.
        for isi in ("Jangan berikan kode OTP kepada siapa pun, "
                    "termasuk pihak yang mengaku dari bank.",
                    "BCA tidak pernah meminta PIN, kata sandi, atau "
                    "kode OTP melalui email."):
            with self.subTest(isi=isi):
                self.assertNotIn("isi-minta-data-sensitif",
                                 kode_isi(buat_surel(isi)))

    def test_subjek_berteriak_rendah(self):
        surel = buat_surel("Halo.", subjek="PENTING BANGET SEKARANG!!!")
        temuan = kode_isi(surel)
        self.assertEqual(
            temuan["isi-subjek-berteriak"].tingkat, "rendah")

    def test_sapaan_generik_disertai_ancaman(self):
        surel = buat_surel(
            "Nasabah yang terhormat, akun Anda akan ditutup.")
        self.assertIn("isi-sapaan-generik-ancaman", kode_isi(surel))

    def test_isi_biasa_bersih(self):
        surel = buat_surel(
            "Halo Sari, rapat besok pukul 10.00 di ruang 2. "
            "Sampai jumpa!")
        self.assertEqual(analisis_isi(surel), [])


class TestRegresiAuditPagi18Des(unittest.TestCase):
    """Contoh persis audit pagi 18 Des 2026 (merek dari gmail)."""

    def surel_dari_gmail(self, nama):
        return buat_surel(
            "Halo.", pengirim="%s <penipu@gmail.com>" % nama,
            tambahan="Date: Thu, 18 Dec 2026 07:00:00 +0700\r\n"
                     "Message-ID: <abc@gmail.com>\r\n"
                     "Received: from mail.gmail.com by mx.example.com\r\n"
                     "Authentication-Results: %s" % AUTH_GMAIL)

    def test_merek_unicode_angka_afiks_tertangkap(self):
        for nama in ("B\u0421A Official", "BCA123", "BRI2026",
                     "haloBCA", "OVOIndonesia", "DANAku",
                     "GoPayIndonesia"):
            with self.subTest(nama=nama):
                temuan = {t.kode: t for t in analisis_header(
                    self.surel_dari_gmail(nama), sekarang=SEKARANG)}
                self.assertEqual(
                    temuan["nama-merek-domain-asing"].tingkat, "tinggi")

    def test_nama_mirip_dan_afiks_saja_skor_nol(self):
        for nama in ("Brian", "Halo", "Indonesia"):
            with self.subTest(nama=nama):
                temuan = analisis_header(
                    self.surel_dari_gmail(nama), sekarang=SEKARANG)
                self.assertEqual(temuan, [])
                self.assertEqual(skor_risiko(temuan), 0)
        surel = buat_surel(
            "Halo.", pengirim="Danamon <halo@danamon.co.id>",
            tambahan="Date: Thu, 18 Dec 2026 07:00:00 +0700\r\n"
                     "Message-ID: <abc@danamon.co.id>\r\n"
                     "Received: from mail.danamon.co.id by mx.example.com\r\n"
                     "Authentication-Results: mx.example.com; "
                     "spf=pass smtp.mailfrom=danamon.co.id; "
                     "dkim=pass header.d=danamon.co.id; "
                     "dmarc=pass header.from=danamon.co.id")
        temuan = analisis_header(surel, sekarang=SEKARANG)
        self.assertEqual(temuan, [])
        self.assertEqual(skor_risiko(temuan), 0)


class TestGabungan(unittest.TestCase):
    EMAIL_RESMI = (
        "From: BCA <halo@bca.co.id>\r\n"
        "To: nasabah@example.com\r\n"
        "Subject: Pemberitahuan pemeliharaan layanan terjadwal\r\n"
        "Date: Thu, 18 Dec 2026 07:00:00 +0700\r\n"
        "Message-ID: <abc123@bca.co.id>\r\n"
        "Received: from mail.bca.co.id by mx.example.com\r\n"
        "Authentication-Results: mx.example.com; spf=pass "
        "smtp.mailfrom=bca.co.id; dkim=pass header.d=bca.co.id; "
        "dmarc=pass header.from=bca.co.id\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        "Nasabah yang terhormat,\r\n"
        "layanan akan menjalani pemeliharaan terjadwal.\r\n"
        "Info resmi: https://www.bca.co.id/\r\n"
        "Jangan berikan kode OTP kepada siapa pun.\r\n")

    EMAIL_PHISHING = (
        "From: BCA <bca.resmi@gmail.com>\r\n"
        "To: nasabah@example.com\r\n"
        "Subject: Akun Anda akan diblokir\r\n"
        "Date: Thu, 18 Dec 2026 07:00:00 +0700\r\n"
        "Message-ID: <abc123@gmail.com>\r\n"
        "Received: from mail.gmail.com by mx.example.com\r\n"
        "Authentication-Results: mx.example.com; spf=fail "
        "smtp.mailfrom=gmail.com; dkim=none; "
        "dmarc=fail header.from=gmail.com\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "\r\n"
        '<p>Verifikasi sekarang: <a '
        'href="https://bca-aman.example/verifikasi">www.bca.co.id</a>'
        "</p>\r\n")

    def jalankan_json(self, nama, isi):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, nama)
            with open(path, "w", encoding="utf-8", newline="") as berkas:
                berkas.write(isi)
            keluar = io.StringIO()
            with contextlib.redirect_stdout(keluar):
                kode = main(["periksa", path, "--json"])
        return kode, json.loads(keluar.getvalue())

    def test_email_resmi_bersih_skor_nol(self):
        kode, hasil = self.jalankan_json("resmi.eml", self.EMAIL_RESMI)
        self.assertEqual(kode, 0)
        self.assertEqual(hasil["skor_risiko"], 0)
        self.assertEqual(hasil["temuan"], [])

    def test_cli_gabungan_json_memuat_tautan(self):
        kode, hasil = self.jalankan_json(
            "phishing.eml", self.EMAIL_PHISHING)
        self.assertEqual(kode, 1)
        self.assertEqual(hasil["jumlah_tautan"], 1)
        self.assertEqual(hasil["tautan"][0]["url"],
                         "https://bca-aman.example/verifikasi")
        self.assertEqual(hasil["tautan"][0]["domain"],
                         "bca-aman.example")
        self.assertEqual(hasil["tautan"][0]["teks_anchor"],
                         "www.bca.co.id")
        kode_temuan = {t["kode"] for t in hasil["temuan"]}
        # Gabungan header + isi + tautan dalam satu keluaran.
        self.assertIn("nama-merek-domain-asing", kode_temuan)
        self.assertIn("isi-urgensi", kode_temuan)
        self.assertIn("tautan-anchor-beda", kode_temuan)
        self.assertIn("tautan-domain-lookalike", kode_temuan)


if __name__ == "__main__":
    unittest.main()
