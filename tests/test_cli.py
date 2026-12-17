"""Unit test CLI `periksa` SaringSurel."""

import contextlib
import io
import json
import os
import tempfile
import unittest

from saringsurel.cli import main

EMAIL_PHISHING = (
    "From: BCA <bca.resmi@gmail.com>\r\n"
    "To: nasabah@example.com\r\n"
    "Reply-To: <balas@bca-aman.example>\r\n"
    "Subject: Akun Anda akan diblokir\r\n"
    "Date: Thu, 17 Dec 2026 07:00:00 +0700\r\n"
    "Message-ID: <abc123@gmail.com>\r\n"
    "Received: from mail.gmail.com by mx.example.com\r\n"
    "Authentication-Results: mx.example.com; spf=fail "
    "smtp.mailfrom=gmail.com; dkim=none; dmarc=fail header.from=gmail.com\r\n"
    "Content-Type: text/plain; charset=utf-8\r\n"
    "\r\n"
    "Segera verifikasi akun Anda.\r\n"
)

EMAIL_RESMI = (
    "From: BCA <halo@bca.co.id>\r\n"
    "To: nasabah@example.com\r\n"
    "Subject: Info layanan\r\n"
    "Date: Thu, 17 Dec 2026 07:00:00 +0700\r\n"
    "Message-ID: <abc123@bca.co.id>\r\n"
    "Received: from mail.bca.co.id by mx.example.com\r\n"
    "Authentication-Results: mx.example.com; spf=pass "
    "smtp.mailfrom=bca.co.id; dkim=pass header.d=bca.co.id; "
    "dmarc=pass header.from=bca.co.id\r\n"
    "Content-Type: text/plain; charset=utf-8\r\n"
    "\r\n"
    "Halo, ini pemberitahuan resmi.\r\n"
)


class TestCli(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)

    def tulis(self, nama, isi):
        path = os.path.join(self.folder.name, nama)
        with open(path, "w", encoding="utf-8", newline="") as berkas:
            berkas.write(isi)
        return path

    def jalankan(self, argv):
        keluar, galat = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(keluar), \
                contextlib.redirect_stderr(galat):
            kode = main(argv)
        return kode, keluar.getvalue(), galat.getvalue()

    def test_periksa_phishing_exit_1(self):
        path = self.tulis("phishing.eml", EMAIL_PHISHING)
        kode, keluar, _galat = self.jalankan(["periksa", path])
        self.assertEqual(kode, 1)
        self.assertIn("Skor risiko:", keluar)
        self.assertIn("(tinggi)", keluar)

    def test_periksa_resmi_exit_0(self):
        path = self.tulis("resmi.eml", EMAIL_RESMI)
        kode, keluar, _galat = self.jalankan(["periksa", path])
        self.assertEqual(kode, 0)
        self.assertIn("Skor risiko: 0/100 (rendah)", keluar)

    def test_periksa_json_terparse(self):
        path = self.tulis("phishing.eml", EMAIL_PHISHING)
        kode, keluar, _galat = self.jalankan(["periksa", path, "--json"])
        self.assertEqual(kode, 1)
        hasil = json.loads(keluar)
        self.assertEqual(hasil["pengirim"]["alamat"], "bca.resmi@gmail.com")
        self.assertEqual(hasil["autentikasi"]["spf"], "fail")
        self.assertGreaterEqual(hasil["skor_risiko"], 50)
        self.assertEqual(hasil["tingkat_risiko"], "tinggi")
        self.assertTrue(hasil["temuan"])

    def test_berkas_hilang_exit_2(self):
        path = os.path.join(self.folder.name, "tidak-ada.eml")
        kode, _keluar, galat = self.jalankan(["periksa", path])
        self.assertEqual(kode, 2)
        self.assertIn("tidak ditemukan", galat)

    def test_bukan_email_exit_2(self):
        path = self.tulis("bukan.eml", "ini bukan email\r\ntanpa header\r\n")
        kode, _keluar, _galat = self.jalankan(["periksa", path])
        self.assertEqual(kode, 2)


if __name__ == "__main__":
    unittest.main()
