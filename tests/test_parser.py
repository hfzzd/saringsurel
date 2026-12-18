"""Unit test parser .eml SaringSurel."""

import unittest

from saringsurel.parser import domain_message_id, parse_bytes

EMAIL_SEDERHANA = (
    "From: BCA <halo@bca.co.id>\r\n"
    "To: Nasabah <nasabah@example.com>\r\n"
    "Reply-To: <balas@bca.co.id>\r\n"
    "Return-Path: <bounce@bca.co.id>\r\n"
    "Subject: Info saldo\r\n"
    "Date: Thu, 17 Dec 2026 07:00:00 +0700\r\n"
    "Message-ID: <abc123@bca.co.id>\r\n"
    "Received: from mail.bca.co.id by mx.example.com\r\n"
    "Authentication-Results: mx.example.com; spf=pass "
    "smtp.mailfrom=bca.co.id; dkim=pass header.d=bca.co.id; "
    "dmarc=pass header.from=bca.co.id\r\n"
    "Content-Type: text/plain; charset=utf-8\r\n"
    "\r\n"
    "Halo, ini isi emailnya.\r\n"
).encode("utf-8")

EMAIL_MULTIPART = (
    "From: Pengirim <pengirim@example.com>\r\n"
    "To: penerima@example.com\r\n"
    "Subject: Ada lampiran\r\n"
    "MIME-Version: 1.0\r\n"
    'Content-Type: multipart/mixed; boundary="BATAS"\r\n'
    "\r\n"
    "--BATAS\r\n"
    "Content-Type: text/plain; charset=utf-8\r\n"
    "\r\n"
    "Isi teks pendamping.\r\n"
    "--BATAS\r\n"
    "Content-Type: text/html; charset=utf-8\r\n"
    "\r\n"
    "<p>Isi <b>HTML</b> pendamping.</p>\r\n"
    "--BATAS\r\n"
    "Content-Type: application/pdf\r\n"
    'Content-Disposition: attachment; filename="tagihan.pdf"\r\n'
    "Content-Transfer-Encoding: base64\r\n"
    "\r\n"
    "JVBERi0xLjQK\r\n"  # "%PDF-1.4\n"
    "--BATAS--\r\n"
).encode("utf-8")


class TestParser(unittest.TestCase):
    def test_alamat_subjek_dan_isi(self):
        surel = parse_bytes(EMAIL_SEDERHANA)
        self.assertEqual(surel.pengirim.nama, "BCA")
        self.assertEqual(surel.pengirim.alamat, "halo@bca.co.id")
        self.assertEqual(surel.pengirim.domain, "bca.co.id")
        self.assertEqual(len(surel.penerima), 1)
        self.assertEqual(surel.penerima[0].alamat, "nasabah@example.com")
        self.assertEqual(surel.balas_ke.alamat, "balas@bca.co.id")
        self.assertEqual(surel.return_path.alamat, "bounce@bca.co.id")
        self.assertEqual(surel.subjek, "Info saldo")
        self.assertIn("isi emailnya", surel.isi_teks)
        self.assertEqual(surel.lampiran, [])

    def test_header_mentah_tercatat(self):
        surel = parse_bytes(EMAIL_SEDERHANA)
        self.assertEqual(len(surel.diterima), 1)
        self.assertEqual(len(surel.autentikasi), 1)
        self.assertIn("spf=pass", surel.autentikasi[0])
        self.assertEqual(surel.message_id, "<abc123@bca.co.id>")

    def test_multipart_isi_dan_metadata_lampiran(self):
        surel = parse_bytes(EMAIL_MULTIPART)
        self.assertIn("Isi teks pendamping", surel.isi_teks)
        self.assertIn("<b>HTML</b>", surel.isi_html)
        self.assertEqual(len(surel.lampiran), 1)
        lampiran = surel.lampiran[0]
        self.assertEqual(lampiran.nama, "tagihan.pdf")
        self.assertEqual(lampiran.tipe, "application/pdf")
        self.assertEqual(lampiran.ukuran, len(b"%PDF-1.4\n"))

    def test_html_saja(self):
        surel = parse_bytes((
            "From: a@example.com\r\nSubject: HTML\r\n"
            "Content-Type: text/html; charset=utf-8\r\n\r\n"
            "<p>Halo</p>\r\n").encode("utf-8"))
        self.assertIn("<p>Halo</p>", surel.isi_html)
        self.assertEqual(surel.isi_teks, "")

    def test_berkas_kosong_value_error(self):
        for data in (b"", b"   \r\n  "):
            with self.subTest(data=data):
                with self.assertRaises(ValueError):
                    parse_bytes(data)

    def test_bukan_email_value_error(self):
        with self.assertRaises(ValueError):
            parse_bytes(b"ini bukan email sama sekali\r\ntanpa header\r\n")

    def test_domain_message_id(self):
        self.assertEqual(domain_message_id("<abc@mail.bca.co.id>"),
                         "mail.bca.co.id")
        self.assertEqual(domain_message_id(""), "")
        self.assertEqual(domain_message_id("<tanpa-domain>"), "")


if __name__ == "__main__":
    unittest.main()


class TestSemuaBagianIsi(unittest.TestCase):
    def test_semua_bagian_teks_dan_html_disimpan(self):
        eml = (
            "From: a@example.com\r\nTo: b@example.com\r\nSubject: x\r\n"
            "MIME-Version: 1.0\r\n"
            'Content-Type: multipart/alternative; boundary="B"\r\n\r\n'
            "--B\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
            "<p>pertama</p>\r\n"
            "--B\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
            "<p>kedua</p>\r\n"
            "--B\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
            "teks satu\r\n"
            "--B\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
            "teks dua\r\n--B--\r\n").encode("utf-8")
        surel = parse_bytes(eml)
        self.assertEqual(len(surel.isi_html_semua), 2)
        self.assertIn("kedua", surel.isi_html_semua[1])
        self.assertEqual(len(surel.isi_teks_semua), 2)
        self.assertIn("teks dua", surel.isi_teks_semua[1])
        # Field lama tetap bagian pertama (kompatibilitas).
        self.assertEqual(surel.isi_html, surel.isi_html_semua[0])
        self.assertEqual(surel.isi_teks, surel.isi_teks_semua[0])

    def test_semua_alamat_reply_to_disimpan(self):
        eml = EMAIL_SEDERHANA.replace(
            b"Reply-To: <balas@bca.co.id>",
            b"Reply-To: halo@bca.co.id, penipu@evil.example")
        surel = parse_bytes(eml)
        self.assertEqual([a.alamat for a in surel.balas_ke_semua],
                         ["halo@bca.co.id", "penipu@evil.example"])


class TestBagianLampiranIkutDipindai(unittest.TestCase):
    """Audit pagi 18 Des: text/html ber-attachment tetap masuk isi."""

    def test_html_dan_teks_lampiran_masuk_isi_semua(self):
        eml = (
            "From: a@example.com\r\nTo: b@example.com\r\nSubject: x\r\n"
            "MIME-Version: 1.0\r\n"
            'Content-Type: multipart/mixed; boundary="B"\r\n\r\n'
            "--B\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
            "isi utama\r\n"
            '--B\r\nContent-Type: text/html; name="info.html"\r\n'
            'Content-Disposition: attachment; filename="info.html"\r\n\r\n'
            '<a href="https://evil.example/klik">klik</a>\r\n'
            '--B\r\nContent-Type: text/plain; name="catatan.txt"\r\n'
            'Content-Disposition: attachment; filename="catatan.txt"\r\n\r\n'
            "teks lampiran https://evil.example/teks\r\n"
            "--B--\r\n").encode("utf-8")
        surel = parse_bytes(eml)
        # Tetap tercatat sebagai lampiran...
        self.assertEqual([l.nama for l in surel.lampiran],
                         ["info.html", "catatan.txt"])
        # ...tapi isinya juga masuk daftar isi untuk dianalisis.
        self.assertEqual(len(surel.isi_html_semua), 1)
        self.assertIn("evil.example/klik", surel.isi_html_semua[0])
        self.assertEqual(len(surel.isi_teks_semua), 2)
        self.assertIn("evil.example/teks", surel.isi_teks_semua[1])
