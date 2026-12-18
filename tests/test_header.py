"""Unit test analisis header & autentikasi SaringSurel."""

import unittest
from datetime import datetime, timezone

from saringsurel.header import analisis_header, parse_autentikasi
from saringsurel.model import Temuan, skor_risiko
from saringsurel.parser import parse_bytes

SEKARANG = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
AUTH_SELARAS = ("mx.example.com; spf=pass smtp.mailfrom=bca.co.id; "
                "dkim=pass header.d=bca.co.id; "
                "dmarc=pass header.from=bca.co.id")


def buat_surel(pengirim="BCA <halo@bca.co.id>", auth=AUTH_SELARAS,
               tanggal="Thu, 17 Dec 2026 07:00:00 +0700",
               message_id="<abc123@bca.co.id>", tambahan=""):
    baris = [
        "From: %s" % pengirim,
        "To: nasabah@example.com",
        "Subject: Info",
    ]
    if tanggal is not None:
        baris.append("Date: %s" % tanggal)
    if message_id is not None:
        baris.append("Message-ID: %s" % message_id)
    baris.append("Received: from mail.bca.co.id by mx.example.com")
    if auth is not None:
        baris.append("Authentication-Results: %s" % auth)
    if tambahan:
        baris.append(tambahan)
    baris += ["Content-Type: text/plain; charset=utf-8", "", "Halo."]
    return parse_bytes(("\r\n".join(baris) + "\r\n").encode("utf-8"))


def kode_temuan(surel):
    return {t.kode: t for t in analisis_header(surel, sekarang=SEKARANG)}


class TestAutentikasi(unittest.TestCase):
    def test_parse_autentikasi(self):
        hasil = parse_autentikasi([AUTH_SELARAS])
        self.assertEqual(hasil, {"spf": "pass", "dkim": "pass",
                                 "dmarc": "pass"})
        self.assertEqual(parse_autentikasi(["mx.example.com; arc=pass"]), {})
        self.assertEqual(parse_autentikasi([]), {})

    def test_resmi_selaras_bersih(self):
        self.assertEqual(analisis_header(buat_surel(), sekarang=SEKARANG), [])

    def test_spf_gagal_tinggi(self):
        temuan = kode_temuan(buat_surel(
            auth="mx.example.com; spf=fail smtp.mailfrom=bca.co.id"))
        self.assertEqual(temuan["auth-spf-gagal"].tingkat, "tinggi")

    def test_dmarc_gagal_tinggi(self):
        temuan = kode_temuan(buat_surel(
            auth="mx.example.com; dmarc=fail header.from=bca.co.id"))
        self.assertEqual(temuan["auth-dmarc-gagal"].tingkat, "tinggi")

    def test_dkim_none_sedang(self):
        temuan = kode_temuan(buat_surel(
            auth="mx.example.com; dkim=none"))
        self.assertEqual(temuan["auth-dkim-lemah"].tingkat, "sedang")

    def test_auth_tidak_ada_rendah(self):
        temuan = kode_temuan(buat_surel(auth=None))
        self.assertEqual(temuan["auth-tidak-ada"].tingkat, "rendah")

    def test_auth_tanpa_hasil_spf_dkim_dmarc_rendah(self):
        temuan = kode_temuan(buat_surel(auth="mx.example.com; arc=pass"))
        self.assertEqual(temuan["auth-tanpa-hasil"].tingkat, "rendah")

    def test_auth_pass_domain_lain_tinggi(self):
        # Hasil "pass" milik domain lain bukan bukti pengirim ini asli.
        kasus = {
            "spf": "mx.example.com; spf=pass smtp.mailfrom=evil.example",
            "dkim": "mx.example.com; dkim=pass header.d=evil.example",
            "dmarc": "mx.example.com; dmarc=pass header.from=evil.example",
        }
        for mekanisme, auth in kasus.items():
            with self.subTest(mekanisme=mekanisme):
                temuan = kode_temuan(buat_surel(auth=auth))
                kode = "auth-%s-domain-lain" % mekanisme
                self.assertEqual(temuan[kode].tingkat, "tinggi")
                self.assertIn("evil.example", temuan[kode].bukti)

    def test_auth_pass_semua_domain_lain_skor_tinggi(self):
        surel = buat_surel(
            auth="mx.example.com; spf=pass smtp.mailfrom=evil.example; "
                 "dkim=pass header.d=evil.example; "
                 "dmarc=pass header.from=evil.example")
        self.assertGreaterEqual(
            skor_risiko(analisis_header(surel, sekarang=SEKARANG)), 50)

    def test_spf_pass_helo_domain_lain_tinggi(self):
        temuan = kode_temuan(buat_surel(
            auth="mx.example.com; spf=pass smtp.helo=evil.example"))
        self.assertEqual(temuan["auth-spf-domain-lain"].tingkat, "tinggi")

    def test_spf_pass_mailfrom_alamat_domain_lain_tinggi(self):
        temuan = kode_temuan(buat_surel(
            auth="mx.example.com; spf=pass smtp.mailfrom=halo@evil.example"))
        self.assertEqual(temuan["auth-spf-domain-lain"].tingkat, "tinggi")

    def test_auth_pass_subdomain_selaras_bersih(self):
        surel = buat_surel(
            auth="mx.example.com; spf=pass smtp.mailfrom=mail.bca.co.id; "
                 "dkim=pass header.d=mail.bca.co.id; "
                 "dmarc=pass header.from=bca.co.id")
        self.assertEqual(analisis_header(surel, sekarang=SEKARANG), [])


class TestAlamat(unittest.TestCase):
    def test_merek_domain_asing_tinggi(self):
        temuan = kode_temuan(buat_surel(
            pengirim="BCA <bca.resmi@gmail.com>",
            auth="mx.example.com; spf=pass smtp.mailfrom=gmail.com; "
                 "dkim=pass header.d=gmail.com; "
                 "dmarc=pass header.from=gmail.com",
            message_id="<abc123@gmail.com>"))
        self.assertEqual(temuan["nama-merek-domain-asing"].tingkat, "tinggi")

    def test_merek_subdomain_resmi_bersih(self):
        surel = buat_surel(
            pengirim="BCA <halo@mail.bca.co.id>",
            auth="mx.example.com; spf=pass smtp.mailfrom=mail.bca.co.id; "
                 "dkim=pass header.d=bca.co.id; "
                 "dmarc=pass header.from=mail.bca.co.id",
            message_id="<abc123@mail.bca.co.id>")
        self.assertEqual(analisis_header(surel, sekarang=SEKARANG), [])

    def test_reply_to_beda_domain_sedang(self):
        temuan = kode_temuan(buat_surel(
            tambahan="Reply-To: <balas@evil.example>"))
        self.assertEqual(temuan["reply-to-beda"].tingkat, "sedang")

    def test_return_path_beda_domain_sedang(self):
        temuan = kode_temuan(buat_surel(
            tambahan="Return-Path: <bounce@evil.example>"))
        self.assertEqual(temuan["return-path-beda"].tingkat, "sedang")

    def test_nama_berupa_email_lain_tinggi(self):
        temuan = kode_temuan(buat_surel(
            pengirim='"halo@bca.co.id" <penipu@evil.example>',
            auth="mx.example.com; spf=pass smtp.mailfrom=evil.example",
            message_id="<abc123@evil.example>"))
        self.assertEqual(temuan["nama-berupa-email-lain"].tingkat, "tinggi")


class TestLainnya(unittest.TestCase):
    def test_tanggal_masa_depan(self):
        temuan = kode_temuan(buat_surel(
            tanggal="Thu, 24 Dec 2026 07:00:00 +0700"))
        self.assertEqual(temuan["tanggal-masa-depan"].tingkat, "sedang")

    def test_tanggal_hari_ini_tidak_masa_depan(self):
        temuan = kode_temuan(buat_surel())
        self.assertNotIn("tanggal-masa-depan", temuan)

    def test_skor_dipotong_100(self):
        temuan = [Temuan("x-%d" % i, "tinggi", "Judul", "Penjelasan")
                  for i in range(5)]
        self.assertEqual(skor_risiko(temuan), 100)
        self.assertEqual(skor_risiko([]), 0)


if __name__ == "__main__":
    unittest.main()


class TestRegresiAudit17Des(unittest.TestCase):
    """Celah false-negative audit sore 17 Des 2026."""

    AUTH_GMAIL = ("mx.example.com; spf=pass smtp.mailfrom=gmail.com; "
                  "dkim=pass header.d=gmail.com; "
                  "dmarc=pass header.from=gmail.com")

    def test_merek_ditempel_tanpa_spasi(self):
        for nama in ("BankBCA", "BCAofficial", "klikBCA", "myBCA",
                     "B.C.A", "BRImo", "MandiriOnline"):
            surel = buat_surel(pengirim="%s <penipu@gmail.com>" % nama,
                               auth=self.AUTH_GMAIL,
                               message_id="<abc@gmail.com>")
            temuan = kode_temuan(surel)
            self.assertIn("nama-merek-domain-asing", temuan, nama)
            self.assertEqual(temuan["nama-merek-domain-asing"].tingkat,
                             "tinggi", nama)

    def test_nama_mirip_merek_tidak_salah_tuduh(self):
        for nama, alamat, auth, mid in (
                ("Brian", "brian@gmail.com", self.AUTH_GMAIL,
                 "<abc@gmail.com>"),
                ("Danamon", "halo@danamon.co.id",
                 "mx.example.com; spf=pass smtp.mailfrom=danamon.co.id; "
                 "dkim=pass header.d=danamon.co.id; "
                 "dmarc=pass header.from=danamon.co.id",
                 "<abc@danamon.co.id>")):
            surel = buat_surel(pengirim="%s <%s>" % (nama, alamat),
                               auth=auth, message_id=mid)
            self.assertEqual(
                analisis_header(surel, sekarang=SEKARANG), [], nama)

    def test_reply_to_kedua_diperiksa(self):
        surel = buat_surel(
            tambahan="Reply-To: halo@bca.co.id, penipu@evil.example")
        self.assertIn("reply-to-beda", kode_temuan(surel))

    def test_return_path_kedua_diperiksa(self):
        surel = buat_surel(
            tambahan="Return-Path: <bounce@bca.co.id>\r\n"
                     "Return-Path: <bounce@evil.example>")
        self.assertIn("return-path-beda", kode_temuan(surel))

    def test_auth_pass_tanpa_domain_pendamping_rendah(self):
        surel = buat_surel(
            auth="mx.example.com; spf=pass; dkim=pass; dmarc=pass")
        temuan = kode_temuan(surel)
        for mekanisme in ("spf", "dkim", "dmarc"):
            kode = "auth-%s-tanpa-domain" % mekanisme
            self.assertEqual(temuan[kode].tingkat, "rendah", kode)


class TestRegresiAuditPagi18Des(unittest.TestCase):
    """Celah audit pagi 18 Des 2026: merek Unicode/angka/afiks baru."""

    AUTH_GMAIL = TestRegresiAudit17Des.AUTH_GMAIL

    def test_merek_unicode_angka_dan_afiks_baru(self):
        for nama in ("B\u0421A Official", "BCA123", "BRI2026", "haloBCA",
                     "OVOIndonesia", "DANAku", "GoPayIndonesia",
                     "B\u200bCA", "\uff22\uff23\uff21"):
            surel = buat_surel(pengirim="%s <penipu@gmail.com>" % nama,
                               auth=self.AUTH_GMAIL,
                               message_id="<abc@gmail.com>")
            temuan = kode_temuan(surel)
            self.assertIn("nama-merek-domain-asing", temuan, nama)
            self.assertEqual(temuan["nama-merek-domain-asing"].tingkat,
                             "tinggi", nama)

    def test_afiks_saja_dan_nama_mirip_tetap_bersih(self):
        for nama in ("Brian", "Halo", "Indonesia", "Halo Indonesia",
                     "Brian2026"):
            surel = buat_surel(pengirim="%s <seseorang@gmail.com>" % nama,
                               auth=self.AUTH_GMAIL,
                               message_id="<abc@gmail.com>")
            self.assertEqual(
                analisis_header(surel, sekarang=SEKARANG), [], nama)
        surel = buat_surel(
            pengirim="Danamon <halo@danamon.co.id>",
            auth=("mx.example.com; spf=pass smtp.mailfrom=danamon.co.id; "
                  "dkim=pass header.d=danamon.co.id; "
                  "dmarc=pass header.from=danamon.co.id"),
            message_id="<abc@danamon.co.id>")
        self.assertEqual(analisis_header(surel, sekarang=SEKARANG), [])
