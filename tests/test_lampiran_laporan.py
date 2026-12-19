"""Unit test lampiran, laporan Markdown, dan CLI gabungan (Day-3).

Termasuk regresi audit sore 18 Des 2026 (SVG skrip, .ics URL,
message/rfc822 mengaku merek, meta refresh, base href, formaction,
skema berkarakter kontrol, ekstensi menyamar, makro tersembunyi,
Markdown jahat) dan audit pagi 19 Des 2026 (HTML lampiran
octet-stream, berkas pintasan, PDF aktif, makro OLE, RTF objek,
zip berisi HTML/pintasan) persis contohnya, plus penjagaan
false-positive: logo inline PNG, .ics resmi, PDF bersih, dan .doc
OLE tanpa makro tetap bersih.
"""

import base64
import contextlib
import io
import json
import os
import tempfile
import unittest
import zipfile

from saringsurel.cli import main
from saringsurel.lampiran import analisis_lampiran
from saringsurel.laporan import buat_laporan_markdown, escape_markdown
from saringsurel.parser import parse_bytes
from saringsurel.tautan import analisis_tautan, ekstrak_tautan

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64


def buat_zip(isi):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as arsip:
        for nama, data in isi.items():
            arsip.writestr(nama, data)
    return buf.getvalue()


def eml_bagian(bagian, subjek="Info"):
    """bagian: list[(header_bagian, isi_str)] -> Surel multipart."""
    potongan = ["From: Seseorang <seseorang@example.com>",
                "To: nasabah@example.com",
                "Subject: %s" % subjek,
                "MIME-Version: 1.0",
                'Content-Type: multipart/mixed; boundary="BATAS"', ""]
    for header, isi in bagian:
        potongan += ["--BATAS", header, "", isi]
    potongan += ["--BATAS--", ""]
    return parse_bytes("\r\n".join(potongan).encode("utf-8"))


def eml_lampiran(nama, tipe, data, header_tambahan=""):
    """Email teks + satu lampiran base64."""
    header = ('Content-Type: %s; name="%s"\r\n'
              'Content-Disposition: attachment; filename="%s"\r\n'
              "Content-Transfer-Encoding: base64%s"
              % (tipe, nama, nama, header_tambahan))
    return eml_bagian([
        ("Content-Type: text/plain; charset=utf-8", "Halo."),
        (header, base64.encodebytes(data).decode("ascii")),
    ])


def eml_html(isi_html):
    return parse_bytes((
        "From: Seseorang <seseorang@example.com>\r\n"
        "To: nasabah@example.com\r\nSubject: Info\r\n"
        "Content-Type: text/html; charset=utf-8\r\n\r\n"
        + isi_html + "\r\n").encode("utf-8"))


def kode(temuan):
    return {t.kode: t for t in temuan}


class TestRegresiAuditSore18Des(unittest.TestCase):
    def test_svg_skrip_dan_tautan(self):
        surel = eml_lampiran(
            "logo.svg", "image/svg+xml",
            b'<svg xmlns="http://www.w3.org/2000/svg">'
            b"<script>alert(1)</script>"
            b'<a href="https://evil.example/x"><text>klik</text></a>'
            b"</svg>")
        temuan = kode(analisis_lampiran(surel))
        self.assertEqual(temuan["lampiran-svg-skrip"].tingkat, "tinggi")
        self.assertIn("evil.example",
                      [t.domain for t in ekstrak_tautan(surel)])

    def test_ics_url_mencurigakan(self):
        surel = eml_lampiran(
            "undangan.ics", "text/calendar",
            b"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\n"
            b"URL:https://bca-aman.example/verifikasi\r\n"
            b"END:VEVENT\r\nEND:VCALENDAR\r\n")
        temuan = kode(analisis_tautan(surel))
        self.assertEqual(temuan["tautan-domain-lookalike"].tingkat,
                         "tinggi")

    def test_ics_resmi_bersih(self):
        surel = eml_lampiran(
            "undangan.ics", "text/calendar",
            b"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\n"
            b"URL:https://www.bca.co.id/info\r\n"
            b"END:VEVENT\r\nEND:VCALENDAR\r\n")
        self.assertEqual(analisis_tautan(surel), [])
        self.assertEqual(analisis_lampiran(surel), [])

    def test_email_dalam_mengaku_bca_dari_gmail(self):
        surel = eml_bagian([
            ("Content-Type: text/plain; charset=utf-8", "Terlampir."),
            ("Content-Type: message/rfc822",
             "From: BCA Official <bca.official@gmail.com>\r\n"
             "Subject: Verifikasi akun\r\n"
             "Content-Type: text/plain; charset=utf-8\r\n\r\n"
             "Segera verifikasi."),
        ])
        temuan = kode(analisis_lampiran(surel))
        self.assertEqual(temuan["lampiran-email-dalam-merek"].tingkat,
                         "tinggi")

    def test_meta_refresh(self):
        surel = eml_html(
            '<meta http-equiv="refresh" '
            'content="0; url=https://bca-aman.example/">')
        self.assertIn("bca-aman.example",
                      [t.domain for t in ekstrak_tautan(surel)])
        self.assertIn("tautan-domain-lookalike",
                      kode(analisis_tautan(surel)))

    def test_base_href_dan_relatif(self):
        surel = eml_html(
            '<base href="https://evil.example/">'
            '<a href="login">masuk</a>')
        self.assertIn("https://evil.example/login",
                      [t.url for t in ekstrak_tautan(surel)])

    def test_button_formaction(self):
        surel = eml_html(
            '<form action="https://bca.co.id/">'
            '<button formaction="https://evil.example/ambil">'
            "Kirim</button></form>")
        self.assertIn("evil.example",
                      [t.domain for t in ekstrak_tautan(surel)])

    def test_href_javascript_bertab(self):
        surel = eml_html('<a href="java\tscript:alert(1)">klik</a>')
        temuan = kode(analisis_tautan(surel))
        self.assertEqual(temuan["tautan-skema-berbahaya"].tingkat,
                         "tinggi")

    def test_logo_inline_png_bersih(self):
        header = ('Content-Type: image/png; name="logo.png"\r\n'
                  'Content-Disposition: inline; filename="logo.png"\r\n'
                  "Content-ID: <logo>\r\n"
                  "Content-Transfer-Encoding: base64")
        surel = eml_bagian([
            ("Content-Type: text/html; charset=utf-8",
             '<img src="cid:logo">'),
            (header, base64.encodebytes(PNG).decode("ascii")),
        ])
        self.assertTrue(surel.lampiran[0].inline)
        self.assertEqual(analisis_lampiran(surel), [])

    def test_ekstensi_ganda_menyamar(self):
        for nama in ("tagihan.pdf.exe", "tagihan.pdf .exe"):
            surel = eml_lampiran(nama, "application/octet-stream",
                                 b"MZ" + b"\x00" * 32)
            temuan = kode(analisis_lampiran(surel))
            self.assertEqual(
                temuan["lampiran-ekstensi-ganda"].tingkat, "tinggi",
                nama)

    def test_nama_bidi_u202e(self):
        # Nama berkas U+202E dikirim sebagai RFC 2231 (bentuk nyata
        # di email): tagihan<U+202E>fdp.exe tampil tagihanexe.pdf.
        header = ("Content-Type: application/octet-stream\r\n"
                  "Content-Disposition: attachment; "
                  "filename*=UTF-8''tagihan%E2%80%AEfdp.exe\r\n"
                  "Content-Transfer-Encoding: base64")
        surel = eml_bagian([
            ("Content-Type: text/plain; charset=utf-8", "Halo."),
            (header, base64.encodebytes(b"MZ" + b"\x00" * 32)
             .decode("ascii")),
        ])
        self.assertIn("\u202e", surel.lampiran[0].nama)
        temuan = kode(analisis_lampiran(surel))
        self.assertEqual(temuan["lampiran-nama-bidi"].tingkat, "tinggi")

    def test_ekstensi_trailing_dot(self):
        surel = eml_lampiran("tagihan.exe.",
                             "application/octet-stream",
                             b"MZ" + b"\x00" * 32)
        temuan = kode(analisis_lampiran(surel))
        self.assertEqual(
            temuan["lampiran-ekstensi-tersembunyi"].tingkat, "tinggi")

    def test_tanpa_nama_x_msdownload(self):
        header = ("Content-Type: application/x-msdownload\r\n"
                  "Content-Disposition: attachment\r\n"
                  "Content-Transfer-Encoding: base64")
        surel = eml_bagian([
            ("Content-Type: text/plain; charset=utf-8", "Halo."),
            (header, base64.encodebytes(b"MZ" + b"\x00" * 32)
             .decode("ascii")),
        ])
        temuan = kode(analisis_lampiran(surel))
        self.assertEqual(
            temuan["lampiran-tanpa-nama-program"].tingkat, "tinggi")

    def test_makro_vbaproject_di_docx(self):
        data = buat_zip({"[Content_Types].xml": "<Types/>",
                         "word/document.xml": "<w:document/>",
                         "word/vbaProject.bin": b"\xd0\xcf\x11\xe0"})
        surel = eml_lampiran(
            "surat.docx",
            "application/vnd.openxmlformats-officedocument"
            ".wordprocessingml.document", data)
        temuan = kode(analisis_lampiran(surel))
        self.assertEqual(
            temuan["lampiran-makro-tersembunyi"].tingkat, "tinggi")

    def test_zip_berisi_exe(self):
        data = buat_zip({"program.exe": b"MZ" + b"\x00" * 32,
                         "catatan.txt": "halo"})
        surel = eml_lampiran("arsip.zip", "application/zip", data)
        temuan = kode(analisis_lampiran(surel))
        self.assertEqual(
            temuan["lampiran-arsip-berisi-program"].tingkat, "tinggi")


class TestRegresiAuditPagi19Des(unittest.TestCase):
    def test_html_octet_stream_form_password(self):
        surel = eml_lampiran(
            "login-bca.html", "application/octet-stream",
            b'<html><form action="https://evil.example/ambil">'
            b'<input type="text"><input type="password">'
            b"</form></html>")
        temuan = kode(analisis_lampiran(surel))
        self.assertEqual(temuan["lampiran-html-berbahaya"].tingkat,
                         "tinggi")
        # Tautan form-nya ikut dipindai walau tipe disamarkan.
        self.assertIn("evil.example",
                      [t.domain for t in ekstrak_tautan(surel)])

    def test_html_polos_sedang(self):
        surel = eml_lampiran("halaman.html", "text/html",
                             b"<html><body>halo</body></html>")
        temuan = kode(analisis_lampiran(surel))
        self.assertEqual(temuan["lampiran-html"].tingkat, "sedang")

    def test_pintasan_url_phishing(self):
        surel = eml_lampiran(
            "tautan.url", "application/octet-stream",
            b"[InternetShortcut]\r\n"
            b"URL=https://bca-aman.example/login\r\n")
        temuan = kode(analisis_lampiran(surel))
        self.assertEqual(temuan["lampiran-pintasan"].tingkat, "tinggi")
        # URL di dalamnya ikut diperiksa analisis tautan.
        self.assertIn("tautan-domain-lookalike",
                      kode(analisis_tautan(surel)))

    def test_pintasan_webloc_resmi_sedang(self):
        surel = eml_lampiran(
            "tautan.webloc", "application/octet-stream",
            b'<?xml version="1.0"?><plist><dict><key>URL</key>'
            b"<string>https://www.bca.co.id/</string>"
            b"</dict></plist>")
        temuan = kode(analisis_lampiran(surel))
        self.assertEqual(temuan["lampiran-pintasan"].tingkat, "sedang")

    def test_pdf_javascript_openaction_launch(self):
        surel = eml_lampiran(
            "tagihan.pdf", "application/pdf",
            b"%PDF-1.7\n<< /OpenAction 1 0 R "
            b"/JavaScript (app.alert()) "
            b"/Launch << /F (calc.exe) >> >>")
        temuan = kode(analisis_lampiran(surel))
        self.assertEqual(temuan["lampiran-pdf-aktif"].tingkat, "tinggi")

    def test_pdf_embeddedfile_sedang_dan_pdf_bersih(self):
        surel = eml_lampiran(
            "tagihan.pdf", "application/pdf",
            b"%PDF-1.7\n<< /EmbeddedFile 2 0 R >>")
        temuan = kode(analisis_lampiran(surel))
        self.assertEqual(temuan["lampiran-pdf-aktif"].tingkat, "sedang")
        bersih = eml_lampiran(
            "tagihan.pdf", "application/pdf",
            b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj")
        self.assertEqual(analisis_lampiran(bersih), [])

    def test_doc_ole_makro_dan_tanpa_makro(self):
        surel = eml_lampiran("dokumen.doc", "application/msword",
                             OLE + b"_VBA_PROJECT")
        temuan = kode(analisis_lampiran(surel))
        self.assertEqual(temuan["lampiran-makro-ole"].tingkat, "tinggi")
        bersih = eml_lampiran("dokumen.doc", "application/msword",
                              OLE + b"isi dokumen biasa")
        self.assertEqual(analisis_lampiran(bersih), [])

    def test_rtf_objdata(self):
        surel = eml_lampiran(
            "dokumen.rtf", "application/rtf",
            rb"{\rtf1\ansi halo {\object\objemb\objdata 01050000}}")
        temuan = kode(analisis_lampiran(surel))
        self.assertEqual(temuan["lampiran-rtf-objek"].tingkat, "tinggi")

    def test_zip_berisi_html_dan_url(self):
        data = buat_zip({
            "login.html": "<form><input type=password></form>",
            "klik.url": "[InternetShortcut]\n"
                        "URL=https://evil.example/"})
        surel = eml_lampiran("arsip.zip", "application/zip", data)
        temuan = kode(analisis_lampiran(surel))
        self.assertEqual(
            temuan["lampiran-arsip-berisi-program"].tingkat, "tinggi")
        self.assertIn("login.html",
                      temuan["lampiran-arsip-berisi-program"].bukti)


class TestLaporanMarkdown(unittest.TestCase):
    def test_escape_karakter_markdown(self):
        self.assertEqual(
            escape_markdown("[klik](https://evil.example)"),
            r"\[klik\]\(https://evil\.example\)")
        self.assertEqual(escape_markdown("a|b<c>`d`"),
                         r"a\|b\<c\>\`d\`")

    def test_escape_buang_bidi_dan_kontrol(self):
        self.assertEqual(escape_markdown("tagihan\u202efdp\x07.exe"),
                         r"tagihanfdp\.exe")
        self.assertEqual(escape_markdown("a\u200bb\u2066c"), "abc")

    def test_subjek_dan_nama_berkas_jahat_ter_escape(self):
        surel = eml_bagian([
            ("Content-Type: text/html; charset=utf-8",
             '<a href="https://evil.example/login">www.bca.co.id</a>'),
            ('Content-Type: application/pdf; '
             'name="a|b](https://evil.example).pdf"\r\n'
             'Content-Disposition: attachment; '
             'filename="a|b](https://evil.example).pdf"',
             "%PDF-1.7 isi"),
        ], subjek="[klik](https://evil.example)")
        tautan = ekstrak_tautan(surel)
        laporan = buat_laporan_markdown(
            surel, analisis_tautan(surel, tautan), tautan)
        self.assertNotIn("[klik](https", laporan)
        self.assertNotIn("a|b](", laporan)
        self.assertNotIn("](https", laporan)
        self.assertIn(r"\[klik\]", laporan)
        # Tabel lampiran utuh + SHA-256 tercatat.
        self.assertIn("| Nama | Tipe |", laporan)
        self.assertIn(surel.lampiran[0].sha256, laporan)

    def test_url_bukan_tautan_markdown(self):
        surel = eml_html('<a href="https://evil.example/login">klik</a>')
        tautan = ekstrak_tautan(surel)
        laporan = buat_laporan_markdown(surel, [], tautan)
        self.assertIn(r"https://evil\.example/login", laporan)
        self.assertNotIn("](https", laporan)


class TestCliGabungan(unittest.TestCase):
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
            kode_keluar = main(argv)
        return kode_keluar, keluar.getvalue(), galat.getvalue()

    EMAIL_LAMPIRAN = (
        "From: Seseorang <seseorang@example.com>\r\n"
        "To: nasabah@example.com\r\nSubject: Terlampir\r\n"
        "Date: Fri, 19 Dec 2026 07:00:00 +0700\r\n"
        "Message-ID: <abc123@example.com>\r\n"
        "Received: from mail.example.com by mx.example.com\r\n"
        "Authentication-Results: mx.example.com; spf=pass "
        "smtp.mailfrom=example.com; dkim=pass header.d=example.com; "
        "dmarc=pass header.from=example.com\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: multipart/mixed; boundary="BATAS"\r\n\r\n'
        "--BATAS\r\nContent-Type: text/plain\r\n\r\nHalo.\r\n"
        '--BATAS\r\nContent-Type: application/pdf; name="tagihan.pdf"\r\n'
        'Content-Disposition: attachment; filename="tagihan.pdf"\r\n'
        "\r\n%PDF-1.7 isi tagihan\r\n--BATAS--\r\n")

    def test_teks_dan_json_menyertakan_lampiran(self):
        path = self.tulis("lampiran.eml", self.EMAIL_LAMPIRAN)
        kode_keluar, keluar, _ = self.jalankan(["periksa", path])
        self.assertEqual(kode_keluar, 0)
        self.assertIn("tagihan.pdf (application/pdf,", keluar)
        self.assertIn("sha256:", keluar)
        self.assertIn("Tidak ada temuan pada header, isi, tautan, "
                      "dan lampiran", keluar)
        self.assertNotIn("belum dianalisis", keluar)
        kode_keluar, keluar, _ = self.jalankan(
            ["periksa", path, "--json"])
        hasil = json.loads(keluar)
        self.assertEqual(hasil["lampiran"][0]["nama"], "tagihan.pdf")
        self.assertEqual(len(hasil["lampiran"][0]["sha256"]), 64)
        self.assertFalse(hasil["lampiran"][0]["inline"])

    def test_markdown_dan_konflik_json(self):
        path = self.tulis("lampiran.eml", self.EMAIL_LAMPIRAN)
        kode_keluar, keluar, _ = self.jalankan(
            ["periksa", path, "--markdown"])
        self.assertEqual(kode_keluar, 0)
        self.assertTrue(keluar.startswith("# Laporan SaringSurel"))
        self.assertIn("tagihan\\.pdf", keluar)
        kode_keluar, _keluar, galat = self.jalankan(
            ["periksa", path, "--json", "--markdown"])
        self.assertEqual(kode_keluar, 2)
        self.assertIn("salah satu", galat)


if __name__ == "__main__":
    unittest.main()
