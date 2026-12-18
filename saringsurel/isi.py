"""Analisis isi email: urgensi, permintaan data sensitif, sapaan generik.

Yang diperiksa subjek + semua bagian teks + teks HTML yang dibersihkan
dari tag (termasuk bagian lampiran teks/HTML yang disimpan parser).
Semua offline, hanya membaca teks yang sudah ada di berkas .eml.
"""

import html
import re

from .model import Temuan

# Frasa tekanan/urgensi khas phishing (Indonesia & Inggris). Satu frasa
# = sedang; gabungan beberapa frasa dalam satu email naik jadi tinggi,
# karena email resmi jarang menumpuk tekanan seperti itu.
_FRASA_URGENSI = (
    r"akun (anda )?(akan )?(diblokir|dinonaktifkan|dibekukan|ditutup|dihapus)",
    r"(segera|harap segera) (lakukan )?(verifikasi|konfirmasi|perbarui|update)",
    r"verifikasi (sekarang|segera|ulang|akun|data)",
    r"(klik|buka) (tautan|link) (berikut|di bawah|ini)",
    r"klik di sini",
    r"(anda )?(memenangkan|menang) (hadiah|undian|doorprize)",
    r"hadiah (gratis|menanti|untuk anda)",
    r"transfer (segera|sekarang|dana)",
    r"(dalam|kurang dari) (1x)?24 jam",
    r"bertindak (sekarang|segera)",
    r"tindakan (segera|diperlukan sekarang)",
    r"jangan (tunda|abaikan) (email|pesan|pemberitahuan) ini",
    r"aktivitas mencurigakan",
    r"account (will be |has been )?(suspended|blocked|locked|closed|terminated)",
    r"verify (now|immediately|your account)",
    r"click (here|the link|below)",
    r"you (have )?won",
    r"act now",
    r"urgent action (required|needed)",
    r"immediate action",
    r"password (will )?expire",
    r"limited time",
)

# Kata kerja permintaan + data sensitif. Peringatan sah ("jangan
# berikan kode OTP", "tidak pernah meminta PIN") BUKAN permintaan:
# klausa bernegasi/peringatan dilewati, lihat _klausa_peringatan.
_KATA_PERMINTAAN = (
    r"(kirimkan|kirim|masukkan|masukan|sebutkan|berikan|isikan|isi|"
    r"konfirmasikan|konfirmasi|meminta|minta|balas|"
    r"diminta|dimasukkan|dikirimkan|disebutkan|"
    r"enter|send|provide|submit|share|confirm|reply|type)")
_DATA_SENSITIF = (
    r"(kode otp|otp|pin|password|kata sandi|cvv|"
    r"kode verifikasi|kode keamanan|nomor kartu|data kartu|"
    r"nomor kartu kredit|card number|security code)")
_REGEX_PERMINTAAN = re.compile(
    r"\b%s\b[^.!?\n;]{0,50}?\b%s\b|\b%s\b[^.!?\n;]{0,40}?\b%s\b"
    % (_KATA_PERMINTAAN, _DATA_SENSITIF, _DATA_SENSITIF, _KATA_PERMINTAAN),
    re.IGNORECASE)

# Penanda negasi/peringatan dalam klausa yang sama dengan kata kerja
# permintaan: klausa itu peringatan, bukan permintaan.
_PENANDA_PERINGATAN = (
    "jangan", "tidak pernah", "tak pernah", "tidak akan pernah",
    "tidak meminta", "tidak akan meminta", "abaikan", "waspada",
    "hati-hati", "never", "do not", "don't", "dont", "beware",
)

_SAPAAN_GENERIK = re.compile(
    r"\b(nasabah|pelanggan|pengguna|konsumen) yang terhormat\b|"
    r"\bdear (valued )?(customer|user|member|client)\b|"
    r"\bhalo (nasabah|pelanggan|pengguna)\b|"
    r"\bkepada (nasabah|pelanggan|pengguna)\b",
    re.IGNORECASE)
_ANCAMAN_PENUTUPAN = re.compile(
    r"akun (anda )?(akan )?(ditutup|dinonaktifkan|diblokir|dihapus|dibekukan)|"
    r"account (will be )?(closed|suspended|terminated|deleted|blocked)",
    re.IGNORECASE)


def teks_dari_html(isi_html):
    """Teks terlihat dari HTML: buang script/style dan semua tag."""
    teks = re.sub(r"<(script|style)\b[^>]*>.*?</\1>", " ", isi_html or "",
                  flags=re.IGNORECASE | re.DOTALL)
    teks = re.sub(r"<[^>]+>", " ", teks)
    return " ".join(html.unescape(teks).split())


def _semua_teks(surel):
    bagian = [surel.subjek or ""]
    bagian.extend(surel.isi_teks_semua or [])
    bagian.extend(teks_dari_html(h) for h in surel.isi_html_semua or [])
    # Ratakan whitespace: frasa sering terpotong ganti baris di .eml
    # ("akun Anda\nakan diblokir") dan tetap harus tertangkap.
    return " ".join(" ".join(b for b in bagian if b).split())


def _cuplikan(teks, cocok, lebar=110):
    awal = max(0, cocok.start() - 30)
    akhir = min(len(teks), cocok.end() + 30)
    # Geser ke batas kata agar cuplikan tidak memotong kata.
    if awal > 0 and teks[awal - 1] != " ":
        spasi = teks.find(" ", awal, cocok.start())
        if spasi != -1:
            awal = spasi + 1
    if akhir < len(teks) and teks[akhir] != " ":
        spasi = teks.rfind(" ", cocok.end(), akhir)
        if spasi != -1:
            akhir = spasi
    return " ".join(teks[awal:akhir].split())[:lebar]


def _cek_urgensi(teks, temuan):
    ditemukan = []
    for pola in _FRASA_URGENSI:
        cocok = re.search(pola, teks, re.IGNORECASE)
        if cocok:
            ditemukan.append(" ".join(cocok.group(0).split()).lower())
    if not ditemukan:
        return
    tingkat = "tinggi" if len(ditemukan) >= 3 else "sedang"
    temuan.append(Temuan(
        "isi-urgensi", tingkat,
        "Isi email menekan dengan urgensi (%d frasa)" % len(ditemukan),
        "Email ini memakai bahasa tekanan agar kamu bertindak tanpa "
        "berpikir: %s. Lembaga resmi memberi waktu dan jalur resmi "
        "untuk memeriksa, bukan ancaman tenggat."
        % "; ".join('"%s"' % f for f in ditemukan[:6]),
        bukti="; ".join(ditemukan[:6])))


def _klausa_peringatan(teks, posisi):
    """Klausa di sekitar posisi adalah peringatan/negasi?

    Klausa dibatasi tanda titik/koma/baris. "Jangan berikan kode OTP"
    dan "tidak pernah meminta PIN" adalah peringatan sah; "Jangan
    ragu, masukkan PIN Anda" bukan (negasinya di klausa lain).
    """
    awal = max(teks.rfind(tanda, 0, posisi)
               for tanda in ".!?\n;,") + 1
    akhir_calon = [teks.find(tanda, posisi) for tanda in ".!?\n;,"]
    akhir_calon = [a for a in akhir_calon if a != -1]
    akhir = min(akhir_calon) if akhir_calon else len(teks)
    klausa = teks[awal:akhir].lower()
    return any(penanda in klausa for penanda in _PENANDA_PERINGATAN)


def _cek_data_sensitif(teks, temuan):
    for cocok in _REGEX_PERMINTAAN.finditer(teks):
        if _klausa_peringatan(teks, cocok.start()):
            continue  # peringatan sah, bukan permintaan
        temuan.append(Temuan(
            "isi-minta-data-sensitif", "tinggi",
            "Email meminta data sensitif (OTP/PIN/password/kartu)",
            "Bank dan layanan resmi tidak pernah meminta kode OTP, "
            "PIN, password, atau nomor kartu lewat email. Permintaan "
            "seperti ini tanda phishing yang sangat kuat — jangan "
            "dibalas, jangan diisi di halaman mana pun dari email ini.",
            bukti=_cuplikan(teks, cocok)))
        return


def _cek_sapaan_dan_ancaman(teks, temuan):
    sapaan = _SAPAAN_GENERIK.search(teks)
    ancaman = _ANCAMAN_PENUTUPAN.search(teks)
    if sapaan and ancaman:
        temuan.append(Temuan(
            "isi-sapaan-generik-ancaman", "sedang",
            "Sapaan generik disertai ancaman penutupan akun",
            "Pengirim menyapa secara generik (\"%s\") tanpa menyebut "
            "namamu, tapi mengancam akun ditutup/diblokir. Lembaga "
            "resmi yang memegang datamu biasanya menyapa dengan nama."
            % " ".join(sapaan.group(0).split()),
            bukti=_cuplikan(teks, ancaman)))


def _cek_subjek_berteriak(subjek, temuan):
    huruf = [h for h in (subjek or "") if h.isalpha()]
    if len(huruf) < 5:
        return
    rasio_kapital = sum(1 for h in huruf if h.isupper()) / len(huruf)
    if rasio_kapital >= 0.8 and (subjek or "").count("!") >= 2:
        temuan.append(Temuan(
            "isi-subjek-berteriak", "rendah",
            "Subjek berteriak (huruf kapital + banyak tanda seru)",
            "Subjek ditulis huruf kapital semua dengan banyak tanda "
            "seru untuk memancing kepanikan. Email resmi jarang "
            "berteriak seperti ini.",
            bukti=subjek.strip()[:110]))


def analisis_isi(surel):
    """Periksa subjek + semua bagian isi; kembalikan list[Temuan]."""
    teks = _semua_teks(surel)
    temuan = []
    _cek_data_sensitif(teks, temuan)
    _cek_urgensi(teks, temuan)
    _cek_sapaan_dan_ancaman(teks, temuan)
    _cek_subjek_berteriak(surel.subjek, temuan)
    urutan = {"tinggi": 0, "sedang": 1, "rendah": 2}
    temuan.sort(key=lambda t: urutan.get(t.tingkat, 3))
    return temuan
