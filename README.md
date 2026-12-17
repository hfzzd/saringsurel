# SaringSurel

Penganalisis email phishing **offline** dari berkas `.eml`, berbahasa
Indonesia. Versi saat ini: **0.1.0** (Day-1: analisis header dan
autentikasi).

## Apa itu SaringSurel, dan masalah apa yang diselesaikannya?

Email phishing yang mengaku dari bank atau e-wallet ("akun Anda akan
diblokir hari ini, segera verifikasi!") masih marak. Bagi orang awam,
email seperti itu sulit dinilai: nama pengirim bisa ditulis bebas oleh
penipu, dan bukti aslinya — header email serta hasil pemeriksaan
SPF/DKIM/DMARC — tersembunyi dan penuh istilah teknis.

SaringSurel membaca berkas `.eml` (pesan asli yang diunduh dari
kotak suratmu) **sepenuhnya offline**: tidak ada data yang dikirim ke
mana pun, tidak ada koneksi jaringan sama sekali. Hasilnya skor risiko
0–100 beserta temuan-temuannya dalam Bahasa Indonesia yang bisa
dipahami orang awam, lengkap dengan bukti dari header-nya.

## Cara mendapatkan berkas .eml

Berkas `.eml` adalah pesan asli lengkap dengan header-nya. Cara
umumnya:

- **Gmail** (web): buka emailnya → klik menu titik tiga (⋮) di kanan
  atas pesan → **"Download message" / "Unduh pesan"**. Berkas `.eml`
  akan terunduh.
- **Outlook** (web): buka emailnya → menu titik tiga (…) → **"Download"
  / "Unduh"** → **"Download message"** (pada sebagian versi: simpan
  pesan sebagai berkas `.eml`).
- Klien email desktop (Thunderbird, Apple Mail, Outlook desktop)
  umumnya punya menu "Save As" / "Simpan sebagai" dengan format `.eml`.

Jangan meneruskan (forward) email mencurigakan ke alamat lain untuk
diperiksa — header aslinya berubah. Unduh pesan aslinya, lalu periksa
berkasnya secara lokal.

## Instalasi

Butuh Python ≥ 3.9. SaringSurel hanya memakai pustaka standar Python
(stdlib-only), jadi tidak ada dependensi tambahan.

```bash
git clone https://github.com/hfzzd/saringsurel.git
cd saringsurel
pip install .
```

Setelah terpasang, perintah `saringsurel` tersedia. Tanpa memasang pun
bisa, langsung dari folder repo:

```bash
python3 -m saringsurel periksa contoh/phishing-bca.eml
```

## Perintah dan flag

| Perintah / flag | Keterangan |
| --- | --- |
| `saringsurel periksa <berkas.eml>` | Periksa satu berkas `.eml` (header + autentikasi), keluaran teks Bahasa Indonesia. |
| `saringsurel periksa <berkas.eml> --json` | Keluaran JSON untuk diolah program lain. |
| `saringsurel --version` | Tampilkan versi (mis. `SaringSurel 0.1.0`). |
| `saringsurel --help` / `saringsurel periksa --help` | Bantuan penggunaan. |

### Kode keluar (exit code)

| Kode | Arti |
| --- | --- |
| `0` | Skor risiko < 50 (rendah/sedang) — tidak ada tanda pemalsuan yang kuat pada header. |
| `1` | Skor risiko ≥ 50 (tinggi) — ada tanda kuat email palsu/phishing. |
| `2` | Berkas tidak ditemukan, atau berkas bukan email `.eml` yang valid. |

Kode keluar ini memudahkan pemakaian dalam skrip, misalnya memeriksa
banyak berkas sekaligus.

## Contoh keluaran

Dua berkas contoh fiktif tersedia di folder `contoh/` (jelas berlabel
CONTOH FIKTIF, tanpa tautan berbahaya sungguhan). Keluaran di bawah
adalah keluaran asli program atas kedua berkas itu.

### Email phishing mengaku BCA

```bash
$ python3 -m saringsurel periksa contoh/phishing-bca.eml
Pengirim : BCA <bca.resmi@gmail.com>
Penerima : nasabah@example.com
Reply-To : balas@bca-aman.example
Subjek   : Penting: akun BCA Anda akan diblokir hari ini
Tanggal  : Thu, 17 Dec 2026 07:00:00 +0700
Autentikasi: SPF=fail, DKIM=none, DMARC=fail

Skor risiko: 100/100 (tinggi)

[TINGGI] SPF gagal
  Pemeriksaan SPF oleh server penerima hasilnya gagal — pengirim tidak terbukti berhak memakai domain ini. Tanda kuat pemalsuan pengirim (spoofing).
  Bukti: spf=fail

[TINGGI] DMARC gagal
  Pemeriksaan DMARC oleh server penerima hasilnya gagal — pengirim tidak terbukti berhak memakai domain ini. Tanda kuat pemalsuan pengirim (spoofing).
  Bukti: dmarc=fail

[TINGGI] Nama pengirim mengaku BCA, domainnya bukan resmi
  Nama tampilan bisa ditulis bebas oleh pengirim; yang menentukan asal email adalah domainnya. Domain gmail.com bukan domain resmi BCA.
  Bukti: BCA <bca.resmi@gmail.com>

[SEDANG] DKIM tidak meyakinkan (none)
  Hasil DKIM bukan "pass", jadi domain pengirim belum terbukti asli. Jangan langsung percaya isi emailnya.
  Bukti: dkim=none

[SEDANG] Return-Path berbeda domain dengan From
  Balasan gagal-kirim (bounce) diarahkan ke domain lain dari pengirim yang tampil. Bisa sah untuk layanan kirim massal, tapi juga pola umum email palsu.
  Bukti: From gmail.com, Return-Path bca-aman.example

[SEDANG] Reply-To berbeda domain dengan From
  Kalau kamu membalas, balasanmu pergi ke domain lain, bukan ke pengirim yang tampil. Penipu memakai ini untuk menerima balasan korban tanpa menguasai domain aslinya.
  Bukti: From gmail.com, Reply-To bca-aman.example
```

Kode keluarnya `1` (skor ≥ 50).

### Email resmi dari domain bank

```bash
$ python3 -m saringsurel periksa contoh/resmi-bca.eml
Pengirim : BCA <halo@bca.co.id>
Penerima : nasabah@example.com
Reply-To : halo@bca.co.id
Subjek   : Pemberitahuan pemeliharaan layanan terjadwal
Tanggal  : Thu, 17 Dec 2026 07:00:00 +0700
Autentikasi: SPF=pass, DKIM=pass, DMARC=pass

Skor risiko: 0/100 (rendah)
Tidak ada temuan pada header. Tetap periksa isi dan tautannya sebelum bertindak — analisis isi menyusul di versi berikutnya.
```

Kode keluarnya `0`.

## Apa saja yang diperiksa (Day-1: header & autentikasi)

- **Hasil autentikasi SPF/DKIM/DMARC** dari header
  `Authentication-Results`. Penting: header ini adalah catatan server
  penerima saat email datang — SaringSurel **menafsirkannya**, bukan
  memverifikasi ulang ke DNS (itu mustahil dilakukan offline, dan
  hasilnya pun bisa berubah sejak email diterima).
  - `fail` → temuan **tinggi** (tanda kuat pemalsuan pengirim).
  - Hasil lain yang bukan `pass` (`none`, `softfail`, `neutral`,
    `temperror`, `permerror`, …) → temuan **sedang**.
  - **Keselarasan domain:** hasil `pass` hanya dihitung sebagai bukti
    aman bila domain pendampingnya selaras dengan domain `From` —
    SPF mengautentikasi `smtp.mailfrom` (atau `smtp.helo`), DKIM
    mengautentikasi `header.d`, DMARC mengautentikasi `header.from`.
    Subdomain dari domain yang sama masih dianggap selaras
    (mis. `mail.bca.co.id` untuk `bca.co.id`). Sebaliknya, `pass`
    milik domain lain (mis. email mengaku `bca.co.id` tapi
    `header.d=evil.example`) adalah temuan **tinggi** — itu pola
    penipu yang mengautentikasi domainnya sendiri lalu memalsukan
    tampilan pengirim.
  - `Authentication-Results` yang ada tapi **tidak memuat hasil
    spf/dkim/dmarc** sama sekali (mis. hanya `arc=pass`) **tidak**
    dianggap bukti aman — dicatat sebagai temuan rendah.
  - Tidak ada `Authentication-Results` sama sekali → temuan rendah
    (server penerima tidak mencatat pemeriksaan; bukan bukti palsu,
    tapi juga bukan bukti asli).
- **Return-Path dan Reply-To** yang berbeda domain dengan `From` →
  temuan sedang. Reply-To beda domain berarti balasanmu pergi ke
  pihak lain; Return-Path beda bisa sah untuk layanan kirim massal,
  tapi juga pola umum email palsu.
- **Nama tampilan mengaku merek** (BCA, BRI, Mandiri, BNI, OVO, DANA,
  GoPay, Shopee, Tokopedia, PLN, Telkomsel, Microsoft, Google,
  PayPal, Apple, Netflix) tapi domain pengirim bukan domain resmi
  merek itu (subdomain resmi tetap lolos) → temuan **tinggi**.
  Nama tampilan berupa alamat email lain dari alamat aslinya juga
  temuan tinggi, dan merek yang dikirim dari freemail
  (gmail.com, yahoo.com, dst.) temuan sedang.
- **Kejanggalan header lain:** pengirim kosong (tinggi); header
  `Received` atau `Date` hilang, tanggal tidak valid (rendah);
  tanggal di masa depan (sedang); domain `Message-ID` berbeda dari
  domain pengirim (rendah).

### Skor risiko

Tiap temuan punya bobot menurut tingkatnya: **rendah 5, sedang 15,
tinggi 30**. Skor risiko adalah jumlah bobot semua temuan, dibatasi
maksimum 100. Ambangnya: skor **≥ 20** = risiko sedang, **≥ 50** =
risiko tinggi, di bawah 20 = rendah.

## Batasan (jujur)

- **Baru header yang dianalisis.** Isi email, tautan di dalamnya, dan
  lampiran **belum** diperiksa pada versi 0.1.0 — itu menyusul di
  Day-2 (isi & tautan) dan Day-3 (lampiran). Email phishing dengan
  header bersih tapi tautan jahat belum tertangkap versi ini.
- **Skor rendah bukan jaminan aman.** Skor 0 berarti "tidak ada tanda
  pemalsuan pada header", bukan "email ini pasti asli". Tetap jangan
  klik tautan atau unduh lampiran dari email yang tidak kamu harapkan,
  dan hubungi bank/e-wallet lewat kanal resmi bila ragu.
- Hasil autentikasi ditafsirkan dari catatan server penerima di dalam
  berkas; SaringSurel tidak memverifikasi ulang SPF/DKIM/DMARC ke DNS.
- Daftar merek dan domain resminya masih sebagian; akan diperluas
  bersama analisis tautan lookalike di Day-2.

## Menjalankan test

```bash
python3 -m unittest discover -s tests -v
```

Saat ini ada **32 test** (parser `.eml`, analisis header/autentikasi
termasuk keselarasan domain, dan CLI), semuanya memakai `unittest`
dari pustaka standar.

## Checklist Day-1

- [x] Scaffold proyek (pyproject, .gitignore, LICENSE MIT), versi 0.1.0
- [x] Parser `.eml` (From/To/Reply-To/Return-Path, subjek, tanggal,
      Message-ID, Received, Authentication-Results, isi teks/HTML,
      metadata lampiran)
- [x] Analisis header & autentikasi SPF/DKIM/DMARC, termasuk
      keselarasan domain pendamping (`smtp.mailfrom`/`smtp.helo`,
      `header.d`, `header.from`) dengan domain From
- [x] CLI `periksa [--json]`, `--version`, kode keluar 0/1/2
- [x] Unit test parser, header, dan CLI (32 test)
- [x] Contoh fiktif `contoh/phishing-bca.eml` dan `contoh/resmi-bca.eml`
- [x] README lengkap Day-1

## Roadmap

- **Day-2 — analisis isi & tautan:** ekstraksi URL, anchor text yang
  tidak cocok dengan tujuan tautan, domain lookalike merek Indonesia,
  URL shortener, URL berupa alamat IP, punycode, frasa urgensi
  Bahasa Indonesia/Inggris, dan skor gabungan header + isi.
- **Day-3 — lampiran & laporan:** ekstensi berbahaya/ganda, magic
  bytes yang tidak cocok dengan ekstensi, hash SHA-256 lampiran,
  deteksi makro Office, dan laporan Markdown.
- **Day-4 — batch & rilis:** mode batch satu folder, ekspor CSV,
  dokumentasi final, versi 0.2.0.

## Lisensi

MIT — lihat berkas [LICENSE](LICENSE).
