# SaringSurel

Penganalisis email phishing **offline** dari berkas `.eml`, berbahasa
Indonesia. Versi saat ini: **0.2.0** (Day-4 final: analisis header,
autentikasi, isi, tautan, dan lampiran, laporan Markdown, mode batch
satu folder, dan ekspor CSV).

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
dipahami orang awam, lengkap dengan bukti dari header, isi, tautan,
dan lampirannya. **Tidak ada URL yang dibuka atau diklik dan tidak
ada lampiran yang dieksekusi** — tautan hanya dibaca sebagai teks,
lampiran hanya dibaca sebagai bytes di memori.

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
| `saringsurel periksa <berkas.eml>` | Periksa satu berkas `.eml` (header + autentikasi + isi + tautan + lampiran), keluaran teks Bahasa Indonesia. |
| `saringsurel periksa <berkas.eml> --json` | Keluaran JSON untuk diolah program lain (termasuk daftar lampiran + SHA-256-nya). |
| `saringsurel periksa <berkas.eml> --markdown` | Keluaran laporan Markdown yang aman dibagikan: semua teks dari email di-escape, URL ditulis sebagai teks, bukan tautan klik. |
| `saringsurel batch <folder>` | Periksa semua berkas `.eml` langsung di satu folder (subfolder tidak dijelajahi), ringkasan satu baris per berkas + total. |
| `saringsurel batch <folder> --csv <berkas.csv>` | Seperti `batch`, plus tulis ringkasannya sebagai CSV (anti formula-injection, lihat di bawah). Keluaran teks ringkasan tetap tampil. |
| `saringsurel batch <folder> --json` | Ringkasan batch sebagai JSON untuk diolah program lain. Bisa digabung dengan `--csv`. |
| `saringsurel --version` | Tampilkan versi (mis. `SaringSurel 0.2.0`). |
| `saringsurel --help` / `saringsurel periksa --help` / `saringsurel batch --help` | Bantuan penggunaan. |

### Kode keluar (exit code)

Untuk `periksa` (satu berkas):

| Kode | Arti |
| --- | --- |
| `0` | Skor risiko < 50 (rendah/sedang) — tidak ada tanda pemalsuan yang kuat pada header, isi, tautan, dan lampiran. |
| `1` | Skor risiko ≥ 50 (tinggi) — ada tanda kuat email palsu/phishing. |
| `2` | Berkas tidak ditemukan, bukan email `.eml` yang valid, atau `--json` dan `--markdown` dipakai sekaligus (pilih salah satu). |

Untuk `batch` (satu folder):

| Kode | Arti |
| --- | --- |
| `0` | Ada berkas yang berhasil diperiksa dan tidak ada yang risiko tinggi (skor ≥ 50). |
| `1` | Ada email risiko tinggi (skor ≥ 50) di folder itu. |
| `2` | Folder tidak ada/bukan folder, tidak ada berkas `.eml` langsung di folder itu, semua berkas galat, atau gagal menulis berkas CSV. |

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
Lampiran : tidak ada
Tautan   : 1 ditemukan
  - https://bca-aman.example/verifikasi (bca-aman.example)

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

[TINGGI] Email meminta data sensitif (OTP/PIN/password/kartu)
  Bank dan layanan resmi tidak pernah meminta kode OTP, PIN, password, atau nomor kartu lewat email. Permintaan seperti ini tanda phishing yang sangat kuat — jangan dibalas, jangan diisi di halaman mana pun dari email ini.
  Bukti: buka tautan berikut dan masukkan data kartu serta PIN Anda:

[TINGGI] Isi email menekan dengan urgensi (5 frasa)
  Email ini memakai bahasa tekanan agar kamu bertindak tanpa berpikir: "akun anda akan diblokir"; "verifikasi ulang"; "buka tautan berikut"; "dalam 1x24 jam"; "aktivitas mencurigakan". Lembaga resmi memberi waktu dan jalur resmi untuk memeriksa, bukan ancaman tenggat.
  Bukti: akun anda akan diblokir; verifikasi ulang; buka tautan berikut; dalam 1x24 jam; aktivitas mencurigakan

[TINGGI] Domain mirip merek BCA
  Domain bca-aman.example memakai nama BCA yang ditempel kata lain, tapi bukan domain resmi BCA (bca.co.id, klikbca.com). Pola khas halaman phishing yang meniru merek.
  Bukti: bca-aman.example

[SEDANG] DKIM tidak meyakinkan (none)
  Hasil DKIM bukan "pass", jadi domain pengirim belum terbukti asli. Jangan langsung percaya isi emailnya.
  Bukti: dkim=none

[SEDANG] Return-Path berbeda domain dengan From
  Balasan gagal-kirim (bounce) diarahkan ke domain lain dari pengirim yang tampil. Bisa sah untuk layanan kirim massal, tapi juga pola umum email palsu.
  Bukti: From gmail.com, Return-Path bca-aman.example

[SEDANG] Reply-To berbeda domain dengan From
  Kalau kamu membalas, balasanmu pergi ke domain lain, bukan ke pengirim yang tampil. Penipu memakai ini untuk menerima balasan korban tanpa menguasai domain aslinya.
  Bukti: From gmail.com, Reply-To bca-aman.example

[SEDANG] Sapaan generik disertai ancaman penutupan akun
  Pengirim menyapa secara generik ("Nasabah yang terhormat") tanpa menyebut namamu, tapi mengancam akun ditutup/diblokir. Lembaga resmi yang memegang datamu biasanya menyapa dengan nama.
  Bukti: pada akun BCA Anda. Akun Anda akan diblokir hari ini juga apabila Anda
```

Kode keluarnya `1` (skor ≥ 50). Perhatikan temuannya kini gabungan
header, isi, tautan, dan lampiran: SPF/DMARC gagal, nama mengaku BCA
dari gmail.com, permintaan data kartu + PIN, 5 frasa urgensi, domain
lookalike `bca-aman.example`, sampai sapaan generik berancaman.
Dengan `--json`, keluaran yang sama memuat juga `jumlah_tautan`,
daftar `tautan` (URL, domain, dan teks anchor-nya), serta
`jumlah_lampiran` dan daftar `lampiran` (nama, tipe, ukuran, inline,
SHA-256).

### Email resmi dari domain bank

```bash
$ python3 -m saringsurel periksa contoh/resmi-bca.eml
Pengirim : BCA <halo@bca.co.id>
Penerima : nasabah@example.com
Reply-To : halo@bca.co.id
Subjek   : Pemberitahuan pemeliharaan layanan terjadwal
Tanggal  : Thu, 17 Dec 2026 07:00:00 +0700
Autentikasi: SPF=pass, DKIM=pass, DMARC=pass
Lampiran : tidak ada
Tautan   : tidak ada

Skor risiko: 0/100 (rendah)
Tidak ada temuan pada header, isi, tautan, dan lampiran. Skor rendah bukan jaminan aman — tetap periksa pengirim dan tujuan tautannya sebelum bertindak, dan jangan buka lampiran yang tidak kamu harapkan.
```

Kode keluarnya `0`. Peringatan "tidak pernah meminta PIN, kata sandi,
atau kode OTP" di isi email resmi ini **tidak** dihitung sebagai
permintaan data sensitif — itu peringatan sah, bukan permintaan.

### Laporan Markdown (`--markdown`)

Untuk membagikan hasil periksa (mis. ke grup keluarga atau tim IT),
pakai `--markdown`. Keluaran aslinya untuk contoh phishing di atas:

```bash
$ python3 -m saringsurel periksa contoh/phishing-bca.eml --markdown
# Laporan SaringSurel

- **Pengirim:** BCA \<bca\.resmi@gmail\.com\>
- **Penerima:** nasabah@example\.com
- **Reply-To:** balas@bca\-aman\.example
- **Subjek:** Penting: akun BCA Anda akan diblokir hari ini
- **Tanggal:** Thu, 17 Dec 2026 07:00:00 \+0700
- **Autentikasi:** SPF=fail, DKIM=none, DMARC=fail
- **Skor risiko:** 100/100 (tinggi)

## Lampiran (0)

Tidak ada lampiran.

## Tautan (1)

- https://bca\-aman\.example/verifikasi (bca\-aman\.example)

## Temuan (10)

### [TINGGI] SPF gagal

Pemeriksaan SPF oleh server penerima hasilnya gagal — pengirim tidak terbukti berhak memakai domain ini\. Tanda kuat pemalsuan pengirim \(spoofing\)\.

Bukti: spf=fail

### [TINGGI] DMARC gagal

Pemeriksaan DMARC oleh server penerima hasilnya gagal — pengirim tidak terbukti berhak memakai domain ini\. Tanda kuat pemalsuan pengirim \(spoofing\)\.

Bukti: dmarc=fail

### [TINGGI] Nama pengirim mengaku BCA, domainnya bukan resmi

Nama tampilan bisa ditulis bebas oleh pengirim; yang menentukan asal email adalah domainnya\. Domain gmail\.com bukan domain resmi BCA\.

Bukti: BCA \<bca\.resmi@gmail\.com\>

### [TINGGI] Email meminta data sensitif \(OTP/PIN/password/kartu\)

Bank dan layanan resmi tidak pernah meminta kode OTP, PIN, password, atau nomor kartu lewat email\. Permintaan seperti ini tanda phishing yang sangat kuat — jangan dibalas, jangan diisi di halaman mana pun dari email ini\.

Bukti: buka tautan berikut dan masukkan data kartu serta PIN Anda:

### [TINGGI] Isi email menekan dengan urgensi \(5 frasa\)

Email ini memakai bahasa tekanan agar kamu bertindak tanpa berpikir: "akun anda akan diblokir"; "verifikasi ulang"; "buka tautan berikut"; "dalam 1x24 jam"; "aktivitas mencurigakan"\. Lembaga resmi memberi waktu dan jalur resmi untuk memeriksa, bukan ancaman tenggat\.

Bukti: akun anda akan diblokir; verifikasi ulang; buka tautan berikut; dalam 1x24 jam; aktivitas mencurigakan

### [TINGGI] Domain mirip merek BCA

Domain bca\-aman\.example memakai nama BCA yang ditempel kata lain, tapi bukan domain resmi BCA \(bca\.co\.id, klikbca\.com\)\. Pola khas halaman phishing yang meniru merek\.

Bukti: bca\-aman\.example

### [SEDANG] DKIM tidak meyakinkan \(none\)

Hasil DKIM bukan "pass", jadi domain pengirim belum terbukti asli\. Jangan langsung percaya isi emailnya\.

Bukti: dkim=none

### [SEDANG] Return\-Path berbeda domain dengan From

Balasan gagal\-kirim \(bounce\) diarahkan ke domain lain dari pengirim yang tampil\. Bisa sah untuk layanan kirim massal, tapi juga pola umum email palsu\.

Bukti: From gmail\.com, Return\-Path bca\-aman\.example

### [SEDANG] Reply\-To berbeda domain dengan From

Kalau kamu membalas, balasanmu pergi ke domain lain, bukan ke pengirim yang tampil\. Penipu memakai ini untuk menerima balasan korban tanpa menguasai domain aslinya\.

Bukti: From gmail\.com, Reply\-To bca\-aman\.example

### [SEDANG] Sapaan generik disertai ancaman penutupan akun

Pengirim menyapa secara generik \("Nasabah yang terhormat"\) tanpa menyebut namamu, tapi mengancam akun ditutup/diblokir\. Lembaga resmi yang memegang datamu biasanya menyapa dengan nama\.

Bukti: pada akun BCA Anda\. Akun Anda akan diblokir hari ini juga apabila Anda

---
Dibuat SaringSurel secara offline dari berkas .eml; tidak ada URL yang dibuka dan tidak ada data yang dikirim ke mana pun.
```

Perhatikan titik, tanda hubung, dan kurung siku di teks dari email
ditulis ter-escape (`bca\-aman\.example`): laporan tentang email
phishing tidak boleh ikut membawa tautan klik aktif, tabel yang bisa
dirusak nama berkas, atau karakter penyamaran dari emailnya sendiri.
Kode keluarnya tetap `1` (skor ≥ 50).

### Batch satu folder (`batch`, `--csv`, `--json`)

Untuk memeriksa banyak email sekaligus, taruh berkas `.eml`-nya
langsung di satu folder lalu jalankan `batch`. Keluaran aslinya untuk
folder `contoh/` (berisi dua contoh di atas):

```bash
$ python3 -m saringsurel batch contoh/
phishing-bca.eml: skor 100/100 (tinggi), 10 temuan (6 tinggi, 4 sedang, 0 rendah), 0 lampiran, 1 tautan — Penting: akun BCA Anda akan diblokir hari ini
resmi-bca.eml: skor 0/100 (rendah), 0 temuan (0 tinggi, 0 sedang, 0 rendah), 0 lampiran, 0 tautan — Pemberitahuan pemeliharaan layanan terjadwal

Total: 2 berkas diperiksa, 1 risiko tinggi, 0 galat.
```

Kode keluarnya `1` karena ada email risiko tinggi. Dengan
`--csv hasil.csv`, ringkasan yang sama juga ditulis sebagai CSV
(keluaran teks di atas tetap tampil, ditambah baris
`CSV ditulis ke: hasil.csv`); isi `hasil.csv` untuk contoh ini:

```csv
berkas,pengirim,subjek,tanggal,skor_risiko,tingkat_risiko,jumlah_temuan,temuan_tinggi,temuan_sedang,temuan_rendah,kode_temuan,jumlah_lampiran,jumlah_tautan,status,galat
phishing-bca.eml,BCA <bca.resmi@gmail.com>,Penting: akun BCA Anda akan diblokir hari ini,"Thu, 17 Dec 2026 07:00:00 +0700",100,tinggi,10,6,4,0,auth-spf-gagal;auth-dmarc-gagal;nama-merek-domain-asing;isi-minta-data-sensitif;isi-urgensi;tautan-domain-lookalike;auth-dkim-lemah;return-path-beda;reply-to-beda;isi-sapaan-generik-ancaman,0,1,ok,
resmi-bca.eml,BCA <halo@bca.co.id>,Pemberitahuan pemeliharaan layanan terjadwal,"Thu, 17 Dec 2026 07:00:00 +0700",0,rendah,0,0,0,0,,0,0,ok,
```

Kolom CSV-nya: `berkas`, `pengirim`, `subjek`, `tanggal`,
`skor_risiko`, `tingkat_risiko`, `jumlah_temuan`, `temuan_tinggi`,
`temuan_sedang`, `temuan_rendah`, `kode_temuan` (kode temuan
dipisah `;`), `jumlah_lampiran`, `jumlah_tautan`, `status`
(`ok`/`galat`), dan `galat`. Dengan `--json`, ringkasan yang sama
keluar sebagai JSON (`folder`, `total`, `berhasil`, `galat`,
`dilewati`, `risiko_tinggi`, dan daftar `hasil` per berkas) dan bisa
digabung dengan `--csv`.

Aturan batch-nya:

- Hanya berkas `.eml` (tidak peka huruf besar/kecil, jadi `.EML`
  ikut) yang **langsung** di folder itu; subfolder tidak dijelajahi
  dan berkas non-`.eml` diabaikan. Urutannya deterministik, urut nama.
- Symlink yang menunjuk keluar folder tidak diikuti (dihitung
  sebagai dilewati), supaya batch tidak membaca berkas di luar
  folder yang kamu tunjuk.
- Berkas rusak/bukan email tidak membuat batch berhenti — ia menjadi
  baris `GALAT` (di CSV: `status` `galat` + pesan galatnya), berkas
  lain tetap diperiksa.
- Batas wajar: maksimum **500 berkas** diperiksa per batch dan
  maksimum **50 MiB** per berkas `.eml`; kelebihannya dihitung
  sebagai dilewati (berkas >50 MiB menjadi baris galat), bukan
  diam-diam hilang.
- Ekspor CSV **anti formula-injection**: sel teks dari email
  (pengirim, subjek, nama berkas, pesan galat) yang diawali
  `=`, `+`, `-`, `@`, `|`, atau `%` setelah whitespace apa pun
  (termasuk tab dan NBSP) diberi awalan apostrof, sehingga tidak
  dijalankan sebagai rumus oleh Excel/Google Sheets. Quoting-nya
  memakai modul `csv` standar dan karakter kontrol/bidi dibuang,
  sama seperti laporan Markdown.

## Apa saja yang diperiksa (final: header, autentikasi, isi, tautan, lampiran)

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

### Isi email (Day-2)

Subjek + **semua** bagian teks dan HTML diperiksa (termasuk bagian
kedua dan bagian lampiran teks/HTML — lihat perbaikan audit di bawah):

- **Permintaan data sensitif** — kata kerja permintaan (masukkan,
  kirimkan, berikan, enter, send, …) yang berdekatan dengan OTP, PIN,
  password/kata sandi, CVV, atau nomor kartu → temuan **tinggi**.
  Bank dan layanan resmi tidak pernah meminta itu lewat email.
  Peringatan sah seperti "jangan berikan kode OTP kepada siapa pun"
  dan "tidak pernah meminta PIN" **bukan** permintaan dan tidak
  menjadi temuan.
- **Frasa urgensi/tekanan** Bahasa Indonesia dan Inggris ("akun Anda
  akan diblokir", "verifikasi sekarang", "klik tautan berikut",
  "dalam 1x24 jam", "account suspended", "act now", …): 1–2 frasa →
  **sedang**, 3 frasa atau lebih dalam satu email → **tinggi**.
- **Sapaan generik disertai ancaman penutupan akun** ("Nasabah yang
  terhormat" + akun akan ditutup/diblokir, tanpa menyebut namamu) →
  **sedang**.
- **Subjek berteriak** (huruf kapital semua + banyak tanda seru) →
  **rendah**.

### Tautan di isi email (Day-2)

Semua URL diekstrak dari semua bagian teks & HTML — teks anchor dan
tujuan sebenarnya dibaca terpisah. **Tidak ada URL yang dibuka,
diklik, atau diakses jaringan**; semuanya hanya teks di berkas.

- **Teks anchor beda dari tujuan** (teksnya `www.bca.co.id`, tujuannya
  domain lain) → **tinggi**. Anchor `www.bca.co.id` yang menuju
  subdomain resminya sendiri (mis. `login.bca.co.id`) bukan mismatch.
- **Domain lookalike merek:** merek jadi subdomain domain asing
  (`bca.domain-asing.example`) atau merek ditempel kata lain
  (`bca-aman.example`, `klikbca.example`) → **tinggi**; label persis
  merek tapi bukan domain resmi, dan domain typo 1–2 huruf dari
  domain resmi → **sedang**. Domain resmi dan subdomainnya bersih.
- **Skema berbahaya** (`javascript:`, `data:`, `vbscript:`, `file:`)
  → **tinggi**.
- **URL shortener** (bit.ly, s.id, tinyurl.com, … — tujuan akhir
  tersembunyi), **host alamat IP langsung**, **punycode** (`xn--…`,
  huruf non-Latin yang bisa mirip nama resmi), **tanda `@`** yang
  menyembunyikan host sebenarnya (`https://bca.co.id@domain-asing/`),
  dan tautan mengaku merek menuju **hosting gratisan** → **sedang**.

### Perbaikan audit yang masuk Day-2

Dua putaran audit false-negative diperbaiki dan dikunci unit test:

- **Audit 17 Des 2026:** merek ditempel tanpa spasi di nama pengirim
  (`BankBCA`, `BCAofficial`, `klikBCA`, `myBCA`, `B.C.A`, `BRImo`,
  `MandiriOnline`) kini tertangkap tanpa salah tuduh nama yang mirip
  (Brian, Danamon tetap bersih); parser menyimpan **semua** bagian
  teks/HTML (bukan hanya yang pertama); **semua** alamat Reply-To dan
  Return-Path diperiksa, bukan hanya yang pertama; hasil autentikasi
  `pass` tanpa domain pendamping dicatat sebagai temuan **rendah**
  (bukan bukti aman diam-diam).
- **Audit pagi 18 Des 2026:** merek dengan huruf mirip Unicode
  ("BСA Official" dengan С Kiril), angka (`BCA123`, `BRI2026`),
  dan afiks halo/indonesia/ku (`haloBCA`, `OVOIndonesia`, `DANAku`,
  `GoPayIndonesia`) dari freemail tertangkap — sedangkan Brian,
  Danamon, "Halo" saja, dan "Indonesia" saja tetap skor 0; tautan
  phishing di bagian `text/html` ber-filename/attachment (mis.
  `info.html`) ikut dipindai analisis tautan; peringatan sah "jangan
  berikan kode OTP kepada siapa pun" tidak menjadi temuan permintaan
  data sensitif.

### Lampiran (Day-3)

Setiap lampiran dicatat nama, tipe, ukuran, status inline, dan hash
**SHA-256**-nya (tampil di keluaran teks, JSON, dan tabel laporan
Markdown) — hash itu sidik jari berkasnya, berguna untuk mencocokkan
lampiran yang sama di email lain. Isi lampiran hanya dibaca sebagai
bytes di memori: **tidak pernah dieksekusi, tidak diekstrak ke disk**,
dan arsip hanya didaftar nama isinya **tanpa dekompresi** (aman dari
zip bomb). Yang diperiksa:

- **Ekstensi berbahaya** yang bisa menjalankan kode (`.exe`, `.scr`,
  `.bat`, `.js`, `.vbs`, `.ps1`, `.hta`, `.lnk`, `.iso`, `.apk`, dan
  sejak audit sore 19 Des juga `.xll`, `.one`, `.chm`, `.iqy`/`.slk`,
  `.vhd`/`.vhdx`, `.library-ms`/`.search-ms`,
  `.msix`/`.appx`/`.appxbundle`, `.psm1`/`.psd1`) → **tinggi**.
- **Ekstensi ganda menyamar** (`tagihan.pdf.exe`, termasuk
  `tagihan.pdf .exe` yang disisipi spasi) → **tinggi**.
- **Nama berkas menyamarkan ekstensi:** karakter arah-teks/tak
  terlihat (mis. U+202E yang membalik tampilan nama, sehingga program
  terlihat seperti dokumen) → **tinggi**; ekstensi berbahaya yang
  disembunyikan di akhir nama dengan titik/spasi (`tagihan.exe.`)
  → **tinggi**.
- **Magic bytes vs ekstensi:** tanda tangan awal isi berkas
  dibandingkan dengan ekstensinya — berkas mengaku `.pdf` tapi isinya
  program Windows (MZ/ELF) → **tinggi**, ketidakcocokan lain
  (mis. `.png` berisi PDF) → **sedang**. Lampiran tanpa nama/ekstensi
  yang isinya program → **tinggi**. Sejak audit sore 19 Des, isi
  program MZ/ELF di ekstensi jinak **apa pun** (mis. `video.mp4`
  berisi program) juga temuan **tinggi**, dan halaman HTML aktif
  (form password/skrip/meta refresh) yang menyamar di ekstensi jinak
  (mis. `gambar.png`) juga **tinggi** — berkas gambar asli tetap
  bersih, dan contoh kode di `.txt`/`.md`/`.csv`/`.json`/`.xml`
  tidak salah tuduh.
- **Makro Office:** format yang memang bermakro (`.docm`, `.xlsm`,
  `.pptm`, dan sejak audit malam 19 Des juga `.xlsb` biner Excel)
  → **tinggi**; makro tersembunyi `vbaProject.bin` di
  dalam dokumen yang seharusnya tanpa makro (mis. `.docx`) →
  **tinggi**; penanda makro VBA (`_VBA_PROJECT`, `Macros/VBA`) di
  dokumen Office lama OLE (`.doc`/`.xls`/`.ppt`) → **tinggi**.
- **Arsip berisi berkas berbahaya:** isi `.zip` yang memuat program,
  halaman HTML, berkas pintasan, atau dokumen bermakro → **tinggi**.
  Sejak audit malam 19 Des, isi `.tar` (termasuk `.tgz`/`.tar.gz`/
  `.bz2`/`.xz`) juga didaftar namanya dan zip bersarang satu level
  diperiksa nama isinya. Hanya daftar nama isinya yang dibaca, tanpa
  mengekstrak ke disk. Arsip yang isinya tidak bisa diperiksa —
  `.rar`/`.7z`, zip rusak/terenkripsi, tar rusak — diberi temuan
  **rendah** "isi arsip tidak bisa diperiksa", bukan dianggap bersih
  diam-diam; zip kosong yang sah tetap bersih.
- **SVG berskrip:** gambar `.svg` berisi `<script>`, `javascript:`,
  atau penangan kejadian (`onload=` dsb.) → **tinggi**.
- **Lampiran HTML phishing:** halaman `.html`/`.htm` terlampir
  (sejak audit sore 19 Des termasuk arsip halaman `.mhtml`/`.mht`,
  diperlakukan sama) dinilai dari ekstensi dan isinya, **bukan** tipe MIME yang diklaim
  (jadi `login-bca.html` bertipe `application/octet-stream` tetap
  tertangkap). Berisi kolom password/formulir/skrip/meta refresh
  → **tinggi**; HTML polos tanpa pemicu itu → **sedang**. Tautan di
  dalamnya ikut dipindai analisis tautan.
- **Berkas pintasan** `.url`/`.webloc` (sejak audit sore 19 Des
  termasuk `.website`, pintasan Internet Explorer; sekali klik
  langsung membuka URL di dalamnya): menuju alamat mencurigakan/menyerupai merek,
  shortener, host IP, punycode, atau skema bukan http(s) → **tinggi**;
  menuju alamat biasa → **sedang**; URL-nya tidak terbaca → **rendah**.
  URL di dalamnya juga ikut dipindai analisis tautan.
- **PDF aktif:** PDF berisi JavaScript tertanam (`/JavaScript`, `/JS`)
  atau `/Launch` (menjalankan program lain) → **tinggi**; aksi
  otomatis saat dibuka (`/OpenAction`, `/AA`) atau berkas tertanam
  (`/EmbeddedFile`) → **sedang**. Token ini hanya terlihat bila tidak
  di dalam stream terkompresi, jadi ketiadaannya bukan jaminan PDF
  bersih — tapi keberadaannya tanda bahaya nyata.
- **RTF berobjek tertanam:** `.rtf` berisi `\objdata` → **tinggi**,
  `\objemb` saja → **sedang** (vektor exploit klasik).
- **Email terlampir** (`message/rfc822`, email di dalam email):
  dicatat sebagai temuan **rendah** beserta pengirim dan subjek
  dalamnya; bila pengirim dalamnya mengaku merek dari domain asing
  → **tinggi**.
- **Lampiran sangat besar:** isi lampiran disimpan di memori dengan
  batas 10 MiB; yang lebih besar hanya dianalisis sebagian (bagian
  awalnya) dan dicatat sebagai temuan **rendah**.
- **Logo inline tidak salah tuduh:** gambar inline yang wajar
  (PNG/JPG/GIF/WebP/BMP dengan `Content-Disposition: inline` atau
  Content-ID, mis. logo di tanda tangan email) dibedakan dari
  lampiran sungguhan dan tidak menjadi temuan hanya karena inline.

### Laporan Markdown (Day-3)

Flag `--markdown` mengeluarkan laporan Markdown (pengirim, subjek,
autentikasi, skor, tabel lampiran + SHA-256, daftar tautan, temuan)
yang aman ditempel ke mana pun:

- **Semua teks dari email di-escape** — subjek, pengirim, nama berkas,
  teks anchor, URL, dan bukti temuan — termasuk penanda tautan,
  penekanan, kode, tabel, dan HTML Markdown. Subjek seperti
  `[klik](https://domain-asing.example)` atau nama berkas
  `a|b](https://domain-asing.example).pdf` tampil apa adanya sebagai
  teks, tidak menjadi tautan klik dan tidak merusak tabel.
- Karakter kontrol, bidi (U+202A–202E, U+2066–2069), dan zero-width
  dibuang; baris baru/tab menjadi spasi.
- URL ditulis sebagai teks ter-escape, **bukan** tautan Markdown klik.

### Perbaikan audit yang masuk Day-3

Dua putaran audit false-negative diperbaiki dan dikunci unit test:

- **Audit sore 18 Des 2026:** lampiran teks yang bisa membawa
  tautan/skrip ikut dipindai (`image/svg+xml`, `text/calendar` `.ics`,
  `text/x-vcard` — URL-nya diekstrak, SVG berskrip jadi temuan);
  email terlampir `message/rfc822` kini tercatat dan pengirim
  dalamnya diperiksa (sebelumnya lolos sama sekali); tautan dari
  `<meta http-equiv=refresh>`, `<button>`/`<input formaction>`, dan
  href relatif terhadap `<base href>` kini diekstrak; skema href
  dinormalkan membuang tab/newline/karakter kontrol sebelum dicek
  (jadi `java<TAB>script:` tertangkap); parser menyimpan bytes
  lampiran (batas 10 MiB) untuk magic bytes/hash/makro dan membedakan
  inline dari lampiran sungguhan; cek ekstensi menormalkan nama dulu
  (trailing dot/spasi, bidi U+202E, ekstensi ganda); makro
  `vbaProject.bin` di `.docx` dan program di dalam arsip zip
  tertangkap tanpa dekompresi; laporan Markdown meng-escape semua
  teks email. False-positive dijaga: logo inline PNG dan `.ics`
  undangan resmi ber-URL domain resmi tetap bersih.
- **Audit pagi 19 Des 2026:** lampiran HTML dinilai dari
  ekstensi/isi, bukan tipe MIME yang disamarkan (form/password/
  skrip/meta refresh = tinggi, polos = sedang; HTML lampiran bertipe
  `application/octet-stream` tetap masuk analisis tautan); berkas
  pintasan `.url`/`.webloc` diperiksa URL tujuannya; PDF ber-token
  aktif (`/JavaScript`, `/JS`, `/Launch` tinggi; `/OpenAction`,
  `/AA`, `/EmbeddedFile` sedang); makro tersembunyi di Office OLE
  lama; RTF berobjek tertanam; isi arsip berupa HTML/pintasan/makro
  ikut dianggap berbahaya, bukan cuma program. PDF bersih, `.doc`
  OLE tanpa makro, dan logo inline PNG tetap bersih.

### Perbaikan audit yang masuk Day-4

Tiga putaran audit false-negative diperbaiki dan dikunci unit test:

- **Audit sore 19 Des 2026:** ekstensi berbahaya yang sebelumnya
  lolos tanpa temuan kini tertangkap (`.xll`, `.one`, `.chm`,
  `.iqy`/`.slk`, `.vhd`/`.vhdx`, `.library-ms`/`.search-ms`,
  `.msix`/`.appx`/`.appxbundle`, `.psm1`/`.psd1`); `.mhtml`/`.mht`
  diperlakukan seperti lampiran HTML (form password = tinggi) dan
  `.website` seperti berkas pintasan `.url`; isi program MZ/ELF di
  ekstensi jinak apa pun (mis. `video.mp4`) = temuan tinggi.
  Ekspor CSV dibuat anti formula-injection dan aturan batch (hanya
  `.eml`, symlink keluar tidak diikuti, berkas rusak jadi baris
  galat, batas 500 berkas/50 MiB, kode keluar batch jelas) berasal
  dari audit ini juga.
- **Audit malam 19 Des 2026:** isi `.tar` dan zip bersarang satu
  level kini diperiksa nama isinya (sebelumnya `dokumen.tar` atau
  zip-di-dalam-zip berisi `klik.exe` lolos); `.rar`/`.7z` serta zip
  rusak/terenkripsi ditandai temuan rendah "tidak bisa diperiksa"
  alih-alih bersih diam-diam; `.xlsb` masuk keluarga makro; halaman
  HTML form password yang menyamar sebagai gambar (mis.
  `gambar.png`) tertangkap dari isinya, sedangkan PNG asli tetap
  bersih.
- **Audit pagi 20 Des 2026:** semua teks dari email/nama berkas di
  keluaran teks biasa (`periksa` dan `batch`) kini dibersihkan dari
  karakter kontrol ANSI, baris baru, dan bidi, sehingga subjek atau
  nama berkas jahat tidak bisa menyuntik terminal atau memalsukan
  baris ringkasan/total; JSON tetap terstruktur (kontrol ter-escape
  oleh `json.dumps`); sel CSV yang diawali whitespace Unicode
  seperti NBSP lalu `=2+5` juga diberi awalan apostrof. Subjek
  Bahasa Indonesia yang sah tidak berubah.

### Skor risiko

Tiap temuan punya bobot menurut tingkatnya: **rendah 5, sedang 15,
tinggi 30**. Skor risiko adalah jumlah bobot semua temuan, dibatasi
maksimum 100. Ambangnya: skor **≥ 20** = risiko sedang, **≥ 50** =
risiko tinggi, di bawah 20 = rendah.

## Batasan (jujur)

- **Skor rendah bukan jaminan aman.** Skor 0 berarti "tidak ada tanda
  pemalsuan pada header, isi, tautan, dan lampiran yang diperiksa",
  bukan "email ini pasti asli". Tetap jangan klik tautan atau buka
  lampiran dari email yang tidak kamu harapkan, dan hubungi
  bank/e-wallet lewat kanal resmi bila ragu.
- **Lampiran besar dianalisis sebagian.** Isi lampiran disimpan di
  memori dengan batas 10 MiB; lampiran yang lebih besar hanya
  diperiksa bagian awalnya (dicatat sebagai temuan rendah), jadi
  makro/program yang tersembunyi jauh di belakangnya bisa terlewat.
  Arsip juga hanya didaftar nama isinya tanpa dekompresi, dan token
  aktif PDF di dalam stream terkompresi tidak terlihat.
- **Isi `.rar`/`.7z` tidak bisa diperiksa** (pustaka standar Python
  tidak bisa membacanya) — keduanya ditandai temuan rendah, jadi
  perlakukan lampiran seperti itu dengan ekstra hati-hati. Zip
  bersarang hanya diperiksa satu level, dan batch hanya memeriksa
  maksimum 500 berkas `.eml` (masing-masing maksimum 50 MiB) langsung
  di satu folder, tanpa subfolder.
- **Tidak ada URL yang dibuka/diklik dan tidak ada lampiran yang
  dieksekusi.** Analisis tautan murni membaca teks URL-nya dan
  analisis lampiran murni membaca bytes-nya; SaringSurel tidak tahu
  isi halaman tujuan tautan dan tidak memeriksa reputasi domain ke
  layanan mana pun.
- Hasil autentikasi ditafsirkan dari catatan server penerima di dalam
  berkas; SaringSurel tidak memverifikasi ulang SPF/DKIM/DMARC ke DNS.
- Daftar merek dan domain resminya masih sebagian dan bisa
  diperluas; merek di luar daftar tidak tertangkap pemeriksaan
  nama pengirim/lookalike.

## Menjalankan test

```bash
python3 -m unittest discover -s tests -v
```

Saat ini ada **118 test** (parser `.eml`, analisis header/autentikasi
termasuk keselarasan domain, analisis tautan & isi, analisis
lampiran & laporan Markdown, mode batch & ekspor CSV, regresi audit
17–20 Des 2026, dan CLI gabungan), semuanya memakai `unittest` dari
pustaka standar.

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

## Checklist Day-2

- [x] Perbaikan audit 17 Des: merek ditempel tanpa spasi tertangkap
      tanpa salah tuduh Brian/Danamon; semua bagian teks/HTML
      disimpan; semua Reply-To/Return-Path diperiksa; auth `pass`
      tanpa domain pendamping = temuan rendah
- [x] Perbaikan audit pagi 18 Des: merek huruf mirip Unicode/angka/
      afiks halo-indonesia-ku; bagian HTML lampiran ikut dipindai
      tautannya; peringatan jangan berikan OTP bukan permintaan
- [x] Modul analisis tautan: anchor mismatch, lookalike merek
      (subdomain asing, merek ditempel, typo), shortener, host IP,
      punycode, skema `javascript:`, URL bertanda `@`
- [x] Modul analisis isi: frasa urgensi ID/EN, permintaan OTP/PIN,
      sapaan generik berancaman, subjek berteriak
- [x] CLI menggabungkan header + isi + tautan (teks & JSON memuat
      daftar tautan), skor gabungan
- [x] Unit test tautan & isi + regresi audit (66 test total)
- [x] README Day-2 dengan contoh keluaran asli yang dijalankan ulang

## Checklist Day-3

- [x] Perbaikan audit sore 18 Des: lampiran teks SVG/.ics/vCard
      dipindai; email terlampir `message/rfc822` tercatat + pengirim
      dalamnya diperiksa; tautan meta refresh/base href/formaction;
      skema berkarakter kontrol dinormalkan; parser menyimpan bytes
      lampiran (batas 10 MiB) + bedakan inline; nama lampiran
      dinormalkan (trailing dot/spasi, bidi, ekstensi ganda); makro
      `vbaProject.bin` di `.docx` dan isi arsip tanpa dekompresi
- [x] Perbaikan audit pagi 19 Des: lampiran HTML walau tipe MIME
      disamarkan; berkas pintasan `.url`/`.webloc`; PDF
      ber-JavaScript/`/OpenAction`; makro Office OLE lama; RTF
      berobjek tertanam; isi arsip HTML/pintasan/makro
- [x] Modul analisis lampiran: ekstensi berbahaya/ganda, magic bytes
      vs ekstensi, SHA-256, makro Office, arsip berisi
      program/HTML/pintasan, SVG berskrip, logo inline tidak salah
      tuduh
- [x] Laporan Markdown ter-escape + flag `--markdown` (URL bukan
      tautan klik, `--json` + `--markdown` ditolak)
- [x] CLI menggabungkan header + isi + tautan + lampiran (teks, JSON,
      dan Markdown memuat lampiran + SHA-256)
- [x] Unit test lampiran & laporan + regresi audit (96 test total)
- [x] README Day-3 dengan contoh keluaran asli yang dijalankan ulang

## Checklist Day-4

- [x] Perbaikan audit sore 19 Des: ekstensi berbahaya baru
      (`.xll`/`.one`/`.chm`/`.iqy`/`.slk`/`.vhd`/`.vhdx`/
      `.library-ms`/`.search-ms`/`.msix`/`.appx`/`.appxbundle`/
      `.psm1`/`.psd1`); `.mhtml`/`.mht` seperti lampiran HTML;
      `.website` seperti pintasan; program MZ/ELF di ekstensi jinak
      apa pun = tinggi; HTML aktif menyamar di ekstensi jinak
- [x] Perbaikan audit malam 19 Des: isi tar dan zip bersarang satu
      level diperiksa; `.rar`/`.7z` dan arsip rusak/terenkripsi =
      temuan rendah tidak-terbaca; `.xlsb` keluarga makro
- [x] Perbaikan audit pagi 20 Des: teks email/nama berkas di keluaran
      teks dibersihkan dari ANSI/baris baru/bidi; CSV anti
      formula-injection termasuk awalan NBSP
- [x] Modul batch folder: hanya `.eml` langsung di folder, symlink
      keluar tidak diikuti, berkas rusak jadi baris galat, urutan
      deterministik, batas 500 berkas/50 MiB
- [x] Ekspor CSV anti formula-injection (`= + - @ | %` setelah
      whitespace diberi awalan apostrof, quoting modul `csv`,
      kontrol/bidi dibuang)
- [x] CLI `batch FOLDER [--csv berkas.csv] [--json]` dengan kode
      keluar 1 (ada risiko tinggi) / 0 (bersih) / 2 (folder/berkas
      bermasalah)
- [x] Unit test batch, CSV & regresi audit 19–20 Des (118 test total)
- [x] README final Day-4 dengan contoh keluaran asli yang dijalankan
      ulang (periksa phishing skor 100 exit 1, resmi skor 0 exit 0,
      batch folder `contoh/`)
- [x] Versi 0.2.0 konsisten (pyproject, `saringsurel/__init__.py`,
      README, `--version`)

## Roadmap

Selesai. Day-1 (header & autentikasi), Day-2 (isi & tautan), Day-3
(lampiran & laporan Markdown), dan Day-4 (batch folder, ekspor CSV,
dokumentasi final, versi 0.2.0) semuanya sudah terwujud — tidak ada
roadmap lanjutan yang dijanjikan di repo ini.

## Lisensi

MIT — lihat berkas [LICENSE](LICENSE).
