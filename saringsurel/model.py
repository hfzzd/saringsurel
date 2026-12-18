"""Model data SaringSurel: surel hasil parse dan temuan analisis."""

from dataclasses import dataclass, field

# Bobot tiap tingkat temuan untuk skor risiko 0-100.
BOBOT = {"rendah": 5, "sedang": 15, "tinggi": 30}


@dataclass
class Alamat:
    """Satu alamat email beserta nama tampilannya."""

    nama: str = ""
    alamat: str = ""

    @property
    def domain(self):
        if "@" not in self.alamat:
            return ""
        return self.alamat.rsplit("@", 1)[1].strip().lower().strip(".")

    def __str__(self):
        if self.nama and self.alamat:
            return "%s <%s>" % (self.nama, self.alamat)
        return self.alamat or self.nama or "(kosong)"

    def ke_dict(self):
        return {"nama": self.nama, "alamat": self.alamat, "domain": self.domain}


@dataclass
class Lampiran:
    """Satu lampiran beserta isinya (dibatasi parser, lihat parser.py).

    data hanya untuk analisis offline (magic bytes, hash, makro);
    tidak pernah dieksekusi atau diekstrak ke disk.
    inline=True untuk bagian sebaris (mis. logo cid:) agar tidak
    disamakan dengan lampiran sungguhan.
    """

    nama: str = ""
    tipe: str = ""
    ukuran: int = 0
    data: bytes = b""
    inline: bool = False
    terpotong: bool = False  # data dipotong batas ukuran parser

    @property
    def sha256(self):
        if not self.data or self.terpotong:
            return ""
        import hashlib
        return hashlib.sha256(self.data).hexdigest()

    def ke_dict(self):
        return {"nama": self.nama, "tipe": self.tipe,
                "ukuran": self.ukuran, "inline": self.inline,
                "sha256": self.sha256}


@dataclass
class Surel:
    """Email hasil parse berkas .eml, siap dianalisis."""

    pengirim: Alamat = field(default_factory=Alamat)
    penerima: list = field(default_factory=list)      # list[Alamat]
    balas_ke: Alamat = field(default_factory=Alamat)  # Reply-To pertama
    balas_ke_semua: list = field(default_factory=list)  # semua Reply-To
    return_path: Alamat = field(default_factory=Alamat)
    return_path_semua: list = field(default_factory=list)
    subjek: str = ""
    tanggal: str = ""                                  # header Date mentah
    message_id: str = ""
    diterima: list = field(default_factory=list)       # header Received, urut berkas
    autentikasi: list = field(default_factory=list)    # Authentication-Results mentah
    isi_teks: str = ""   # bagian text/plain pertama (kompatibilitas)
    isi_html: str = ""   # bagian text/html pertama (kompatibilitas)
    isi_teks_semua: list = field(default_factory=list)  # semua text/plain
    isi_html_semua: list = field(default_factory=list)  # semua text/html
    # Teks lampiran yang bisa membawa tautan/skrip: SVG, .ics, vCard.
    isi_lain_semua: list = field(default_factory=list)
    # Email di dalam email (message/rfc822): [{"pengirim": Alamat,
    # "subjek": str}] agar pengirim dalamnya ikut diperiksa.
    surel_dalam: list = field(default_factory=list)
    lampiran: list = field(default_factory=list)       # list[Lampiran]
    header: list = field(default_factory=list)         # list[(nama, nilai)]


@dataclass
class Temuan:
    """Satu indikator risiko yang ditemukan pada surel."""

    kode: str
    tingkat: str  # rendah | sedang | tinggi
    judul: str
    penjelasan: str
    bukti: str = ""

    @property
    def bobot(self):
        return BOBOT.get(self.tingkat, 0)

    def ke_dict(self):
        return {
            "kode": self.kode,
            "tingkat": self.tingkat,
            "judul": self.judul,
            "penjelasan": self.penjelasan,
            "bukti": self.bukti,
        }


def skor_risiko(temuan):
    """Skor 0-100 dari daftar temuan (jumlah bobot, dipotong 100)."""
    return min(100, sum(t.bobot for t in temuan))


def tingkat_risiko(skor):
    if skor >= 50:
        return "tinggi"
    if skor >= 20:
        return "sedang"
    return "rendah"
