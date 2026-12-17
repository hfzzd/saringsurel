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
    """Metadata satu lampiran (isi tidak disimpan di model Day-1)."""

    nama: str = ""
    tipe: str = ""
    ukuran: int = 0

    def ke_dict(self):
        return {"nama": self.nama, "tipe": self.tipe, "ukuran": self.ukuran}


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
