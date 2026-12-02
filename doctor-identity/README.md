# Doctor Identity Kit

Identitas plague doctor untuk keluarga tools Doctor. Folder ini bisa disalin
utuh ke project lain. Nama tool dan versi dicetak terpisah dari gambar.

| File | Fungsi |
| --- | --- |
| `doctor-small.txt` | Alternatif kecil: 38 kolom × 19 baris |
| `doctor-medium.txt` | Alternatif medium: 52 kolom × 26 baris |
| `doctor-default.txt` | Banner aktif RouteDoctor: 68 kolom × 34 baris |
| `doctor-large.txt` | Versi besar yang sudah disetujui: 76 kolom × 38 baris |
| `doctor-source.png` | Gambar sumber asli |
| `generate.py` | Konversi gambar sumber menjadi ASCII |
| `brand.rs` | Renderer Rust dengan `include_str!`; dipakai RouteDoctor |
| `brand.go` | Renderer Go dengan artwork default yang di-embed |
| `ARTWORK.md` | Prompt dan penjelasan teknik pembuatan |
| `IMPLEMENTATION.md` | Panduan pemasangan untuk tool lain |

Ukuran di atas adalah ukuran grid sebelum whitespace di tepi dipangkas.
Versi kecil memakai setengah lebar dan setengah tinggi versi besar, sehingga
proporsi gambar tetap sama. Versi besar disimpan tanpa perubahan.

## Membuat ulang ASCII

Pillow hanya dibutuhkan saat mengonversi gambar, bukan saat tool dijalankan.
Contoh menyiapkan environment development:

```sh
python3 -m venv /tmp/doctor-art-env
/tmp/doctor-art-env/bin/python -m pip install Pillow
/tmp/doctor-art-env/bin/python doctor-identity/generate.py
```

Perintah terakhir membuat ulang keempat ukuran dari `doctor-source.png`.
Lokasi sumber dan output standar mengikuti folder script, sehingga script
bisa dijalankan dari direktori mana pun.

Untuk ukuran lain, jalankan dari root project:

```sh
/tmp/doctor-art-env/bin/python doctor-identity/generate.py \
  --width 44 --output doctor-identity/doctor-custom.txt
```

Generator menjaga rasio gambar dengan asumsi sel terminal memiliki tinggi dua
kali lebarnya. Background yang hampir hitam dibersihkan, detail diberi koreksi
gamma, lalu luminansinya dipetakan ke karakter ` .,:;clodxkO0KXNMW`.
Hasilnya ASCII murni tanpa ANSI escape sequence.

Untuk melihat aset tanpa menjalankan tool:

```sh
cat doctor-identity/doctor-small.txt
cat doctor-identity/doctor-large.txt
```

Lanjut ke [panduan implementasi](IMPLEMENTATION.md) untuk memasangnya di tool lain.
