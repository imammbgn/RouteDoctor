# Memasang identitas Doctor ke tool lain

Salin folder `doctor-identity/` ke root project baru. ASCII dan gambar sumber
bersifat generik; ganti nama produk dan versi saat mencetak banner.

## Rust: satu binary tanpa dependency runtime

Folder ini menyediakan `brand.rs`, dengan teks yang masuk ke executable melalui
`include_str!`. Untuk entrypoint `src/main.rs`, gunakan:

```rust
#[path = "../doctor-identity/brand.rs"]
mod doctor_brand;

fn main() {
    if std::env::var("PORTDOCTOR_NO_BANNER").as_deref() != Ok("1") {
        let _ = doctor_brand::print_banner(
            &mut std::io::stderr().lock(),
            "PortDoctor",
            env!("CARGO_PKG_VERSION"),
        );
    }
}
```

Ganti nama produk dan environment variable sesuai tool. Untuk memilih ukuran
lain, ganti `include_str!("doctor-default.txt")` di `brand.rs` lalu build ulang:

```sh
cargo build --release
```

Kirim executable hasil build saja. File `.txt`, `.png`, Python, dan Pillow tidak
diperlukan di mesin pengguna. RouteDoctor memakai helper ini hanya pada mode attack.

## Go: satu binary tanpa file tambahan

Folder ini sudah menyediakan package `brand` melalui `brand.go`.
File `doctor-default.txt` akan masuk ke executable melalui `go:embed`.

Jika `go.mod` project baru berisi `module example.com/mytool`, gunakan:

```go
package main

import (
    "os"

    doctorbrand "example.com/mytool/doctor-identity"
)

func main() {
    if os.Getenv("PORTDOCTOR_NO_BANNER") != "1" {
        _ = doctorbrand.Print(os.Stderr, "PortDoctor", "0.1.0")
    }
    // Jalankan CLI tool di sini.
}
```

Ganti `example.com/mytool` dengan module dari `go.mod` milik project tersebut.
Ganti `PortDoctor`, versi, dan nama environment variable sesuai tool.
Untuk memakai versi besar, ubah `//go:embed doctor-default.txt` dalam `brand.go`
menjadi `//go:embed doctor-large.txt`, lalu build ulang.

```sh
go build -o portdoctor .
./portdoctor
```

Tidak perlu Python, Pillow, gambar PNG, atau converter di mesin pengguna.
Ketika distribusi binary, cukup kirim executable hasil build.

## Python

Contoh ini mengasumsikan file CLI berada langsung di root project,
bersebelahan dengan folder `doctor-identity/`:

```python
import os
import sys
from pathlib import Path

def print_banner(product: str, version: str) -> None:
    if os.environ.get("PORTDOCTOR_NO_BANNER") == "1":
        return
    asset = Path(__file__).resolve().parent / "doctor-identity/doctor-small.txt"
    art = asset.read_text(encoding="ascii")
    print(f"\n{art}\n  {product} {version}\n", file=sys.stderr)

print_banner("PortDoctor", "0.1.0")
```

Sertakan file ASCII saat mendistribusikan script atau package Python. Jika
CLI dipindahkan ke subfolder, sesuaikan lokasi `asset` terhadap `__file__`.

## Node.js (ES modules)

Contoh untuk entrypoint `.mjs` di root project:

```js
import { readFileSync } from "node:fs";

function printBanner(product, version) {
  if (process.env.PORTDOCTOR_NO_BANNER === "1") return;
  const art = readFileSync(
    new URL("./doctor-identity/doctor-small.txt", import.meta.url),
    "ascii",
  );
  process.stderr.write(`\n${art}\n  ${product} ${version}\n\n`);
}

printBanner("PortDoctor", "0.1.0");
```

Sertakan file ASCII dalam package distribusi. Path mengikuti lokasi entrypoint.

## Perilaku terminal

- Cetak banner ke `stderr` agar hasil `stdout` tetap mudah dipakai dalam pipe.
- Untuk proses native Windows melalui WinRM, pertimbangkan `stdout` atau
  sembunyikan banner: output `stderr` bisa dibungkus sebagai error PowerShell.
- Sediakan environment variable atau opsi CLI untuk menyembunyikan banner.
- Gunakan font monospace. Aset memakai ASCII murni sehingga tidak perlu font Braille.
- Versi kecil membutuhkan ruang 38 kolom; hindari padding tambahan berlebihan.
- Regenerasi gambar dilakukan saat development. Tool cukup membaca atau
  meng-embed teks yang sudah jadi.
