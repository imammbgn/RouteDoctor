# Rencana fitur RouteDoctor

Status: usulan pengembangan, bukan daftar fitur yang sudah diimplementasikan.
Basis saat ini: porting Rust RouteDoctor 0.3.0 dari Go 0.2.3, native TLS + SOCKS5 TCP, satu pivot per proses.

## Kemampuan dasar yang perlu dikejar

| Kemampuan | Referensi | Kondisi RouteDoctor |
| --- | --- | --- |
| Reverse SOCKS TCP | Chisel | Sudah ada |
| Autentikasi dan verifikasi fingerprint | Chisel / Ligolo-ng | Sudah ada token dan pin TLS; protokol berbeda |
| TUN + route ke subnet | Ligolo-ng | Belum ada |
| Heartbeat, reconnect, pemulihan listener | Chisel / Ligolo-ng | Belum ada |
| Multiplex beberapa stream pada satu transport | Chisel / Ligolo-ng | Belum ada; sekarang satu TLS data connection per stream |
| TCP port forwarding dan listener pada pivot | Chisel / Ligolo-ng | Belum ada |
| UDP | Chisel / Ligolo-ng | Belum ada |
| ICMP echo melalui TUN | Ligolo-ng | Belum ada; bukan janji transparansi raw packet |
| Beberapa sesi pivot dan pemilihan sesi | Ligolo-ng | Belum ada |
| Profil konfigurasi dan setup interaktif | Referensi UX Ligolo-ng | Belum ada |

UDP port forwarding Chisel dan SOCKS5 UDP ASSOCIATE adalah kemampuan berbeda.
Catatan rilis yang ditinjau menyebut `udpsocks` pada 1.13.0 sebagai prerelease;
SOCKS `socks` lama tetap TCP-only. Jangan menyamakan semua versi/protokol.

Sumber: [Ligolo-ng](https://github.com/nicocha30/ligolo-ng#features),
[routing Ligolo-ng](https://docs.ligolo.ng/Quickstart/),
[Chisel](https://github.com/jpillora/chisel#features),
[rilis Chisel](https://github.com/jpillora/chisel/releases).

## Kandidat pembeda yang berguna

Ide berikut adalah rekomendasi produk. Tinjauan README dan issue tidak membuktikan
bahwa kemampuan serupa sama sekali tidak ada di kedua proyek atau ekosistemnya.

| Fitur | Masalah operator | Implementasi yang direncanakan | Bukti keberhasilan |
| --- | --- | --- | --- |
| Bukti jalur per koneksi | Target juga bisa diakses langsung lewat VPN | ID request yang sama di attack/pivot; hostname pivot, source socket aktual, destination, hasil dial, byte count | Request berkorelasi di dua sisi dan pertukaran data; tetap bedakan dari capture independen |
| Diagnosis per tahap | Connected tetapi aplikasi gagal | Status kontrol, TLS, data, SOCKS, DNS pivot, dial destination dan respons aplikasi dipisah | Tahap gagal dan hasil pemeriksaan tercatat; timeout bukan otomatis firewall |
| Perbaikan dengan verifikasi | Operator mengulang setup tanpa tahu berhasil atau belum | Catat keadaan awal, pilih tindakan sesuai sebab, terapkan, ulangi probe, rollback jika gagal | Pemeriksaan setelah tindakan berhasil, perubahan tercatat |
| Analisis route VPN | Subnet VPN dan subnet pivot bertumpuk | Tampilkan hasil route lookup, prefix, metric dan interface; preview perubahan dan lindungi alamat kontrol | Tujuan memilih interface yang dimaksud dan kontrol tetap tersambung |
| Bandingkan DNS dari dua sisi | Nama sama mengarah ke IP berbeda | Resolusi Linux dan Windows ditampilkan berdampingan, termasuk IP yang dipakai dial | Operator bisa melihat perbedaan dan memilih resolusi pivot secara eksplisit |
| Probe aplikasi | TCP connect berhasil tetapi service gagal | Probe HTTP/TLS/DNS yang dipilih operator, tanpa kredensial secara default | Hasil TCP, TLS, dan respons protokol tidak digabung menjadi satu status |
| Bandingkan kondisi sebelum/sesudah gagal | Tunnel berhenti setelah VPN atau interface berubah | Snapshot terbatas interface/route/resolver, lalu tampilkan diff | Perubahan yang berkaitan dengan kegagalan terlihat; hubungan sebab tetap perlu pengujian |
| Pemeriksa aplikasi SOCKS | Aplikasi bypass proxy atau memakai metode yang tidak didukung | Validasi profil ProxyChains yang dipilih, pengecualian localnet/NO_PROXY, dan request uji eksplisit | Uji tercatat benar-benar masuk listener RouteDoctor; jangan mengklaim bisa mengaudit semua aplikasi |
| Pemeriksa resource | Banyak koneksi memicu kehabisan socket/file descriptor | Batas concurrent stream, antrean, timeout, statistik resource dan backpressure | Beban melebihi batas menghasilkan error jelas tanpa mematikan sesi |
| MTU/payload diagnosis | Request kecil lancar, transfer besar macet | Setelah TUN tersedia, uji payload terkontrol pada responder lab yang mendukungnya | Bandingkan ukuran dan hasil; jangan menyimpulkan MTU dari satu HTTP timeout |
| Pembersihan state | Route/listener lama tertinggal | Simpan daftar resource milik sesi; cleanup idempotent dan perintah pemulihan state | Tidak ada resource milik RouteDoctor yang tersisa setelah cleanup |
| Laporan troubleshooting | Error sulit direproduksi | Timeline, versi kedua peer, lapisan gagal, hasil probe dan tindakan, ekspor Markdown/JSON | Laporan cukup untuk mengulang pemeriksaan, token dan rahasia disensor |

### Batas perbaikan otomatis

- Otomatis: retry koneksi sementara, memulihkan listener/interface milik sesi,
  menghapus resource RouteDoctor yang sudah terverifikasi stale.
- Route/operator state yang sudah ada: tampilkan perubahan yang akan diterapkan
  dan sediakan rollback; jangan menimpa route VPN secara diam-diam.
- Alamat salah: sarankan alamat berdasarkan interface dan hasil reachability;
  perpindahan alamat perlu verifikasi identitas peer yang tetap benar.
- Fingerprint berubah: laporkan; jangan mematikan pinning atau otomatis menerima
  sertifikat baru untuk membuat status menjadi hijau.
- Firewall, service mati, dan credential aplikasi: beri diagnosis berdasarkan
  bukti serta langkah operator; jangan mengklaim bisa memperbaiki semuanya lokal.

## Contoh flow yang diinginkan

```text
[REQUEST 42] target=10.1.2.182:80
[OK] control TLS + authenticated pivot session
[OK] pivot=WIN-6DE9G1EFEB9 source=10.1.2.149:<ephemeral-port>
[OK] pivot destination TCP connect
[OK] SOCKS request accepted; bytes relayed
[INFO] correlated pivot evidence; external packet capture not performed
```

Contoh ini adalah rancangan, bukan output versi sekarang.

## Urutan kerja yang disarankan

1. Tutup uji lab SOCKS saat ini dengan bukti jalur; tambahkan korelasi koneksi,
   source socket, dan diagnosis terstruktur. Ini langsung menjawab masalah lab.
2. Tambahkan heartbeat/reconnect beserta tes pemutusan koneksi; koneksi TCP
   aplikasi yang terputus tidak dijanjikan tersambung kembali secara transparan.
3. Tambahkan TUN Linux dan analisis route, termasuk konflik VPN dan cleanup.
4. Multiplexing, TCP forwards, multi-session, lalu UDP/ICMP sebagai pekerjaan terpisah.
5. Perbaikan transaksional, probe aplikasi, dan laporan yang memanfaatkan bukti
   dari tahap-tahap sebelumnya.

## Laporan upstream sebagai bahan uji

- [Ligolo-ng issue #178](https://github.com/nicocha30/ligolo-ng/issues/178): laporan
  interface macOS terbuat tetapi route gagal. Berguna sebagai skenario state
  parsial; bukan bukti bahwa semua versi/platform masih mengalami bug itu.
- [Chisel issue #373](https://github.com/jpillora/chisel/issues/373): laporan lama
  `too many open files` saat memakai port scanner. Berguna untuk rancangan batas resource.
- [Chisel TASKS](https://github.com/jpillora/chisel/blob/master/TASKS.md) mencatat
  masalah keepalive tanpa timeout sebagai closed; jangan mengiklankannya sebagai
  kekurangan yang belum diperbaiki. Uji dead-connection detection tetap penting.
