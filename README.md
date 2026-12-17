# Laporan Praktikum Lab 7 — DevSecOps

**Modul 6 · Pertemuan ke-12 · DevOps (MK40) · Sub-CPMK721**

Program Studi S1 Teknologi Informasi, Universitas Pendidikan Nasional

Pada [pengujian akhir di `main`](https://github.com/bliDedok/campus-event-gateway/actions/runs/49989533625), ketiga gerbang keamanan lulus. Gitleaks tidak menemukan kredensial pada rentang commit yang diperiksa. Semgrep menjalankan 290 aturan tanpa temuan. Trivy tidak menemukan kerentanan HIGH atau CRITICAL dengan perbaikan yang tersedia pada image akhir.

## 1. Identitas praktikan dan repositori audit

| Komponen | Keterangan |
| --- | --- |
| Nama | I Made Dedy Wanditya |
| NIM | 42430042 |
| Tanggal pengujian | 17 Desember 2026 |
| Repositori | [bliDedok/campus-event-gateway](https://github.com/bliDedok/campus-event-gateway) |
| Aplikasi | Campus Event & Seminar Registration Gateway, API pendaftaran seminar berbasis FastAPI |
| Image | `campus-event-gateway:v1.0.0` |
| Instrumen | Gitleaks 8.24.3, Trivy 0.70.0 untuk filesystem dan image, serta Semgrep SAST |
| Versi yang diaudit | [`a422bc4`](https://github.com/bliDedok/campus-event-gateway/commit/a422bc41836080092c8c75795742c14cd9697062) setelah penggabungan [PR #3](https://github.com/bliDedok/campus-event-gateway/pull/3) |

[Workflow GitHub Actions](.github/workflows/devsecops.yml) berjalan saat ada `push` ke `main` atau *pull request* (PR) yang menargetkan `main`. Gate 1 dan Gate 2 berjalan paralel. Melalui `needs`, Gate 3 menunggu keduanya lulus sebelum membangun image.

| Gerbang | Objek yang diperiksa | Kondisi gagal |
| --- | --- | --- |
| Gate 1 · Gitleaks | Perubahan dalam riwayat Git, dengan aturan bawaan dan [aturan token UNDIKNAS](.gitleaks.toml) | Gitleaks mengenali pola kredensial. |
| Gate 2 · Trivy FS dan Semgrep | Dependensi dan konfigurasi proyek, lalu kode Python di [`app/`](app/) | Trivy FS menemukan masalah HIGH atau CRITICAL, atau Semgrep melaporkan temuan dengan `--error`. |
| Gate 3 · Trivy Image | Paket sistem operasi dan pustaka Python yang terpasang dalam image | Ada kerentanan HIGH atau CRITICAL yang lolos filter `ignore-unfixed`. Trivy mengembalikan kode keluar 1. |

## 2. Analisis konseptual DevSecOps dan troubleshooting

### 2.1 Konsep Shift-Left Security

Pada praktikum ini saya memeriksa keamanan sejak perubahan masih berada di cabang pengujian. Ketika Gitleaks mendeteksi kunci tiruan pada PR #1, GitHub Actions melewati Gate 3. Saya dapat menelusuri temuan ke berkas, baris, dan commit terkait tanpa membangun image dari perubahan tersebut.

Jika masalah baru diketahui di produksi, tim juga harus menelusuri layanan yang terdampak dan mengganti image yang sudah digunakan. Khusus kredensial asli, mengunggahnya ke repositori publik sudah menimbulkan risiko meskipun PR belum digabungkan. Tindakan pertama ialah mencabut atau merotasi kredensial dan memeriksa riwayat penggunaannya, kemudian membersihkan riwayat Git yang terdampak.

### 2.2 Klasifikasi CVSS dan perbaikan image

Menurut [CVSS v3.1 dari FIRST](https://www.first.org/cvss/v3.1/specification-document#Qualitative-Severity-Rating-Scale), HIGH memiliki skor 7,0–8,9 dan CRITICAL 9,0–10,0. Skor menunjukkan tingkat keparahan teknis. Untuk menentukan prioritas perbaikan, saya juga perlu melihat paket yang terpasang dan apakah aplikasi memakai fungsi yang terdampak.

Pada [run #8](https://github.com/bliDedok/campus-event-gateway/actions/runs/49977428861), saya menguji `python:3.8.5-buster`. Trivy mengenali Debian 10.5 dan memperingatkan bahwa distribusi itu sudah tidak mendapat dukungan keamanan. Hasil JSON mencakup dua kelompok paket.

| Kelompok paket | HIGH | CRITICAL | Total temuan |
| --- | ---: | ---: | ---: |
| Debian 10.5 | 1.160 | 147 | 1.307 |
| Python | 8 | 1 | 9 |
| **Total** | **1.168** | **148** | **1.316** |

Angka **1.307** pada SC-03 hanya mencakup Debian. Setelah menambahkan 9 temuan Python, saya menghitung **1.316 temuan pada paket dan 652 ID CVE unik** dari kedua bagian `Results` dalam JSON. Satu CVE dapat muncul pada beberapa paket. Contohnya, CVE-2022-32221 tercatat pada `curl` dan beberapa paket `libcurl`.

| Contoh pada paket `curl` | Skor CVSS v3.1 dalam JSON | Dampak yang relevan |
| --- | --- | --- |
| [CVE-2020-8169](https://curl.se/docs/CVE-2020-8169.html) | 7,5 · HIGH | Dalam kondisi pengalihan HTTP tertentu, sebagian kata sandi dapat ikut terkirim melalui permintaan DNS. |
| [CVE-2022-32221](https://curl.se/docs/CVE-2022-32221.html) | 9,8 · CRITICAL | Saat konfigurasi transfer PUT dipakai kembali untuk POST, libcurl dapat mengirim data yang keliru atau mengakses memori yang sudah dibebaskan. |

Kedua skor di atas berasal dari kolom `CVSS.nvd.V3Score` pada laporan. [Trivy dapat memakai penilaian vendor](https://trivy.dev/docs/v0.70/guide/scanner/vulnerability/) sesuai sumber data paket. Temuan menunjukkan keberadaan versi terdampak di dalam image. Praktikum ini tidak menguji eksploitasi terhadap layanan.

Pada [commit perbaikan `d3c20b3`](https://github.com/bliDedok/campus-event-gateway/commit/d3c20b3), saya memulihkan [Dockerfile](Dockerfile) ke `python:3.12-slim`, mengaktifkan kembali pembaruan paket Debian dengan `apt-get update` dan `apt-get upgrade -y`, serta mengembalikan [FastAPI](requirements.txt) dari 0.115.0 ke 0.168.1. Versi Starlette yang terpasang berubah dari 0.38.6 menjadi 1.10.0. Karena saya mengubah beberapa komponen sekaligus, penurunan temuan mencerminkan gabungan perbaikan tersebut.

Pada [run #9](https://github.com/bliDedok/campus-event-gateway/actions/runs/49979164757), Trivy mengenali Debian 13.8 dan tidak melaporkan temuan yang memenuhi ambang Gate 3. Hasil ini berlaku untuk waktu pemindaian dan [filter yang digunakan](https://trivy.dev/docs/v0.70/guide/configuration/filtering/). Kerentanan dengan tingkat lebih rendah atau tanpa perbaikan tersedia berada di luar hitungan.

### 2.3 Penyelesaian tiga kasus troubleshooting

#### 1. Mengapa Gitleaks dapat melewatkan kredensial pada commit sebelumnya?

Secara bawaan, [`actions/checkout`](https://github.com/actions/checkout#usage) hanya mengambil satu commit. Jika token masuk pada commit pertama lalu dihapus pada commit berikutnya, pemeriksaan salinan terakhir saja dapat kehilangan bukti penambahannya. Gate 1 memakai `fetch-depth: 0` agar riwayat tersedia di runner. Gitleaks kemudian memeriksa rentang commit yang dipilih untuk peristiwa tersebut. Ketersediaan riwayat lengkap tidak berarti seluruh commit selalu dipindai pada setiap PR.

#### 2. Mengapa JSON dan SARIF bisa hilang ketika pemindaian gagal?

Secara bawaan, GitHub Actions menerapkan [kondisi `success()`](https://docs.github.com/en/actions/reference/workflows-and-actions/expressions#status-check-functions) pada langkah berikutnya. Ketika Trivy menemukan kerentanan dan mengembalikan kode 1, langkah unggah biasa akan dilewati.

Workflow memakai `if: always()` untuk mengarsipkan laporan. Sebelum konversi dan unggahan SARIF, workflow juga memeriksa keberadaan berkas sumber dengan `hashFiles`. Dengan cara ini, JSON dan SARIF berasal dari satu pemindaian dan tetap tersedia ketika ada temuan. Pada run #8, Gate 3 gagal dan artefak `trivy-image-audit-artifacts` tetap terunggah. Tidak ada `continue-on-error: true` yang mengabaikan kegagalan tersebut.

#### 3. Bagaimana mencegah penggabungan manual saat pemeriksaan gagal?

Ketika saya memeriksa commit `a422bc4`, GitHub melaporkan `protected: false` untuk `main`. Hasil uji membuktikan bahwa pipeline menolak perubahan bermasalah. Penguncian tombol merge oleh kebijakan cabang masih perlu diterapkan.

Untuk memberlakukannya, saya perlu membuat [aturan perlindungan cabang](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/managing-a-branch-protection-rule) khusus `main` melalui **Settings → Branches**.

1. Aktifkan **Require a pull request before merging** agar perubahan melewati PR.
2. Aktifkan **Require status checks to pass before merging**. Pilih ketiga pemeriksaan GitHub Actions sesuai nama job pada workflow, yaitu Gate 1, Gate 2, dan Gate 3. Mewajibkan Gate 3 saja tidak cukup karena GitHub dapat menerima status [`skipped`](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches#require-status-checks-before-merging) ketika Gate 1 atau Gate 2 gagal.
3. Aktifkan **Do not allow bypassing the above settings**, kosongkan pengecualian, dan biarkan *force push* dinonaktifkan.
4. Uji pada PR terpisah. Saat salah satu pemeriksaan wajib gagal, pastikan GitHub menolak penggabungan, termasuk untuk administrator yang tunduk pada aturan.

## 3. Bukti screenshot dan logbook pengujian

**PASS** berarti hasil pengujian sesuai indikator. Untuk SEC-02, SEC-03, dan SEC-05, kegagalan job yang disengaja merupakan hasil yang diharapkan. Status ini menilai perilaku pipeline. Penerapan proteksi cabang dibahas terpisah pada bagian 2.3.

| Kode uji | Skenario pengujian | Bukti screenshot | Indikator verifikasi dan hasil | Status |
| --- | --- | --- | --- | --- |
| SEC-01 | Gitleaks dan Trivy lokal | [SC-01](docs/screenshots/sc01-tahap1-local-trivy-gitleaks.png) · [Sesudah](docs/screenshots/sc01-trivy-sesudah.png) | Gitleaks mendeteksi 0 kebocoran. Temuan image turun dari 14 menjadi 0 setelah perbaikan. | **PASS** |
| SEC-02 | Kunci AWS tiruan | [SC-02](docs/screenshots/sc02-tahap3-gitleaks-blocked.png) | Gate 1 gagal dengan 1 temuan `aws-access-token` setelah penyesuaian data uji. Gate 3 dilewati. | **PASS** |
| SEC-03 | Image `python:3.8.5-buster` | [SC-03](docs/screenshots/sc03-tahap3-trivy-cve-aborted.png) | Gate 3 gagal dengan kode 1. Trivy mencatat 1.316 temuan dan mengarsipkan laporan. | **PASS** |
| SEC-04 | Remediasi dan ekspor laporan | [SC-04](docs/screenshots/sc04-tahap3-remediated-passed.png) · [Artefak](docs/screenshots/sc04-artifacts.png) | Ketiga gate lulus. Laporan JSON dan SARIF tersedia dalam arsip audit image. | **PASS** |
| SEC-05 | Token internal dan pola `shell=True` | [SC-05](docs/screenshots/sc05-tahap5-mandiri-custom-rules.png) | Gitleaks mendeteksi 1 token. Semgrep memblokir 1 temuan. Gate 3 dilewati. | **PASS** |

### SC-01 · Pemindaian lokal

Gitleaks melaporkan `no leaks found` pada commit yang dipindai. Pada image awal, Trivy melaporkan 11 temuan Debian dan 3 temuan Starlette. Pemindaian ulang sesudah pembaruan menunjukkan 0 pada seluruh target yang ditampilkan.

**Trivy FS** membaca berkas proyek di direktori kerja, termasuk deklarasi dependensi dan konfigurasi Dockerfile. **Trivy Image** memeriksa paket sistem operasi dan pustaka yang benar-benar terpasang setelah proses build. Contohnya, Starlette ikut terpasang sebagai dependensi FastAPI meskipun namanya tidak ditulis langsung di `requirements.txt`.

![SC-01. Gitleaks tidak mendeteksi kebocoran. Trivy mencatat 11 temuan Debian dan 3 pada Starlette.](docs/screenshots/sc01-tahap1-local-trivy-gitleaks.png)

![Hasil pemindaian ulang image lokal setelah pembaruan paket. Semua target menampilkan nol temuan sesuai filter.](docs/screenshots/sc01-trivy-sesudah.png)

### SC-02 · Deteksi kunci AWS tiruan

Pada [percobaan pertama](https://github.com/bliDedok/campus-event-gateway/actions/runs/49974411723), contoh di modul berakhiran `EXAMPLE` sehingga masuk [daftar pengecualian Gitleaks 8.24.3](https://github.com/gitleaks/gitleaks/blob/v8.24.3/config/gitleaks.toml#L160-L174). Saya mengganti akhiran data tiruan tanpa menggunakan kredensial asli. Pada [run #5](https://github.com/bliDedok/campus-event-gateway/actions/runs/49975208954), aturan `aws-access-token` mengenali satu temuan di `app/main.py` baris 6. Gate 1 gagal dan Gate 3 dilewati. Secara bawaan, [Gitleaks mengembalikan kode 1](https://github.com/gitleaks/gitleaks/blob/v8.24.3/README.md#exit-codes) ketika ada temuan atau kesalahan. Pesan `leaks found: 1` pada log memastikan pemicu kegagalan ini adalah temuan kredensial.

Saya menyusun ulang cabang uji dari `main` sehingga commit berisi kunci tiruan tidak ikut digabungkan. [Run #6](https://github.com/bliDedok/campus-event-gateway/actions/runs/49976408845) lulus sebelum [PR #1](https://github.com/bliDedok/campus-event-gateway/pull/1) digabungkan.

![SC-02. Gitleaks menemukan satu pola kredensial AWS pada baris 6 dan menyamarkan nilainya.](docs/screenshots/sc02-tahap3-gitleaks-blocked.png)

### SC-03 · Penolakan image rentan

Pada [PR #2](https://github.com/bliDedok/campus-event-gateway/pull/2), Gate 1 dan Gate 2 lulus. Setelah image dibangun, langkah [Run Trivy Image CVE Audit](https://github.com/bliDedok/campus-event-gateway/actions/runs/49977428861/job/154050296817) mengembalikan kode 1. Log menunjukkan bahwa pipeline dapat menemukan masalah pada paket di dalam image walaupun pemeriksaan berkas proyek sudah lulus.

![SC-03. Gate 3 gagal. Bagian Debian 10.5 menampilkan 1.160 temuan HIGH dan 147 CRITICAL.](docs/screenshots/sc03-tahap3-trivy-cve-aborted.png)

### SC-04 · Verifikasi perbaikan dan artefak

Setelah pemulihan image dan dependensi, ketiga gate pada PR #2 kembali lulus. GitHub Actions menyimpan tiga artefak. Arsip `trivy-image-audit-artifacts` memuat `trivy-image-report.json` dan `trivy-image-report.sarif`. JSON menyimpan rincian audit, sedangkan SARIF dipakai untuk mengirim hasil ke GitHub Code Scanning.

![SC-04. Ketiga gerbang keamanan lulus pada pengujian ulang PR nomor 2.](docs/screenshots/sc04-tahap3-remediated-passed.png)

![Tiga artefak GitHub Actions untuk Gitleaks, Trivy FS dan Trivy Image.](docs/screenshots/sc04-artifacts.png)

### SC-05 · Aturan token internal dan Semgrep SAST

Saya mempertahankan aturan bawaan melalui `useDefault = true` dan menambahkan aturan `undiknas-internal-api-key` dengan pola `\bUNDIKNAS-SEC-[A-Z0-9]{16}\b`. Aturan ini mencari awalan kampus yang diikuti tepat 16 huruf kapital atau angka.

Pada [run #13](https://github.com/bliDedok/campus-event-gateway/actions/runs/49987272195), Gitleaks mendeteksi token tiruan pada baris 85. Di Gate 2, Trivy FS lulus, lalu Semgrep menandai pemanggilan `subprocess.Popen` dengan `shell=True` pada baris 89. Parameter [`--error`](https://docs.semgrep.dev/cli-reference) membuat langkah Semgrep berakhir dengan kode 1 sehingga Gate 3 dilewati.

Pengujian ini membuktikan deteksi pola secara statis. Fungsi uji berada dalam blok `TYPE_CHECKING` dan hanya memakai panjang input. Endpoint tidak aktif saat aplikasi berjalan dan praktikum ini tidak mendemonstrasikan eksekusi perintah dari pengguna. Saya menutup [PR #4](https://github.com/bliDedok/campus-event-gateway/pull/4) tanpa menggabungkannya. [PR #3](https://github.com/bliDedok/campus-event-gateway/pull/3) membawa konfigurasi dan bukti uji ke `main` tanpa menyertakan kode simulasi.

![SC-05. Gate 1 mendeteksi token kampus dan Gate 2 memblokir pola shell=True pada pengujian yang sama.](docs/screenshots/sc05-tahap5-mandiri-custom-rules.png)

### Verifikasi akhir pada cabang utama

Pada [run #15](https://github.com/bliDedok/campus-event-gateway/actions/runs/49989533625), ketiga gate lulus setelah PR #3 digabungkan. Kedua laporan mencatat ID image yang sama, dengan awalan `sha256:515facfcc5c0`. JSON memuat target Debian 13.8 dan Python tanpa temuan yang memenuhi filter. SARIF 2.1.0 memuat nol hasil. Kedua berkas tersedia melalui bagian **Artifacts** pada run tersebut.
