# Knowledge-Based System Deteksi Phishing URL

Dokumen ini menjelaskan KBS di `kbs_phishing.py`: dari mana pengetahuannya diambil, bagaimana pengetahuan itu direpresentasikan, bagaimana inferensinya berjalan, dan bagaimana sistem divalidasi. Strukturnya mengikuti siklus rekayasa pengetahuan pada slide kuliah *Agen Berbasis Pengetahuan*: akuisisi → representasi → inferensi → validasi.

## 1. Latar belakang kasus

Phishing adalah upaya mencuri data sensitif (kata sandi, data rekening, OTP) dengan meniru situs atau layanan yang dikenal korban. Pintu masuknya hampir selalu sebuah tautan (URL) yang dikirim lewat email, SMS, atau aplikasi pesan (CISA 2020). Garera dkk. (2007) menunjukkan bahwa URL phishing sering bisa dikenali dari strukturnya saja, tanpa membuka halamannya. Ma dkk. (2009) memperluas temuan itu dengan fitur leksikal dan fitur host untuk klasifikasi otomatis.

Ada tiga alasan kasus ini cocok diselesaikan dengan KBS:

1. Pengetahuan pakarnya tersedia dan bisa ditulis sebagai aturan. Mohammad, Thabtah, dan McCluskey (2012; 2014a; 2014b) merumuskan ciri URL phishing sebagai aturan `IF … THEN phishing/suspicious/legitimate`, lengkap dengan ambang numeriknya (Mohammad dan McCluskey 2012).
2. Keputusan harus bisa dijelaskan. Pengguna atau analis SOC perlu tahu *kenapa* sebuah tautan diblokir. Jejak forward chaining (fakta → konsep → keputusan) memberi penjelasan itu, sementara model statistik murni tidak (Russell dan Norvig 2020).
3. Bisa dipadukan dengan machine learning. Di Bagian 3, model ML terbaik dianalisis, lalu aturannya diekstrak kembali menjadi aturan KBS (KBS v2). Ini sesuai poin 4 tugas: "model terbaik dijadikan KBS".

## 2. Proses rekayasa pengetahuan

| Tahap | Yang dilakukan | Hasil |
|---|---|---|
| Akuisisi | Membaca literatur ilmiah (Mohammad dkk.; Garera dkk.; Ma dkk.), dokumen definisi fitur dataset UCI *Phishing Websites* (Mohammad dan McCluskey 2012), laporan industri (Interisle 2025; Krebs 2024), dan panduan resmi (CISA 2020). | 11 fakta biner, ambang, dan daftar (TLD, kata umpan, layanan pemendek URL), beserta sumbernya (bagian 3) |
| Representasi | Fakta dan aturan ditulis sebagai klausa Horn bergaya Prolog dalam tiga lapis. Hubungan antarkonsep digambarkan sebagai *semantic network*. | `RULES` di `kbs_phishing.py` dan `semantic_network.png` (bagian 4, bagian 5) |
| Inferensi | Fakta diperoleh dari `features.extract(url)`, lalu dimuat bersama aturan ke `pytholog.KnowledgeBase`. Jejak forward chaining dibangkitkan otomatis dari daftar aturan yang sama. | `infer(url)`, `forward_chain()`, `forward_chaining.txt` |
| Validasi | (a) Uji kasus contoh (`python kbs_phishing.py`). (b) Evaluasi kuantitatif dengan 10-fold StratifiedGroupKFold di dataset DEPHIDES (Bagian 3). (c) Peninjauan oleh pakar (tabel bagian 7, diisi manual). | Metrik KBS v1/v2 di `results/` |

Catatan implementasi: pytholog menjawab "No" untuk query tanpa variabel, misalnya `phishing(u)`, bila lebih dari satu aturan dengan head yang sama terpenuhi. Karena itu setiap URL mendapat *knowledge base* sendiri, dan query ditulis dengan variabel: `phishing(W)`.

## 3. Tabel fakta (lapis 1)

Semua fakta dihitung dari teks URL saja (`features.py`), tanpa membuka halaman.

| Fakta | Definisi di `features.py` | Ambang / daftar | Sumber | Catatan kesesuaian dengan sumber |
|---|---|---|---|---|
| `uses_ip` | host berupa alamat IPv4 bertitik | regex `\d{1,3}(\.\d{1,3}){3}` | Mohammad dan McCluskey 2012 ("IP Address → Phishing"); Mohammad dkk. 2014b; Garera dkk. 2007 | Sumber juga menyebut IP dalam bentuk heksadesimal. Bentuk itu belum ditangani. |
| `has_at_symbol` | URL mengandung `@` | - | Mohammad dan McCluskey 2012 ("Url having @ symbol → Phishing") | Sama dengan sumber. |
| `double_slash_redirect` | posisi `//` terakhir > 7 | `url.rfind("//") > 7` | Mohammad dan McCluskey 2012 ("position of the last occurrence of // > 7 → Phishing") | Ambang sama. Sumber menghitung posisi mulai dari 1, kode mulai dari 0, tetapi `http://` dan `https://` tetap tidak terpicu. |
| `url_shortener` | host (tanpa `www.`) ada di daftar `SHORTENERS` | bit.ly, tinyurl.com, goo.gl, t.co, s.id, ow.ly, is.gd, buff.ly, cutt.ly, rb.gy, shorturl.at, tiny.cc, rebrand.ly | Mohammad dan McCluskey 2012 ("TinyURL → Phishing", contoh bit.ly) | Sumber hanya memberi contoh TinyURL dan bit.ly. Layanan lain (termasuk s.id yang populer di Indonesia) adalah tambahan penulis. |
| `hyphen_in_domain` | host mengandung `-` | - | Mohammad dan McCluskey 2012 ("Domain name part includes (-) → Phishing") | Kode memeriksa seluruh host (termasuk subdomain), sedangkan sumber hanya bagian nama domain. Versi kode sedikit lebih longgar. |
| `many_subdomains` | jumlah titik pada host tanpa `www.` ≥ 3 (bukan IP) | ≥ 3 titik | Mohammad dan McCluskey 2012 (titik di bagian domain setelah `www.` dan ccTLD dibuang: 1 → legitimate, 2 → suspicious, >2 → phishing) | Berbeda. Kode tidak membuang ccTLD. Untuk gTLD (`a.b.c.com`) hasilnya setara dengan level "phishing" di sumber. Untuk ccTLD ber-SLD (`x.ugm.ac.id`) fakta ini sudah aktif satu level lebih awal. |
| `medium_url` | 54 ≤ panjang URL < 75 | 54, 75 | Mohammad dan McCluskey 2012 ("<54 → legitimate; ≥54 dan ≤75 → suspicious; selain itu → phishing") | Berbeda di satu titik. Sumber memasukkan panjang 75 ke "suspicious", kode memasukkannya ke `long_url`. |
| `long_url` | panjang URL ≥ 75 | 75 | idem | idem (sumber: >75). |
| `no_https` | skema URL bukan `https` | - | Mohammad dan McCluskey 2012 (HTTPS + penerbit tepercaya + umur sertifikat ≥ 1 tahun → legitimate; selain itu suspicious/phishing); CISA 2020 | Sertifikat tidak bisa diperiksa dari teks URL, jadi fakta ini disederhanakan menjadi pemeriksaan skema saja. |
| `suspicious_tld` | TLD ada di `SUSPICIOUS_TLDS` | xyz, top, shop, tk, ml, ga, cf, gq, zip, click, link, work, fit, rest, icu, buzz, cyou, live | `.xyz`, `.top`, `.shop`: Krebs 2024 (merangkum studi Interisle 2024). `.tk`, `.ml`, `.ga`, `.cf`, `.gq`, `.icu`, `.cyou`, `.live`, `.rest`, `.buzz`, `.work` (juga tiga TLD di atas): Interisle 2025, yang juga mencatat kecenderungan umum gTLD baru (*Phishing Domain Score* gTLD baru 203,6 vs .com/.net 50,5) | Hanya `.zip`, `.click`, `.link`, dan `.fit` yang merupakan heuristik penulis. Pemeringkatan Interisle berubah tiap tahun, jadi daftar ini perlu diperbarui berkala. |
| `bait_keyword` | URL (huruf kecil) memuat salah satu kata di `BAIT_KEYWORDS` | login, log-in, signin, sign-in, verify, verifikasi, update, secure, account, akun, bank, konfirmasi, confirm, password, wallet, billing, suspend, unlock, webscr | Kata *login, verify, update, secure, account, bank, confirm, password* muncul di contoh pesan phishing CISA 2020. Garera dkk. 2007 dan Ma dkk. 2009 menjadi dasar penggunaan token leksikal URL; *account, webscr, login, signin, confirm* termasuk token berbahaya yang ditemukan Ma dkk. | Padanan bahasa Indonesia (verifikasi, akun, konfirmasi), varian ejaan (log-in, sign-in), dan *wallet, billing, suspend, unlock* adalah tambahan penulis. |

## 4. Tabel aturan R1–R16

| No | Aturan (Prolog) | Arti | Sumber |
|---|---|---|---|
| R1 | `disguise(X) :- uses_ip(X)` | Host berupa IP menandakan alamat asli disamarkan | Mohammad dan McCluskey 2012; Mohammad dkk. 2014b |
| R2 | `disguise(X) :- has_at_symbol(X)` | Browser mengabaikan teks sebelum `@`, sehingga alamat asli tersembunyi | Mohammad dan McCluskey 2012 |
| R3 | `disguise(X) :- double_slash_redirect(X)` | `//` di tengah URL menandakan pengalihan ke situs lain | Mohammad dan McCluskey 2012 |
| R4 | `disguise(X) :- url_shortener(X)` | Pemendek URL menyembunyikan tujuan sebenarnya | Mohammad dan McCluskey 2012 |
| R5 | `abnormal_structure(X) :- long_url(X)` | URL sangat panjang dipakai untuk menyembunyikan bagian yang mencurigakan | Mohammad dan McCluskey 2012 |
| R6 | `abnormal_structure(X) :- many_subdomains(X)` | Subdomain bertingkat adalah struktur yang tidak wajar | Mohammad dan McCluskey 2012 |
| R7 | `abnormal_structure(X) :- hyphen_in_domain(X), medium_url(X)` | Domain bertanda strip dan panjang URL di zona "suspicious" | Kedua premis dari Mohammad dan McCluskey 2012. Konjungsinya heuristik penulis: masing-masing premis terlalu sering muncul di URL sah bila dipakai sendiri. |
| R8 | `abnormal_structure(X) :- hyphen_in_domain(X), suspicious_tld(X)` | Domain bertanda strip di TLD yang sering disalahgunakan | Mohammad dan McCluskey 2012; Krebs 2024. Konjungsinya heuristik penulis. |
| R9 | `lure(X) :- bait_keyword(X), no_https(X)` | Kata umpan (login/verify/…) pada koneksi tanpa HTTPS | CISA 2020 (kata umpan); Mohammad dan McCluskey 2012 (HTTPS). Konjungsinya heuristik penulis. |
| R10 | `lure(X) :- bait_keyword(X), suspicious_tld(X)` | Kata umpan pada TLD yang sering disalahgunakan | CISA 2020; Krebs 2024. Konjungsinya heuristik penulis. |
| R11 | `phishing(X) :- disguise(X), lure(X)` | Penyamaran + umpan → phishing | Heuristik penulis: keputusan PHISHING baru diambil bila dua indikator dari kelompok berbeda muncul bersamaan, supaya situs sah jarang salah diblokir (FPR rendah). Penulisan bukti sebagai aturan Horn yang dirangkai lewat forward chaining mengikuti Russell dan Norvig 2020. |
| R12 | `phishing(X) :- disguise(X), abnormal_structure(X)` | Penyamaran + struktur aneh → phishing | idem |
| R13 | `phishing(X) :- abnormal_structure(X), lure(X)` | Struktur aneh + umpan → phishing | idem |
| R14 | `suspicious(X) :- disguise(X)` | Penyamaran saja → mencurigakan | Heuristik penulis, sejalan dengan level "suspicious" pada skema tiga tingkat Mohammad dan McCluskey 2012 |
| R15 | `suspicious(X) :- lure(X)` | Umpan saja → mencurigakan | idem |
| R16 | `suspicious(X) :- abnormal_structure(X), no_https(X)` | Struktur aneh tanpa HTTPS → mencurigakan | idem |

Tidak ada aturan yang menyimpulkan LEGITIMATE. URL dianggap LEGITIMATE kalau tidak ada aturan `phishing` atau `suspicious` yang terpenuhi (*negation as failure*: yang tidak terbukti dianggap salah). Prioritas keputusan: PHISHING (skor 2) > SUSPICIOUS (skor 1) > LEGITIMATE (skor 0). Skor ini dipakai sebagai nilai kontinu untuk ROC-AUC dan PR-AUC KBS di Bagian 3.

## 5. Semantic network dan contoh forward chaining

![Semantic network](semantic_network.png)

Node `url_1` memiliki fakta, fakta menandakan konsep, dan konsep menentukan keputusan. Nomor aturan tertulis di label tepi. LEGITIMATE tidak punya panah masuk karena keputusan ini adalah default, bukan hasil sebuah aturan.

Contoh jejak forward chaining (lengkapnya di `forward_chaining.txt`, dibangkitkan otomatis oleh `phishing_url_detection.ipynb` bagian 3.3):

```
URL: hxxp://192[.]168[.]10[.]5/bca-login/verify.php
Fakta awal: uses_ip(url_1), no_https(url_1), bait_keyword(url_1)
Langkah 1: Karena ada fakta uses_ip(url_1), maka dari aturan R1 diperoleh: disguise(url_1)
Langkah 2: Karena ada fakta bait_keyword(url_1) dan no_https(url_1), maka dari aturan R9 diperoleh: lure(url_1)
Langkah 3: Karena ada fakta disguise(url_1) dan lure(url_1), maka dari aturan R11 diperoleh: phishing(url_1)
Langkah 4: Karena ada fakta disguise(url_1), maka dari aturan R14 diperoleh: suspicious(url_1)
Kesimpulan: PHISHING
```

## 6. Dari model terbaik ke KBS

<!-- V2 -->
Model terbaik XGBoost diubah menjadi aturan dengan *decision tree surrogate* (max_depth 4) yang dilatih meniru prediksinya (fidelity pada fold uji 0.8952; akurasi surrogate terhadap label 0.8634). KBS v2 berisi 16 aturan pakar (R1-R16) ditambah aturan hasil ML di bawah. Aturan R17 dan seterusnya diekstrak dari model XGBoost di `phishing_url_detection.ipynb`, bukan dari pakar.

Fakta biner baru:

| Fakta | Definisi |
|---|---|
| `no_bait_keyword` | `bait_keyword <= 0.5` |
| `few_special_chars` | `special_char_count <= 1.5` |
| `high_host_entropy` | `host_entropy > 3.192` |
| `low_host_entropy` | `host_entropy <= 3.192` |
| `many_special_chars` | `special_char_count > 1.5` |
| `long_host` | `host_length > 25.5` |
| `uses_https` | `no_https <= 0.5` |
| `high_host_entropy_4_0051` | `host_entropy > 4.0051` |

| No | Aturan (Prolog) | Phishing menurut prediksi XGBoost | Phishing menurut label asli | Dukungan (URL) | Sumber |
|---|---|---|---|---|---|
| R17 | `phishing(X) :- no_https(X), no_bait_keyword(X), few_special_chars(X), high_host_entropy(X)` | 0.9042 | 0.7999 | 46257 | diekstrak dari model XGBoost |
| R18 | `phishing(X) :- no_https(X), bait_keyword(X)` | 0.9962 | 0.9844 | 44444 | diekstrak dari model XGBoost |
| R19 | `suspicious(X) :- no_https(X), no_bait_keyword(X), few_special_chars(X), low_host_entropy(X)` | 0.5381 | 0.5524 | 21550 | diekstrak dari model XGBoost |
| R20 | `phishing(X) :- no_https(X), no_bait_keyword(X), many_special_chars(X), long_host(X)` | 0.8218 | 0.8158 | 6444 | diekstrak dari model XGBoost |
| R21 | `suspicious(X) :- uses_https(X), high_host_entropy_4_0051(X)` | 0.6920 | 0.6903 | 565 | diekstrak dari model XGBoost |

Evaluasi 10-fold StratifiedGroupKFold (fold yang sama dengan model ML):

| Sistem | Accuracy | F1 | MCC | FPR | PR-AUC |
|---|---|---|---|---|---|
| XGBoost | 0.9221 | 0.9133 | 0.8428 ± 0.0054 | 0.0777 | 0.9747 |
| KBS v1 PHISHING | 0.6971 | 0.4910 | 0.4477 ± 0.0119 | 0.0067 | 0.7375 |
| KBS v1 PHISHING+SUSPICIOUS | 0.7777 | 0.7217 | 0.5508 ± 0.0145 | 0.1176 | 0.7375 |
| KBS v2 (fixed) PHISHING | 0.8583 | 0.8317 | 0.7136 ± 0.0096 | 0.0841 | 0.8421 |
| KBS v2 (fixed) PHISHING+SUSPICIOUS | 0.8425 | 0.8441 | 0.7094 ± 0.0076 | 0.2497 | 0.8421 |
| KBS v2 (per-fold) PHISHING | 0.8577 | 0.8308 | 0.7126 ± 0.0100 | 0.0833 | 0.8422 |
| KBS v2 (per-fold) PHISHING+SUSPICIOUS | 0.8423 | 0.8439 | 0.7090 ± 0.0079 | 0.2497 | 0.8422 |

*KBS v2 (fixed)* memakai aturan yang diekstrak dari seluruh sampel, jadi angkanya sedikit optimistis. *KBS v2 (per-fold)* mengekstrak ulang aturan dari data latih setiap fold, sehingga angkanya tidak dipengaruhi data uji.

## 7. Validasi pakar (diisi manual oleh kelompok)

| No | Nama peninjau | Jabatan / keahlian | Aturan yang ditinjau | Komentar | Tanggal |
|---|---|---|---|---|---|
| 1 | | | | | |
| 2 | | | | | |

## 8. Daftar pustaka (Chicago 17, author-date)

CISA (Cybersecurity and Infrastructure Security Agency). 2020. "National Cybersecurity Awareness Month: Phishing." Fact sheet. https://www.cisa.gov/sites/default/files/publications/NCSAM_Phishing_2020.pdf.

Garera, Sujata, Niels Provos, Monica Chew, and Aviel D. Rubin. 2007. "A Framework for Detection and Measurement of Phishing Attacks." In *Proceedings of the 2007 ACM Workshop on Recurring Malcode (WORM '07)*, 1–8. https://doi.org/10.1145/1314389.1314391.

Interisle Consulting Group. 2025. *Phishing Landscape 2025: A Study of the Scope and Distribution of Phishing*. https://interisle.net/PhishingLandscape2025.

Krebs, Brian. 2024. "Why Phishers Love New TLDs Like .shop, .top and .xyz." *Krebs on Security*, December 3, 2024. https://krebsonsecurity.com/2024/12/why-phishers-love-new-tlds-like-shop-top-and-xyz/.

Ma, Justin, Lawrence K. Saul, Stefan Savage, and Geoffrey M. Voelker. 2009. "Beyond Blacklists: Learning to Detect Malicious Web Sites from Suspicious URLs." In *Proceedings of the 15th ACM SIGKDD International Conference on Knowledge Discovery and Data Mining*, 1245–54. https://doi.org/10.1145/1557019.1557153.

Mohammad, Rami, and Lee McCluskey. 2012. "Phishing Websites" (dataset dan dokumen *Phishing Websites Features*). UCI Machine Learning Repository. https://doi.org/10.24432/C51W2X.

Mohammad, Rami M., Fadi Thabtah, and Lee McCluskey. 2012. "An Assessment of Features Related to Phishing Websites Using an Automated Technique." In *2012 International Conference for Internet Technology and Secured Transactions (ICITST)*. London. https://www.semanticscholar.org/paper/0c0ff58063f4e078714ea74f112bc709ba9fed06.

Mohammad, Rami M., Fadi Thabtah, and Lee McCluskey. 2014a. "Intelligent Rule-Based Phishing Websites Classification." *IET Information Security* 8 (3): 153–60. https://doi.org/10.1049/iet-ifs.2013.0202.

Mohammad, Rami M., Fadi Thabtah, and Lee McCluskey. 2014b. "Predicting Phishing Websites Based on Self-Structuring Neural Network." *Neural Computing and Applications* 25 (2): 443–58. https://doi.org/10.1007/s00521-013-1490-z.

Russell, Stuart, and Peter Norvig. 2020. *Artificial Intelligence: A Modern Approach*. 4th ed. Hoboken, NJ: Pearson.
