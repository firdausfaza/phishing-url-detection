# Deteksi Phishing URL dengan Knowledge-Based System dan Machine Learning

Tugas mata kuliah Advanced Artificial Intelligence, Pascasarjana Universitas AMIKOM Yogyakarta.
Dosen: Dr. Ir. Ferry Wahyu Wibowo, S.Si., M.Cs.

Anggota kelompok: (isi nama dan NIM)

## Outline
1. Knowledge-Based System (KBS) <br>
2. Data Preprocessing <br>
3. Modeling dan Evaluasi <br>
4. Aplikasi Streamlit <br>

## Latar Belakang

Phishing masih jadi cara paling umum untuk mencuri data login, data rekening, dan kode OTP. Pelaku biasanya mengirim tautan lewat email, SMS, atau WhatsApp yang mengarah ke situs tiruan. Banyak ciri URL phishing yang sebenarnya bisa dikenali dari teks URL-nya saja, misalnya alamat berupa IP, simbol "@", subdomain berlapis, atau kata seperti "login" dan "verify" di situs tanpa HTTPS. Ciri-ciri ini sudah dirumuskan para peneliti sebagai aturan (Mohammad, Thabtah, dan McCluskey), sehingga cocok dijadikan knowledge-based system.

Di project ini aturan pakar tersebut dibuat menjadi KBS dengan pytholog, lalu dibandingkan dengan 8 model machine learning. Model terbaik kemudian diterjemahkan balik menjadi aturan tambahan untuk KBS (KBS v2), sesuai poin 4 tugas.

## Dataset

Dataset utama adalah DEPHIDES small_dataset (Sahingoz, Buber, dan Kuğu 2024), sekitar 520 ribu URL dari PhishTank dan Common Crawl. Setelah dibersihkan tersisa 519.782 URL unik, lalu diambil sampel 250.000 URL untuk modeling.

## Hasil

Evaluasi memakai 10-fold StratifiedGroupKFold dengan grup per domain, supaya URL dari domain yang sama tidak muncul di data latih dan data uji sekaligus.

- XGBoost terbaik dengan akurasi 92,21%, presisi 90,51%, dan recall 92,18%. Akurasinya tertinggi di semua fold, walaupun selisihnya dengan Random Forest kecil (0,37 poin persen).
- KBS v1 (16 aturan pakar) mendapat akurasi 77,77% dan recall 64,74%, dengan PHISHING dan SUSPICIOUS dihitung positif. Kalau hanya PHISHING yang dihitung positif, akurasinya 69,71% dan recall 32,82%.
- KBS v2 (aturan pakar + 5 aturan yang diekstrak dari XGBoost) naik menjadi akurasi 85,77% dan recall 78,43%, dengan hanya PHISHING dihitung positif dan aturan diekstrak ulang di setiap fold.

Detailnya ada di `phishing_url_detection.ipynb` dan `docs/KBS.md`.

## Struktur Folder

- `phishing_url_detection.ipynb` : notebook utama, seluruh alur dalam satu file (data understanding, KBS, preprocessing, modeling, evaluasi, SHAP, ekstraksi aturan)
- `docs/` : dokumentasi KBS (`KBS.md`), semantic network, contoh forward chaining, chart alur end-to-end (`alur_end_to_end.png`)
- `04_streamlit/` : aplikasi Streamlit
- `features.py`, `kbs_phishing.py` : ekstraksi fitur dan KBS, dipakai semua bagian
- `data/` : data mentah (`data/raw/`) dan data hasil preprocessing, tidak ikut di-push
- `results/`, `models/` : metrik, gambar, dan model terbaik
- `references.bib`, `references.ris` : daftar pustaka (bisa diimport ke Zotero)

## Cara Menjalankan

```bash
pip install -r requirements.txt
git clone --depth 1 https://github.com/ebubekirbbr/dephides data/raw/dephides
```

Dari repo DEPHIDES yang dipakai hanya `dataset/small_dataset/`. Kalau foldernya belum ada, notebook akan meng-clone sendiri.

Setelah itu jalankan `phishing_url_detection.ipynb` dari atas sampai bawah. Bagian modeling paling lama karena melatih 8 model × 10 fold (total sekitar 15 menit). Untuk tes cepat: `QUICK_N=20000 jupyter nbconvert --to notebook --execute phishing_url_detection.ipynb`. Aplikasinya dijalankan dengan:

```bash
streamlit run 04_streamlit/app.py
```
