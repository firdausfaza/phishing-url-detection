# Aplikasi Streamlit

Jalankan dari folder utama project:

```bash
streamlit run 04_streamlit/app.py
```

Lalu buka http://localhost:8501. Masukkan URL atau klik salah satu tombol contoh. Aplikasi menampilkan keputusan KBS v1, KBS v2, dan probabilitas dari model XGBoost, beserta jejak aturan yang terpakai. Tab **Syarat KBS** menjelaskan ciri, aturan, dan syarat setiap keputusan.

Model diambil dari `models/best_model.joblib`, yang dibuat oleh notebook `phishing_url_detection.ipynb`. Kalau file model belum ada, aplikasi tetap jalan tetapi hanya menampilkan hasil KBS.

Untuk mengetes aplikasi tanpa membuka browser:

```bash
python 04_streamlit/test_app.py
```
