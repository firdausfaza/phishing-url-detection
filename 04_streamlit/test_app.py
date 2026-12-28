"""Tes otomatis aplikasi (Streamlit AppTest). Jalankan dari folder proyek: python 04_streamlit/test_app.py"""
from pathlib import Path
from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).with_name("app.py"))
CASES = {"https://www.tokopedia.com/": "LEGITIMATE",
         "http://192.168.10.5/bca-login/verify.php": "PHISHING",
         "https://bit.ly/3xYzabc": "SUSPICIOUS",
         "http://secure-update.akun-bri.xyz/login": "PHISHING"}

for url, kbs_v1 in CASES.items():
    at = AppTest.from_file(APP, default_timeout=60).run()
    at.text_input(key="url").input(url).run()
    assert not at.exception, (url, at.exception)
    shown = [m.value for m in at.metric]
    assert kbs_v1 in shown[0], (url, shown)
    print(f"OK  {url:45s} -> {shown}")

at = AppTest.from_file(APP, default_timeout=60).run()
at.button[2].click().run()               # tombol contoh mengisi kolom URL
assert not at.exception and at.text_input(key="url").value.startswith("http://192.168")
print("OK  example button")

rules_tab = "\n".join(m.value for m in at.tabs[1].markdown)   # tab syarat memuat R1-R21
assert all(f"| R{n} |" in rules_tab for n in range(1, 22)), rules_tab
print("OK  rules tab")
