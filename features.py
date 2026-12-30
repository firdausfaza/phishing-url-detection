"""
Ekstraksi fitur dari sebuah URL.

Satu file ini dipakai bersama oleh KBS, model ML, dan aplikasi Streamlit,
jadi ketiganya melihat informasi yang sama persis.
Semua fitur dihitung dari teks URL saja, tanpa membuka halamannya.

    extract("http://secure-update.akun-bri.xyz/login")
    -> {"uses_ip": 0, "hyphen_in_domain": 1, "no_https": 1, "bait_keyword": 1, ...}
"""
import math
import re
from collections import Counter
from urllib.parse import urlparse


# =============================================================================
# 1. Daftar pengetahuan (sumbernya ada di docs/KBS.md)
# =============================================================================

# layanan pemendek URL
SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "s.id", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly",
}

# TLD yang sering disalahgunakan untuk phishing
SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "zip", "click", "link",
    "work", "fit", "rest", "icu", "buzz", "cyou", "live", "shop",
}

# kata umpan yang biasa dipakai untuk memancing korban (Inggris + Indonesia)
BAIT_KEYWORDS = [
    "login", "log-in", "signin", "sign-in", "verify", "verifikasi", "update",
    "secure", "account", "akun", "bank", "konfirmasi", "confirm", "password",
    "wallet", "billing", "suspend", "unlock", "webscr",
]

# second-level domain negara, misalnya .ac.id, .co.id, .go.id
COUNTRY_SLDS = {"co", "ac", "go", "or", "com", "net", "org", "gov", "edu", "sch", "web", "my"}

# alamat IPv4, misalnya 192.168.10.5
RE_IP = re.compile(r"\d{1,3}(\.\d{1,3}){3}")


# =============================================================================
# 2. Daftar fitur
# =============================================================================

# 11 fitur biner (0/1): dipakai model ML dan sekaligus menjadi fakta KBS
BINARY_FEATURES = [
    "uses_ip",                # host berupa alamat IP
    "has_at_symbol",          # URL mengandung '@'
    "double_slash_redirect",  # ada '//' tambahan di tengah URL
    "url_shortener",          # memakai layanan pemendek URL
    "hyphen_in_domain",       # host mengandung '-'
    "many_subdomains",        # >= 3 titik pada host (tanpa www.)
    "medium_url",             # 54 <= panjang URL < 75
    "long_url",               # panjang URL >= 75
    "no_https",               # tidak memakai https
    "suspicious_tld",         # TLD ada di daftar TLD rawan
    "bait_keyword",           # mengandung kata umpan
]

# 8 fitur angka tambahan: dipakai model ML, sebagian juga menjadi fakta KBS v2 (bagian 5.6)
NUMERIC_FEATURES = [
    "url_length",          # panjang URL
    "host_length",         # panjang host
    "host_dot_count",      # jumlah titik pada host
    "path_depth",          # jumlah '/' pada path
    "param_count",         # jumlah parameter query
    "digit_ratio",         # proporsi digit dalam URL
    "special_char_count",  # jumlah karakter -_=?&%~+
    "host_entropy",        # keacakan huruf pada host (entropi Shannon)
]

ML_FEATURES = BINARY_FEATURES + NUMERIC_FEATURES


# =============================================================================
# 3. Fungsi bantu
# =============================================================================

def _parse(url):
    """Rapikan URL lalu pecah jadi bagian-bagiannya (skema, host, path, query).

    Contoh: https://www.bca.co.id/login?id=5
        skema = https, host = www.bca.co.id, path = /login, query = id=5
    Gunanya: tiap fitur melihat bagian yang berbeda, misalnya TLD hanya dilihat dari host."""
    url = str(url).strip()
    # tanpa "http://" di depan, urlparse tidak bisa mengenali host
    if "://" not in url:
        return url, urlparse("http://" + url)
    return url, urlparse(url)


def _entropy(text):
    """Entropi Shannon: angka yang mengukur seberapa beragam huruf dalam sebuah teks.

    Contoh: "aaaa" = 0 (hurufnya sama semua), "aabb" = 1, "abcd" = 2 (semua huruf berbeda)
    Rumus:  -jumlah(p * log2(p)), dengan p = porsi kemunculan tiap huruf
    Gunanya: host acak seperti x7k2q9zt.top cenderung bernilai lebih tinggi daripada nama biasa.
    Catatan: host yang lebih panjang juga cenderung bernilai lebih tinggi."""
    if not text:
        return 0.0
    n = len(text)
    # Counter menghitung kemunculan tiap huruf, lalu count / n menjadi porsinya (p)
    return -sum(count / n * math.log2(count / n) for count in Counter(text).values())


def registered_domain(url):
    """Domain terdaftar, misalnya 'tokopedia.com' atau 'ugm.ac.id'.
    Dipakai sebagai grup saat cross-validation supaya satu domain tidak bocor ke train dan test."""
    _, parts_of_url = _parse(url)
    host = (parts_of_url.hostname or "").lower()
    if RE_IP.fullmatch(host):
        return host

    # "www.ugm.ac.id" -> ["www", "ugm", "ac", "id"]
    labels = [p for p in host.split(".") if p]
    # akhiran dua bagian seperti .ac.id atau .co.id: ambil 3 bagian terakhir, bukan 2
    is_country_sld = len(labels) >= 3 and labels[-2] in COUNTRY_SLDS and len(labels[-1]) == 2
    if is_country_sld:
        return ".".join(labels[-3:])   # ugm.ac.id
    return ".".join(labels[-2:])       # tokopedia.com


def defang(url):
    """Ubah URL supaya tidak bisa diklik saat ditampilkan: http -> hxxp, '.' -> '[.]' di host.

    Contoh: http://akun-bri.xyz/login -> hxxp://akun-bri[.]xyz/login
    Gunanya: pembaca tidak sengaja membuka situs phishing. Tidak dipakai untuk menghitung fitur."""
    url, parts_of_url = _parse(url)
    netloc = parts_of_url.netloc
    user, at, hostport = netloc.rpartition("@")
    url = url.replace(netloc, user + at + hostport.replace(".", "[.]"), 1)
    return re.sub(r"^http", "hxxp", url, flags=re.I)


# =============================================================================
# 4. Ekstraksi fitur
# =============================================================================

def extract(url):
    """Hitung 19 fitur untuk satu URL."""
    url, parts_of_url = _parse(url)
    host = (parts_of_url.hostname or "").lower()
    path = parts_of_url.path or ""
    query = parts_of_url.query or ""

    # www. dibuang supaya tidak ikut dihitung sebagai subdomain
    host_no_www = host[4:] if host.startswith("www.") else host
    # bagian setelah titik terakhir, misalnya "xyz"
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    uses_ip = bool(RE_IP.fullmatch(host))

    return {
        # --- 11 fitur biner (fakta KBS) ---
        # situs resmi hampir selalu memakai nama domain, bukan angka IP (aturan R1)
        "uses_ip":               int(uses_ip),
        # browser mengabaikan teks sebelum '@', jadi alamat asli bisa disembunyikan (R2)
        "has_at_symbol":         int("@" in url),
        # '//' setelah posisi 7 berarti bukan bagian dari http:// atau https://, tanda pengalihan (R3)
        "double_slash_redirect": int(url.rfind("//") > 7),
        # tautan pendek menutupi tujuan sebenarnya (R4)
        "url_shortener":         int(host_no_www in SHORTENERS),
        # nama tiruan sering memakai '-', misalnya akun-bri (R7, R8)
        "hyphen_in_domain":      int("-" in host),
        # subdomain berlapis bisa meniru merek, misalnya paypal.com.verify.situs.top (R6)
        "many_subdomains":       int(not uses_ip and host_no_www.count(".") >= 3),
        # panjang yang mulai mencurigakan (R7)
        "medium_url":            int(54 <= len(url) < 75),
        # URL sangat panjang menyembunyikan bagian yang mencurigakan (R5)
        "long_url":              int(len(url) >= 75),
        # koneksi tidak terenkripsi (R9, R16)
        "no_https":              int(parts_of_url.scheme != "https"),
        # TLD yang sering disalahgunakan, misalnya .xyz (R8, R10)
        "suspicious_tld":        int(tld in SUSPICIOUS_TLDS),
        # kata yang memancing korban memasukkan data (R9, R10)
        "bait_keyword":          int(any(word in url.lower() for word in BAIT_KEYWORDS)),

        # --- 8 fitur angka (model ML; sebagian jadi fakta KBS v2) ---
        # panjang persisnya, lebih rinci daripada medium_url dan long_url
        "url_length":         len(url),
        # host tiruan cenderung lebih panjang
        "host_length":        len(host),
        # makin banyak titik, makin banyak lapis subdomain
        "host_dot_count":     host.count("."),
        # seberapa dalam letak halaman di dalam situs
        "path_depth":         path.count("/"),
        # banyaknya data yang dititipkan setelah tanda ?
        "param_count":        len([p for p in query.split("&") if p]),
        # banyak angka bisa menandakan URL dibuat otomatis; max(..., 1) mencegah pembagian nol
        "digit_ratio":        sum(c.isdigit() for c in url) / max(len(url), 1),
        # jumlah simbol; di data ini URL sah justru rata-rata punya lebih banyak simbol
        "special_char_count": sum(c in "-_=?&%~+" for c in url),
        # nama host acak punya entropi lebih tinggi daripada nama yang bermakna
        "host_entropy":       round(_entropy(host), 4),
    }
