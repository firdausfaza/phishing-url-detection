"""
Aplikasi Streamlit: deteksi phishing URL dengan KBS v1, KBS v2 (pytholog), dan model ML terbaik.

Jalankan dari folder proyek:
    streamlit run 04_streamlit/app.py

Butuh models/best_model.joblib dari phishing_url_detection.ipynb (bagian 5).
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import joblib
import pandas as pd
import streamlit as st

from features import extract, defang
from kbs_phishing import RULES, RULES_V2, V2_FACTS, CONCEPTS, infer_features, forward_chain, parse_rule, decision_from_facts

st.set_page_config(page_title="Deteksi Phishing URL", layout="wide")


# =============================================================================
# 1. Teks tampilan
# =============================================================================

FACT_TEXT = {
    "uses_ip":               "Alamat memakai IP, bukan nama domain",
    "has_at_symbol":         "Ada simbol '@' (bagian sebelum '@' diabaikan browser)",
    "double_slash_redirect": "Ada '//' tambahan di tengah URL (pengalihan)",
    "url_shortener":         "Memakai layanan pemendek URL",
    "hyphen_in_domain":      "Nama host memakai tanda '-'",
    "many_subdomains":       "Subdomain berlapis-lapis (≥ 3 titik)",
    "medium_url":            "URL cukup panjang (54–74 karakter)",
    "long_url":              "URL sangat panjang (≥ 75 karakter)",
    "no_https":              "Tidak memakai HTTPS",
    "suspicious_tld":        "Ekstensi domain (TLD) sering disalahgunakan",
    "bait_keyword":          "Mengandung kata umpan (login, verify, akun, ...)",
}

# fakta tambahan KBS v2 (ambangnya diambil dari V2_FACTS)
V2_TEXT = {
    "no_bait_keyword":          "Tanpa kata umpan",
    "few_special_chars":        "Karakter khusus sedikit",
    "high_host_entropy":        "Huruf pada host cukup acak",
    "low_host_entropy":         "Huruf pada host tidak acak",
    "many_special_chars":       "Karakter khusus lebih banyak",
    "long_host":                "Nama host panjang",
    "uses_https":               "Memakai HTTPS",
    "high_host_entropy_4_0051": "Huruf pada host sangat acak",
}

CONCEPT_TEXT = {
    "disguise":           "penyamaran alamat",
    "abnormal_structure": "struktur URL tidak wajar",
    "lure":               "umpan rekayasa sosial",
}

ICON = {"PHISHING": "🔴", "SUSPICIOUS": "🟠", "LEGITIMATE": "🟢"}

EXAMPLES = {
    "Tokopedia (sah)":     "https://www.tokopedia.com/",
    "UGM (sah)":           "https://www.ugm.ac.id/id/berita",
    "IP + login":          "http://192.168.10.5/bca-login/verify.php",
    "Domain strip + .xyz": "http://secure-update.akun-bri.xyz/login",
    "Pemendek URL":        "https://bit.ly/3xYzabc",
}


# =============================================================================
# 2. Fungsi bantu
# =============================================================================

@st.cache_resource
def load_bundle(path=ROOT / "models" / "best_model.joblib"):
    """Model ML terbaik beserta info pelatihannya; None kalau belum dilatih."""
    return joblib.load(path) if path.exists() else None


def fact_label(name):
    """Penjelasan satu fakta untuk pengguna."""
    if name in FACT_TEXT:
        return FACT_TEXT[name]
    feature, op, threshold = V2_FACTS[name]
    return f"{V2_TEXT[name]} (`{feature} {op} {threshold}`)"


def trace(features, rules):
    """Forward chaining: (fakta_awal, langkah, keputusan)."""
    initial, steps = forward_chain(features, rules)
    new_facts = [new_fact for _, _, new_fact in steps]
    return initial, steps, decision_from_facts(initial + new_facts)


def node_name(fact):
    """Keputusan ditulis huruf besar di graf (PHISHING), selain itu apa adanya."""
    return fact.upper() if fact in ("phishing", "suspicious") else fact


def mini_network(initial, steps, decision):
    """Semantic network kecil (format DOT): hanya fakta, konsep, dan aturan yang aktif untuk URL ini."""
    lines = [
        'digraph G { rankdir=LR; node [style="rounded,filled", shape=box, fontname=Helvetica];',
        '"url" [fillcolor="#F4B183"];',
    ]

    # url --memiliki--> fakta
    for fact in initial:
        lines.append(f'"{fact}" [fillcolor="#9DC3E6"];')
        lines.append(f'"url" -> "{fact}" [label="memiliki"];')

    # syarat --menandakan/menentukan--> fakta baru
    for rule_no, body, head in steps:
        node = node_name(head)
        is_decision = node.isupper()
        color = "#FF9999" if is_decision else "#A9D18E"
        verb = "menentukan" if is_decision else "menandakan"
        lines.append(f'"{node}" [fillcolor="{color}"];')
        for condition in body:
            lines.append(f'"{node_name(condition)}" -> "{node}" [label="{verb} R{rule_no}"];')

    # tidak ada aturan yang aktif -> langsung ke keputusan default
    if not steps:
        lines.append(f'"{decision}" [fillcolor="#C5E0B4"];')
        lines.append(f'"url" -> "{decision}";')

    lines.append("}")
    return "\n".join(lines)


def rule_table(rules, first_no=1):
    """Daftar aturan sebagai tabel: nomor, syarat, hasil."""
    rows = []
    for rule_no, rule in enumerate(rules, start=first_no):
        head, body = parse_rule(rule)
        conditions = [CONCEPT_TEXT.get(b) or fact_label(b) for b in body]
        result = CONCEPT_TEXT.get(head) or f"{ICON[head.upper()]} {head.upper()}"
        rows.append(f"| R{rule_no} | {' **+** '.join(conditions)} | {result} |")
    return "| Aturan | Syarat (semua harus terpenuhi) | Hasil |\n|---|---|---|\n" + "\n".join(rows)


def set_url(url):
    st.session_state.url = url


# =============================================================================
# 3. Sidebar: info model
# =============================================================================

bundle = load_bundle()

with st.sidebar:
    st.header("Tentang model")
    if bundle:
        st.write(f"**Model ML:** {bundle['name']}")
        st.write(f"**Data latih:** {bundle['training_data']}")

        st.write("**10-fold StratifiedGroupKFold (grup = domain):**")
        metrics = bundle["cv_metrics"]
        st.table(pd.DataFrame({
            "rata-rata": {name: mean for name, (mean, sd) in metrics.items()},
            "SD":        {name: sd for name, (mean, sd) in metrics.items()},
        }).round(4))

        st.markdown(
            f"**Kenapa {bundle['name']}?** Akurasi CV tertinggi dari 8 model, dengan presisi dan recall "
            "di atas 90%, dan literatur menunjukkan gradient boosting unggul di data tabular. "
            "Catatan: angka ini berasal dari DEPHIDES, performa di data lain bisa lebih rendah; "
            "detailnya ada di bagian Limitation `phishing_url_detection.ipynb`.")
    else:
        st.warning("Model belum ada. Jalankan `phishing_url_detection.ipynb` dulu.")

    n_ml_rules = len(RULES_V2) - len(RULES)
    st.caption(f"KBS v1: {len(RULES)} aturan pakar. KBS v2: + {n_ml_rules} aturan hasil ekstraksi model ML.")


# =============================================================================
# 4. Input URL
# =============================================================================

st.title("Deteksi Phishing URL")
st.caption("Knowledge-based system (pytholog) + machine learning, dilatih pada dataset DEPHIDES")

tab_check, tab_rules = st.tabs(["Cek URL", "Syarat KBS"])

with tab_check:
    st.write("Contoh URL:")
    for col, (label, example_url) in zip(st.columns(len(EXAMPLES)), EXAMPLES.items()):
        col.button(label, on_click=set_url, args=(example_url,), use_container_width=True)

    url = st.text_input("Tempel URL yang ingin dicek", key="url", placeholder="https://contoh.com/login").strip()
    try:
        extract(url)
    except ValueError:
        st.error("Format URL tidak valid.")
        url = ""


# =============================================================================
# 5. Hasil: tiga keputusan + jejak penalaran
# =============================================================================

with tab_check:
    if url:
        features = extract(url)
        v1 = infer_features(features, RULES)
        v2 = infer_features(features, RULES_V2)

        # --- tiga keputusan berdampingan ---
        col_v1, col_v2, col_ml = st.columns(3)
        col_v1.metric("KBS v1 (aturan pakar)", f"{ICON[v1['decision']]} {v1['decision']}")
        col_v2.metric("KBS v2 (pakar + ML)", f"{ICON[v2['decision']]} {v2['decision']}")

        if bundle:
            X = pd.DataFrame([features])[bundle["features"]]
            proba = float(bundle["model"].predict_proba(X)[0, 1])
            label = "PHISHING" if proba >= bundle["threshold"] else "LEGITIMATE"
            col_ml.metric(f"Model ML ({bundle['name']})", f"{ICON[label]} {label}",
                          f"probabilitas phishing {proba:.1%}", delta_color="off")
        else:
            col_ml.info("Model ML belum dilatih")

        if v1["decision"] != "LEGITIMATE" or v2["decision"] != "LEGITIMATE":
            st.caption(f"Bentuk aman (defang): `{defang(url)}`")

        # --- jejak forward chaining ---
        st.subheader("Jejak penalaran")
        for title, rules in [("KBS v1", RULES), ("KBS v2", RULES_V2)]:
            initial, steps, decision = trace(features, rules)

            with st.expander(f"{title}: {decision}", expanded=title == "KBS v1"):
                if initial:
                    fact_lines = [f"- `{fact}`: {fact_label(fact)}" for fact in initial]
                    st.markdown("**Fakta aktif:**\n" + "\n".join(fact_lines))
                else:
                    st.write("Tidak ada fakta yang aktif.")

                for n, (rule_no, body, head) in enumerate(steps, start=1):
                    note = f" ({CONCEPT_TEXT[head]})" if head in CONCEPTS else ""
                    st.write(f"Langkah {n}: {' ∧ '.join(body)} → **{head}**{note}  ·  aturan R{rule_no}")

                st.write(f"**Kesimpulan: {decision}**")
                st.graphviz_chart(mini_network(initial, steps, decision))

        with st.expander("Semua fitur (19)"):
            st.dataframe(pd.DataFrame([features]).T.rename(columns={0: "value"}))


# =============================================================================
# 6. Tab syarat KBS (tabel aturan dibuat dari RULES, jadi selalu sama dengan yang dijalankan)
# =============================================================================

with tab_rules:
    st.subheader("Kapan URL dicap PHISHING, SUSPICIOUS, atau LEGITIMATE?")
    st.markdown(
        "KBS tidak menghitung jumlah ciri, tetapi melihat **kombinasinya**: "
        "ciri URL → konsep → keputusan. Tabel ini berlaku untuk KBS v1.")
    st.markdown("""
| Keputusan | Syarat | Minimal ciri |
|---|---|---|
| 🔴 PHISHING | 2 dari 3 konsep aktif | 2 |
| 🟠 SUSPICIOUS | hanya penyamaran alamat, hanya umpan, atau struktur tidak wajar + tanpa HTTPS | 1 |
| 🟢 LEGITIMATE | tidak ada syarat di atas yang terpenuhi | 0 |
""")
    st.info(
        "Kalau syarat PHISHING dan SUSPICIOUS sama-sama terpenuhi, yang dipakai PHISHING. "
        "LEGITIMATE berarti tidak ada aturan yang terpenuhi, bukan jaminan situsnya aman. "
        "Tanpa HTTPS saja juga belum cukup untuk SUSPICIOUS di KBS v1, "
        "karena sekitar sepertiga URL sah di dataset juga tidak memakainya.")

    st.subheader(f"{len(FACT_TEXT)} ciri yang diperiksa")
    st.markdown("\n".join(f"{n}. {text} (`{name}`)" for n, (name, text) in enumerate(FACT_TEXT.items(), start=1)))

    n_concept_rules = sum(parse_rule(rule)[0] in CONCEPTS for rule in RULES)
    st.subheader("Langkah 1: ciri → konsep")
    st.markdown(rule_table(RULES[:n_concept_rules]))
    st.subheader("Langkah 2: konsep → keputusan")
    st.markdown(rule_table(RULES[n_concept_rules:], n_concept_rules + 1))

    st.subheader("Tambahan di KBS v2")
    st.write("KBS v2 memakai semua aturan di atas, ditambah aturan hasil ekstraksi model XGBoost:")
    st.markdown(rule_table(RULES_V2[len(RULES):], len(RULES) + 1))
