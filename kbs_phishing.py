"""
Knowledge-Based System (KBS) deteksi phishing URL dengan pytholog.

Penalarannya tiga lapis:
    lapis 1  fakta      dari features.py        uses_ip, no_https, bait_keyword, ...
    lapis 2  konsep     disimpulkan dari fakta  disguise, abnormal_structure, lure
    lapis 3  keputusan  disimpulkan dari konsep PHISHING / SUSPICIOUS / LEGITIMATE

Coba langsung:  python kbs_phishing.py
"""
import itertools

import pytholog as pl

from features import extract, BINARY_FEATURES


# =============================================================================
# 1. KBS v1: 16 aturan pakar (sumber tiap aturan ada di docs/KBS.md)
# =============================================================================

RULES = [
    # --- lapis 2: fakta -> konsep ---
    "disguise(X) :- uses_ip(X)",                                         # R1
    "disguise(X) :- has_at_symbol(X)",                                   # R2
    "disguise(X) :- double_slash_redirect(X)",                           # R3
    "disguise(X) :- url_shortener(X)",                                   # R4
    "abnormal_structure(X) :- long_url(X)",                              # R5
    "abnormal_structure(X) :- many_subdomains(X)",                       # R6
    "abnormal_structure(X) :- hyphen_in_domain(X), medium_url(X)",       # R7
    "abnormal_structure(X) :- hyphen_in_domain(X), suspicious_tld(X)",   # R8
    "lure(X) :- bait_keyword(X), no_https(X)",                           # R9
    "lure(X) :- bait_keyword(X), suspicious_tld(X)",                     # R10

    # --- lapis 3: konsep -> keputusan ---
    "phishing(X) :- disguise(X), lure(X)",                               # R11
    "phishing(X) :- disguise(X), abnormal_structure(X)",                 # R12
    "phishing(X) :- abnormal_structure(X), lure(X)",                     # R13
    "suspicious(X) :- disguise(X)",                                      # R14
    "suspicious(X) :- lure(X)",                                          # R15
    "suspicious(X) :- abnormal_structure(X), no_https(X)",               # R16
]
# LEGITIMATE tidak punya aturan: URL dianggap aman kalau tidak ada aturan
# phishing/suspicious yang terpenuhi (negation as failure)

CONCEPTS = ["disguise", "abnormal_structure", "lure"]


# =============================================================================
# 2. KBS v2: aturan pakar + 5 aturan hasil ekstraksi model XGBoost
#    (dibuat oleh phishing_url_detection.ipynb, yang juga mengecek aturan ini tidak berubah)
# =============================================================================

# ambang angka dari pohon surrogate dijadikan fakta biner baru:
# nama fakta -> (fitur, operator, ambang)
V2_FACTS = {
    "no_bait_keyword":          ("bait_keyword",       "<=", 0.5),
    "few_special_chars":        ("special_char_count", "<=", 1.5),
    "high_host_entropy":        ("host_entropy",       ">",  3.192),
    "low_host_entropy":         ("host_entropy",       "<=", 3.192),
    "many_special_chars":       ("special_char_count", ">",  1.5),
    "long_host":                ("host_length",        ">",  25.5),
    "uses_https":               ("no_https",           "<=", 0.5),
    "high_host_entropy_4_0051": ("host_entropy",       ">",  4.0051),
}

RULES_V2 = RULES + [
    "phishing(X) :- no_https(X), no_bait_keyword(X), few_special_chars(X), high_host_entropy(X)",   # R17
    "phishing(X) :- no_https(X), bait_keyword(X)",                                                  # R18
    "suspicious(X) :- no_https(X), no_bait_keyword(X), few_special_chars(X), low_host_entropy(X)",  # R19
    "phishing(X) :- no_https(X), no_bait_keyword(X), many_special_chars(X), long_host(X)",          # R20
    "suspicious(X) :- uses_https(X), high_host_entropy_4_0051(X)",                                  # R21
]


# =============================================================================
# 3. Fitur -> fakta
# =============================================================================

def derived_facts(features, fact_defs):
    """Fakta tambahan KBS v2, misalnya long_host kalau host_length > 25.5."""
    active = []
    for name, (feature, op, threshold) in fact_defs.items():
        is_above = features[feature] > threshold
        if is_above == (op == ">"):
            active.append(name)
    return active


def _fact_defs(rules, fact_defs):
    """Kalau tidak diberikan, KBS v2 otomatis memakai V2_FACTS dan KBS v1 tidak memakai fakta tambahan."""
    if fact_defs is not None:
        return fact_defs
    return V2_FACTS if rules is RULES_V2 else {}


def facts_from_features(features, name="u", fact_defs=None):
    """Fitur bernilai 1 jadi fakta Prolog, misalnya {'no_https': 1} -> 'no_https(u)'."""
    active = [f for f in BINARY_FEATURES if features.get(f)]
    active += derived_facts(features, fact_defs or {})
    return [f"{fact}({name})" for fact in active]


# =============================================================================
# 4. Inferensi dengan pytholog
# =============================================================================

_kb_counter = itertools.count()


def infer_features(features, rules=RULES, fact_defs=None):
    """Jalankan KBS untuk satu URL yang sudah diubah jadi fitur."""
    facts = facts_from_features(features, fact_defs=_fact_defs(rules, fact_defs))

    # satu knowledge base untuk satu URL: isinya fakta URL itu + semua aturan
    kb = pl.KnowledgeBase(f"kb{next(_kb_counter)}")
    kb(facts + rules)

    def holds(predicate):
        # query memakai variabel W, karena pytholog menjawab "No" untuk query tanpa
        # variabel kalau ada lebih dari satu aturan dengan kepala yang sama
        answers = kb.query(pl.Expr(f"{predicate}(W)"))
        return any(isinstance(a, dict) for a in answers)

    if holds("phishing"):
        decision, score = "PHISHING", 2
    elif holds("suspicious"):
        decision, score = "SUSPICIOUS", 1
    else:
        decision, score = "LEGITIMATE", 0

    return {
        "decision": decision,
        "score": score,
        "concepts": [c for c in CONCEPTS if holds(c)],
        "facts": [f.split("(")[0] for f in facts],
    }


def infer(url, rules=RULES):
    """Jalankan KBS langsung dari teks URL."""
    return infer_features(extract(url), rules)


# =============================================================================
# 5. Forward chaining: jejak penalaran langkah demi langkah
#    (aturannya sama dengan yang dipakai pytholog di atas)
# =============================================================================

def parse_rule(rule):
    """'head(X) :- a(X), b(X)'  ->  ('head', ['a', 'b'])"""
    head, body = rule.split(":-")
    head = head.strip().split("(")[0]
    body = [b.strip().split("(")[0] for b in body.split(",")]
    return head, body


def forward_chain(features, rules=RULES, fact_defs=None):
    """Mulai dari fakta awal, terapkan aturan berulang-ulang sampai tidak ada fakta baru.
    Hasil: (fakta_awal, langkah), dengan setiap langkah = (nomor_aturan, syarat, fakta_baru)."""
    known = [f for f in BINARY_FEATURES if features.get(f)]
    known += derived_facts(features, _fact_defs(rules, fact_defs))
    initial = list(known)

    parsed = [parse_rule(r) for r in rules]
    steps = []
    changed = True
    while changed:
        changed = False
        for rule_no, (head, body) in enumerate(parsed, start=1):
            all_conditions_met = all(b in known for b in body)
            if head not in known and all_conditions_met:
                known.append(head)
                steps.append((rule_no, body, head))
                changed = True
    return initial, steps


def decision_from_facts(facts):
    """Prioritas keputusan: PHISHING > SUSPICIOUS > LEGITIMATE."""
    if "phishing" in facts:
        return "PHISHING"
    if "suspicious" in facts:
        return "SUSPICIOUS"
    return "LEGITIMATE"


def trace_text(url, rules=RULES, name="url_1"):
    """Jejak penalaran dalam format slide kuliah: fakta awal -> langkah n -> kesimpulan."""
    initial, steps = forward_chain(extract(url), rules)

    lines = [f"URL: {url}"]
    lines.append("Fakta awal: " + (", ".join(f"{f}({name})" for f in initial) or "(tidak ada)"))
    for n, (rule_no, body, head) in enumerate(steps, start=1):
        conditions = " dan ".join(f"{b}({name})" for b in body)
        lines.append(f"Langkah {n}: Karena ada fakta {conditions}, "
                     f"maka dari aturan R{rule_no} diperoleh: {head}({name})")

    all_facts = initial + [new_fact for _, _, new_fact in steps]
    lines.append(f"Kesimpulan: {decision_from_facts(all_facts)}")
    return "\n".join(lines)


# =============================================================================
# 6. Demo
# =============================================================================

if __name__ == "__main__":
    examples = [
        "https://www.tokopedia.com/",
        "http://192.168.10.5/bca-login/verify.php",
        "http://secure-update.akun-bri.xyz/login",
        "https://bit.ly/3xYzabc",
    ]
    for url in examples:
        result = infer(url)
        print(url)
        print(f"  -> {result['decision']} | konsep: {result['concepts']} | fakta: {result['facts']}")
