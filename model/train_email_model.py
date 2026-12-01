"""Train and *honestly* evaluate the email content classifier.

Run:  python model/train_email_model.py [path/to/Phishing_Email.csv]

Why the evaluation is reported in two halves
--------------------------------------------
The only sizeable public labelled corpus available here is
`zefang-liu/phishing-email-dataset` (Hugging Face). Its two classes are not
two kinds of email drawn from the same stream:

* the safe class is the **Enron** corpus - real human business prose,
  tokenised with spaced punctuation ("the other side of * galicismos *");
* a large share of the phishing class is **machine-spun or template** text
  ("drapery seventeen term represent any sing . feet wild break able build").

So a bag-of-words model can separate them almost perfectly without learning
anything about phishing - it learns "reads like a 2002 Enron memo". The
in-distribution hold-out number is therefore close to meaningless on its own,
and quoting it as "email accuracy" would be exactly the kind of unverified
claim this project is meant to avoid.

Both halves are printed and both are saved to model/email_metrics.json:

1. `holdout`   - stratified, unseen rows from the same corpus. Measures fit
                 to *that corpus*, and is inflated by the artefact above.
2. `scenarios` - the hand-written realistic message set from
                 scripts/email_eval.py. Different provenance, and the one
                 that resembles what the product actually scores.

The structural-vs-TF-IDF ablation exists to make the artefact visible: if
TF-IDF lifts (1) far more than (2), the gain is corpus style, not phishing.
Nothing here is claimed beyond what the two tables show.
"""

import io
import json
import os
import re
import sys

import joblib
import numpy as np
import pandas as pd

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(BASE_DIR, ".."))
sys.path.insert(0, ROOT)

from sklearn.feature_extraction.text import TfidfVectorizer  # noqa: E402
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,  # noqa: E402
                             precision_score, recall_score)
from sklearn.model_selection import train_test_split  # noqa: E402
from xgboost import XGBClassifier  # noqa: E402

from utils.email_features import (  # noqa: E402
    EMAIL_FEATURE_NAMES,
    extract_email_features,
    normalise_text,
)

# Default is the download location; kept out of git (see .gitignore) because
# it is a 52 MB third-party artifact, not project source.
DEFAULT_CSV = os.path.join(ROOT, "model", "raw", "Phishing_Email.csv")
MODEL_PATH = os.path.join(BASE_DIR, "email_content_model.pkl")
METRICS_PATH = os.path.join(BASE_DIR, "email_metrics.json")

MIN_CHARS = 80
MAX_CHARS = 20_000
TFIDF_MAX_FEATURES = 4000

XGB_PARAMS = dict(
    n_estimators=500,
    max_depth=5,
    learning_rate=0.06,
    subsample=0.85,
    colsample_bytree=0.85,
    reg_lambda=1.5,
    random_state=42,
    eval_metric="logloss",
    early_stopping_rounds=40,
)


def normalise(text: str) -> str:
    """See utils.email_features.normalise_text.

    The single definition lives there so inference (services/email_ml.py) and
    training cannot drift apart - a model scored on text cleaned differently
    from the text it was fitted on measures the cleaner, not the message.
    """
    return normalise_text(text)


def load_corpus(path: str):
    raw = pd.read_csv(path)
    text_col = "Email Text" if "Email Text" in raw.columns else raw.columns[1]
    label_col = "Email Type" if "Email Type" in raw.columns else raw.columns[-1]

    texts = raw[text_col].astype(str).map(normalise)
    labels = raw[label_col].astype(str).str.strip()
    known = {"Safe Email": 0, "Phishing Email": 1}
    unexpected = sorted(set(labels) - set(known))
    if unexpected:
        raise SystemExit(f"Unexpected labels in {path}: {unexpected}")
    y = labels.map(known).astype(int)

    before = len(texts)
    keep = (texts.str.len() >= MIN_CHARS) & (texts.str.len() <= MAX_CHARS)
    df = pd.DataFrame({"text": texts, "label": y})[keep]
    df = df.drop_duplicates(subset="text")

    print(f"Corpus {path}")
    print(f"  rows in file          {before}")
    print(f"  dropped (too short/long, exact duplicates)  {before - len(df)}")
    print(f"  usable                {len(df)}")
    counts = df["label"].value_counts()
    print(f"  legitimate {counts[0]} | phishing {counts[1]}  "
          f"(minority share {counts.min() / counts.sum():.1%})")
    return df["text"].tolist(), df["label"].to_numpy()


def build_matrix(texts):
    return np.array([extract_email_features(t) for t in texts], dtype=float)


def score(y_true, y_pred):
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "accuracy": round(accuracy_score(y_true, y_pred) * 100, 2),
        "precision": round(precision_score(y_true, y_pred, zero_division=0) * 100, 2),
        "recall": round(recall_score(y_true, y_pred, zero_division=0) * 100, 2),
        "f1": round(f1_score(y_true, y_pred, zero_division=0) * 100, 2),
        "false_positive_rate": round(fp / (fp + tn) * 100, 2) if (fp + tn) else None,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def report(title, m):
    print(f"\n=== {title} ===")
    print(f"  accuracy  {m['accuracy']}%   precision {m['precision']}%   "
          f"recall {m['recall']}%   F1 {m['f1']}%")
    print(f"  false-positive rate {m['false_positive_rate']}%   "
          f"confusion tn/fp/fn/tp = {m['confusion_matrix']['tn']}/"
          f"{m['confusion_matrix']['fp']}/{m['confusion_matrix']['fn']}/"
          f"{m['confusion_matrix']['tp']}")


def scenario_set():
    """The realistic hand-written corpus, as (name, body, is_phishing) triples.

    Imported from the product's own behaviour suite so the two can never
    disagree about what a case is.

    Header lines are stripped before the text reaches the model. The training
    corpus is body text only, so scoring a full RFC822 message here would
    measure a format mismatch rather than the model's judgement of the writing.
    The same normalisation has to be applied at inference time for the same
    reason - see services/email_ml.py.
    """
    from services.email_service import parse_message

    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import email_eval

    out = []
    for case in email_eval.CASES:
        if case["expect"] not in ("Legitimate", "Phishing"):
            continue
        raw = email_eval.build(**{k: v for k, v in case.items()
                                  if k not in ("name", "expect")})
        message = parse_message(raw)
        body = message["body_text"] or re.sub(r"<[^>]+>", " ", message["body_html"])
        text = normalise(f'{message["subject"]}\n{body}')
        out.append((case["name"], text, 1 if case["expect"] == "Phishing" else 0))
    return out


def train_variant(name, X, y_tr, y_va, y_te):
    """Fit one feature representation and score it on the corpus hold-out.

    X is the concatenation [train | validation | test] in that order, so the
    rows are addressed by the split lengths rather than by a second index
    array that could disagree with it.
    """
    n_tr, n_va = len(y_tr), len(y_va)
    te_slice = slice(n_tr + n_va, n_tr + n_va + len(y_te))

    n_pos = int(y_tr.sum())
    n_neg = int(n_tr - n_pos)
    # Imbalance is handled by the objective rather than by resampling: the
    # splits stay untouched, so the reported metrics describe the real
    # operating point instead of a rebalanced fiction.
    model = XGBClassifier(**{**XGB_PARAMS, "scale_pos_weight": n_neg / max(n_pos, 1)})
    # Validation only. Putting the test block in eval_set would let the early
    # stopping round be chosen against the rows the metrics are reported on.
    model.fit(X[:n_tr], y_tr, eval_set=[(X[n_tr:n_tr + n_va], y_va)], verbose=False)
    m = score(y_te, model.predict(X[te_slice]))
    report(f"{name} - corpus hold-out", m)
    return model, m


def main():
    csv = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_CSV
    if not os.path.exists(csv):
        raise SystemExit(
            f"Corpus not found at {csv}.\n"
            "Download it with:\n"
            "  curl -L -o model/raw/Phishing_Email.csv \\\n"
            "    https://huggingface.co/datasets/zefang-liu/phishing-email-dataset/"
            "resolve/main/Phishing_Email.csv")

    texts, y = load_corpus(csv)

    # Three disjoint splits, stratified, one fixed seed. TF-IDF is fitted on
    # the train split only (below), so no vocabulary from the held-out rows
    # ever reaches the model.
    idx = np.arange(len(y))
    tr_i, te_i, y_tr, y_te = train_test_split(idx, y, test_size=0.15, random_state=42,
                                              stratify=y)
    tr_i, va_i, y_tr2, y_va = train_test_split(tr_i, y[tr_i], test_size=0.12,
                                               random_state=42, stratify=y[tr_i])
    y_tr = y_tr2
    print(f"\nSplit: train {len(tr_i)} | validation {len(va_i)} | test {len(te_i)}")

    split_texts = [texts[i] for i in tr_i], [texts[i] for i in va_i], [texts[i] for i in te_i]
    Xs_tr, Xs_va, Xs_te = (build_matrix(t) for t in split_texts)
    print(f"Structural features: {Xs_tr.shape[1]} per message")

    vectorizer = TfidfVectorizer(lowercase=True, ngram_range=(1, 2), min_df=5,
                                 max_features=TFIDF_MAX_FEATURES, sublinear_tf=True)
    Xt_tr = vectorizer.fit_transform(split_texts[0])
    Xt_va = vectorizer.transform(split_texts[1])
    Xt_te = vectorizer.transform(split_texts[2])
    print(f"TF-IDF vocabulary fitted on train only: {Xt_tr.shape[1]} columns")

    X_struct = np.vstack([Xs_tr, Xs_va, Xs_te])
    X_tfidf = np.vstack([Xt_tr.toarray(), Xt_va.toarray(), Xt_te.toarray()])
    X_both = np.hstack([X_struct, X_tfidf])

    m_struct = train_variant("STRUCTURAL ONLY", X_struct, y_tr, y_va, y_te)
    m_tfidf = train_variant("TF-IDF ONLY", X_tfidf, y_tr, y_va, y_te)
    m_both = train_variant("STRUCTURAL + TF-IDF", X_both, y_tr, y_va, y_te)

    # ---------------------------------------------------------------- scenarios
    sc = scenario_set()
    print(f"\nScenario corpus: {len(sc)} realistic messages (held out of training entirely)")
    scenario_scores = {}
    for name, (model, _) in (("structural", m_struct), ("tfidf", m_tfidf),
                             ("structural+tfidf", m_both)):
        # scenario_set() already returns normalised text, matching load_corpus.
        texts_sc = [t for _, t, _ in sc]
        xs = build_matrix(texts_sc)
        if name == "tfidf":
            x = vectorizer.transform(texts_sc).toarray()
        elif name == "structural+tfidf":
            x = np.hstack([xs, vectorizer.transform(texts_sc).toarray()])
        else:
            x = xs
        y_sc = np.array([lab for _, _, lab in sc])
        pred = model.predict(x)
        m = score(y_sc, pred)
        scenario_scores[name] = m
        report(f"{name} - realistic scenarios (out-of-distribution)", m)
        misses = [(n, int(a), int(p)) for (n, _, a), p in zip(sc, pred) if a != p]
        if misses:
            print("  misjudged: " + ", ".join(f"{n}(true={a},pred={p})"
                                              for n, a, p in misses))

    # The deployed artifact is STRUCTURAL, not the highest-hold-out variant.
    #
    # Adding TF-IDF lifts the corpus hold-out from 89.8% to 98.4%, and every
    # headline number gets better - while the transfer test collapses to a
    # 90.9% false-positive rate on ordinary legitimate mail. The extra
    # accuracy is the model recognising the *provenance* of each class (human
    # Enron prose vs machine-spun lure text), which is invisible to a real
    # mailbox and useless in production. Choosing on the hold-out number would
    # have shipped the worst available product.
    #
    # So the artifact is picked on the out-of-distribution table, and its
    # weight in the fused verdict is capped low for the same reason: it is a
    # weak, style-based signal, not a reliable one.
    joblib.dump({
        "model": m_struct[0],
        "structural_features": list(EMAIL_FEATURE_NAMES),
        "labels": ["legitimate", "phishing"],
        "variant": "structural",
        "normalise": "utils.email_features.normalise_text - apply it before extract_email_features",
        "selected_by": "scenario transfer accuracy, not corpus hold-out",
        "metrics": {"holdout": m_struct[1], "scenarios": scenario_scores["structural"]},
    }, MODEL_PATH)
    print(f"Model saved -> {MODEL_PATH}")

    # Prove the artifact on disk is loadable and self-consistent, the way the
    # service will load it, rather than trusting the in-memory object.
    loaded = joblib.load(MODEL_PATH)
    p = loaded["model"].predict_proba(X_struct[:1])[0]
    print(f"Reloaded artifact: legitimate={p[0]:.3f} phishing={p[1]:.3f} "
          f"| expects {loaded['model'].n_features_in_} features")

    payload = {
        "corpus": os.path.basename(csv),
        "corpus_rows_after_cleaning": int(len(y)),
        "train": int(len(tr_i)), "validation": int(len(va_i)), "test": int(len(te_i)),
        "structural_features": len(EMAIL_FEATURE_NAMES),
        "tfidf_columns": int(Xt_tr.shape[1]),
        "imbalance_handling": "scale_pos_weight (no resampling of splits)",
        "holdout": {
            "structural_only": m_struct[1],
            "tfidf_only": m_tfidf[1],
            "structural_plus_tfidf": m_both[1],
        },
        "scenarios": scenario_scores,
        "caveat": (
            "holdout metrics come from the Enron-vs-spam corpus and are inflated by a "
            "provenance artefact (safe mail is human Enron prose, part of the phishing "
            "class is machine-spun). The scenario table is the transfer test. See "
            "model/train_email_model.py module docstring."),
    }
    with open(METRICS_PATH, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    print(f"Metrics saved -> {METRICS_PATH}")


if __name__ == "__main__":
    main()
