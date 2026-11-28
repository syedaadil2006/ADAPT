"""Train the flow classifiers on real datasets and export them to models/<dataset>.json.

    pip install -r requirements-dev.txt      (scikit-learn is a training-time dependency only)
    python train_flow_classifier.py unsw     # data/UNSW-NB15: files 1-3 train, file 4 held out
    python train_flow_classifier.py cic      # data/CSE-CIC-IDS2018: 14-02, 15-02, 01-03 train, 16-02 held out

Each held-out file was captured on a different day than the training files, so the score is not a same-capture split."""
import json
import os
import random
import sys

from sklearn.metrics import classification_report, confusion_matrix
from sklearn.tree import DecisionTreeClassifier

from flow_classifier import MODEL_DIR, features, key
from real_data_streamer import header_csv_rows, unsw_rows

# Flow-shape features only. Left out: identifiers, timestamps, labels, and fields that leak the label through the testbed
# (UNSW sttl/dttl/ct_state_ttl; CIC destination port and initial TCP window sizes).
UNSW = ("dur", "sbytes", "dbytes", "spkts", "dpkts", "sload", "dload", "smeansz", "dmeansz", "sintpkt", "dintpkt",
        "sjit", "djit", "tcprtt", "synack", "ackdat", "trans_depth", "res_bdy_len", "ct_srv_src", "ct_srv_dst",
        "ct_dst_ltm", "ct_src_ltm", "ct_src_dport_ltm", "ct_dst_sport_ltm", "ct_dst_src_ltm")
CIC_DROP = {"dst port", "protocol", "timestamp", "label", "init fwd win byts", "init bwd win byts"}
DATASETS = {
    "unsw": {"model": "unsw_nb15", "dir": "data/UNSW-NB15",
             "train": ["UNSW-NB15_1.csv", "UNSW-NB15_2.csv", "UNSW-NB15_3.csv"], "test": ["UNSW-NB15_4.csv"],
             "rows": lambda p: unsw_rows(p), "attack": lambda r: r.get("Label") == "1", "keep": (0.15, 1.0)},
    "cic": {"model": "cse_cic_ids2018", "dir": "data/CSE-CIC-IDS2018",
            "train": ["Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv", "Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv",
                      "Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv"],
            "test": ["Friday-16-02-2018_TrafficForML_CICFlowMeter.csv"],
            "rows": lambda p: header_csv_rows(p, "SRDP_CICIDS2018_PATH", "cse-cic-ids2018"),
            "attack": lambda r: r.get("Label", "Benign") != "Benign", "keep": (0.2, 0.5)},
}


def load(ds, files, names, keep_normal: float, keep_attack: float):
    X, y = [], []
    rnd = random.Random(7)
    for f in files:
        for row, _ in ds["rows"](os.path.join(ds["dir"], f)):
            if row.get("Label") == "Label":  # some CIC files repeat the header mid-file
                continue
            label = ds["attack"](row)
            if rnd.random() > (keep_attack if label else keep_normal):  # subsample for training speed
                continue
            vec = features(row, names)
            if vec is not None:
                X.append(vec)
                y.append(int(label))
    return X, y


def main(which: str):
    ds = DATASETS[which]
    if which == "unsw":
        names = list(UNSW)
    else:
        with open(os.path.join(ds["dir"], ds["test"][0]), encoding="utf-8") as fh:
            names = [key(c) for c in fh.readline().strip().split(",") if key(c) not in CIC_DROP]
    X, y = load(ds, ds["train"], names, *ds["keep"])
    Xt, yt = load(ds, ds["test"], names, 1.0, 1.0)
    clf = DecisionTreeClassifier(max_depth=14, min_samples_leaf=40, class_weight="balanced", random_state=7).fit(X, y)
    pred = clf.predict(Xt)
    report = classification_report(yt, pred, target_names=["normal", "attack"], output_dict=True, digits=4)
    print(classification_report(yt, pred, target_names=["normal", "attack"], digits=4))
    tn, fp, fn, tp = confusion_matrix(yt, pred).ravel()
    print(f"held-out {ds['test'][0]}: TN={tn} FP={fp} FN={fn} TP={tp}")

    t = clf.tree_

    def node(i):
        if t.children_left[i] == -1:
            counts = t.value[i][0]
            return {"p": round(float(counts[1] / counts.sum()), 4)}
        return {"f": int(t.feature[i]), "t": float(t.threshold[i]), "l": node(t.children_left[i]), "r": node(t.children_right[i])}

    os.makedirs(MODEL_DIR, exist_ok=True)
    path = os.path.join(MODEL_DIR, ds["model"] + ".json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"features": names, "algorithm": "CART decision tree (scikit-learn), class-balanced",
                   "trained_on": ds["train"], "held_out": ds["test"],
                   "metrics": {"accuracy": round(report["accuracy"], 4),
                               "attack_precision": round(report["attack"]["precision"], 4),
                               "attack_recall": round(report["attack"]["recall"], 4),
                               "false_positive_rate": round(fp / (fp + tn), 5), "test_rows": len(yt)},
                   "root": node(0)}, fh)
    print(f"wrote {path} ({t.node_count} nodes, depth {t.max_depth})")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "unsw")
