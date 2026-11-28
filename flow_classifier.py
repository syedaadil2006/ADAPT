"""Network-flow attack classifiers: decision trees trained offline on real datasets (train_flow_classifier.py), exported
to JSON so the server needs no ML dependency and a prediction is a ~20-step dict walk on the fast path.

One model per flow format (UNSW-NB15 / Argus, CSE-CIC-IDS2018 / CICFlowMeter); a record is scored by the model whose
features it carries, so login events, URLs and syslog never reach a classifier.
A positive is a flag on the ledger, never a quarantine: a statistical guess must not block telemetry on its own."""
import glob
import json
import math
import os

MODEL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "models")
THRESHOLD = float(os.getenv("SRDP_FLOW_THRESHOLD", "0.5"))
MIN_COVERAGE = 0.8  # share of a model's features a record must carry, or that model stays silent


def key(name) -> str:
    return str(name).rsplit(".", 1)[-1].strip().lower()


def features(flat: dict, names):
    low = {key(k): v for k, v in flat.items()}
    vec, present = [], 0
    for f in names:
        try:
            x = float(low[f])
            if not math.isfinite(x):  # CICFlowMeter writes "Infinity"/"NaN" for zero-duration flows
                raise ValueError
            vec.append(x)
            present += 1
        except (KeyError, TypeError, ValueError):
            vec.append(0.0)
    return vec if present >= MIN_COVERAGE * len(names) else None


class FlowClassifier:
    def __init__(self, model_dir: str = MODEL_DIR):
        self.models = []
        for path in sorted(glob.glob(os.path.join(model_dir, "*.json"))):
            with open(path, encoding="utf-8") as fh:
                m = json.load(fh)
            m["tag"] = os.path.basename(path)[:-5]
            self.models.append(m)

    @staticmethod
    def predict(root, vec) -> float:
        node = root
        while "p" not in node:
            node = node["l"] if vec[node["f"]] <= node["t"] else node["r"]
        return node["p"]

    def threats(self, flat: dict) -> list:
        for m in self.models:
            vec = features(flat, m["features"])
            if vec is not None:
                p = self.predict(m["root"], vec)
                return [f"ml_flow:attack p={p:.2f} model={m['tag']}"] if p >= THRESHOLD else []
        return []


if __name__ == "__main__":  # self-check with two hand-made models
    import tempfile
    d = tempfile.mkdtemp()
    for tag, names in (("a", ["sbytes", "dbytes"]), ("b", ["tot fwd pkts", "flow byts/s"])):
        json.dump({"features": names, "root": {"f": 0, "t": 1000.0, "l": {"p": 0.05}, "r": {"p": 0.9}}},
                  open(os.path.join(d, tag + ".json"), "w"))
    clf = FlowClassifier(d)
    assert clf.threats({"sbytes": "50000", "dbytes": "1"}) == ["ml_flow:attack p=0.90 model=a"]
    assert clf.threats({"Tot Fwd Pkts": "5000", "Flow Byts/s": "Infinity"}) == []  # inf drops coverage below 80%
    assert clf.threats({"Tot Fwd Pkts": "5000", "Flow Byts/s": "3"}) == ["ml_flow:attack p=0.90 model=b"]
    assert clf.threats({"sbytes": "10", "dbytes": "1"}) == []
    assert clf.threats({"source_ip": "1.2.3.4", "sbytes": "50000"}) == []  # not a flow: silent
    print("flow_classifier self-check ok")
