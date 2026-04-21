import pickle
import os

# ── Load trained bounds from your model ──────────────────────
# Change this path to wherever your hybrid_model.pkl is
BASE_DIR   = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(BASE_DIR, "model", "hybrid_model.pkl")

with open(MODEL_PATH, "rb") as f:
    _model = pickle.load(f)

_lower = _model["lower"]   # pandas Series — lower bound per feature
_upper = _model["upper"]   # pandas Series — upper bound per feature

def threshold_check(flow_features: dict) -> bool:
    """
    Returns True if ANY feature is outside its trained statistical bounds.
    Uses mean ± 3σ computed from benign training data.
    Only checks features that exist in both the flow and the model.
    """
    for feature in _lower.index:
        if feature not in flow_features:
            continue   # skip features not present in live flow

        value = flow_features[feature]
        lo    = _lower[feature]
        hi    = _upper[feature]

        if value < lo or value > hi:
            return True   # this feature is outside normal range → suspicious

    return False   # all features within normal bounds → pass to next check