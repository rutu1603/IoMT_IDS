import pickle, os, pandas as pd

BASE_DIR   = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(BASE_DIR, "model", "hybrid_model.pkl")

with open(MODEL_PATH, "rb") as f:
    _bundle = pickle.load(f)

_if_model      = _bundle["if_model"]
_feature_names = _bundle["features"] 

print("ML detector ready. Features:", _feature_names)

def ml_detect(flow_features: dict) -> dict:
    """
    Returns dict with:
      is_anomaly : bool
      score      : float  (more negative = more anomalous)
      severity   : str    (High / Medium / Low / None)
    """
    X = pd.DataFrame(
        [[flow_features.get(f, 0) for f in _feature_names]],
        columns=_feature_names
    )

    prediction = _if_model.predict(X)[0]          # -1 or 1
    score      = float(_if_model.decision_function(X)[0])  # continuous score
    is_anomaly = prediction == -1

    # Map score to severity
    # decision_function returns negative for anomalies
    # more negative = more isolated = more anomalous
    if is_anomaly:
        if score < -0.15:
            severity = "High"
        elif score < -0.05:
            severity = "Medium"
        else:
            severity = "Low"
    else:
        severity = "None"

    return {
        "is_anomaly" : is_anomaly,
        "score"      : round(score, 4),
        "severity"   : severity,
    }