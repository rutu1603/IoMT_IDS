import json
import pandas as pd

DATA_PATH = "../backend/live_data.json"

def read_live_data():
    try:
        with open(DATA_PATH, "r") as f:
            return json.load(f)
    except:
        return None

def features_to_df(features):
    return pd.DataFrame(
        list(features.items()),
        columns=["Feature", "Value"]
    )
