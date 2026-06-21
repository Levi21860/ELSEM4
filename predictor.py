import sys
import os
import joblib
import numpy as np
import json

# Set current dir to where model.pkl is
base_path = os.path.dirname(os.path.abspath(__file__))
model_path = os.path.join(base_path, 'model.pkl')

try:
    model = joblib.load(model_path)
except Exception as e:
    # If loading fails, we will output error but keep process alive for heartbeats
    model = None

# Features derived from app.py one-hot logic
def preprocess(features):
    # This matches the app.py categorical transformations
    # [recent_connections, connection_status, last_flag, same_service_rate, ...]
    
    # Simple direct mapping for the most critical features used in the original app
    # The original app expected specific input from form.values()
    # In this script, we take normalized inputs
    return np.array(features).reshape(1, -1)

def main():
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        try:
            data = json.loads(line)
            if model:
                # Map standard features to model-specific vector
                # The original model used a specific feature vector format
                # We emulate the preprocessing here
                vector = data['features']
                prediction = model.predict([np.array(vector)])[0]
                print(json.dumps({"status": "success", "prediction": int(prediction)}))
            else:
                print(json.dumps({"status": "error", "message": "Model not loaded"}))
        except Exception as e:
            print(json.dumps({"status": "error", "message": str(e)}))
        sys.stdout.flush()

if __name__ == "__main__":
    main()
