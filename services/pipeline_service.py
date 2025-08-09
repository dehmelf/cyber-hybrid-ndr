import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import uvicorn, threading, time
from fastapi import FastAPI
import services.enrich_service as enrich
import services.rules_engine as rules
import services.unsupervised as unsup
import services.supervised as sup
import services.policy_service as policy
import services.incidents as incidents

app = FastAPI(title="Cyber Hybrid Pipeline")

@app.get("/health")
def health():
    return {"status":"ok"}

def start(target):
    t = threading.Thread(target=target.run, daemon=True)
    t.start()
    return t

if __name__ == "__main__":
    # Start background workers
    start(enrich)
    start(rules)
    start(unsup)
    start(sup)
    start(policy)
    start(incidents)
    # Expose a health API
    uvicorn.run(app, host="0.0.0.0", port=8100)
