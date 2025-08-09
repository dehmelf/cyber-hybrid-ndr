# Cyber Hybrid NDR/XDR Skeleton

This is a **runnable skeleton** for a real-time cyber threat detection & response system with a hybrid approach:
- Rules (Suricata-like/Sigma-like placeholders)
- Unsupervised self-learning baselines (EWMA/quantile-ish anomaly)
- Supervised (placeholder LightGBM-like interface)

It ingests events (via Kafka/Redpanda), enriches, scores (anomaly + supervised), blends risk, maps to ATT&CK-like tags,
clusters alerts into incidents, and emits decisions. Designed to be extended into microservices.

## Quick start

1) Install Docker and Docker Compose.  
2) `docker compose up -d redpanda` (start Kafka broker).  
3) Create a venv and install Python deps:
   ```bash
   python3 -m venv .venv && source .venv/bin/activate
   pip install -r requirements.txt
   ```
4) In one terminal, run the pipeline service:
   ```bash
   export KAFKA_BROKER=localhost:19092
   export REDPANDA_BOOTSTRAP=localhost:19092
   export TOPIC_IN=raw_events
   export TOPIC_OUT=decisions
   python services/pipeline_service.py
   ```
5) In another terminal, replay sample events:
   ```bash
   python tools/replay.py data/sample_events.jsonl
   ```

Open `http://localhost:8000/docs` for the FastAPI docs (once uvicorn is running), and watch the console for decisions.

## Topics (Kafka/Redpanda)
- `raw_events` → input events in unified envelope
- `enriched_events` → enrichment results
- `rule_alerts` → rule hits
- `net_anom` / `log_anom` → anomaly scores
- `sup_scores` → supervised scores
- `decisions` → final actions & reasons
- `incidents` → incident summaries

## Where to extend
- `services/rules_engine.py`: replace simple examples with Suricata EVE/Sigma runners
- `services/unsupervised.py`: swap EWMA/z-score for online autoencoders or LogBERT
- `services/supervised.py`: train LightGBM, load model, compute SHAP
- `services/incidents.py`: richer incident graph + summarization
- `policy/policy.yaml`: tweak thresholds, weights, and guardrails

## License
MIT (do whatever, no warranty).
