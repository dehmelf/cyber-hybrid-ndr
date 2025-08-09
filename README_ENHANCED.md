# Cyber Hybrid NDR System - Enhanced Version

## 🚀 Overview

A production-ready Network Detection and Response (NDR) system combining multiple AI/ML techniques for advanced threat detection:

- **Supervised ML**: LightGBM with SHAP explainability
- **Unsupervised ML**: Drain3 log parsing + Online Autoencoder
- **Rules Engine**: Sigma integration + Built-in detections
- **Graph Analytics**: NetworkX-based incident correlation
- **Real-time Streaming**: Kafka/Redpanda pipeline
- **Observability**: Prometheus metrics + FastAPI endpoints

## 🏗️ Architecture

```
Events → Kafka → Enrichment → Rules Engine ↘
                           ↘ Unsupervised ML → Policy Blender → Decisions → Incident Builder
                           ↘ Supervised ML ↗
```

## 📦 Components

### 1. **Enrichment Service** (`enrich_service.py`)
- First-seen tracking for domains and file hashes
- Rarity scoring
- JA3/JA3S fingerprint enrichment

### 2. **Enhanced Rules Engine** (`rules_engine_enhanced.py`)
- 10+ built-in detection rules
- Sigma rule support
- MITRE ATT&CK mapping
- Severity-based prioritization

### 3. **Enhanced Unsupervised ML** (`unsupervised_enhanced.py`)
- **Network Anomalies**:
  - EWMA baselines per host
  - Peer group analysis
  - Online autoencoder for pattern detection
- **Log Anomalies**:
  - Drain3 template extraction
  - Sequence anomaly detection
  - Process chain analysis

### 4. **Enhanced Supervised ML** (`supervised_enhanced.py`)
- LightGBM binary classifier
- 15 engineered features
- SHAP explanations for transparency
- REST API for real-time scoring

### 5. **Policy Service** (`policy_service.py`)
- Weighted blending of all detection sources
- Configurable thresholds
- Guardrails and pattern-of-life enforcement
- Action mapping (BLOCK/ALERT/REVIEW/ALLOW)

### 6. **Enhanced Incident Builder** (`incidents_enhanced.py`)
- Graph-based incident representation
- Event clustering and correlation
- Attack chain analysis
- IOC extraction
- Automated recommendations
- Prometheus metrics

## 🚀 Quick Start

### Prerequisites
```bash
# macOS with Homebrew
brew install docker libomp
```

### Installation
```bash
# 1. Start Kafka/Redpanda
docker compose up -d redpanda

# 2. Setup Python environment
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install lightgbm shap drain3 pysigma prometheus-client

# 3. Train ML model
python services/train_model.py

# 4. Start enhanced pipeline
python services/pipeline_enhanced.py
```

### Testing
```bash
# In another terminal
source .venv/bin/activate
python tools/replay.py
```

## 📊 Monitoring

### API Endpoints
- **Main API**: http://localhost:8200
- **Health Check**: http://localhost:8200/health
- **Services Status**: http://localhost:8200/services
- **Model Info**: http://localhost:8200/model/info
- **Rules Stats**: http://localhost:8200/rules/stats

### Prometheus Metrics
- **Endpoint**: http://localhost:9090
- Key metrics:
  - `incidents_created_total`
  - `incidents_by_severity`
  - `incident_size_events`
  - `active_incidents`

## 🔧 Configuration

### Policy Configuration (`policy/policy.yaml`)
```yaml
blend:
  weights:
    supervised: 0.6
    net: 0.25
    log: 0.15
thresholds:
  block: 0.90
  alert: 0.75
guardrails:
  dns_cap_pct: 0.95
```

## 🎯 Detection Examples

### Network C2 Beacon
```python
# Detected by rules engine
dst_port in [4444, 1337] AND bytes_out > 10000
```

### Process Anomaly
```python
# Detected by Drain3 + sequence analysis
Rare template + unusual parent-child relationship
```

### Data Exfiltration
```python
# Detected by autoencoder + peer analysis
High bytes_out deviation from baseline + peer group outlier
```

## 📈 ML Model Performance

- **Accuracy**: ~95% on synthetic data
- **Top Features**:
  1. dst_port (suspicious ports)
  2. domain_rarity
  3. ja3_rarity
  4. bytes_out
  5. connection_duration

## 🔄 Advanced Features

### Incident Correlation
- Time-window based clustering
- Host and IOC overlap detection
- Risk score similarity matching

### Attack Chain Mapping
- Automatic kill chain stage identification
- MITRE ATT&CK technique extraction
- Narrative generation

### Explainable AI
- SHAP values for every prediction
- Feature contribution breakdown
- Model confidence scores

## 🚧 Production Deployment

### Scaling
- Each service can run independently
- Horizontal scaling via Kafka partitions
- Stateless design (except unsupervised baselines)

### Persistence
- Add PostgreSQL for:
  - Audit logs
  - Historical baselines
  - Incident records

### Integration
- TAXII/STIX feeds for threat intel
- Suricata EVE JSON ingestion
- SIEM forwarding

## 📝 API Examples

### Score Single Event
```bash
curl -X POST http://localhost:8101/score \
  -H "Content-Type: application/json" \
  -d '{
    "event": {
      "ts": "2024-01-01T00:00:00Z",
      "body": {
        "dst_port": 4444,
        "bytes_out": 50000,
        "domain": "evil.zip"
      }
    }
  }'
```

### Check Service Health
```bash
curl http://localhost:8200/health
```

## 🔮 Next Steps

1. **Add ML Models**:
   - LSTM for time-series prediction
   - Graph neural networks for entity relationships
   - Transformer models for log analysis

2. **Enhance Rules**:
   - Full pySigma integration
   - YARA rules for file analysis
   - Custom DSL for complex detections

3. **Improve Observability**:
   - Grafana dashboards
   - Alert manager integration
   - Distributed tracing

4. **Add Response Actions**:
   - Automated containment via APIs
   - Playbook execution
   - SOAR integration

## 📚 References

- [Drain3](https://github.com/logpai/Drain3): Log parsing
- [LightGBM](https://lightgbm.readthedocs.io/): Gradient boosting
- [SHAP](https://shap.readthedocs.io/): Model explainability
- [Sigma](https://github.com/SigmaHQ/sigma): Generic signatures
- [MITRE ATT&CK](https://attack.mitre.org/): Threat framework

## 📄 License

MIT License - See LICENSE file for details
