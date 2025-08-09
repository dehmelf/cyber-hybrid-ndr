from __future__ import annotations
import json, math
from typing import Dict, Tuple
from common.config import KAFKA_BROKER, TOPIC_ENRICHED, TOPIC_NET_ANOM, TOPIC_LOG_ANOM
from common.kafka import make_consumer, make_producer

ALPHA = 0.2  # EWMA smoothing

class EWMA:
    def __init__(self):
        self.mean = 0.0
        self.var = 1.0
        self.init = False
    def update(self, x: float):
        if not self.init:
            self.mean = x
            self.var = 1.0
            self.init = True
            return
        delta = x - self.mean
        self.mean += ALPHA * delta
        self.var = (1 - ALPHA) * (self.var + ALPHA * delta * delta)

def score_z(x: float, mean: float, var: float) -> float:
    std = math.sqrt(max(var, 1e-6))
    z = abs(x - mean) / std
    # map z to [0,1] approximately
    return 1.0 - math.exp(-z)

class Baselines:
    def __init__(self):
        self.host_bytes_out: Dict[str, EWMA] = {}
        self.host_dns_rate: Dict[str, EWMA] = {}
    def update_and_score(self, host_id: str, metric: str, x: float) -> float:
        store = self.host_bytes_out if metric == "bytes_out" else self.host_dns_rate
        ew = store.get(host_id)
        if ew is None:
            ew = store[host_id] = EWMA()
        s = score_z(x, ew.mean, ew.var) if ew.init else 0.0
        ew.update(x)
        return s

def run():
    consumer = make_consumer(KAFKA_BROKER, "unsup", [TOPIC_ENRICHED])
    producer = make_producer(KAFKA_BROKER)
    bl = Baselines()
    while True:
        msg = consumer.poll(0.5)
        if not msg:
            continue
        if msg.error():
            print("Unsup error:", msg.error()); continue
        ev = json.loads(msg.value())
        host = ev.get("host_id", "unknown")
        body = ev.get("body", {})
        cat = ev.get("category")
        # Network anomaly on bytes_out and dns_rate proxies
        a_net = 0.0
        if cat == "net":
            bytes_out = float(body.get("bytes_out", 0.0))
            s1 = bl.update_and_score(host, "bytes_out", bytes_out)
            dns = 1.0 if body.get("dns_query") else 0.0
            s2 = bl.update_and_score(host, "dns_rate", dns)
            a_net = max(s1, s2)
            out = {"event_id": ev["event_id"], "host_id": host, "a_net": round(a_net, 3), "reasons": []}
            if s1 > 0.8: out["reasons"].append("High bytes_out vs baseline")
            if s2 > 0.8: out["reasons"].append("DNS spike vs baseline")
            producer.produce(TOPIC_NET_ANOM, json.dumps(out).encode("utf-8"))
        # Log anomaly placeholder (e.g., unseen process chain)
        a_log = 0.0
        if cat == "proc":
            if ev.get("enrich", {}).get("hash_first_seen"):
                a_log = 0.9
            out2 = {"event_id": ev["event_id"], "host_id": host, "a_log": round(a_log, 3), "reasons": ["First-seen binary"] if a_log>0 else []}
            producer.produce(TOPIC_LOG_ANOM, json.dumps(out2).encode("utf-8"))

if __name__ == "__main__":
    run()
