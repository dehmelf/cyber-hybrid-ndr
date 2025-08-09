from __future__ import annotations
import json, math, random
from typing import Dict
from common.config import KAFKA_BROKER, TOPIC_ENRICHED, TOPIC_SUP
from common.kafka import make_consumer, make_producer

def sigmoid(x: float) -> float:
    return 1/(1+math.exp(-x))

def score(ev: dict) -> tuple[float, list[dict]]:
    # TODO: replace with real LightGBM model and SHAP
    body = ev.get("body", {})
    enrich = ev.get("enrich", {})
    s = 0.0
    if enrich.get("domain_rare"): s += 1.0
    if body.get("dst_port") in (4444,1337): s += 1.5
    if body.get("exe_unsigned"): s += 1.2
    s = sigmoid(s - 1.0)  # squish into ~[0,1]
    shap = [{"feature":"domain_rare","contrib":0.3 if enrich.get("domain_rare") else 0.0},
            {"feature":"dst_port_4444/1337","contrib":0.4 if body.get("dst_port") in (4444,1337) else 0.0},
            {"feature":"exe_unsigned","contrib":0.3 if body.get("exe_unsigned") else 0.0}]
    return (round(float(s),3), shap)

def run():
    consumer = make_consumer(KAFKA_BROKER, "sup", [TOPIC_ENRICHED])
    producer = make_producer(KAFKA_BROKER)
    while True:
        msg = consumer.poll(0.5)
        if not msg: continue
        if msg.error():
            print("Supervised error:", msg.error()); continue
        ev = json.loads(msg.value())
        s, shap = score(ev)
        out = {"event_id": ev["event_id"], "host_id": ev["host_id"], "s": s, "shap_top": shap}
        producer.produce(TOPIC_SUP, json.dumps(out).encode("utf-8"))

if __name__ == "__main__":
    run()
