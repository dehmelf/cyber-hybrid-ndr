from __future__ import annotations
import json, time, threading, queue, yaml, math
from typing import Dict, Any
from common.config import (KAFKA_BROKER, TOPIC_ENRICHED, TOPIC_RULES, TOPIC_NET_ANOM, TOPIC_LOG_ANOM, TOPIC_SUP, TOPIC_DECISIONS)
from common.kafka import make_consumer, make_producer

CFG = yaml.safe_load(open("policy/policy.yaml","r"))

def sigma(x):  # centered sigmoid mapping for anomaly fusion
    c = CFG["blend"]["center"]
    return 1/(1+math.exp(-(x - c)/0.1))

class Joiner:
    def __init__(self):
        self.buf: Dict[str, Dict[str, Any]] = {}
        self.ttl: Dict[str, float] = {}
    def upsert(self, ev_id: str, key: str, val: Any):
        slot = self.buf.get(ev_id, {})
        slot[key] = val
        self.buf[ev_id] = slot
        self.ttl[ev_id] = time.time() + 10.0  # 10s join window
    def pop_if_ready(self, ev_id: str):
        s = self.buf.get(ev_id)
        if not s: return None
        keys = ("enriched","rules","net","log","sup")
        if all(k in s for k in keys):
            return self.buf.pop(ev_id)
        return None
    def gc(self):
        now = time.time()
        for k in list(self.ttl.keys()):
            if self.ttl[k] < now:
                self.ttl.pop(k, None)
                self.buf.pop(k, None)

def decide(record: dict) -> dict:
    rules = record["rules"]["hits"] if record.get("rules") else []
    a_net = record["net"]["a_net"]
    a_log = record["log"]["a_log"]
    s = record["sup"]["s"]
    w = CFG["blend"]["weights"]
    risk = w["supervised"]*s + w["net"]*sigma(a_net) + w["log"]*sigma(a_log)
    reasons = []
    if rules:
        reasons += [h["rule_id"] for h in rules]
    reasons += [f"a_net={a_net}", f"a_log={a_log}", f"s={s}"]
    decision = "ALLOW"
    actions = []
    thr = CFG["thresholds"]
    high_rule = any(h["severity"]=="high" for h in rules)
    if high_rule or risk >= thr["block"]:
        decision = "AUTO_CONTAIN"
        actions = ["block_domain_or_ip", "kill_process_if_known"]
    elif risk >= thr["alert"]:
        decision = "ALERT"
        actions = ["open_case", "collect_artifacts"]
    elif (a_net >= thr["review_if_high_anom"]) or (a_log >= thr["review_if_high_anom"]):
        decision = "REVIEW"
        actions = ["human_triage"]
    out = {
        "event_id": record["enriched"]["event_id"],
        "host_id": record["enriched"]["host_id"],
        "decision": decision,
        "actions": actions,
        "risk": round(risk,3),
        "s": s, "a_net": a_net, "a_log": a_log,
        "reasons": reasons
    }
    return out

def run():
    producer = make_producer(KAFKA_BROKER)
    join = Joiner()
    # Consumers for each topic in separate threads
    def consume_loop(topic, key):
        c = make_consumer(KAFKA_BROKER, f"policy-{key}", [topic])
        while True:
            msg = c.poll(0.5)
            if not msg: continue
            if msg.error(): print("Policy error", key, msg.error()); continue
            data = json.loads(msg.value())
            ev_id = data.get("event_id")
            join.upsert(ev_id, key, data if key!="enriched" else data)  # store raw
            rec = join.pop_if_ready(ev_id)
            if rec:
                out = decide(rec)
                producer.produce(TOPIC_DECISIONS, json.dumps(out).encode("utf-8"))
            join.gc()
    threading.Thread(target=consume_loop, args=(TOPIC_ENRICHED,"enriched"), daemon=True).start()
    threading.Thread(target=consume_loop, args=(TOPIC_RULES,"rules"), daemon=True).start()
    threading.Thread(target=consume_loop, args=(TOPIC_NET_ANOM,"net"), daemon=True).start()
    threading.Thread(target=consume_loop, args=(TOPIC_LOG_ANOM,"log"), daemon=True).start()
    threading.Thread(target=consume_loop, args=(TOPIC_SUP,"sup"), daemon=True).start()
    # keep alive
    print("Policy blender running.")
    while True:
        time.sleep(2)

if __name__ == "__main__":
    run()
