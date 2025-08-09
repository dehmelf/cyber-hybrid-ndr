from __future__ import annotations
import json, re
from typing import List
from common.config import KAFKA_BROKER, TOPIC_ENRICHED, TOPIC_RULES
from common.kafka import make_consumer, make_producer

SUSPICIOUS_TLDS = (".zip", ".lol", ".xyz")
BLOCKED_PORTS = {4444, 1337}

def match_rules(ev) -> List[dict]:
    out = []
    body = ev.get("body", {})
    # DNS rule example
    d = body.get("domain")
    if d and d.endswith(SUSPICIOUS_TLDS):
        out.append({"rule_id": "DNS-SUSP-TLD", "severity": "medium", "att&ck": ["TA0011:T1071"]})
    # Network port rule example
    port = body.get("dst_port")
    if isinstance(port, int) and port in BLOCKED_PORTS:
        out.append({"rule_id": "NET-BEACON-PORT", "severity": "high", "att&ck": ["TA0011:T1105"]})
    # File execution unsigned
    if body.get("exe_unsigned") and body.get("parent") in ("powershell.exe", "wscript.exe"):
        out.append({"rule_id": "PROC-UNSIGNED-SCRIPT", "severity": "high", "att&ck": ["TA0002:T1059"]})
    return out

def run():
    consumer = make_consumer(KAFKA_BROKER, "rules", [TOPIC_ENRICHED])
    producer = make_producer(KAFKA_BROKER)
    while True:
        msg = consumer.poll(0.5)
        if not msg:
            continue
        if msg.error():
            print("Rules error:", msg.error()); continue
        ev = json.loads(msg.value())
        hits = match_rules(ev)
        if hits:
            alert = {"event_id": ev["event_id"], "host_id": ev["host_id"], "hits": hits}
            producer.produce(TOPIC_RULES, json.dumps(alert).encode("utf-8"))

if __name__ == "__main__":
    run()
