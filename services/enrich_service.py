from __future__ import annotations
import json, time
from typing import Dict
from common.config import KAFKA_BROKER, TOPIC_IN, TOPIC_ENRICHED
from common.kafka import make_consumer, make_producer

# Simple in-memory "first-seen" tracker for domains and hashes
class FirstSeen:
    def __init__(self):
        self.domains: Dict[str, int] = {}
        self.hashes: Dict[str, int] = {}
    def seen_domain(self, d: str) -> int:
        c = self.domains.get(d, 0) + 1
        self.domains[d] = c
        return c
    def seen_hash(self, h: str) -> int:
        c = self.hashes.get(h, 0) + 1
        self.hashes[h] = c
        return c

def run():
    consumer = make_consumer(KAFKA_BROKER, "enrich", [TOPIC_IN])
    producer = make_producer(KAFKA_BROKER)
    fs = FirstSeen()
    while True:
        msg = consumer.poll(0.5)
        if not msg:
            continue
        if msg.error():
            print("Enricher error:", msg.error())
            continue
        try:
            ev = json.loads(msg.value())
            body = ev.get("body", {})
            # naive enrichment
            domain = body.get("domain")
            file_hash = body.get("file_hash")
            if domain:
                count = fs.seen_domain(domain)
                ev.setdefault("enrich", {})["domain_seen"] = count
                ev["enrich"]["domain_rare"] = 1.0 if count < 3 else 0.0
            if file_hash:
                c2 = fs.seen_hash(file_hash)
                ev.setdefault("enrich", {})["hash_first_seen"] = (c2 == 1)
            # pretend JA3/JA3S present
            if "ja3" in body:
                ev.setdefault("enrich", {})["ja3_rarity"] = 0.5
            producer.produce(TOPIC_ENRICHED, json.dumps(ev).encode("utf-8"))
        except Exception as e:
            print("Enricher exception:", e)

if __name__ == "__main__":
    run()
