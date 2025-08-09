from __future__ import annotations
import json, time
import networkx as nx
from common.config import KAFKA_BROKER, TOPIC_DECISIONS, TOPIC_INCIDENTS
from common.kafka import make_consumer, make_producer

def run():
    consumer = make_consumer(KAFKA_BROKER, "incidents", [TOPIC_DECISIONS])
    producer = make_producer(KAFKA_BROKER)
    G = nx.Graph()
    window = []
    W = 100  # last N decisions form an incident window (toy)
    while True:
        msg = consumer.poll(0.5)
        if not msg: continue
        if msg.error(): print("Incidents error:", msg.error()); continue
        dec = json.loads(msg.value())
        window.append(dec)
        if len(window) > W:
            window.pop(0)
        # Build mini incident for last high-risk items
        suspicious = [d for d in window if d["decision"] in ("ALERT","AUTO_CONTAIN")]
        if not suspicious: continue
        G.clear()
        for d in suspicious:
            host = d["host_id"]; ev = d["event_id"]
            G.add_node(host, type="host")
            G.add_node(ev, type="event")
            G.add_edge(host, ev)
        incident = {
            "incident_id": f"inc-{int(time.time())}",
            "count": len(suspicious),
            "nodes": len(G.nodes),
            "edges": len(G.edges),
            "summary": f"{len(suspicious)} suspicious events across {len(set(d['host_id'] for d in suspicious))} hosts"
        }
        producer.produce(TOPIC_INCIDENTS, json.dumps(incident).encode("utf-8"))

if __name__ == "__main__":
    run()
