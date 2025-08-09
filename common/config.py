import os

KAFKA_BROKER = os.getenv("KAFKA_BROKER", os.getenv("REDPANDA_BOOTSTRAP", "localhost:19092"))
TOPIC_IN = os.getenv("TOPIC_IN", "raw_events")
TOPIC_ENRICHED = os.getenv("TOPIC_ENRICHED", "enriched_events")
TOPIC_RULES = os.getenv("TOPIC_RULES", "rule_alerts")
TOPIC_NET_ANOM = os.getenv("TOPIC_NET_ANOM", "net_anom")
TOPIC_LOG_ANOM = os.getenv("TOPIC_LOG_ANOM", "log_anom")
TOPIC_SUP = os.getenv("TOPIC_SUP", "sup_scores")
TOPIC_DECISIONS = os.getenv("TOPIC_DECISIONS", "decisions")
TOPIC_INCIDENTS = os.getenv("TOPIC_INCIDENTS", "incidents")
