from confluent_kafka import Producer, Consumer
import atexit

def make_producer(bootstrap_servers: str) -> Producer:
    p = Producer({'bootstrap.servers': bootstrap_servers})
    atexit.register(lambda: p.flush(5))
    return p

def make_consumer(bootstrap_servers: str, group_id: str, topics: list[str]) -> Consumer:
    c = Consumer({
        'bootstrap.servers': bootstrap_servers,
        'group.id': group_id,
        'auto.offset.reset': 'earliest',
        'enable.auto.commit': True
    })
    c.subscribe(topics)
    return c
