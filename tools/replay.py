import sys, json, time, uuid, random, datetime as dt
from confluent_kafka import Producer
from common.config import KAFKA_BROKER, TOPIC_IN

p = Producer({'bootstrap.servers': KAFKA_BROKER})

def emit(ev):
    p.produce(TOPIC_IN, json.dumps(ev).encode("utf-8"))
    p.poll(0)

def gen_event(i: int):
    now = dt.datetime.utcnow().isoformat() + "Z"
    host = f"h{random.randint(1,3)}"
    # Alternate between net and proc events
    if i % 2 == 0:
        body = {
            "dst_ip":"8.8.8.8",
            "dst_port": random.choice([80,443,1337,4444,8080]),
            "bytes_out": random.choice([200,500,1000,5000,20000]),
            "dns_query": random.random() < 0.3,
            "domain": random.choice(["good.com","ok.net","suspicious.zip","weird.lol","service.xyz"])
        }
        cat = "net"
    else:
        body = {
            "exe":"unknown.exe",
            "exe_unsigned": random.random() < 0.2,
            "parent": random.choice(["explorer.exe","powershell.exe","wscript.exe"]),
            "file_hash": random.choice(["hashA","hashB","hashC","hashD"])
        }
        cat = "proc"
    ev = {
        "event_id": str(uuid.uuid4()),
        "ts": dt.datetime.utcnow().isoformat() + "Z",
        "src": "replay",
        "host_id": host,
        "user_id": None,
        "category": cat,
        "att&ck": [],
        "body": body
    }
    return ev

def main(path=None):
    print(f"Producing to {TOPIC_IN} on {KAFKA_BROKER}")
    for i in range(200):
        ev = gen_event(i)
        emit(ev)
        time.sleep(0.05)
    p.flush()

if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv)>1 else None
    main(path)
