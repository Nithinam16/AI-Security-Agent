"""
suricata_bridge.py
------------------
Tails Suricata's eve.json log, extracts flow features,
calls IDS /predict API, writes alerts to Redis stream.

Usage:
  python suricata_bridge.py
  python suricata_bridge.py --eve /var/log/suricata/eve.json \
      --api http://localhost:8000 --redis redis://localhost:6379

Dependencies:
  pip install redis httpx
"""

import argparse
import json
import time
from pathlib import Path

import httpx
import redis

# ── Suricata eve.json → NSL-KDD feature mapping ───────────────────────────────
# NSL-KDD top-20 selected features and their default values.
# Real mapping requires enriching eve.json flow events with pcap stats.
# This bridge provides a best-effort mapping from Suricata flow fields.

FEATURE_DEFAULTS = {
    "logged_in":                   0.0,
    "dst_host_serror_rate":        0.0,
    "dst_host_srv_serror_rate":    0.0,
    "srv_serror_rate":             0.0,
    "serror_rate":                 0.0,
    "same_srv_rate":               0.0,
    "dst_host_srv_count":          0.0,
    "root_shell":                  0.0,
    "dst_host_same_srv_rate":      0.0,
    "dst_host_count":              0.0,
    "flag":                        0.0,
    "dst_host_diff_srv_rate":      0.0,
    "count":                       0.0,
    "dst_host_same_src_port_rate": 0.0,
    "service":                     0.0,
    "is_guest_login":              0.0,
    "hot":                         0.0,
    "rerror_rate":                 0.0,
    "dst_host_srv_rerror_rate":    0.0,
    "srv_rerror_rate":             0.0,
}

# Protocol → service encoding (approximation of NSL-KDD LabelEncoder output)
PROTO_MAP  = {"tcp": 0.0, "udp": 1.0, "icmp": 2.0}
# Suricata flow states → NSL-KDD flag approximation
STATE_MAP  = {"established": 5.0, "closed": 5.0, "new": 2.0, "reset": 8.0}


def extract_features(event: dict) -> dict:
    """
    Map a Suricata flow event to NSL-KDD feature vector.

    Mapping table (documented):
      flow.pkts_toclient / pkts_toserver → count approximation
      flow.bytes_toclient               → dst_bytes proxy
      flow.state                        → flag approximation
      proto                             → service approximation
      dest_port                         → dst_host_srv_count proxy
      alert.signature                   → hot (alert severity proxy)
    """
    feat = dict(FEATURE_DEFAULTS)

    flow = event.get("flow", {})

    # count: total packets in flow
    pkts = flow.get("pkts_toserver", 0) + flow.get("pkts_toclient", 0)
    feat["count"] = float(min(pkts, 512))

    # dst_host_srv_count: dest port as proxy for service frequency
    dest_port = float(event.get("dest_port", 0))
    feat["dst_host_srv_count"] = float(min(dest_port / 65535 * 255, 255))

    # flag: connection state
    state = flow.get("state", "new")
    feat["flag"] = STATE_MAP.get(state, 2.0)

    # service: protocol
    proto = event.get("proto", "tcp").lower()
    feat["service"] = PROTO_MAP.get(proto, 0.0)

    # serror_rate: RST packets proxy (if reset state)
    if state in ("reset", "failed"):
        feat["serror_rate"]             = 1.0
        feat["srv_serror_rate"]         = 1.0
        feat["dst_host_serror_rate"]    = 1.0
        feat["dst_host_srv_serror_rate"]= 1.0

    # logged_in: if bytes transferred in both directions → connection established
    bytes_srv = flow.get("bytes_toserver", 0)
    bytes_cli = flow.get("bytes_toclient", 0)
    feat["logged_in"] = 1.0 if (bytes_srv > 0 and bytes_cli > 0) else 0.0

    # hot: alerts count (severity proxy)
    alerts = event.get("alert", {})
    severity = alerts.get("severity", 0) if isinstance(alerts, dict) else 0
    feat["hot"] = float(min(severity * 10, 100))

    return feat


def tail_eve(eve_path: str):
    """Generator: yield new JSON lines from eve.json as Suricata writes them."""
    with open(eve_path, "r") as f:
        f.seek(0, 2)  # seek to end
        print(f"[bridge] Tailing {eve_path} ...")
        while True:
            line = f.readline()
            if line:
                try:
                    yield json.loads(line.strip())
                except json.JSONDecodeError:
                    pass
            else:
                time.sleep(0.1)


def run_bridge(eve_path: str, api_url: str, redis_url: str):
    r = redis.from_url(redis_url)
    r.ping()
    print(f"[bridge] Redis connected: {redis_url}")
    print(f"[bridge] IDS API: {api_url}")

    client = httpx.Client(base_url=api_url, timeout=5.0)

    alert_count = 0
    flow_count  = 0

    for event in tail_eve(eve_path):
        event_type = event.get("event_type", "")
        if event_type != "flow":
            continue

        flow_count += 1
        features = extract_features(event)

        try:
            resp = client.post("/predict", json=features)
            resp.raise_for_status()
            prediction = resp.json()
        except Exception as e:
            print(f"[bridge] API error: {e}")
            continue

        predicted_class = prediction["predicted_class"]
        confidence      = prediction["confidence"]

        # Write to Redis stream if attack detected
        if predicted_class != "Normal":
            alert_count += 1
            alert = {
                "timestamp":   event.get("timestamp", ""),
                "src_ip":      event.get("src_ip", ""),
                "src_port":    str(event.get("src_port", "")),
                "dest_ip":     event.get("dest_ip", ""),
                "dest_port":   str(event.get("dest_port", "")),
                "proto":       event.get("proto", ""),
                "attack_type": predicted_class,
                "confidence":  str(round(confidence, 4)),
                "flow_id":     str(event.get("flow_id", "")),
            }
            r.xadd("ids:alerts", alert)
            print(f"[bridge] ALERT #{alert_count}: {predicted_class} ({confidence:.2%}) "
                  f"from {alert['src_ip']}:{alert['src_port']} "
                  f"→ {alert['dest_ip']}:{alert['dest_port']}")
        else:
            if flow_count % 100 == 0:
                print(f"[bridge] {flow_count} flows processed, {alert_count} alerts generated")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Suricata → IDS Bridge")
    parser.add_argument("--eve",   default="/var/log/suricata/eve.json")
    parser.add_argument("--api",   default="http://localhost:8000")
    parser.add_argument("--redis", default="redis://localhost:6379")
    args = parser.parse_args()

    # Validate eve.json path
    if not Path(args.eve).exists():
        print(f"[bridge] WARNING: {args.eve} not found — waiting for Suricata to create it...")
        while not Path(args.eve).exists():
            time.sleep(2)

    run_bridge(args.eve, args.api, args.redis)
