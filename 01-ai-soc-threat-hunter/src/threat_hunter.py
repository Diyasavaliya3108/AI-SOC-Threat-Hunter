import argparse, csv, json
from collections import Counter, defaultdict
from pathlib import Path

SUSPICIOUS = ("-enc", "encodedcommand", "downloadstring", "invoke-expression", "frombase64string")

def analyze(rows, threshold=3):
    alerts = []
    failures = defaultdict(list)
    for row in rows:
        eid = str(row.get("event_id", "")).strip()
        details = (row.get("details", "") + " " + row.get("process", "")).lower()
        ip = row.get("source_ip", "unknown") or "unknown"
        account = row.get("account", "unknown") or "unknown"
        if eid == "4625":
            failures[(ip, account)].append(row)
        if eid == "1102":
            alerts.append({"severity":"HIGH","type":"security_log_cleared","event_id":eid,
                           "timestamp":row.get("timestamp"),"evidence":row})
        if eid == "4740":
            alerts.append({"severity":"MEDIUM","type":"account_lockout","event_id":eid,
                           "timestamp":row.get("timestamp"),"evidence":row})
        if eid == "4104" and any(term in details for term in SUSPICIOUS):
            alerts.append({"severity":"HIGH","type":"suspicious_powershell","event_id":eid,
                           "timestamp":row.get("timestamp"),"evidence":row})
        if eid == "4688" and any(term in details for term in ("mimikatz","procdump","rundll32")):
            alerts.append({"severity":"HIGH","type":"suspicious_process_creation","event_id":eid,
                           "timestamp":row.get("timestamp"),"evidence":row})
    for (ip, account), events in failures.items():
        if len(events) >= threshold:
            alerts.append({"severity":"MEDIUM","type":"possible_brute_force","event_id":"4625",
                           "count":len(events),"source_ip":ip,"account":account,
                           "first_seen":events[0].get("timestamp"),"last_seen":events[-1].get("timestamp")})
    return sorted(alerts, key=lambda x: {"HIGH":0,"MEDIUM":1,"LOW":2}.get(x["severity"],3))

def load_csv(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))

def main():
    p=argparse.ArgumentParser(description="Offline Windows event threat hunter")
    p.add_argument("--input",required=True); p.add_argument("--output",default="alerts.json")
    p.add_argument("--threshold",type=int,default=3); a=p.parse_args()
    rows=load_csv(a.input); alerts=analyze(rows,a.threshold)
    Path(a.output).parent.mkdir(parents=True,exist_ok=True)
    Path(a.output).write_text(json.dumps({"events_analyzed":len(rows),"alerts":alerts},indent=2),encoding="utf-8")
    print(f"Analyzed {len(rows)} events; generated {len(alerts)} alerts.")
    for x in alerts: print(f'[{x["severity"]}] {x["type"]}')
    print("Report:",a.output)
if __name__=="__main__": main()
