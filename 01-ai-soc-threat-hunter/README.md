# AI-SOC Threat Hunter
**Level:** Beginner–Intermediate | **Domain:** SOC, SIEM, Windows security monitoring

A defensive, offline threat-hunting tool for Windows Security/System event-log CSV exports. It detects repeated failed logons (4625), successful logons (4624), account lockouts (4740), process creation (4688), PowerShell script-block logging (4104), and Security log clearing (1102).

## Features
- Parses a CSV exported from Windows Event Viewer.
- Flags repeated failed logons, log clearing, suspicious PowerShell keywords and unusual process creation.
- Produces a JSON alert report and readable console summary.
- Includes a synthetic dataset; no real attacks are required.

## Requirements
- Python 3.9+
- Windows, Linux or macOS
- Install: `python -m pip install -r requirements.txt`

## Run
```bash
python src/threat_hunter.py --input data/sample_windows_events.csv --output reports/sample_alerts.json
```
CSV columns expected: `timestamp,event_id,computer,account,source_ip,process,details`. Missing optional columns are handled.

## Test
```bash
python -m unittest discover -s tests -v
```
Expected: alerts for repeated 4625 failures, Event ID 1102, and suspicious PowerShell content.

## Windows event export
In Event Viewer, open **Windows Logs > Security > Save All Events As** and export as CSV where available. Remove sensitive personal data before sharing.

## Sample findings
See [`findings/sample-investigation.md`](findings/sample-investigation.md). All supplied events are synthetic.

## Ethics
Use only logs you own or are authorized to inspect. This tool is triage assistance, not a replacement for SIEM correlation or analyst validation.
