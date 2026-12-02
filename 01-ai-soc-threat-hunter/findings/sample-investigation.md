# Sample SOC investigation: repeated authentication failures
**Environment:** Synthetic lab dataset | **Severity:** Medium, with a separate High-severity log-clearing alert

## Evidence
- Three Windows Event ID 4625 failures for account `jsmith` from documentation-only IP `192.0.2.44` within 20 seconds.
- Event ID 4740 indicates an account lockout.
- Event ID 4104 contains the string `EncodedCommand`.
- Event ID 1102 indicates the Security audit log was cleared.

## Assessment
The clustered authentication failures are consistent with password guessing or a misconfigured service. The PowerShell indicator and log-clearing event warrant separate investigation. These are indicators, not proof of compromise.

## Recommended response
1. Validate source host, account owner, and time zone with the original Windows logs.
2. Check surrounding 4624/4625 events and endpoint telemetry.
3. Review PowerShell operational logs and process ancestry.
4. Preserve exported EVTX files and document chain of custody.
5. If unauthorized activity is confirmed, contain the source endpoint and rotate affected credentials under incident-response procedures.

## Limitations
Synthetic data; no live endpoint collection; keyword detection can produce false positives.
