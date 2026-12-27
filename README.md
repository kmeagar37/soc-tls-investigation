# SOC Investigation · TLS Hostname Mismatch

**Kristen Eagar · Security portfolio**

A simulated alert reports a TLS hostname mismatch for `portal.example.test`. The investigation correlates packet evidence with client verification output, identifies the wrong certificate binding in the lab, and checks the corrected configuration.

## Evidence

| File | What it contains |
|---|---|
| [tls-investigation.pcap](tls-investigation.pcap) | Wireshark fixture with real Python/OpenSSL TLS records inside simulated IPv4/TCP packets. The endpoints and timing are illustrative. |
| [client-evidence.json](client-evidence.json) | Captured OpenSSL-backed verification error, inspected certificate SAN, and successful retest. |
| [make_evidence.py](make_evidence.py) | Offline generator using Python and OpenSSL. It creates disposable certificates and exchanges TLS records in memory. |

## Reproduce and investigate

Open the included PCAP in Wireshark. To regenerate it, run `python3 make_evidence.py` in this project directory with Python 3 and the OpenSSL CLI. Regeneration replaces the two evidence files. The script makes no network connections and removes temporary keys when it finishes.

| Wireshark display filter | Analyst check |
|---|---|
| `ip.addr == 192.0.2.20 && tcp.port == 443` | Identify the fixture destination and both client connections. |
| `tls.handshake.type == 1` | Expand the Client Hello and inspect its Server Name Indication. Both attempts request `portal.example.test`. |
| `tcp.port == 51001` | Follow frames 1–9 for the failed attempt. Frames 4–5 carry the Client Hello and frames 6–8 carry the server’s response. |
| `tcp.port == 51002` | Follow frames 10–19 for the corrected attempt. Frames 13–14 carry the new Client Hello. Match the source port to the successful client record. |

The listed frame ranges refer to the bundled fixture. The requested hostname is visible in the Client Hello. TLS 1.3 encrypts the server certificate after Server Hello. Use the client error and the inspected certificate SAN to explain the failure. An outer encrypted record alone cannot establish the error or prove application success. This fixture starts at the TCP connection, so it contains no DNS evidence.

## Incident timeline

| Sequence | Evidence | Finding |
|---|---|---|
| Initial connection | PCAP frames 1–5 | Client connects to `192.0.2.20:443` and requests `portal.example.test`. |
| Verification failure | PCAP frames 6–9 and client output | Client rejects the connection with hostname mismatch, OpenSSL verify code 62. |
| Certificate check | OpenSSL SAN output | The certificate bound in the lab is for `staging.example.test`. |
| Correction and retest | PCAP frames 10–19 and client output | The corrected binding presents `portal.example.test` and completes verified TLS 1.3. |

## Escalation note

**Owner:** Platform team  
**Finding:** The lab portal presents a staging certificate and the client rejects it on hostname verification. This can block users who verify the server identity.  
**Action:** Verify the TLS listener’s hostname-to-certificate mapping, restore the approved portal certificate, and retest with verification enabled. In a real incident, correlate the binding change with deployment records before attributing it to a particular change or actor.  
**Lab disposition:** Verified TLS succeeds after correcting the binding. Application behavior and production scope were outside this exercise.

The client is configured to trust each relevant disposable certificate for its test so the failed attempt isolates hostname validation. Packet framing is simulated, and no production environment or live traffic is involved.
