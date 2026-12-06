---
name: network-forensics
description: Reconstruct activity from packet captures and network logs (DNS, HTTP, TLS, SMB, proxy, firewall, flow). Use when evidence includes a PCAP or network telemetry.
---

# Network forensics

Follow `dfir-investigation` for method and citation. Commands use `tshark`
and `zeek`; `capinfos`, `scapy`, `pyshark` and `ngrep` are alternatives.

## Orient first

```bash
capinfos capture.pcap                           # time span, packets, link type
tshark -r capture.pcap -q -z conv,ip            # who talked to whom, bytes
tshark -r capture.pcap -q -z io,phs             # protocol hierarchy
zeek -C -r capture.pcap                         # conn.log, dns.log, http.log, ssl.log, files.log ...
```

## Question → first source

| Question | Query | Notes |
| --- | --- | --- |
| Which names were resolved? | `tshark -r f -Y dns -T fields -e frame.number -e frame.time_epoch -e ip.src -e dns.qry.name -e dns.a` | Long random labels, TXT records or high query volume suggest tunnelling. |
| What was downloaded or uploaded over HTTP? | `-Y http.request -T fields -e frame.number -e http.host -e http.request.uri -e http.user_agent`; `--export-objects http,outdir` | Hash exported objects and triage them. |
| Which TLS servers? | `-Y tls.handshake.type==1 -T fields -e tls.handshake.extensions_server_name`; JA3/JA4 from zeek `ssl.log` or packages | Without keys, content is opaque; a key log file (`SSLKEYLOGFILE`) decrypts with `-o tls.keylog_file:keys.log`. |
| Lateral movement / file shares? | `-Y smb2`, `-Y dcerpc`, `-Y kerberos`, `-Y ntlmssp` | Tree connects, file names, account names, service creation over RPC. |
| Beaconing? | conn.log grouped by src, dst, port: interval regularity and constant sizes | Report interval and jitter with the flows you measured. |
| Exfiltration volume? | `-q -z conv,tcp`, zeek `conn.log` `orig_bytes` | State which direction and over what time window. |
| Raw stream content? | `-q -z follow,tcp,ascii,<stream>` | Cite the `tcp.stream` index and frame numbers. |

## Rules of thumb

- Cite frame numbers (and `tcp.stream` index) with UTC epoch times.
- Capture time comes from the sensor's clock; note it if it disagrees with host
  logs.
- Defang indicators in prose (`hxxp://example[.]com`, `198.51.100[.]7`).
- Never connect to an indicator found in evidence.
- For proxy, firewall or flow logs, normalise the time zone and the field
  meaning (bytes sent from whose point of view) before joining with host data.
