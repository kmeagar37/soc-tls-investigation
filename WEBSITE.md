# Publish the SOC case study

Copy `soc-tls-case-study.html`, `tls-investigation.pcap`, and `client-evidence.json` into the same published website directory. Add this card to the Projects grid.

```html
<article class="card">
  <div class="icon" aria-hidden="true">◇</div>
  <div class="tag">SOC · Network investigation</div>
  <h3>Investigating a TLS Hostname Mismatch</h3>
  <p>Correlated packet and client evidence to identify a misbound certificate, write an escalation note, and verify a corrected TLS handshake.</p>
  <span class="muted">Wireshark · TLS · OpenSSL · Alert triage</span>
  <a href="./soc-tls-case-study.html">Read the investigation ↗</a>
</article>
```

Publish the full folder on GitHub for the Wireshark walkthrough, evidence, and repeatable generator.
