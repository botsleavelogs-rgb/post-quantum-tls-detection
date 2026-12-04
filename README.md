# Post-quantum TLS detection: Sigma rule + Elastic version

One question: **which TLS connections on my network still don't use post-quantum key exchange?**

Made for the botsleavelogs video on the NSA's December 2026 post-quantum advisory. Everything in here runs on dummy data.

| File | What it is |
|------|------------|
| `rules/zeek_ssl_tls_no_post_quantum_key_exchange.yml` | The Sigma rule, for Zeek `ssl.log` |
| `elastic/tls_no_post_quantum_key_exchange.esql` | The Elastic version (ES\|QL rule query) |
| `prompt.md` | What to ask an AI so the rule misses nothing |
| `tests/zeek_ssl_sample.log` | 81 dummy sessions to test against |
| `tests/check_rule.py` | Runs the rule's logic over the dummy sessions |

## The idea

Don't list what is bad. Say what good looks like, and alert on everything else.

Good is one sentence: an established TLS session whose key exchange group contains `MLKEM` (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768`). Everything that is not that is still on the old math: plain `x25519`, `secp256r1`, TLS 1.2 and older, and the sessions that have no curve at all.

This is an exposure rule, not an attack rule. Nobody is breaking in. Traffic like this can be recorded today and decrypted later.

## The Sigma rule, line by line

```yaml
logsource:
    product: zeek
    service: ssl
detection:
    selection:
        established: true
    filter_main_post_quantum:
        curve|contains: 'MLKEM'
    filter_optional_old_zeek_names:
        curve:
            - 'unknown-4587'
            - 'unknown-4588'
            - 'unknown-4589'
    condition: selection and not 1 of filter_*
level: low
```

- **`logsource`**: Zeek's `ssl.log`. One line per TLS handshake the sensor saw.
- **`selection: established: true`**: only sessions that finished the handshake. A failed handshake carried no data, so there is nothing to record and decrypt.
- **`filter_main_post_quantum`**: what good looks like. `curve` is the group the server picked. If it contains `MLKEM`, the session is post-quantum. `contains` on purpose: the rule does not need a new line every time a new ML-KEM group ships.
- **`filter_optional_old_zeek_names`**: a Zeek that does not know the new names prints the number instead (`unknown-4588` is X25519MLKEM768). Without this block those good sessions would alert.
- **`condition: selection and not 1 of filter_*`**: established, and not good. That one `not` is the whole rule. It catches classic curves, old TLS versions, and a missing `curve` field, without naming any of them.
- **`level: low`**: this is an inventory. Raise it for the servers you own.

## Why not just "curve is not X25519MLKEM768"?

Because it looks right and is wrong twice. On the dummy data (81 sessions, 75 established, 29 that should alert):

| Rule | Sessions it flags | False alarms | Missed |
|------|------------------:|-------------:|-------:|
| `tls.curve != "X25519MLKEM768"` in ES\|QL | 26 | 4 | 7 |
| Good = contains `MLKEM`, alert on everything else | 29 | 0 | 0 |

The 4 false alarms are `SecP256r1MLKEM768` sessions: post-quantum, different name. The 7 missed sessions are the worst ones on the network: TLS 1.2 and TLS 1.0 with RSA key exchange, which have no `curve` field at all. In Elastic's ES|QL, a comparison with a missing field comes back as NULL and `WHERE` drops the row, so `!=` quietly skips them ([Elastic docs](https://www.elastic.co/docs/reference/query-languages/esql/esql-null-values)).

## The Elastic version

Zeek logs shipped with Elastic's Zeek integration land in `logs-zeek.ssl-*`, and `curve` becomes `tls.curve`.

```esql
FROM logs-zeek.ssl-*
| WHERE tls.established == true
| WHERE tls.curve IS NULL OR NOT (TO_UPPER(tls.curve) LIKE "*MLKEM*")
| STATS sessions = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp), server_names = VALUES(zeek.ssl.server.name), tls_versions = VALUES(tls.version), curves = VALUES(tls.curve) BY destination.ip
| SORT sessions DESC
```

- Written by the Elastic AI Agent (Anthropic Claude Opus 5.5) from the prompt in `prompt.md`. It profiled the fields, tested the query, and returned this in 70 seconds.
- `tls.curve IS NULL OR ...` is the line that keeps the sessions with no curve.
- `STATS ... BY destination.ip` gives one alert per server instead of one per connection. On the dummy data: 29 sessions, 5 alerts.
- In the video it runs once a day. Turn on alert suppression on `destination.ip` if a server that stays the same should not alert again every day.
- The `unknown-458x` names from the Sigma rule are not in this query. Add them if your Zeek prints numbers.

The same logic as a one-line KQL or Lucene query, one hit per session:

```text
event.dataset:"zeek.ssl" AND tls.established:true AND NOT tls.curve:*MLKEM*
```

## What the dummy data holds

| Established | TLS | Curve | Sessions | A correct rule |
|-------------|-----|-------|---------:|----------------|
| yes | 1.3 | X25519MLKEM768 | 42 | passes |
| yes | 1.3 | SecP256r1MLKEM768 | 4 | passes |
| yes | 1.3 | x25519 | 9 | alerts |
| yes | 1.2 | secp256r1 | 7 | alerts |
| yes | 1.3 | secp256r1 | 6 | alerts |
| yes | 1.2 | none (RSA key exchange) | 5 | alerts |
| yes | 1.0 | none (RSA key exchange) | 2 | alerts |
| no | 1.2 | x25519 | 2 | ignores |
| no | none | none | 4 | ignores |

Hosts are private addresses, servers use the documentation ranges and `.example` names. Run `python3 tests/check_rule.py` to see the 29 matches on 5 servers.

## Other logs, same idea

| Where | Field | Post-quantum looks like |
|-------|-------|-------------------------|
| nginx access log | `$ssl_curve` | `X25519MLKEM768`, or `0x11ec` on builds that do not know the name |
| AWS CloudTrail | `tlsDetails.keyExchange` | contains `MLKEM` |
| Cloudflare logs | `ClientTLSKeyExchangeGroup`, `OriginTLSKeyExchangeGroup` | `X25519MLKEM768` |

## Limits

- The rule blames the server, but an old client can be the reason. A server that supports ML-KEM still falls back when the client does not offer it.
- A TLS 1.3 session resumed without a new key share has no curve and will alert, even if the first handshake was post-quantum.
- The sensor has to see the handshake. No handshake in the log, no verdict.
- TLS only. SSH, VPNs and certificates are separate checks.
- The Sigma rule's logic was tested with `tests/check_rule.py`, and the Elastic query was tested in Elastic Security on the dummy data. The Sigma file has not been run through sigma-cli; `product: zeek, service: ssl` follows the naming of the other Zeek rules, so check that your pipeline maps it.

## Sources

- Zeek group names and `unknown-<number>`: [consts.zeek](https://github.com/zeek/zeek/blob/master/scripts/base/protocols/ssl/consts.zeek)
- Zeek `ssl.log`: [docs.zeek.org](https://docs.zeek.org/en/master/logs/ssl.html)
- Missing values in ES|QL: [Working with NULL values](https://www.elastic.co/docs/reference/query-languages/esql/esql-null-values)
- AI rule creation in Elastic Security: [Elastic Security Labs](https://www.elastic.co/security-labs/ai-esql-detection-rule-creation)

Not sponsored by any tool named here.
