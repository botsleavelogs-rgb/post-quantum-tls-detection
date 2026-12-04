# What to ask the AI

A detection rule written by an AI is only as good as the request. Six things go in, every time.

| # | Tell it | Why |
|---|---------|-----|
| 1 | Where the logs are and the exact field names. Ask it to look at the real values first. | Otherwise it guesses field names, and a guessed field matches nothing. |
| 2 | What good looks like. | "Good" is short and stable. "Bad" is a list that is never finished. |
| 3 | Alert on everything else, and say out loud that a missing field counts as bad. | The worst sessions here have no curve at all. A plain "not equal" skips them. |
| 4 | What to ignore. | Failed handshakes carried no data. They are noise. |
| 5 | The shape of the alert. | One alert per server is a to-do list. One per connection is a flood. |
| 6 | Show your work: assumptions, false positives, and the numbers on real data. | So you can check it instead of trusting it. |

## The prompt used in the video (Elastic AI Agent, ES|QL rule)

```text
Create an ES|QL detection rule: find TLS connections that still do not use post-quantum key exchange.

1. Data: Zeek ssl logs in logs-zeek.ssl-*. Fields: tls.established, tls.version, tls.curve, zeek.ssl.server.name, destination.ip. Look at the values that exist before you write the query.
2. Good = an established session whose tls.curve contains "MLKEM" (X25519MLKEM768, SecP256r1MLKEM768 and others).
3. Alert on everything else. Do not list the bad values. A missing tls.curve counts as bad: old TLS with RSA key exchange has no curve at all.
4. Ignore failed handshakes (tls.established is false).
5. One alert per server, not one per connection: count the sessions, first seen, last seen.
6. Tell me what you assumed, which false positives to expect, and how many sessions and servers it finds in the last 3 days.
```

## The same request for a Sigma rule (any AI)

```text
Write a Sigma rule: find TLS sessions that still do not use post-quantum key exchange.

1. Log source: Zeek ssl.log (product: zeek, service: ssl). Fields: established, version, cipher, curve, server_name. Use only these names.
2. Good = an established session whose curve contains "MLKEM" (X25519MLKEM768, SecP256r1MLKEM768 and others).
3. Match everything else. Do not list the bad values. A missing curve counts as bad.
4. Ignore failed handshakes (established is false).
5. Level low. This is an inventory of exposure, not an attack.
6. List the false positives, and give me six test events: three that must match and three that must not.
```

Then test it. `tests/zeek_ssl_sample.log` has 81 sessions; a correct rule matches 29 of them.
