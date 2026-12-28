# Egress allowlist (`--egress-allow`): threat model & design

This page states what the allowlist enforces, what it does **not**, and why. A half-honest egress
filter is worse than none, because it invites a false sense of safety. The one hole that remains is
inherent to any name-based HTTP-proxy allowlist: an allowed domain on a **shared CDN** reaches every
other tenant of that CDN over HTTPS.

## What it is

`kern box … --egress-allow pypi.org,files.pythonhosted.org` gives a box outbound access **only to the
listed domains** and their subdomains. With the flag the box has no NAT: an isolated netns whose one
way out is the filtering proxy (measured: the allowed domain answers, a direct IP and raw TCP do not).
Without it a box has a NAT with outbound anywhere, as under Docker; `--network none` leaves it
loopback only, and every SDK sandbox starts with none. `--egress-allow` is narrower than a box's
default and wider than `--network none`.

## Addresses, ranges, `*` and `--egress-deny`

`--egress-allow` takes more than domains:

- an **address** or a **range**, `203.0.113.7` or `10.1.2.0/24` (IPv6 too, `2001:db8::/32`). A range
  written here may be **private**: `--egress-allow registry.internal,10.1.2.0/24` lets the box reach an
  internal registry by name, since the name may then resolve into that range;
- `*`, any **public** host, by name or by address.

`--egress-deny` takes domains, addresses and ranges that are refused **even when the allowlist covers
them**: deny wins, for the name in the request and for every address that name resolves to (one
resolved address inside a denied range refuses the whole name). Given alone, it means
`--egress-allow '*'` minus these:

```
kern box … --egress-deny github.com,203.0.113.0/24 --image python:3.12-slim -- …
```

Some addresses no rule opens, `*` and `0.0.0.0/0` included: loopback, link-local, multicast, broadcast,
unspecified, and the metadata services of the clouds, whichever address they are at: `169.254.169.254` and
the others that are not link-local (Azure, Alibaba, AWS, Google Cloud, Oracle, Scaleway and Hetzner among
them), in IPv6 too. The check is on the address a name resolves to, after it is resolved. A list kern cannot read is refused before the
box starts (`--egress-deny '*'` too: that is a box without a network).

## The client inside the box: with the proxy variables or without

kern hands the box the allowlist as a **forward proxy** and exports `http_proxy`, `https_proxy` and
their uppercase spellings into its environment, so anything that honours those variables works with
no change: `curl`, `pip`, `npm`, Go, Python's `urllib` and `requests`.

Two more are set unless the box's own `-e` or env file sets them, and neither opens a way out (the box
has no route but the proxy, so a different value can only make its own requests fail):

- `NO_PROXY` / `no_proxy` = `localhost,127.0.0.1,::1`: the box's own loopback is not sent to the proxy,
  which refuses loopback, so a workload reaches a server it started itself.
- `NODE_USE_ENV_PROXY=1`: Node's `fetch` and `https.get` use the proxy variables only when asked (Node 24,
  and 22.21 on). Node 22 prints an `UNDICI-EHPA` "experimental" warning on stderr; Node 24 does not.

Busybox's `wget` (Alpine's default) sends the whole `https://` URL to the proxy instead of opening a
`CONNECT` tunnel. The proxy then makes the HTTPS request itself, to the allowlisted host over the same
vetted and pinned leg a secret uses (below), checking the certificate as `curl` on the host does.
Measured with `--egress-allow pypi.org`: busybox 1.36 `wget` and `curl` both work over `http://` and
`https://`, and a host not on the list is refused either way. With `curl` the TLS session is the
box's own; with busybox `wget` it is the proxy's.

A client that ignores the variables reaches the same proxy. The box's `resolv.conf` names a kern
name server inside the box (unless `--dns` names another) that answers every name with `198.18.0.1`,
on the box's own loopback (198.18.0.0/15 is reserved and never routed). A rule in the box's network
namespace sends TCP 80 and 443 there to kern, which reads the requested name (TLS SNI, HTTP `Host`)
and asks the proxy for it, under the same checks; the TLS session stays the box's own. Measured with
`--egress-allow example.com` and no proxy variables: Node 22 and 24 `fetch`/`https.get` and Python
`urllib` 200, `github.com` refused, any other port of `198.18.0.1` and any other address unreachable.
`KERN_EGRESS_TRANSPARENT=0` keeps the proxy door alone.

## Keys the box never holds: `--egress-secret`

```sh
export OPENAI_API_KEY=sk-...        # in the shell that starts the box, not in the box
kern box agent --image python:3.12 \
  --egress-secret host=api.openai.com,header=Authorization,env=OPENAI_API_KEY,scheme=Bearer \
  -e OPENAI_BASE_URL=http://api.openai.com/v1 -e OPENAI_API_KEY=unused \
  -- python agent.py
```

The box sends plain `http://` to the host, through the proxy, without the key. The proxy drops any
header of that name the box sent, adds the real one, and sends the request on as `https://` itself,
through this machine's `curl`, pinned to the address it vetted. Every verbatim copy of the key in the
answer is replaced by `[kern-secret]`. `file=/path` reads the key from a file; `scheme=` puts a word
before it.

Measured against `httpbin.org`, which echoes what it receives: the upstream saw kern's key (also when
the box sent its own `Authorization`), the box saw `"token": "[kern-secret]"`, a `POST` body and a
chunked stream arrived intact, and `CONNECT httpbin.org:443` got `403` (a host with a key is reached
only through the proxy's own request). The key was not in the box's environment, `kern inspect`, the
registry's files or any process's arguments; the proxy holding it is not dumpable, so another process
of the same user cannot read its memory or environment.

What it does not do: a key the upstream sends back in pieces or transformed is not recognised. A body
sent with `Transfer-Encoding: chunked` is refused with 411, a WebSocket upgrade with 501. One rule per
host, matched by exact name (a subdomain gets no key). The host is added to `--egress-allow`.

## How it is enforced (the enforceable part)

1. **The box runs in an isolated network namespace.** It has loopback and nothing else: no route to the
   internet, no upstream DNS, no default gateway. This is a **real kernel boundary**: the box, even as root in
   its user namespace, cannot add a route or an interface to reach the outside. Everything below rests
   on this.
2. **The only egress is a kern-controlled HTTP proxy**, two helpers outside the box's control: a
   **pump** in the box's network namespace, on `127.0.0.1:<port>` (where the proxy variables point),
   relaying bytes to a host-side UNIX socket (not namespaced, so no network route for the box), and a
   **filtering proxy** in the host network namespace that parses each request and dials out **only**
   to an allowlisted host. This is **fail-closed**: if either helper fails to start or dies, the box
   still has no route, so it gets *no* outbound, never an unfiltered one.
3. **The proxy allowlists by the host the client names**: the `CONNECT host:port` target for HTTPS, or
   the request's `Host` / absolute-URI for plain HTTP. A host that is not the allowlist (or a subdomain of
   an entry), or that `--egress-deny` names, is refused with `403`, and no connection is dialed. An
   **IP-literal** target (`CONNECT 1.2.3.4:443`) never matches a domain entry: it passes only inside an
   allowed range, or as a public address under `*`, and never inside a denied range.
4. **The proxy pins the dialed host to what it allowed.** It resolves and connects to the *allowlisted*
   name itself; the client cannot ask it to connect to one host and stream to another. It connects only
   to a **public unicast** resolved address, or one inside a range the allowlist names (loopback /
   link-local / `169.254.169.254` / multicast never; RFC-1918 / ULA only when a written range covers
   them; nothing inside a denied range), which closes the SSRF where an allowlisted name resolves to a
   host-local service, and it tunnels **only ports 80 and 443**, so an allowlisted host's `:22` or
   `:6379` is not reachable.

5. **A tunnel is looked into before it is carried.** Over TLS the handshake must name an allowed site (SNI);
   one that names another site, or none, is refused and nothing of it is sent on. On port 80 an HTTP request
   is checked as one outside a tunnel is, one request per connection, and a WebSocket's bytes follow only
   after the site's `101`. Anything else is refused, SSH included: a program that needs it, or that sends no
   name, is allowed by address (`--egress-allow 203.0.113.7`). With `*` and no denied domain
   there is no name to check, and every tunnel is carried.

A refusal is said in the box (the body of the `403`) and on the stderr of the `kern` that started it. It
names what was refused and, where one exists, the option that allows it.

A workload that opens a raw socket to an address it chose (`1.1.1.1:443`) gets `ENETUNREACH`. One
that connects by name reaches the proxy through the transparent door above, under the same checks.
The proxy is the only door.

## What it does NOT stop (state it plainly)

- **Shared-CDN egress, over HTTPS only.** The client asks to `CONNECT allowed.com:443`, the proxy dials
  `allowed.com`, and then the HTTP request *inside* the TLS session carries `Host: other.com`. If both
  names are served by the same front (a shared CDN / IP), the CDN routes on that inner `Host` and the
  data reaches `other.com`. The proxy cannot see it: the header is inside TLS, and reading it would mean
  intercepting the session.
  **Over plain HTTP the same trick is REFUSED**: the header is in plaintext, so a head whose `Host:`
  names a different host than the vetted request-target gets 403, as does a head with more than one
  `Host:` line (invalid under RFC 9112, and exactly the disagreement an upstream could exploit).
  **The SNI check does not close this.** Measured with an
  allowlist of `pypi.org`: `CONNECT pypi.org` with SNI `pypi.org`, a certificate matching the allowed
  name, and an inner `Host: www.python.org` is served as `www.python.org`.
  A client that encrypts the name it wants (ECH) behind an allowed one is not seen either.
  **If your allowlist includes a domain on a big CDN, treat egress as open to every tenant of that CDN,
  including one an attacker registers there.** Allow only origins you know are not shared, or use a
  microVM with a real firewall.
  **The example on this page is one of them.** `pypi.org` resolves into Fastly's range and answers with
  Fastly cache headers, and `files.pythonhosted.org`, where `pip` downloads from, is a CNAME to
  `dualstack.python.map.fastly.net` (measured). An allowlist written for `pip install` allows Fastly;
  applied strictly, the advice above excludes PyPI. For installing packages the SDK default is better
  shaped: **the network stays off, and a one-time `setup=` runs in a network-on box that dies
  afterwards**, so the allowlist never stands between a long-lived box and the internet.
- **DNS exfiltration** is not a channel here (the box's name server answers locally and the proxy
  resolves), but a covert channel *inside* an allowed TLS session (timing, a payload to an allowed host
  that forwards it) is invisible to a network allowlist. This is an allowlist, not DLP.
- **A determined, protocol-aware adversary.** The netns isolation is a real boundary, but the
  *filtering* inspects an application protocol. For a workload you assume is actively hostile, a
  microVM with a real firewall is the stronger tool. `--egress-allow` is for **semi-trusted** code (an
  agent running `pip`/`npm`/`curl`) that must not phone home.

## Summary

| Property | Strength |
|---|---|
| Box has no egress except the proxy | **Hard** (isolated netns; kernel-enforced) |
| Non-allowlisted domain refused | **Hard** for a normal client (proxy refuses `CONNECT`, no dial) |
| A tunnel whose TLS names another site, or that is not TLS | **Hard**: refused before a byte of it is sent on |
| IP-literal target refused | **Hard** (never matches a domain entry) |
| Connecting an allowlisted NAME that resolves to a private/loopback/metadata IP | **Hard**: the WHOLE name is refused if ANY resolved record is non-public (loopback, link-local, `169.254.169.254`, RFC-1918, ULA, multicast, IPv4-mapped IPv6 such as `::ffff:127.0.0.1`), so reordering DNS records cannot reach a host-local service. A range written in the allowlist opens private addresses inside it |
| Restricting the PORT on an allowlisted host | **Hard** (only 80 and 443 are tunnelled; `:22`, `:6379`, … are refused) |
| An allowed domain on a SHARED CDN reaching every other tenant of it, over **HTTPS** | **Not addressed, and not addressable by this design**: the CDN routes on the HTTP `Host` INSIDE TLS, so a matching SNI does not help and only an intercepting proxy could see it |
| The same, over **plain HTTP** | **Hard**: a `Host:` naming another host than the vetted target, or more than one `Host:` line, is refused |
| Covert channel inside an allowed session | **Not addressed** (this is an allowlist, not DLP) |

This is a strong control for first-party and semi-trusted workloads, and not a substitute for a
microVM against a determined adversary.
