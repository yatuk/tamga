# Closing the bypass

Tamga reads only what is sent to it. An application that still calls its
provider directly, a browser tab on a chat site, an agent talking to an MCP
server: none of that reaches the proxy unless something makes it. This page
is about that something. Pointing an application at Tamga is one line in the
application ([agents](agents.md), [editors](ide.md)); stopping the
application from going around it is the network's job, and Tamga cannot do
it for you.

> Status: nothing on this page was run against a real firewall, resolver,
> cluster or web proxy. The examples are written from the tools'
> documentation and use placeholder addresses (`10.0.5.20` is the Tamga host,
> `203.0.113.0/24` stands for the provider's addresses). Test each one on a
> network where a mistake costs nothing, and keep a way back.

Three steps, in this order:

1. Give every application a Tamga key and point it at Tamga
   ([Keys for applications](operations.md#keys-for-applications)).
2. Make the direct path fail, so that a missed application shows up as an
   error and not as unchecked traffic.
3. Turn on `TAMGA_REQUIRE_KEY=true` once every application has a key, so
   that the proxy refuses what is not identified.

## What the network should allow

The provider hosts the proxy calls by default are in
`proxy/internal/proxy/handler.go`: `api.openai.com`, `api.anthropic.com`,
`generativelanguage.googleapis.com`, `api.mistral.ai`, the Azure OpenAI
resource names you use (`<resource>.openai.azure.com`) and the AWS Bedrock
runtime host of your region. A provider pool or an internal model may add
more ([Provider pools](operations.md#provider-pools), `TAMGA_UPSTREAM_ALLOW`).

The rule is: **those hosts are reachable from the Tamga host and from nothing
else.** Better than blocking a list of providers is a default-deny egress
for the application networks that allows only Tamga and what the
applications really need. A list of providers is out of date the day a new
one appears.

## Egress firewall

Addresses behind a host name change, and many providers share addresses with
other services, so an address list needs a job that refreshes it from DNS
and a check that it does not block what you meant to allow. If your network
has an egress proxy that filters by host name, use that instead (see the
web proxy section below).

nftables, on the router or on each host:

```
table inet ai_egress {
  set providers_v4 {
    type ipv4_addr
    flags interval
    elements = { 203.0.113.0/24 }   # refreshed from DNS by a job you run
  }
  chain forward {
    type filter hook forward priority 0; policy accept;
    ip saddr 10.0.5.20 ip daddr @providers_v4 tcp dport 443 accept
    ip daddr @providers_v4 tcp dport 443 reject with tcp reset
    ip daddr @providers_v4 udp dport 443 drop    # HTTP/3
  }
}
```

The same with iptables and ipset:

```bash
ipset create ai_providers hash:net
ipset add ai_providers 203.0.113.0/24
iptables -A FORWARD -s 10.0.5.20 -p tcp --dport 443 -m set --match-set ai_providers dst -j ACCEPT
iptables -A FORWARD -p tcp --dport 443 -m set --match-set ai_providers dst -j REJECT --reject-with tcp-reset
iptables -A FORWARD -p udp --dport 443 -m set --match-set ai_providers dst -j DROP
```

The Tamga host itself needs a matching outbound rule, and nothing more: the
providers, its DNS, and the services it uses
([Hardening](hardening.md#the-proxy-host-and-its-network)).

## DNS policy

A resolver can answer differently for the Tamga host and for everyone else.
This stops an application that uses a host name; it does nothing for one
that has an address written in it, or that resolves names through DNS over
HTTPS to a resolver outside your control. Use it with the firewall, not
instead.

Unbound, giving the Tamga host the real answers and everyone else none:

```
server:
    access-control: 10.0.0.0/8 allow
    access-control-view: 10.0.0.0/8 staff
    access-control-view: 10.0.5.20/32 tamga
view:
    name: "staff"
    local-zone: "api.openai.com." always_nxdomain
    local-zone: "api.anthropic.com." always_nxdomain
    local-zone: "generativelanguage.googleapis.com." always_nxdomain
    local-zone: "api.mistral.ai." always_nxdomain
view:
    name: "tamga"
```

Block the well-known DNS-over-HTTPS resolvers at the firewall too, or a
browser can skip your resolver.

## Kubernetes NetworkPolicy

A NetworkPolicy has no host names, so the way to keep a pod from reaching a
provider is to allow egress to Tamga and DNS only. This one covers every pod
of the namespace `apps`:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: egress-only-to-tamga
  namespace: apps
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: tamga
          podSelector:
            matchLabels:
              app.kubernetes.io/component: proxy
      ports:
        - {protocol: TCP, port: 8443}
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
      ports:
        - {protocol: UDP, port: 53}
        - {protocol: TCP, port: 53}
```

Add rules for the databases and internal services the application uses; it
has no other way out. The Helm chart `deploy/helm/tamga` has its own policy
for the Tamga pods: set `networkPolicy.proxyFrom` to the namespaces of your
applications instead of the default, which is every namespace
([Kubernetes](kubernetes.md#networkpolicy)). A NetworkPolicy does something
only if the cluster's network plugin enforces it.

## A company web proxy

If traffic already goes through a web proxy that terminates TLS, the proxy can
ask Tamga about each request over ICAP and block, rewrite or pass it.
That reaches clients you cannot reconfigure, and the web applications of the
vendors, within what [ICAP](icap.md) lists as covered. Its limits are
stated there: nothing was run against Squid or a commercial gateway, the
formats of the three chat web applications were not verified, certificate-
pinning apps and traffic that ignores the system proxy are not seen, and the
interception needs your own certification authority on every client, which
is a legal question in many places. Fail closed (`bypass=off` in the Squid
example), or an unreachable Tamga lets the traffic through.

## What still escapes

| Path | Why Tamga does not see it | What helps |
|---|---|---|
| A chat site in a browser (claude.ai, chatgpt.com, gemini.google.com and others) | The text goes from the browser to the site | The [browser extension](browser-extension.md), a minimum viable product tried on the live sites once, in one browser; or ICAP with interception, with the format risk above |
| An agent's calls to MCP servers | They go from the agent to the server | The [MCP gateway](mcp.md), tested only against a fake server |
| An editor assistant that calls its vendor's own back end | It does not use a base URL you can change | Allow only the clients on the [editor page](ide.md) and block the others at the firewall |
| A device off your network, or a personal device | Your firewall and resolver are not on its path | Nothing on this page; the extension helps for browsers it is installed in |
| Images, audio and files | Without an `attachments` section they are forwarded unread | [Files a request carries](operations.md#files-a-request-carries) |
| A tool or script with a provider address or key written in | It never asks DNS | The firewall, not DNS |

## Checking that it works

- From an application host, a direct call to a provider should fail
  (`curl -sS -m 5 -o /dev/null -w '%{http_code}\n' https://api.openai.com/v1/models`
  fails to connect), and the same call through Tamga should reach the
  proxy.
- Compare the firewall's log of connections to the provider addresses with
  the requests in the console. A source other than the Tamga host in the
  firewall log is an application that has not been moved.
- After `TAMGA_REQUIRE_KEY=true`, an application you forgot gets 401
  `tamga_key_required`, which names the problem.
