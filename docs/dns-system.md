# System DNS upstreams

Use `system` in `nameserver`, `nameserver-policy`, or `direct-nameserver` to
send DNS to the operating system's configured recursive servers. `system://`
and the legacy `dhcp://system` are aliases.

```yaml
dns:
  enable: true
  nameserver: [1.1.1.1]
  nameserver-policy:
    '+.lan': system
  direct-nameserver: [system]
```

System servers receive the same DNS query types as other plain upstreams.
The client races the servers over UDP and retries a truncated reply over
TCP under the same query deadline. A SERVFAIL or REFUSED reply is held as a
fallback while the race continues and is relayed with its upstream sections
when no better reply arrives. DNS lookup policy, FakeIP behavior and caches
still belong to the resolver that contains the upstream.

On Linux, macOS, and BSD targets, discovery reads `/etc/resolv.conf` and
keeps the resulting address list for five minutes. Link-local IPv6 servers
keep their zone, given as an interface name or index; a zone that does not
resolve is dropped rather than silently widened to an unscoped address. While
meow's Linux TUN `dns-hijack` guard owns that file, discovery reads the
guard's pre-hijack backup instead; if that backup is unavailable, system DNS
fails rather than looping back into meow. On other targets the host supplies
the list. Use an explicit server list when the OS resolver points at the
tunnel's own DNS address. An unavailable list produces an upstream error and
does not select a public resolver.

A configured `system` upstream can answer in an eligible unproxied tier
during proxy hostname bootstrap. If the bootstrap tiers yield no usable
address, the resolver still tries the OS hostname lookup. The host's
server list only applies to configured `system` upstreams.

## Embedding

Call `meow_dns::update_system_nameservers(Some(addresses))` from the host's
network-change callback. `Some(vec![])` marks system DNS unavailable and
`None` restores platform discovery. Each exchange takes a list snapshot.
The host controls answer-cache invalidation. A fresh resolver generation
gives strict cache isolation while queries from the previous network finish.

## Compatibility

| Case | ADR-0002 class | Behavior |
|---|---|---|
| `system#PROXY` | A | Reject the tag. Mihomo's system transport ignores it. |
| `system://address` | A | Reject the address. Mihomo's system transport ignores it. |
| `dhcp://<interface>` | Feature gap | Active DHCP discovery is deferred. |
| Windows without a host feed | Feature gap | Native adapter enumeration is deferred. |

See [mihomo system transport](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/dns/system.go) and [ADR-0002](adr/0002-upstream-divergence-policy.md).
