# dsh-bird-frr-ospf-doctor

Zero-token BIRD & FRR OSPF/BGP routing doctor: flags unauthenticated or plaintext OSPF links, missing passive-interface default or open wildcard stubs, unbounded import/export all route leaks, zero/missing router-id, and broken hello/dead timers or unfiltered redistributions.

Built for **DeepSeek Harness (`dsh`)**: zero npm dependencies, zero LLM tokens, owner-only API routes.

## Agent tools

- `bird_frr_ospf_doctor_scan`: Scan BIRD and FRR OSPF/BGP configs for plaintext/unauthenticated links, missing passive-interface default, import/export all leaks, zero router-id, and unsafe timers/redistribution.
- `bird_frr_ospf_doctor_generate_config`: Generate authenticated BIRD or FRR OSPF config from 'daemon=bird routerId=192.0.2.1 area=0.0.0.0 iface=eth1 maxPrefix=500'.

## Develop

```bash
npm run check
```

## License

MIT
