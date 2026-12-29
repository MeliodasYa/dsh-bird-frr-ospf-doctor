function parseKv(input, allowedKeys) {
  const out = {};
  const raw = String(input || "").trim();
  if (!raw) return { ok: true, kv: out };
  for (const part of raw.split(/\s+/)) {
    const idx = part.indexOf("=");
    if (idx <= 0 || idx === part.length - 1) return { ok: false, error: "Invalid token (expected key=value): " + part };
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (!allowedKeys.has(k)) return { ok: false, error: "Unknown key: " + k };
    if (Object.prototype.hasOwnProperty.call(out, k)) return { ok: false, error: "Duplicate key: " + k };
    out[k] = v;
  }
  return { ok: true, kv: out };
}
function isValidIpv4(ip) {
  const parts = String(ip || "").split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}
function isValidCidr(cidr) {
  const m = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(String(cidr || ""));
  if (!m) return false;
  const mask = Number(m[2]);
  return isValidIpv4(m[1]) && mask >= 8 && mask <= 32;
}
function isValidDomain(d) {
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i.test(String(d || ""));
}
const ALLOWED = new Set(["daemon", "routerId", "area", "iface", "maxPrefix"]);
const VALID_DAEMON = new Set(["bird", "frr"]);
export function generate({ input = "daemon=bird routerId=192.0.2.1 area=0.0.0.0 iface=eth1 maxPrefix=500" } = {}) {
  const parsed = parseKv(input, ALLOWED);
  if (!parsed.ok) return parsed;
  const kv = parsed.kv;
  const daemon = String(kv.daemon || "bird").trim().toLowerCase();
  const routerId = String(kv.routerId || "192.0.2.1").trim();
  const area = String(kv.area || "0.0.0.0").trim();
  const iface = String(kv.iface || "eth1").trim();
  const maxPrefix = Number(kv.maxPrefix ?? 500);
  if (!VALID_DAEMON.has(daemon)) return { ok: false, error: "daemon must be bird|frr." };
  if (!isValidIpv4(routerId) || routerId === "0.0.0.0") return { ok: false, error: "routerId must be a valid non-zero IPv4." };
  if (!isValidIpv4(area) && !/^\d{1,10}$/.test(area)) return { ok: false, error: "area must be an IPv4 area ID or integer." };
  if (!/^[a-z][a-z0-9._-]{1,15}$/i.test(iface)) return { ok: false, error: "iface must be an explicit NIC name (no wildcards)." };
  if (!Number.isInteger(maxPrefix) || maxPrefix < 10 || maxPrefix > 500000) {
    return { ok: false, error: "maxPrefix must be integer 10..500000." };
  }
  const lines = daemon === "bird" ? [
    "router id " + routerId + ";",
    "",
    "protocol bfd {}",
    "",
    "filter ospf_in {",
    "  if net ~ [ 10.0.0.0/8+, 192.0.2.0/24+ ] then accept;",
    "  reject;",
    "}",
    "filter ospf_out {",
    "  if source = RTS_STATIC && net ~ [ 10.0.0.0/8+ ] then accept;",
    "  reject;",
    "}",
    "",
    "protocol ospf v2 core_ospf {",
    "  ipv4 {",
    "    import filter ospf_in;",
    "    export filter ospf_out;",
    "    import limit " + maxPrefix + " action warn;",
    "  };",
    "  area " + area + " {",
    "    interface \"*\" { stub yes; };",
    "    interface \"" + iface + "\" {",
    "      type pointopoint;",
    "      hello 10;",
    "      dead 40;",
    "      bfd on;",
    "      authentication cryptographic;",
    "      password \"demo1\" { id 1; algorithm hmac sha256; };",
    "    };",
    "  };",
    "}",
  ] : [
    "key chain ospf-sha256",
    " key 1",
    "  key-string demo1",
    "  cryptographic-algorithm hmac-sha-256",
    "exit",
    "interface " + iface,
    " ip ospf network point-to-point",
    " ip ospf authentication key-chain ospf-sha256",
    " ip ospf hello-interval 10",
    " ip ospf dead-interval 40",
    " ip ospf bfd",
    "exit",
    "router ospf",
    " ospf router-id " + routerId,
    " passive-interface default",
    " no passive-interface " + iface,
    " area " + area + " authentication message-digest",
    " redistribute static route-map OSPF-STATIC-OUT",
    " max-metric router-lsa on-startup 60",
    "exit",
  ];
  return { ok: true, daemon, routerId, area, iface, maxPrefix, code: lines.join("\n") + "\n" };
}
