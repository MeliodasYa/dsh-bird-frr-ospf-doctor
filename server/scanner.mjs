import path from "node:path";

const EXTS = new Set([
  ".js", ".mjs", ".cjs", ".ts", ".json", ".yml", ".yaml", ".toml", ".sh", ".bash", ".py",
  ".res", ".conf", ".cfg", ".ini", ".xml", ".crm", ".pcs", ".txt",
  ".rules", ".zeek", ".bro", ".lua",
  ".ovpn", ".zone", ".db", ".rpz", ".proto",
]);
const BASENAMES = new Set([
  "drbd.res", "global_common.conf", "corosync.conf", "cib.xml",
  "keepalived.conf", "bird.conf", "frr.conf", "ospfd.conf", "bgpd.conf",
  "suricata.yaml", "local.zeek", "ossec.conf", "agent.conf", "local_internal_options.conf",
  "snort.lua", "snort.conf", "wg0.conf", "swanctl.conf", "ipsec.conf", "ipsec.secrets",
  "server.conf", "client.conf", "vars", "unbound.conf", "knot.conf",
  "named.conf", "named.conf.options", "named.conf.local",
  "envoy.yaml", "envoy.yml", "traefik.yml", "traefik.yaml", "traefik.toml", "dynamic.yml",
]);

export function isEligibleFile(filePath) {
  const norm = String(filePath || "").toLowerCase();
  const base = path.basename(norm);
  if (norm.endsWith(".d.ts") || norm.endsWith(".min.js") || base === "package-lock.json" || base === "last-scan.json") return false;
  if (BASENAMES.has(base)) return true;
  if (base.startsWith("named.conf")) return true;
  return EXTS.has(path.extname(norm));
}

function codeLines(text, ext, fileLabel = "") {
  let src = String(text || "");
  const lower = String(ext || "").toLowerCase();
  const base = path.basename(String(fileLabel || "").toLowerCase());
  const isXml = lower === ".xml" || base === "ossec.conf" || base === "agent.conf";
  const isLua = lower === ".lua";
  const isZone = lower === ".zone" || lower === ".db" || lower === ".rpz";
  const isRules = lower === ".rules";
  const isOvpn = lower === ".ovpn";
  const isConfLike = lower === ".conf" || lower === ".cfg" || lower === ".res" || lower === ".ini" || base.startsWith("named.conf");
  const isCBlock = isConfLike || lower === ".js" || lower === ".mjs" || lower === ".cjs" || lower === ".ts" || lower === ".proto";
  const isHashLang = isConfLike || lower === ".yml" || lower === ".yaml" || lower === ".toml" || lower === ".zeek" || lower === ".bro" || lower === ".sh" || lower === ".bash" || lower === ".py" || lower === ".crm" || lower === ".pcs" || base === "vars";

  if (isXml) {
    src = src.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n]/g, " "));
  } else if (isLua) {
    src = src.replace(/--\[\[[\s\S]*?\]\]/g, (m) => m.replace(/[^\n]/g, " "));
  } else if (isCBlock) {
    src = src.replace(/(^|[ \t])\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
  }

  return src.split(/\r?\n/).map((line) => {
    if (/^\s*#!/.test(line)) return line;
    if (isXml) return line;
    if (isLua) return line.replace(/(^|\s)--.*$/, "$1");
    if (isZone) return line.replace(/;.*$/, "");
    if (isRules) return /^\s*#/.test(line) ? "" : line;
    if (isOvpn) {
      if (/^\s*[#;]/.test(line)) return "";
      return line.replace(/(\s)#.*$/, "$1");
    }
    if (isConfLike && /^\s*[;!]/.test(line)) return "";
    let out = line;
    if (isCBlock) out = out.replace(/(^|[^:"'\\])\/\/.*$/, "$1");
    if (isHashLang) out = out.replace(/(^|\s)#(?![!{]).*$/, "$1");
    return out;
  });
}

export function scanText(rawText, fileLabel = "bird.conf") {
  const ext = path.extname(String(fileLabel).toLowerCase());
  const rawLines = String(rawText || "").split(/\r?\n/);
  const lines = codeLines(rawText, ext, fileLabel);
  const full = lines.join("\n");
  const findings = [];
  const push = (ruleId, severity, i, col, message, fixHint) => {
    findings.push({ ruleId, severity, file: fileLabel, line: i + 1, column: Math.max(1, col + 1), snippet: String(rawLines[i] || "").trim().slice(0, 140), message, fixHint });
  };
  let fAuth = false, fPassive = false, fFilter = false, fRid = false, fTimers = false;
  const isFrrOspf = /^\s*router\s+ospf\b/im.test(full);
  const isBirdOspf = /\bprotocol\s+ospf\b/i.test(full);
  const ospfIdx = Math.max(0, lines.findIndex((l) => /\b(?:router|protocol)\s+ospf\b/i.test(l)));
  const hasPassiveDef = /^\s*passive-interface\s+default\b/im.test(full);
  const hasRouterId = /\b(?:ospf\s+|bgp\s+)?router(?:-|\s+)id\s+(?!0\.0\.0\.0\b)\d{1,3}(?:\.\d{1,3}){3}\b/i.test(full);
  const hasStubWildcard = /interface\s+["']\*["']\s*\{[^}]*\bstub\s+(?:yes|on|true)\s*;/is.test(full);

  for (let i = 0; i < lines.length; i += 1) {
    const code = lines[i];
    if (!code.trim()) continue;
    if (!fAuth && (/\bauthentication\s+(?:none|simple)\s*;/i.test(code) || /\bno\s+ip\s+ospf\s+authentication\b/i.test(code) || /\bip\s+ospf\s+authentication-key\b/i.test(code) || /\barea\s+\S+\s+authentication\s*$/i.test(code))) {
      fAuth = true;
      push("ROUTING_OSPF_UNAUTHENTICATED_OR_PLAINTEXT", "CRITICAL", i, 0,
        "OSPF link disables authentication or transmits plaintext passwords on the wire.",
        "Enable cryptographic HMAC-SHA256 authentication (BIRD authentication cryptographic / FRR key-chain).");
    }
    if (!fPassive && (/^\s*no\s+passive-interface\s+default\b/i.test(code) || (/interface\s+["']\*["']/i.test(code) && !hasStubWildcard))) {
      fPassive = true;
      push("ROUTING_MISSING_PASSIVE_INTERFACE_DEFAULT", "HIGH", i, 0,
        "OSPF runs active neighbor discovery on wildcard or non-passive interfaces, enabling rogue adjacencies.",
        "Set passive-interface default in FRR or interface \"*\" { stub yes; }; in BIRD, enabling only peer links.");
    }
    if (!fFilter && (/\b(?:import|export)\s+all\s*;/i.test(code) || /\bno\s+bgp\s+ebgp-requires-policy\b/i.test(code))) {
      fFilter = true;
      push("ROUTING_UNBOUNDED_IMPORT_OR_NO_MAX_PREFIX", "CRITICAL", i, 0,
        "Routing daemon permits unbounded import/export all or disables eBGP policy enforcement, risking route leaks.",
        "Attach explicit import/export prefix filters and configure maximum-prefix limits.");
    }
    if (!fRid && /\b(?:ospf\s+|bgp\s+)?router(?:-|\s+)id\s+0\.0\.0\.0\b/i.test(code)) {
      fRid = true;
      push("ROUTING_DYNAMIC_OR_ZERO_ROUTER_ID", "HIGH", i, 0,
        "Router ID is explicitly 0.0.0.0, preventing stable OSPF/BGP neighbor formation.",
        "Set a dedicated loopback IPv4 router id (e.g. router id 192.0.2.1;).");
    }
    if (!fTimers && (/\b(?:hello|dead)(?:-interval)?\s+0\b/i.test(code) || /\bdead(?:-interval)?\s+1\b/i.test(code) || (/^\s*redistribute\s+(?:connected|static|kernel)\s*$/i.test(code)))) {
      fTimers = true;
      push("ROUTING_AGGRESSIVE_OR_UNSAFE_TIMERS_NO_BFD", "HIGH", i, 0,
        "OSPF uses unsafe zero/1-second timers or redistributes connected/static routes without a route-map.",
        "Use BFD for sub-second failover with standard hello 10 / dead 40 timers and filter redistributions.");
    }
  }
  if (isFrrOspf && !fPassive && !hasPassiveDef) {
    push("ROUTING_MISSING_PASSIVE_INTERFACE_DEFAULT", "HIGH", ospfIdx, 0,
      "FRR router ospf omits passive-interface default, exposing unintended interfaces to OSPF neighbors.",
      "Add passive-interface default and explicitly allow only transit interfaces via no passive-interface <if>.");
  }
  if ((isFrrOspf || isBirdOspf) && !fRid && !hasRouterId) {
    push("ROUTING_DYNAMIC_OR_ZERO_ROUTER_ID", "HIGH", ospfIdx, 0,
      "OSPF configuration omits an explicit router-id, causing topology churn if interface IPs change.",
      "Declare an explicit static router-id bound to a loopback address.");
  }
  return findings;
}
