import assert from "node:assert/strict";
import test from "node:test";
import { apply as applyPlugin } from "../index.mjs";
import { generate } from "../server/generator.mjs";
import { scanText } from "../server/scanner.mjs";

test("scanner catches all 5 BIRD/FRR OSPF flaws and ignores comments/clean configs", () => {
  const dirty = [
    "router id 0.0.0.0;",
    "protocol ospf v2 bad_ospf {",
    "  ipv4 { import all; export all; };",
    "  area 0.0.0.0 {",
    "    interface \"*\" {",
    "      authentication simple;",
    "      hello 0;",
    "    };",
    "  };",
    "}",
  ].join("\n");
  assert.equal(new Set(scanText(dirty, "bird.conf").map((f) => f.ruleId)).size, 5);
  const commented = dirty.split("\n").map((l) => "# " + l).join("\n");
  assert.equal(scanText(commented, "bird.conf").length, 0);
  assert.equal(scanText(generate().code, "bird.conf").length, 0);
  assert.equal(scanText(generate({ input: "daemon=frr routerId=192.0.2.2 area=0.0.0.0 iface=eth2 maxPrefix=200" }).code, "frr.conf").length, 0);
});

test("generator validates strict routing params and emits clean BIRD/FRR configs", () => {
  assert.equal(generate({ input: "badtoken" }).ok, false);
  assert.equal(generate({ input: "unknownKey=1" }).ok, false);
  assert.equal(generate({ input: "daemon=quagga" }).ok, false);
  assert.equal(generate({ input: "routerId=0.0.0.0" }).ok, false);
  assert.equal(generate({ input: "iface=*" }).ok, false);
  const res = generate({ input: "daemon=frr routerId=198.51.100.1 area=0.0.0.0 iface=ens5 maxPrefix=1000" });
  assert.equal(res.ok, true);
  assert.equal(res.code.includes("passive-interface default"), true);
  assert.equal(res.code.includes("hmac-sha-256"), true);
  assert.equal(scanText(res.code, "frr.conf").length, 0);
});

test("Cordis plugin owner gate works", async () => {
  const routes = []; const tools = new Map();
  applyPlugin({ inject: (deps, fn) => {
    if (deps.includes("tools")) fn({ tools: { register: (t) => tools.set(t.name, t) } });
    if (deps.includes("webServer")) fn({ connection: { ownerId: "u1" }, webServer: { register: (r) => routes.push(r) } });
  }});
  let status = 0; const resMock = { headersSent: false, writeHead: (s) => { status = s; }, end: () => {} };
  await routes[0].handler({ method: "GET", url: "/dsh-bird-frr-ospf-doctor/api/state", headers: {} }, resMock, { principal: { kind: "guest" } });
  assert.equal(status, 403);
  await routes[0].handler({ method: "GET", url: "/dsh-bird-frr-ospf-doctor/api/state", headers: {} }, resMock, { principal: { kind: "owner" } });
  assert.equal(status, 200);
  assert.equal(tools.size, 2);
});
