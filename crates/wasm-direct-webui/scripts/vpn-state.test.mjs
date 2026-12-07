import assert from "node:assert/strict";
import test from "node:test";
import {topology, vpnLinkLabels} from "../assets/presentation.js";

const records = ["first", "second", "hop"].map(id => ({
  info: {id, name: id, machine: id, platform: "linux"},
  color: "green",
}));

function pair(first, second) {
  const resources = [
    ["first", "second", first],
    ["second", "first", second],
  ].filter(([, , transport]) => transport).map(([controller, peer, transport]) => ({
    id: `vpn-${controller}`,
    controller,
    kind: "network",
    details: {vpn: {peers: [{controller: peer, transport}]}},
  }));
  return topology(records, resources).edges.filter(edge => edge.kind === "vpn");
}

function check(first, second, expected) {
  const [edge, ...others] = pair(first, second);
  assert.deepEqual(others, []);
  assert.equal(edge.from, "view:host:first");
  assert.equal(edge.to, "view:host:second");
  assert.equal(edge.line, expected);
  assert.equal(edge.label, vpnLinkLabels[expected]);
}

test("matching LAN observations show L3 direct", () => {
  check("l3_direct", "l3_direct", "l3_direct");
  check("l3_direct", "down", "down");
});

test("authenticated via shows the routed pair even with a different return policy", () => {
  check("via", "vpn_direct", "via");
  check(undefined, "via", "via");
  check("down", "down", "down");
});

test("matching VPN observations preserve the default direct link", () => {
  check("vpn_direct", "vpn_direct", "vpn_direct");
});
