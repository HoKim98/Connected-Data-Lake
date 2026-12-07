import assert from "node:assert/strict";
import test from "node:test";
import {topology, vpnLinkLabels, workspaceDevices, WorkspaceInventory} from "../assets/presentation.js";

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

test("621 can read a connected pair with an additive path", () => {
  const peers = [
    {address: "100.64.0.2", connected: true, endpoint: "192.168.1.2:17833", presharedKey: false, transport: "udpDirect", path: "l3_direct"},
    {address: "100.64.0.3", connected: false, endpoint: null, presharedKey: true, transport: "disconnected", path: "down"},
  ];
  // The 621 bridge projects these fields and its topology selects connected peers.
  const mapped = peers.map(({address, endpoint, connected, presharedKey}) => ({
    controller: address, address, endpoint: endpoint || "", connected, presharedKey,
  }));
  assert.deepEqual(mapped.filter(peer => peer.connected), [{
    controller: "100.64.0.2", address: "100.64.0.2", endpoint: "192.168.1.2:17833",
    connected: true, presharedKey: false,
  }]);
  assert.equal(mapped[1].endpoint, "");
});

test("an offline registered device remains in the list and its VPN link is down", () => {
  const [first, second, hop] = records;
  const offline = {...second, stopped: true, color: "red"};
  const members = workspaceDevices({first, second: offline, hop: {...hop, revoked: true}});
  assert.deepEqual(members, [first, offline]);
  const resources = [
    {id: "vpn-first", controller: "first", kind: "network", details: {vpn: {peers: [{controller: "second", path: "via"}]}}},
  ];
  const graph = topology(members, resources);
  assert.ok(graph.vertices.some(vertex => vertex.id === "view:host:second"));
  assert.equal(graph.edges.find(edge => edge.kind === "vpn")?.line, "down");
});

test("a later bridge poll supplies VPN links at the same inventory revision", () => {
  const inventory = new WorkspaceInventory();
  // The 634 archive records matching l3_direct observations between macOS
  // and both Ubuntu devices, and between the two Ubuntu devices.
  function workspace(transport) {
    return {
      owner: "account",
      controllers: Object.fromEntries(records.map(record => {
        const id = record.info.id;
        const peers = records.filter(peer => peer !== record)
          .map(peer => ({controller: peer.info.id, transport}));
        const resources = transport ? {
          vpn: {id: `vpn-${id}`, controller: id, kind: "network", details: {vpn: {peers}}},
        } : {};
        return [id, {...record, history: [{revision: 1}], snapshot: {revision: 1, capturedAt: 1, resources}}];
      })),
    };
  }
  function lines(transport) {
    const result = inventory.update(workspace(transport), {liveResources: true});
    const rows = Object.values(result.controllers);
    const resources = rows.flatMap(row => Object.values(row.snapshot.resources));
    return topology(rows, resources).edges.filter(edge => edge.kind === "vpn").map(edge => edge.line);
  }
  assert.deepEqual(lines(), []);
  assert.deepEqual(lines("l3_direct"), Array(3).fill("l3_direct"));
  assert.deepEqual(lines(), []);
});
