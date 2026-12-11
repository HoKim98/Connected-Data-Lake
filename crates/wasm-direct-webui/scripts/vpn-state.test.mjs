import assert from "node:assert/strict";
import {readdirSync, readFileSync} from "node:fs";
import {registerHooks} from "node:module";
import test from "node:test";
import {details, escape, formatDateTime, icon, mergeWorkspaceControllers, topology, topologyState, vpnLinkLabels, workspaceDevices, WorkspaceInventory} from "../assets/presentation.js";

const assetImports = registerHooks({
  resolve(specifier, context, nextResolve) {
    const local = specifier.startsWith("/assets/")
      ? new URL(`../assets/${specifier.slice("/assets/".length)}`, import.meta.url).href
      : specifier;
    return nextResolve(local, context);
  },
});
const {AccountWorkspace} = await import("../assets/accounts.js");
const {ModecWorkspace} = await import("../assets/modec.js");
assetImports.deregister();

test("console dates use the viewer's time zone and a 24-hour calendar", () => {
  const originalZone = process.env.TZ;
  const legacyDate = /\b(?:\d{1,2}\/\d{1,2}\/\d{4}|AM|PM)\b/i;
  try {
    for (const [zone, expected] of [
      ["Asia/Seoul", "2026-12-08 17:52"],
      ["America/Los_Angeles", "2026-12-08 00:52"],
      ["Pacific/Honolulu", "2026-12-07 22:52"],
    ]) {
      process.env.TZ = zone;
      const instant = "2026-12-08T08:52:08Z";
      assert.equal(formatDateTime(instant), expected);
      assert.equal(formatDateTime(Date.parse(instant)), expected);
      assert.equal(formatDateTime(new Date(instant)), expected);

      const modec = Object.assign(Object.create(ModecWorkspace.prototype), {
        channels: [], escape, icon,
      });
      const rendered = [
        details({kind:"node", name:"Device"}, {updated:formatDateTime(instant), color:"green"}),
        modec.messages([{id:"message", receivedAt:instant, senderName:"Sender", text:"Message"}]),
        modec.recoveryHistory({retries:[{at:instant, reason:"Retry"}]}),
      ];
      for (const html of rendered) {
        assert.ok(html.includes(expected), html);
        assert.doesNotMatch(html, legacyDate);
      }
    }
    for (const missing of [null, undefined, "", NaN, "invalid"]) {
      assert.equal(formatDateTime(missing), "");
    }
  } finally {
    if (originalZone === undefined) delete process.env.TZ;
    else process.env.TZ = originalZone;
  }
});

test("console assets use the shared formatter for display dates", () => {
  const assets = new URL("../assets/", import.meta.url);
  const legacyFormatter = /\b(?:Intl\.DateTimeFormat|toLocale(?:Date|Time)String|toDateString|toTimeString)\b|\bnew Date\([^\n]*?\)\.toLocaleString\(|["']en-US["']/;
  for (const file of readdirSync(assets).filter(name => /\.(?:js|html)$/.test(name))) {
    assert.doesNotMatch(readFileSync(new URL(file, assets), "utf8"), legacyFormatter, file);
  }
});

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
    details: {vpn: {peers: [{controller: peer,
      ...(typeof transport === "string" ? {transport} : transport),
    }]}},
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

test("legacy connectivity alone cannot identify the observed VPN path", () => {
  check({connected:true}, {connected:true}, "unknown");
  check("udpDirect", "udpDirect", "unknown");
  check({connected:true}, "l3_direct", "unknown");
  check({connected:false}, "disconnected", "down");
  check({connected:true, transport:"udpDirect", path:"l3_direct"}, "l3_direct", "l3_direct");
});

test("621 can read a connected pair with an additive path", () => {
  // Addresses and the port are made for each run, never written in the case.
  const octet = () => 1 + Math.floor(Math.random() * 254);
  const first = `100.${64 + Math.floor(Math.random() * 64)}.${octet()}.${octet()}`;
  const second = `100.${64 + Math.floor(Math.random() * 64)}.${octet()}.${octet()}`;
  const endpoint = `${octet()}.${octet()}.${octet()}.${octet()}:${1024 + Math.floor(Math.random() * 60000)}`;
  const peers = [
    {address: first, connected: true, endpoint, presharedKey: false, transport: "udpDirect", path: "l3_direct"},
    {address: second, connected: false, endpoint: null, presharedKey: true, transport: "disconnected", path: "down"},
  ];
  // The 621 bridge projects these fields and its topology selects connected peers.
  const mapped = peers.map(({address, endpoint, connected, presharedKey}) => ({
    controller: address, address, endpoint: endpoint || "", connected, presharedKey,
  }));
  assert.deepEqual(mapped.filter(peer => peer.connected), [{
    controller: first, address: first, endpoint,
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

test("a stale VPN observation retains the pair without reporting a connected route", () => {
  const [first, second] = records;
  const graph = topology([first, second], [{
    id: "vpn-first", controller: "first", kind: "network", details: {
      observationStale: true, vpn: {peers: [{controller: "second", path: "via"}]},
    },
  }]);
  assert.equal(graph.edges.find(edge => edge.kind === "vpn")?.line, "unknown");
});

test("unready resources and disconnected graph vertices remain visible", () => {
  const [first] = records;
  const controller = {...first, snapshot: {graph: {vertices: [{id: "port", kind: "net_interface", linkUp: false}], edges: []}}};
  const resources = ["False", "Unknown"].map(status => ({
    id: status, controller: first.info.id, kind: "node", name: status,
    details: {status: {conditions: [{type: "Ready", status}]}},
  }));
  const graph = topologyState(topology([controller], resources), [controller]);
  assert.equal(graph.vertices.find(vertex => vertex.id.endsWith("/port"))?.color, "red");
  assert.equal(graph.vertices.find(vertex => vertex.name === "False")?.color, "red");
  assert.equal(graph.vertices.find(vertex => vertex.name === "Unknown")?.color, "amber");
});

test("hardware identity survives a change of active controller", () => {
  const devices = records.slice(0, 2).map(record => ({
    ...record, lastSeen: Date.now()/1000, snapshot: {resources: {node: {
      uuid: "hardware-id", name: record.info.name, machine: record.info.machine, kind: "node",
      details: {platform: record.info.platform},
    }}},
  }));
  const [first, second] = devices;
  const graphHost = rows => topology(rows, []).vertices.find(vertex => vertex.kind === "machine");
  const before = graphHost(devices);
  const after = graphHost([{...first, stopped: true}, second]);
  assert.equal(after.id, before.id);
  assert.equal(after.controller, second.info.id);
});

for (const [realm, domain, sub, name] of [
  ["field-east", "one.example", "east-user", "East User"],
  ["field-west", "two.example", "west-user", "West User"],
]) {
  test("invitation, account and topology follow configuration for " + realm, async () => {
    const issuer = "https://identity." + domain + "/realms/" + realm;
    const linkOrigin = "https://links." + domain;
    const provider = {issuer, clientId: sub + "-console"};
    const session = {provider, user: {issuer, sub, name}};
    const accounts = new AccountWorkspace({escape, icon: () => "", linkOrigin: () => linkOrigin});
    const metadata = {authorization_endpoint: issuer + "/authorize", token_endpoint: issuer + "/token"};
    const responses = new Map([
      [linkOrigin + "/v1/links/invitation", {payload: provider}],
      [issuer + "/.well-known/openid-configuration", metadata],
    ]);
    accounts.direct = async url => {
      assert.ok(responses.has(url), "unexpected invitation or discovery endpoint");
      const response = responses.get(url);
      responses.delete(url);
      return response;
    };
    await accounts.open("invitation");
    assert.equal(responses.size, 0);
    assert.deepEqual(accounts.invitation.metadata, metadata);
    assert.equal(accounts.signedIn(session), true);
    assert.equal(accounts.signedIn({provider: {...provider, issuer: issuer + "-other"}}), false);
    const html = accounts.view(false, session);
    assert.ok(html.includes(issuer));
    assert.ok(html.includes("<strong>" + name + "</strong>"));
    assert.ok(html.includes('data-action="account-invite"'));

    const [laptop, desktop] = records.map(({info, color}) => {
      const id = sub + "-" + info.id;
      return {info: {...info, id, machine: id, name: id}, color};
    });
    const reply = (source, record) => ({
      status: "fulfilled",
      value: {source, document: {controllers: {[record.info.id]: record}}},
    });
    const initial = mergeWorkspaceControllers([reply(laptop.info.id, laptop), reply(desktop.info.id, desktop)]);
    const refreshed = mergeWorkspaceControllers([reply(laptop.info.id, laptop)], initial);
    const machineNames = rows => topology(workspaceDevices(rows), []).vertices
      .filter(vertex => vertex.kind === "machine").map(vertex => vertex.name).sort();
    const expected = [laptop.info.name, desktop.info.name].sort();
    assert.deepEqual(machineNames(initial), expected);
    assert.deepEqual(machineNames(refreshed), expected);
  });
}

test("console and controller production source contain no fixed login or machine identity", () => {
  const roots = [
    new URL("../assets/", import.meta.url),
    new URL("../../wasm-direct-controller/src/", import.meta.url),
  ];
  // Shapes, not names: an issuer host, a realm path, a dotted personal mail
  // name and the default name Windows gives a machine.
  const forbidden = /\bauth\.[\w-]+\.[a-z]{2,}\b|\/realms\/[\w-]+|\b[a-z]{2,}\.[a-z]{2,}@|\bDESKTOP-[A-Z0-9]{7}\b/;
  const matches = [];
  for (const root of roots) {
    for (const file of readdirSync(root, {recursive: true})) {
      if (!/\.(?:js|rs)$/.test(file)) continue;
      const source = readFileSync(new URL(file, root), "utf8");
      const production = source.split(/^#\[cfg\((?:all\()?test\b/m, 1)[0];
      production.split("\n").forEach((line, index) => {
        if (!line.trimStart().startsWith("//") && forbidden.test(line.replace('placeholder="https://accounts.example.com/realms/team"', ""))) {
          matches.push(file + ":" + (index + 1));
        }
      });
    }
  }
  assert.deepEqual(matches, []);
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

test("workspace union has the same entity identities and order when relay responses arrive in reverse order", async () => {
  const [first, second, offline] = records;
  function row(device, resources, vertices) {
    return {...device, lastSeen: Date.now()/1000, snapshot: {
      revision: 1, capturedAt: 1, resources, graph: {vertices, edges: []},
    }};
  }
  const hardware = {id: "node", uuid: "hardware-uuid", kind: "node", name: first.info.name,
    machine: first.info.machine, details: {platform: first.info.platform}};
  const vpn = {id: "first-vpn", kind: "network", details: {vpn: {peers: [{controller: "second", path: "via"}]}}};
  const documents = {
    first: {first: row(first, {vpn, node: hardware}, [{id: "interface", kind: "net_interface"}])},
    second: {second: row(second, {}, []), first: row(first, {}, [{id: "function", kind: "process"}]),
      hop: row(offline, {}, [{id: "retained-node", kind: "node"}])},
  };
  function graph(controllers) {
    const rows = workspaceDevices(controllers).map(row=>({...row,color:row.stopped?"red":"green"}));
    const resources = rows.flatMap(row => Object.values(row.snapshot.resources).map(resource=>({...resource,controller:row.info.id})));
    return topology(rows, resources);
  }
  async function refresh(keys) {
    const completion=[];
    const replies=await Promise.allSettled(keys.map(async source=>{
      await new Promise(resolve=>setImmediate(resolve));
      completion.push(source);
      return {source,document:{controllers:documents[source]}};
    }));
    assert.deepEqual(completion,keys);
    return mergeWorkspaceControllers(replies);
  }
  const before=await refresh(["first","second"]);
  assert.deepEqual(graph(before),graph(await refresh(["second","first"])));
  const initial=graph(before);
  assert.ok(initial.vertices.some(vertex=>vertex.id==="view:host:uuid:hardware-uuid"));
  assert.ok(initial.vertices.some(vertex=>vertex.id.endsWith("/function")));
  assert.ok(initial.edges.some(edge=>edge.kind==="vpn"));
  const after=mergeWorkspaceControllers([
    {status:"fulfilled",value:{source:"second",document:{controllers:{second:documents.second.second}}}},
    {status:"rejected",reason:new Error("first is offline")},
  ],JSON.parse(JSON.stringify(before)));
  const retained=graph(after);
  assert.deepEqual(retained.vertices.map(vertex=>vertex.id),initial.vertices.map(vertex=>vertex.id));
  assert.equal(retained.vertices.find(vertex=>vertex.id==="view:host:uuid:hardware-uuid").color,"red");
  assert.equal(retained.edges.find(edge=>edge.kind==="vpn").line,"down");
  const partial=graph(mergeWorkspaceControllers([
    {status:"fulfilled",value:{source:"first",document:{controllers:{first:row(first,{node:hardware},[])}}}},
    {status:"fulfilled",value:{source:"second",document:{controllers:{second:documents.second.second}}}},
  ],before));
  assert.deepEqual(partial.vertices.map(vertex=>vertex.id),initial.vertices.map(vertex=>vertex.id));
  assert.equal(partial.vertices.find(vertex=>vertex.id.endsWith("/function")).color,"red");
});
