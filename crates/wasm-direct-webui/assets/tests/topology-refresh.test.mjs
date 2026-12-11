import assert from "node:assert/strict";
import test from "node:test";
import {mergeVpnPeers, mergeWorkspaceControllers, topology, topologyCounts, topologyState, workspaceDevices, workspacePeerIds, workspacePrincipal} from "../presentation.js";
import {waitForSignal} from "../requests.js";

const identity = (id, subsystems) => ({id, name:"shared-hostname", machine:id, platform:"linux", subsystems});
const reply = (source, controllers) => ({status:"fulfilled", value:{source, document:{controllers}}});
const offline = {status:"rejected", reason:new Error("Controller deadline expired")};

test("a stalled observation settles at its deadline and keeps the peer offline", async () => {
  const deadline = new AbortController();
  const peer = waitForSignal(new Promise(()=>{}),deadline.signal);
  const timeout = new DOMException("Peer deadline expired","TimeoutError");
  deadline.abort(timeout);
  const replies = await Promise.allSettled([peer]);
  assert.equal(replies[0].reason,timeout);
  const saved = {peer:{info:identity("peer",["inventory"]),lastSeen:20}};
  const rows = mergeWorkspaceControllers(replies,saved);
  assert.deepEqual(Object.keys(rows),["peer"]);
  assert.equal(rows.peer.stopped,true);
});

test("an authenticated peer omitted by every workspace keeps its own machine", () => {
  const first = {info:identity("first", ["inventory"])};
  const second = {info:identity("second", ["vpn"]), lastSeen:30};
  const rows = mergeWorkspaceControllers([reply("first", {first}), reply("second", {first}), reply("second", {second})]);
  const graph = topology(workspaceDevices(rows), []);
  assert.deepEqual(graph.vertices.filter(node=>node.kind==="machine").map(node=>node.id), ["view:host:first","view:host:second"]);
  assert.equal(rows.second.stopped, false);
  assert.equal(rows.second.lastSeen, 30);
});

test("late and missing replies preserve the graph, including functions and VPN edges", async () => {
  const peer = {address:"100.64.0.2", controller:"second", transport:"via"};
  const vpn = {id:"first-vpn", kind:"network", name:"VPN", details:{vpn:{peers:[peer]}}};
  const first = {info:identity("first", ["inventory","vpn"]), lastSeen:10,
    snapshot:{revision:1,capturedAt:10,resources:{"first-vpn":vpn},
      graph:{vertices:[{id:"net",kind:"net_interface"},{id:"pci",kind:"pci_function"}],
        edges:[{from:"net",to:"pci",kind:"contains"}]}}};
  const second = {info:identity("second", ["desktop"]), lastSeen:10};
  const one = reply("first", {first});
  const two = reply("second", {second});
  const delayed = new Promise(resolve=>setImmediate(()=>resolve(one)));
  const initial = mergeWorkspaceControllers(await Promise.all([delayed, two]));
  assert.deepEqual(initial, mergeWorkspaceControllers([two, one]));

  function graph(controllers) {
    const rows = workspaceDevices(controllers).map(row=>({...row,color:row.stopped?"red":"green"}));
    const resources = rows.flatMap(row=>Object.values(row.snapshot?.resources || {}).map(resource=>({...resource,controller:row.info.id})));
    return topology(rows, resources);
  }
  const before = graph(initial);
  assert.equal(before.vertices.filter(node=>node.kind==="feature").length, 3);
  assert.equal(before.edges.filter(edge=>edge.kind==="vpn").length, 1);
  const onlyCurrent = {...first,info:identity("first", ["inventory"]),lastSeen:20,
    snapshot:{revision:2,capturedAt:20,resources:{"first-vpn":{...vpn,
      details:{vpn:{peers:mergeVpnPeers([], [peer])}}}},graph:{vertices:[],edges:[]}}};
  const saved = JSON.parse(JSON.stringify(initial));
  for(const responses of [[two,offline],[reply("first",{first:onlyCurrent}),offline],[offline]]) {
    const after = graph(mergeWorkspaceControllers(responses, saved));
    const identities = graph=>graph.vertices.map(({id,kind})=>[id,kind]);
    const edges = graph=>graph.edges.map(({from,to,kind})=>[from,to,kind]);
    assert.deepEqual(identities(after), identities(before));
    assert.deepEqual(edges(after), edges(before));
    assert.notEqual(after.edges.find(edge=>edge.kind==="vpn")?.line, "via");
  }
});

test("accounts with equal subjects and different issuers have distinct cache keys", () => {
  assert.notEqual(workspacePrincipal({issuer:"https://one.example",sub:"account"}),
    workspacePrincipal({issuer:"https://two.example",sub:"account"}));
  assert.equal(workspacePrincipal({sub:"account"}), "");
});

test("an account peer missing from live discovery remains eligible for refresh", () => {
  const cached = {retained:{info:identity("retained", ["inventory","vpn"])}, removed:{revoked:true}};
  const primary = {active:{info:identity("active", ["inventory"])}};
  assert.deepEqual(workspacePeerIds(["active","removed"],primary,cached),["active","retained"]);
  assert.deepEqual(workspacePeerIds(["active"],{...primary,retained:{revoked:true}},cached),["active"]);
  const recovered = {info:identity("retained", ["inventory","vpn"]),lastSeen:10};
  const rows = mergeWorkspaceControllers([reply("active",primary),reply("retained",{retained:recovered})],cached);
  assert.equal(rows.retained.stopped,false);
  assert.equal(topologyCounts(topology(workspaceDevices(rows),[])).nodeFunctions,3);
});

test("every machine is drawn and counted alike, whatever its name or platform", () => {
  const named = (id, name, platform) => ({info:{id, name, machine:id, platform, subsystems:["inventory"]}, label:name});
  const rows = {one:named("one","Owner-MacBook-Pro.local","macos"), two:named("two","owner-desktop","windows"), three:named("three","owner-server","linux")};
  const graph = topologyState(topology(workspaceDevices(rows), []), Object.values(rows));
  const machines = graph.vertices.filter(node=>node.kind==="machine");
  assert.equal(machines.length, 3);
  for (const node of machines) {
    assert.equal(node.excluded, undefined);
    assert.notEqual(node.color, "gray");
  }
  assert.equal(topologyCounts(graph).machines, 3);
});
