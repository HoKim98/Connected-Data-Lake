import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

const keys = ["accountDevices", "machines", "resources", "links", "vpnNetworks", "vpnLinks", "nodeFunctions"];

async function json(file) {
  return JSON.parse(await readFile(file, "utf8"));
}

function validate(counts) {
  for (const key of keys) {
    if (!Number.isSafeInteger(counts[key]) || counts[key] < 0) {
      throw new Error(`Missing or invalid topology count: ${key}`);
    }
  }
  if (!counts.accountDevices || !counts.machines) throw new Error("The authenticated workspace is empty");
  return counts;
}

async function workspace(workspaceFile) {
  const { controllers } = await json(workspaceFile);
  if (!controllers || typeof controllers !== "object" || Array.isArray(controllers)) {
    throw new Error("Expected a controller workspace API response");
  }
  const accountDevices = Object.entries(controllers).filter(([id, row]) => {
    if (row?.info?.id !== id) throw new Error("The controller workspace contains an invalid device");
    return !row.revoked;
  }).length;
  return { controllers, accountDevices };
}

async function measure(workspaceFile, modelFile) {
  const { controllers, accountDevices } = await workspace(workspaceFile);
  const model = await import(pathToFileURL(modelFile));
  const rows = model.workspaceDevices(controllers).map(row => ({ ...row, color: row.stopped ? "red" : "green" }));
  // Older revisions expose topology() without the reporting helpers.
  const topologyResource = model.topologyResource ?? ((resource, controller) => resource.details?.sourceController
    ? undefined : { ...resource, id: `${controller}:${resource.id}`, sourceId: resource.id, controller });
  const resources = rows.flatMap(row => Object.values(row.snapshot?.resources ?? {})
    .map(resource => topologyResource(resource, row.info.id)).filter(Boolean));
  const graph = model.topology(rows, resources);
  const counts = model.topologyCounts?.(graph) ?? {
    machines: graph.vertices.filter(node => node.kind === "machine").length,
    resources: graph.vertices.filter(node => node.kind !== "workspace").length,
    links: graph.edges.length,
    vpnNetworks: graph.vertices.filter(node => node.resource?.details?.vpn).length,
    vpnLinks: graph.edges.filter(edge => edge.kind === "vpn").length,
    nodeFunctions: graph.vertices.filter(node => node.kind === "feature").length,
  };
  console.log(JSON.stringify(validate({ accountDevices, ...counts })));
}

const [mode, first, second] = process.argv.slice(2);
if (!first || !second) throw new Error("Expected measure WORKSPACE MODEL or compare BASELINE OBSERVED");
if (mode === "measure") {
  await measure(first, second);
} else if (mode === "observe") {
  const [{ accountDevices }, graph] = await Promise.all([workspace(first), json(second)]);
  console.log(JSON.stringify(validate({ ...graph, accountDevices })));
} else if (mode === "compare") {
  const [baseline, observed] = (await Promise.all([json(first), json(second)])).map(validate);
  const decreases = keys.filter(key => observed[key] < baseline[key]);
  if (decreases.length) {
    throw new Error(decreases.map(key => `${key} decreased from ${baseline[key]} to ${observed[key]}`).join(", "));
  }
} else {
  throw new Error("Unknown topology check mode");
}
