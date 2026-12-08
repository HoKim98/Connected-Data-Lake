import { readdir, readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { SourceTextModule } from "node:vm";

const assets = resolve(process.argv[2]);
const modules = new Map();
for (const file of (await readdir(assets)).sort()) {
  if (file.endsWith(".js")) {
    const name = "/assets/" + file;
    modules.set(name, new SourceTextModule(await readFile(resolve(assets, file), "utf8"), {
      identifier: name,
    }));
  }
}

if (!modules.has("/assets/app.js") || !modules.has("/assets/join.js")) {
  throw new Error("Both console entry modules are required");
}

// Link imports without executing browser entry points or contacting the network.
for (const module of modules.values()) {
  if (module.status !== "unlinked") continue;
  await module.link((specifier, parent) => {
    const name = new URL(specifier, "https://console.invalid" + parent.identifier);
    const dependency = name.origin === "https://console.invalid" && modules.get(name.pathname);
    if (!dependency) throw new Error(parent.identifier + ": unresolved import " + specifier);
    return dependency;
  });
}
console.log("Linked " + modules.size + " console modules");
