// Writes the VM parts manifest compiled into runfree (VM-AST-3, D22; plan
// WP1.3). Called by release packaging and `make vm-parts`, never by runfree.
//
//   check <parts-folder> <version> [<target>] [--without-host-built]
//                        folder == its SHA256SUMS, both ways
//   module <parts-folder> <version> [<target>] [--proxy-build sha256:<hex>]
//                        check, then write parts-manifest.generated.ts
//   module-empty         write the `null` manifest (a build without parts)
//
// <target> is the release target of the parts (default linux-x64): the
// module belongs to the binary of that target only (plan phase M seam).
// `--without-host-built` checks a folder fresh from the Linux parts build,
// before the target host adds its helpers (darwin-arm64: rf-vz); a
// module is never written from such a folder. `--proxy-build` is the label of
// the proxy binary inside the image (OLD-2): the darwin-arm64 build writes it
// to `proxy-build` beside its `libexec/`.

import fs from "node:fs";

import { isVmPartsTarget, VM_PARTS_TARGET, VM_PARTS_TARGETS } from "../packages/cli/src/vm/assets.ts";
import { checkVmPartsFolder, MANIFEST_MODULE_PATH, parseProxyBuildLabel, renderManifestModule } from "./vm-parts.ts";

const USAGE = `usage: vm-parts-manifest.ts check <parts-folder> <version> [${VM_PARTS_TARGETS.join("|")}] [--without-host-built]
       vm-parts-manifest.ts module <parts-folder> <version> [${VM_PARTS_TARGETS.join("|")}] [--proxy-build sha256:<hex>]
       vm-parts-manifest.ts module-empty`;

export function main(argv: readonly string[], write: (file: string, text: string) => void = fs.writeFileSync): number {
  const [command, ...rest] = argv;
  if (command === "module-empty" && rest.length === 0) {
    write(MANIFEST_MODULE_PATH, renderManifestModule(null));
    return 0;
  }
  if (command !== "check" && command !== "module") {
    console.error(USAGE);
    return 2;
  }
  const positional: string[] = [];
  let withoutHostBuilt = false;
  let proxyBuild: string | undefined;
  for (let i = 0; i < rest.length; i += 1) {
    const a = rest[i] as string;
    if (a === "--without-host-built" && command === "check" && !withoutHostBuilt) withoutHostBuilt = true;
    else if (a === "--proxy-build" && command === "module" && proxyBuild === undefined && rest[i + 1] !== undefined) {
      proxyBuild = parseProxyBuildLabel(`${rest[++i]}\n`, "--proxy-build");
    } else if (!a.startsWith("--")) positional.push(a);
    else {
      console.error(USAGE);
      return 2;
    }
  }
  const [folder, version, target = VM_PARTS_TARGET] = positional;
  if (folder === undefined || version === undefined || positional.length > 3 || !isVmPartsTarget(target)) {
    console.error(USAGE);
    return 2;
  }
  const manifest = checkVmPartsFolder(folder, version, target, { withoutHostBuilt });
  if (command === "module") write(MANIFEST_MODULE_PATH, renderManifestModule(proxyBuild === undefined ? manifest : { ...manifest, proxyBuild }));
  console.log(`VM parts ${command === "module" ? "manifest written" : "checked"}: ${Object.keys(manifest.parts).length} files for ${version}`);
  return 0;
}

if (process.argv[1] !== undefined && /vm-parts-manifest\.ts$/.test(process.argv[1])) {
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
