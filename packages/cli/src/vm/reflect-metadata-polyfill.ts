// `@peculiar/x509` (project-ca.ts, spec D37) needs the `reflect-metadata`
// polyfill installed before `tsyringe` initialises. Its ES build imports the
// polyfill itself, but when Bun compiles the CLI and project-ca.ts is loaded
// lazily, Bun runs the ES module inits (tsyringe's among them) before the
// CommonJS `require` of the polyfill, and tsyringe throws "requires a reflect
// polyfill". An ES module of our own that is imported first initialises
// first, so the polyfill is in place before `@peculiar/x509` loads.

import "reflect-metadata";
