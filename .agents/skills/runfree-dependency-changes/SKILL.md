---
name: runfree-dependency-changes
description: Use before adding or changing a Runfree dependency, language, toolchain, or TypeScript execution and compilation strategy.
user-invocable: false
metadata:
  internal: true
---

- Keep dependencies deliberate. The repo runs TypeScript directly with `tsx`
  and compiles the proxy only for runtime packaging.
- Ask before adding a dependency, and ask before introducing a new language or
  toolchain; a new language is the higher bar. When a dependency may be
  warranted, search for trusted options and present a choice rather than
  picking one. Prefer TypeScript and the Node already in the agent and proxy
  images.
