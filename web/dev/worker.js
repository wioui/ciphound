// The Worker, loaded in Node: for the tests and for the local server.

import { registerHooks } from "node:module";

// Only Cloudflare has the module that the class of the container extends. Node gets an empty one,
// before it reads the Worker: so the Worker is loaded after, and not with an import at the top.
registerHooks({
  resolve(specifier, context, next) {
    if (specifier !== "cloudflare:workers") return next(specifier, context);
    const module = encodeURIComponent("export class DurableObject {}");
    return { url: `data:text/javascript,${module}`, shortCircuit: true };
  },
});

export const { default: worker } = await import("../src/worker.js");
