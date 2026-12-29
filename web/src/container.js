// The container of the probe, and the Durable Object that starts it and passes requests to it.
//
// Written after https://developers.cloudflare.com/containers/get-started/ (read on 29 December
// 2026). Only Cloudflare can run this file: the tests of the website use a fake probe.

import { DurableObject } from "cloudflare:workers";

const PORT = 8080;
// A container that runs is paid for, also when it waits. One minute keeps it for a visitor who
// asks again, and not much longer.
const IDLE = 60 * 1000;
// A start often takes 1 to 3 seconds. After this time, the visitor is told to try again.
const START = 15 * 1000;

export class Probe extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    const container = ctx.container;
    if (container?.running) {
      // A Durable Object that starts again forgets the time that it gave to its container.
      void ctx.blockConcurrencyWhile(() => container.setInactivityTimeout(IDLE));
    }
  }

  async fetch(request) {
    // Requests that come together share one start.
    this.starting ??= this.start().finally(() => {
      this.starting = undefined;
    });
    await this.starting;
    return this.ctx.container.getTcpPort(PORT).fetch(request);
  }

  async start() {
    const container = this.ctx.container;
    if (!container.running) {
      container.start({
        image: container.images.probe,
        instance: "lite",
        // The probe has to reach the site. It refuses private addresses by itself.
        enableInternet: true,
      });
    }
    await container.setInactivityTimeout(IDLE);
    // "running" only means that the start was asked for: wait for the probe to answer.
    const port = container.getTcpPort(PORT);
    const end = Date.now() + START;
    while (Date.now() < end && container.running) {
      try {
        const response = await port.fetch("http://container/health", {
          signal: AbortSignal.timeout(1000),
        });
        await response.body?.cancel();
        if (response.ok) return;
      } catch {
        // Nothing listens yet.
      }
      await scheduler.wait(200);
    }
    throw new Error(`The container of the probe did not start: ${await this.why()}`);
  }

  /** Why the probe does not answer, for the logs. */
  async why() {
    const container = this.ctx.container;
    if (container.running) return "it runs, and its port does not answer yet";
    try {
      // Asked only after the end. A `monitor` that waits keeps the Durable Object awake, and a
      // Durable Object that is awake is paid for.
      await container.monitor();
      return "it stopped by itself";
    } catch (error) {
      const code = error?.exitCode === undefined ? "" : `, exit code ${error.exitCode}`;
      return `${error?.message ?? error}${code}`;
    }
  }
}
