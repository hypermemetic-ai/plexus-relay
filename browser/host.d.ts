// plexus-ui 0.4.5 exposes mountNative from the bundle's host.js.
import type { Connection } from "./plexus-rt.ts";
export function mountNative<T>(
  module: { mount(target: null, context: { bus: { services: { relay: T } } }): { destroy(): void } },
  target: null,
  options: {
    connection: Connection;
    entry: { uses: string[] };
    allow: string[];
    services: { relay(connection: Pick<Connection, "call" | "stream">): T };
  },
): { destroy(): void };
