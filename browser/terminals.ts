import { ProvisioningClient } from "./provisioning.plexus.ts";
import { DispatchClient } from "./dispatch.plexus.ts";
import { type Connection, each } from "./plexus-rt.ts";

// Watch-only access still permits a read-only session. The host authorizes each call.
export async function bindTerminals(connection: Connection, access: unknown) {
  if (!access || typeof access !== "object" || !("canWrite" in access) || typeof access.canWrite !== "boolean") {
    throw new Error("Invalid computer access reply");
  }
  return new Terminals(connection).bind();
}

export async function bindProvisioning(connection: Connection, access: unknown) {
  if (!access || typeof access !== "object" || !("canProvision" in access) || access.canProvision !== true) {
    throw new Error("Provider management is unavailable on this computer");
  }
  return new ProvisioningClient(connection).bind();
}

export class Terminals extends DispatchClient {
  /** Start with the live screen, or resume after the last frame the page applied. */
  follow(id: string, after?: bigint) {
    return { [Symbol.asyncIterator]: () => {
      let offset = after ?? 0n;
      return each(this.watch(id, after), frame => {
        switch (frame.tag) {
          case "screen": offset = frame.val.offset; break;
          case "output":
          case "resized": offset++; break;
        }
        return { offset, frame };
      })[Symbol.asyncIterator]();
    } };
  }
}
