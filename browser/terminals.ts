import { DispatchClient } from "./dispatch.plexus.ts";
import { type Connection, each } from "./plexus-rt.ts";

// Older computers reject an unknown method before route lookup. Choose a
// mount from this authenticated channel's access reply before issuing calls.
// Never retry a failed bind, a denied operation or a write on another route.
export async function bindTerminals(connection: Connection, access: unknown) {
  if (!access || typeof access !== "object" || !("canWrite" in access) || typeof access.canWrite !== "boolean") {
    throw new Error("Invalid computer access reply");
  }
  if ("dispatch" in access) {
    if (access.dispatch !== DispatchClient.interface) throw new Error("Incompatible Dispatch interface");
    return new Terminals(connection).bind();
  }
  // Before the rename, exactly this interface had the same wire arguments
  // and results. Only the mount and the error type name changed.
  if (await connection.call("locus._hash", {}) !== "fcf27c9ab423279a") throw new Error("Incompatible legacy terminal interface");
  return new Terminals(connection, "locus");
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
