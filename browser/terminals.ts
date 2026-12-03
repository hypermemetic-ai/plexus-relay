import { LocusClient } from "./locus.plexus.ts";
import { each } from "./plexus-rt.ts";

export class Terminals extends LocusClient {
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
