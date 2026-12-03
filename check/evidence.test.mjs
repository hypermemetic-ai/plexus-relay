import test from "node:test";
import assert from "node:assert/strict";
import { inspectMarks, checkPath } from "./evidence.mjs";

test("each supported marker spelling is detected", () => {
  const mark = Buffer.from([0xff, 0x7c, 0x3d, 0xef]);
  const control = Buffer.from("visible");
  for (const spelling of [mark, ...["ff7c3def","FF7C3DEF","/3w97w==","/3w97w","_3w97w==","_3w97w"].map(s => Buffer.from(s))]) {
    assert.throws(() => inspectMarks({ database: [control, spelling] }, [mark], control),
      /marker 1 found/);
  }
  assert.throws(() => inspectMarks({ log: [Buffer.from("irrelevant")] }, [mark], control),
    /clear control missing/);
});

test("both endpoints of each direction must have captured the actual entry", () => {
  const bytes = Buffer.from("wire bytes");
  const row = {direction: 1, offset: 1, sealed: bytes};
  const links = {"door.received": [bytes], "browser.sent": []};
  assert.throws(() => checkPath([row], links), /missing browser.sent/);
  links["browser.sent"].push(bytes);
  checkPath([row], links);
});
