// A planted decryption key in a SQLite BLOB must make the audit fail.
import assert from "node:assert/strict";
import { createCipheriv, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { checkNonmember } from "./nonmember.mjs";

test("a pairing decryption key held by the service fails the non-member check", async t => {
  const dir = mkdtempSync(join(tmpdir(), "relay-audit-key-"));
  t.after(() => rmSync(dir, {recursive:true, force:true}));
  const keyPath = join(dir, "tls.key");
  const logPath = join(dir, "service.log");
  writeFileSync(keyPath, randomBytes(32));
  writeFileSync(logPath, "");
  const frames = ["door","browser"].flatMap(link => ["sent","received"].map(direction =>
    JSON.stringify({link,direction,frame:"[1]"})));
  writeFileSync(join(dir, "frames.ndjson"), frames.join("\n"));
  const db = new DatabaseSync(join(dir, "relay.db"));
  const group = randomBytes(32);
  const key = randomBytes(32);
  try {
    db.exec("CREATE TABLE admissions(id, destination); INSERT INTO admissions VALUES(1,'test'); " +
      "CREATE TABLE entries(admission, direction, offset, at, sealed); CREATE TABLE leaked(value)");
    db.prepare("INSERT INTO leaked VALUES(?)").run(key);
    const iv = randomBytes(12);
    const aes = createCipheriv("aes-256-gcm", key, iv);
    aes.setAAD(group);
    const envelope = Buffer.concat([Buffer.from("RLP1"), iv, aes.update("test payload"), aes.final(), aes.getAuthTag()]);
    db.prepare("INSERT INTO entries VALUES(1,0,1,0,?)").run(envelope);
  } finally { db.close(); }
  await assert.rejects(checkNonmember({dir, keyPath, logPath, destination:"test", group:group.toString("base64url"),
    mlsKey:randomBytes(32).toString("base64url"), fingerprint:randomBytes(32).toString("base64url")}),
    /service holds a pairing AES key/);
});
