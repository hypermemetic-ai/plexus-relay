// Check raw artifacts as well as payload bytes nested inside a JSON frame.
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

export function encodings(mark) {
  const b = Buffer.from(mark);
  const hex = b.toString("hex");
  const b64 = b.toString("base64");
  const url = b.toString("base64url");
  return [b, ...new Set([hex, hex.toUpperCase(), b64, b64.replace(/=+$/, ""), url,
    url.padEnd(Math.ceil(url.length / 4) * 4, "=")])].map(v => Buffer.from(v));
}

function strings(value, chunks) {
  if (typeof value === "string") {
    chunks.push(Buffer.from(value));
    if (/^[a-z0-9+/_-]+={0,2}$/i.test(value)) chunks.push(Buffer.from(value, "base64"));
    if (/^(?:[a-f0-9]{2})+$/i.test(value)) chunks.push(Buffer.from(value, "hex"));
  } else if (value && typeof value === "object") {
    for (const child of Object.values(value)) strings(child, chunks);
  }
}

export function artifacts(dir, logPath) {
  const database = readdirSync(dir).filter(name => /^relay\.db(?:$|-)/.test(name))
    .map(name => readFileSync(join(dir, name)));
  assert.ok(database.length, "missing database files");
  // SQLite can split a long BLOB between pages. Search logical values too.
  const db = new DatabaseSync(join(dir, "relay.db"), {readOnly:true});
  try {
    for (const {name} of db.prepare("SELECT name FROM sqlite_schema WHERE type='table'").all()) {
      const table = '"' + name.replaceAll('"','""') + '"';
      for (const row of db.prepare("SELECT * FROM " + table).iterate()) {
        for (const value of Object.values(row)) {
          if (typeof value === "string") strings(value,database);
          else if (value instanceof Uint8Array) database.push(Buffer.from(value));
        }
      }
    }
  } finally { db.close(); }
  const log = [readFileSync(logPath)];
  for (const line of log[0].toString().split("\n")) {
    const prefix = /^(?:door|browser) (?:sent|received) open /.exec(line);
    if (prefix) strings(JSON.parse(line.slice(prefix[0].length)),log);
  }
  const wire = readFileSync(join(dir, "frames.ndjson"));
  const frames = [wire];
  const counts = {};
  const links = {};
  for (const line of wire.toString().trimEnd().split("\n")) {
    const rec = JSON.parse(line);
    assert.ok(["door", "browser"].includes(rec.link));
    assert.ok(["received", "sent"].includes(rec.direction));
    const key = rec.link + "." + rec.direction;
    counts[key] = (counts[key] ?? 0) + 1;
    const chunks = links[key] ??= [];
    if (typeof rec.frame === "string") {
      chunks.push(Buffer.from(rec.frame));
      strings(JSON.parse(rec.frame), chunks);
    } else {
      assert.equal(typeof rec.base64, "string", "unrecognized capture format");
      chunks.push(Buffer.from(rec.base64, "base64"));
    }
  }
  for (const link of ["door", "browser"]) {
    for (const direction of ["sent", "received"]) {
      const key = link + "." + direction;
      assert.ok(counts[key], "missing " + key);
      frames.push(...links[key]);
    }
  }
  return { stores: { database, log, frames }, links, counts };
}

export function inspectMarks(stores, hidden, visible) {
  const patterns = hidden.map(encodings);
  const positive = encodings(visible);
  for (const [name, chunks] of Object.entries(stores)) {
    for (let i = 0; i < patterns.length; i++) {
      assert.ok(!chunks.some(bytes => patterns[i].some(needle => bytes.includes(needle))),
        `marker ${i + 1} found in ${name}`);
    }
    assert.ok(chunks.some(bytes => positive.some(needle => bytes.includes(needle))),
      "clear control missing from " + name);
  }
}

export function entries(dir, destination) {
  const db = new DatabaseSync(join(dir, "relay.db"), {readOnly: true});
  try {
    return db.prepare(`SELECT direction, offset, at, sealed FROM entries
      JOIN admissions ON id = admission WHERE destination = ? ORDER BY direction, offset`)
      .all(destination).map(row => ({...row, sealed: Buffer.from(row.sealed)}));
  } finally { db.close(); }
}

// The positive coverage check also fails if a channel, direction or individual
// application frame is missing from the capture.
export function checkPath(rows, links) {
  for (const row of rows) {
    const route = row.direction === 0 ? ["browser.received", "door.sent"]
      : ["door.received", "browser.sent"];
    for (const leg of route) {
      assert.ok(links[leg].some(chunk => chunk.equals(row.sealed)),
        `missing ${leg} frame for direction ${row.direction} offset ${row.offset}`);
    }
  }
}
