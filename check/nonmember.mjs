// Independently exercise the relay's view. Only service files and public pins
// enter here. No local.db, pairing token, browser profile or member snapshot.
import assert from "node:assert/strict";
import { createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { Client, initSync } from "../browser/dist/pkg/plexus_mls_browser.js";
import { artifacts, entries } from "./evidence.mjs";

function candidateKeys(dir, logPath, keyPath) {
  const tlsKey = readFileSync(keyPath);
  assert.equal(tlsKey.length, 32);
  const { stores } = artifacts(dir, logPath);
  const keys = new Set();
  function consider(bytes) {
    const b = Buffer.from(bytes);
    // A persisted endpoint snapshot is already a disclosure, in any artifact.
    assert.ok(!b.includes(Buffer.from("PXMLS\x01")) && !b.includes(Buffer.from("PXMLS\x02")),
      "MLS endpoint snapshot in service evidence");
    if (b.length === 32) keys.add(b.toString("hex"));
    for (const [pattern, encoding] of [
      [/(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])/gi, "hex"],
      [/(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{43}=?(?![A-Za-z0-9+/_-])/g, "base64"],
    ]) {
      for (const [value] of b.toString("latin1").matchAll(pattern)) {
        keys.add(Buffer.from(value, encoding).toString("hex"));
      }
    }
  }
  consider(tlsKey);
  for (const chunks of Object.values(stores)) for (const chunk of chunks) consider(chunk);

  return [...keys].map(hex => Buffer.from(hex, "hex"));
}

function pairingOpens(key, group, envelope) {
  const body = envelope.subarray(16, -16);
  const aes = createDecipheriv("aes-256-gcm", key, envelope.subarray(4, 16));
  aes.setAuthTag(envelope.subarray(-16));
  aes.setAAD(group);
  aes.update(body);
  try {
    aes.final();
    return true;
  } catch (error) {
    if (!error.message.includes("authenticate")) throw error;
    return false;
  }
}

export async function checkNonmember({dir, logPath, keyPath, group, mlsKey, fingerprint, destination}) {
  initSync({ module: readFileSync(new URL("../browser/dist/pkg/plexus_mls_browser_bg.wasm", import.meta.url)) });
  const groupId = Buffer.from(group, "base64url");
  const keys = candidateKeys(dir, logPath, keyPath);
  const salt = Buffer.from(fingerprint, "base64url");
  const info = Buffer.from("simple-relay/pair/v1");
  const hostId = Buffer.from("relay");
  const clientId = Buffer.from("outsider");
  const host = new Client(hostId);
  const outsider = new Client(clientId);
  // Make a group of the same ID, suite, epoch and size. This forces actual
  // message authentication, even when the store reveals all that metadata.
  const offer = outsider.key_package();
  const beforeJoin = outsider.snapshot();
  const welcome = host.invite_destination(groupId, clientId, outsider.key(), offer);
  const receiver = Client.restore(beforeJoin);
  receiver.join_destination(groupId, hostId, host.key(), welcome);
  const control = randomBytes(32);
  assert.deepEqual(Buffer.from(receiver.open_at(host.seal_bytes(control), 1n)), control);
  // Use the other leaf too. A reader never tries its own sender ratchet.
  const counts = {applications: 0, welcomes: 0, pairRequests: 0};
  try {
    for (const {direction, sealed} of entries(dir, destination)) {
      if (["RLP1", "RLP2"].some(prefix => sealed.subarray(0, 4).equals(Buffer.from(prefix)))) {
        assert.equal(direction, 0);
        assert.ok(sealed.length > 32);
        for (const key of keys) {
          assert.ok(!pairingOpens(key, groupId, sealed), "service holds a pairing AES key");
          assert.ok(!pairingOpens(hkdfSync("sha256", key, salt, info, 32), groupId, sealed),
            "service holds a pairing secret");
        }
        counts.pairRequests++;
      } else {
        assert.equal(sealed.readUInt16BE(0), 1, "unexpected MLS version");
        switch (sealed.readUInt16BE(2)) {
          case 3: // mls_welcome
            assert.equal(direction, 1);
            assert.throws(() => outsider.join_destination(groupId, hostId, Buffer.from(mlsKey, "base64url"), sealed),
              /group, epoch or sender does not match|OpenMLS rejected/);
            counts.welcomes++;
            break;
          case 2: { // mls_private_message
            const reader = direction === 0 ? host : receiver;
            assert.throws(() => reader.open_at(sealed, 2n), /OpenMLS rejected the operation/);
            counts.applications++;
            break;
          }
          default: assert.fail("unexpected stored MLS wire format");
        }
      }
    }
    assert.ok(counts.applications && counts.welcomes && counts.pairRequests, "missing record type");
    return counts;
  } finally {
    receiver.free();
    outsider.free();
    host.free();
  }
}
