import { b64, unb64 } from "./plexus-rt.ts";

const utf8 = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

export function encode(bytes: Uint8Array): string {
  return b64(bytes).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export function decode(text: string): Uint8Array<ArrayBuffer> {
  if (typeof text !== "string" || !/^[a-zA-Z0-9_-]+$/.test(text)) throw new Error("Invalid base64url field");
  const bytes = unb64(text.replaceAll("-", "+").replaceAll("_", "/"));
  if (encode(bytes) !== text) throw new Error("Invalid base64url encoding");
  return bytes;
}

export function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let at = 0;
  for (const part of parts) { bytes.set(part, at); at += part.length; }
  return bytes;
}

function startsWith(bytes: Uint8Array, prefix: Uint8Array) {
  return bytes.length >= prefix.length && prefix.every((byte, i) => bytes[i] === byte);
}

const hex = (bytes: Uint8Array) => Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");

/**
 * PASSKEY-2's challenge, copied as its Outputs give it:
 * challenge = SHA-256( "plexus-passkey/1" || 0x00 || u16_be(len(purpose)) || purpose
 *                      || u32_be(len(statement)) || statement )
 * A passkey never signs a raw challenge: what it signs names its purpose, so an
 * assertion made to sign in never counts as an approval at a machine.
 */
export async function challenge(purpose: "sign-in" | "machine-pair" | "machine-join", statement: Uint8Array) {
  const label = utf8.encode("plexus-passkey/1");
  const name = utf8.encode(purpose);
  if (name.length > 0xffff) throw new RangeError("a purpose is at most 65,535 bytes");
  if (statement.length > 0xffffffff) throw new RangeError("a statement is at most 4 GiB");
  const bytes = new Uint8Array(label.length + 1 + 2 + name.length + 4 + statement.length);
  const view = new DataView(bytes.buffer);
  let at = 0;
  bytes.set(label, at); at += label.length;
  bytes[at] = 0x00; at += 1;
  view.setUint16(at, name.length, false); at += 2;
  bytes.set(name, at); at += name.length;
  view.setUint32(at, statement.length, false); at += 4;
  bytes.set(statement, at);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

// The pairing's version (PASSKEY-4). A token without it is an earlier
// machine's, which takes only the request this page no longer sends.
export const PAIRING_VERSION = 2;
const PAIR = utf8.encode("RLP2");
const RELOAD = utf8.encode("RLR1");
const ASK = utf8.encode("RLA1");
const CHALLENGE = utf8.encode("RLC1");
const JOIN = utf8.encode("RLJ1");
const CARD = "relaycard1.";
const WELCOME = Uint8Array.of(0, 1, 0, 3);
const PRIVATE = Uint8Array.of(0, 1, 0, 2);

/** An MLS Welcome (the version, then wire format 3). */
export const isWelcome = (bytes: Uint8Array) => startsWith(bytes, WELCOME);
/** An MLS private message: the only entry a joined device opens. */
export const isPrivateMessage = (bytes: Uint8Array) => startsWith(bytes, PRIVATE);

/** The page sent a request of the version before: pair again, with a fresh invitation. */
export class PairingOutdated extends Error {
  constructor() {
    super("This page's pairing request is from an earlier version: load the page again and pair with a fresh invitation");
  }
}

/** The machine answered `request` with the reload record: `RLR1 || SHA-256(request)`. */
export async function isReload(entry: Uint8Array, request: Uint8Array) {
  if (!startsWith(entry, RELOAD) || entry.length !== 36) return false;
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", request.slice()));
  return digest.every((byte, i) => entry[4 + i] === byte);
}

export interface Invitation {
  name: string;
  key: string;
  group: string;
  mlsKey: string;
  fingerprint: string;
  secret: string;
  expires: number;
  origin: string;
  hardware?: boolean;
  pairing?: number;
}

export async function invitation(token: string, destination: string): Promise<Invitation> {
  if (!token.startsWith("relay1.") || token.length > 8192) throw new Error("Invalid pairing string");
  // Never include input in parse errors. JSON.parse diagnostics can contain the secret.
  let value;
  try { value = JSON.parse(decoder.decode(decode(token.slice(7)))); }
  catch { throw new Error("Invalid pairing string"); }
  if (!value || value.name !== destination || value.origin !== location.origin ||
      !/^key:[0-9a-f]{64}$/.test(value.key) || !Number.isSafeInteger(value.expires) ||
      [value.secret, value.group, value.mlsKey, value.fingerprint].some(field => decode(field).length !== 32)) {
    throw new Error("Invalid pairing destination, origin, or key");
  }
  if (value.pairing !== PAIRING_VERSION) {
    throw new Error("This machine's relay is older than this page: update it, then pair again");
  }
  if (value.expires * 1000 <= Date.now()) throw new Error("Pairing secret expired");
  const fingerprint = await crypto.subtle.digest("SHA-256", decode(value.mlsKey));
  if (encode(new Uint8Array(fingerprint)) !== value.fingerprint) throw new Error("MLS fingerprint mismatch");
  return value;
}

/**
 * The short fingerprint the machine shows when it is started to confirm a
 * first pairing, and this page shows beside it: the first six bytes of
 * SHA-256("simple-relay/confirm/1" || 0x00 || device key || credential id),
 * as xxxx-xxxx-xxxx.
 */
export async function confirmFingerprint(deviceKey: Uint8Array, credentialId: Uint8Array) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256",
    concat(utf8.encode("simple-relay/confirm/1"), Uint8Array.of(0), deviceKey, credentialId)));
  return [0, 2, 4].map(i => hex(digest.subarray(i, i + 2))).join("-");
}

/**
 * The first pairing's request (`RLP2`): a passkey registered over
 * challenge("machine-pair", SHA-256(machine's MLS key) || group || key package),
 * sealed under the invitation's secret. Also its confirmation fingerprint.
 */
export type PromptRegistration = (create: () => Promise<Credential | null>, expires: number, signal?: AbortSignal) => Promise<Credential | null>;

export async function pairingRequest(
  token: Invitation, identity: Uint8Array, deviceKey: Uint8Array, keyPackage: Uint8Array,
  localName?: string, join?: { nonce: Uint8Array; statement: Uint8Array }, signal?: AbortSignal, prompt?: PromptRegistration,
): Promise<{ packet: Uint8Array<ArrayBuffer>; fingerprint: string }> {
  if (join && (!localName || decode(token.secret).length !== 32)) throw new Error("Missing local approval or name");
  if (localName !== undefined && (!localName || localName.trim() !== localName || [...localName].length > 64 ||
      /^(key|mls):|\p{Cc}/u.test(localName))) throw new Error("Invalid local name");
  const fingerprint = decode(token.fingerprint);
  const statement = join ? concat(join.statement, decode(token.secret), keyPackage)
    : concat(fingerprint, decode(token.group), keyPackage);
  // A new user handle prevents a resident credential overwriting another
  // device or an account passkey at this same WebAuthn relying party.
  const userId = localName ? crypto.getRandomValues(new Uint8Array(32)) : fingerprint;
  const digest = await challenge(join ? "machine-join" : "machine-pair", statement);
  const create = () => navigator.credentials.create({ signal, publicKey: {
    rp: { id: location.hostname, name: "Local relay" },
    user: { id: userId, name: localName ?? token.name, displayName: localName ?? token.name },
    challenge: digest,
    pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
    authenticatorSelection: { userVerification: "required" },
    attestation: token.hardware ? "direct" : "none",
    timeout: Math.min(120000, token.expires * 1000 - Date.now()),
  }});
  const credential = await (prompt ? prompt(create, token.expires * 1000, signal) : create());
  if (!(credential instanceof PublicKeyCredential) ||
      !(credential.response instanceof AuthenticatorAttestationResponse)) throw new Error("Registration cancelled");
  const response = credential.response;
  const credentialId = new Uint8Array(credential.rawId);
  const body = utf8.encode(JSON.stringify({
    name: localName, identity: encode(identity), deviceKey: encode(deviceKey), keyPackage: encode(keyPackage),
    credentialId: encode(credentialId),
    attestationObject: encode(new Uint8Array(response.attestationObject)),
    clientDataJSON: encode(new Uint8Array(response.clientDataJSON)),
  }));
  const secret = decode(token.secret);
  try {
    const material = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
    const key = await crypto.subtle.deriveKey({
      name: "HKDF", hash: "SHA-256", salt: fingerprint, info: utf8.encode("simple-relay/pair/v1"),
    }, material, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: decode(token.group) }, key, body);
    return { packet: concat(join ? concat(utf8.encode("RLJ2"), join.nonce) : PAIR, iv, new Uint8Array(sealed)), fingerprint: await confirmFingerprint(deviceKey, credentialId) };
  } finally {
    secret.fill(0);
    body.fill(0);
  }
}

export async function registration(
  token: Invitation, identity: Uint8Array, deviceKey: Uint8Array, keyPackage: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  return (await pairingRequest(token, identity, deviceKey, keyPackage)).packet;
}

/** The machine's card: its public keys, pinned by a device that joins it. */
export interface Card {
  /** The machine's TLS principal, `key:<hex>`: what the relay admits. */
  key: string;
  /** The machine's MLS signing key (base64url): its group's committer, and its challenges' signer. */
  mlsKey: string;
  /** The group's ID (base64url). */
  group: string;
  /** The destination's name. */
  name: string;
}

/** `relaycard1.` + base64url(key[32] || mlsKey[32] || u8 len || group || name). */
export function formatCard(card: Card): string {
  if (!/^key:[0-9a-f]{64}$/.test(card.key)) throw new Error("Invalid machine key");
  const key = Uint8Array.from(card.key.slice(4).match(/../g)!, pair => parseInt(pair, 16));
  const mlsKey = decode(card.mlsKey), group = decode(card.group), name = utf8.encode(card.name);
  if (mlsKey.length !== 32 || !group.length || group.length > 255) throw new Error("Invalid machine card");
  return CARD + encode(concat(key, mlsKey, Uint8Array.of(group.length), group, name));
}

export function parseCard(text: string): Card {
  if (typeof text !== "string" || !text.startsWith(CARD) || text.length > 1024) throw new Error("Invalid machine card");
  const bytes = decode(text.slice(CARD.length));
  const length = bytes[64];
  if (bytes.length < 66 || !length || bytes.length < 65 + length + 1) throw new Error("Invalid machine card");
  let name;
  try { name = decoder.decode(bytes.subarray(65 + length)); }
  catch { throw new Error("Invalid machine card"); }
  return {
    key: "key:" + hex(bytes.subarray(0, 32)), mlsKey: encode(bytes.subarray(32, 64)),
    group: encode(bytes.subarray(65, 65 + length)), name,
  };
}

/** A device's request for a challenge: `RLA1 || device key[32] || identity`. */
export function askRecord(deviceKey: Uint8Array, identity: Uint8Array) {
  if (deviceKey.length !== 32 || !identity.length || identity.length > 255) throw new Error("Invalid join request");
  return concat(ASK, deviceKey, identity);
}

export interface Challenged {
  nonce: Uint8Array<ArrayBuffer>;
  expires: number;
  credentialId: Uint8Array<ArrayBuffer>;
}

/** Not signed by the key on the card: the relay, or anyone else, standing in as the machine. */
export class NotTheMachine extends Error {}

/**
 * The machine's challenge for `deviceKey`, checked against the card:
 * `RLC1 || device key[32] || nonce[32] || expires u64 || u16 len || credential id || signature[64]`,
 * the signature Ed25519 by the card's MLS key over
 * "simple-relay/challenge/1" || 0x00 || u8 len || group || (the record between prefix and signature).
 * `undefined` for an entry that is no challenge, or another key's; throws
 * `NotTheMachine` for one for this key that the card's key did not sign.
 */
export async function openChallenge(entry: Uint8Array, card: Card, deviceKey: Uint8Array): Promise<Challenged | undefined> {
  if (!startsWith(entry, CHALLENGE) || entry.length < 4 + 74 + 64) return;
  const body = entry.subarray(4, entry.length - 64);
  if (!body.subarray(0, 32).every((byte, i) => byte === deviceKey[i])) return;
  const view = new DataView(body.buffer, body.byteOffset, body.length);
  const length = view.getUint16(72);
  if (body.length !== 74 + length) throw new NotTheMachine("A malformed challenge for this device");
  const group = decode(card.group);
  const signed = concat(utf8.encode("simple-relay/challenge/1"), Uint8Array.of(0, group.length), group, body);
  const key = await crypto.subtle.importKey("raw", decode(card.mlsKey), { name: "Ed25519" }, false, ["verify"]);
  if (!await crypto.subtle.verify({ name: "Ed25519" }, key, entry.slice(entry.length - 64), signed)) {
    throw new NotTheMachine("A challenge not signed by the machine on the card was refused");
  }
  const expires = Number(view.getBigUint64(64));
  return { nonce: body.slice(32, 64), expires, credentialId: body.slice(74, 74 + length) };
}

/** What a join's assertion is over: nonce || device key || machine's MLS key || group. */
export function joinStatement(nonce: Uint8Array, deviceKey: Uint8Array, card: Card) {
  return concat(nonce, deviceKey, decode(card.mlsKey), decode(card.group));
}

/**
 * `RLJ1 || nonce[32] || u32 len || key package || u16 len || credential id
 *  || u32 len || authenticator data || u32 len || client data JSON || u16 len || signature`.
 */
export function joinRecord(nonce: Uint8Array, keyPackage: Uint8Array, credentialId: Uint8Array,
  authenticatorData: Uint8Array, clientDataJSON: Uint8Array, signature: Uint8Array) {
  const field = (bytes: Uint8Array, wide: boolean) => {
    const length = new Uint8Array(wide ? 4 : 2);
    const view = new DataView(length.buffer);
    if (wide) view.setUint32(0, bytes.length); else view.setUint16(0, bytes.length);
    return concat(length, bytes);
  };
  return concat(JOIN, nonce, field(keyPackage, true), field(credentialId, false),
    field(authenticatorData, true), field(clientDataJSON, true), field(signature, false));
}

/** The passkey's assertion over a challenge: a touch, user verified. */
export async function assertJoin(challenged: Challenged, statement: Uint8Array) {
  const credential = await navigator.credentials.get({ mediation: "required", publicKey: {
    challenge: await challenge("machine-join", statement),
    rpId: location.hostname,
    allowCredentials: [{ type: "public-key", id: challenged.credentialId }],
    userVerification: "required",
    timeout: Math.max(1000, Math.min(120000, challenged.expires * 1000 - Date.now())),
  }});
  if (!(credential instanceof PublicKeyCredential) ||
      !(credential.response instanceof AuthenticatorAssertionResponse)) throw new Error("Assertion cancelled");
  const response = credential.response;
  return {
    credentialId: new Uint8Array(credential.rawId),
    authenticatorData: new Uint8Array(response.authenticatorData),
    clientDataJSON: new Uint8Array(response.clientDataJSON),
    signature: new Uint8Array(response.signature),
  };
}
