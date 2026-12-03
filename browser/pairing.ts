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
  if (value.expires * 1000 <= Date.now()) throw new Error("Pairing secret expired");
  const fingerprint = await crypto.subtle.digest("SHA-256", decode(value.mlsKey));
  if (encode(new Uint8Array(fingerprint)) !== value.fingerprint) throw new Error("MLS fingerprint mismatch");
  return value;
}

export async function registration(
  token: Invitation, identity: Uint8Array, deviceKey: Uint8Array, keyPackage: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const fingerprint = decode(token.fingerprint);
  const transcript = new Uint8Array(fingerprint.length + keyPackage.length);
  transcript.set(fingerprint);
  transcript.set(keyPackage, fingerprint.length);
  const challenge = await crypto.subtle.digest("SHA-256", transcript);
  const credential = await navigator.credentials.create({ publicKey: {
    rp: { id: location.hostname, name: "Local relay" },
    user: { id: fingerprint, name: token.name, displayName: token.name },
    challenge, pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    authenticatorSelection: { userVerification: "required" },
    attestation: token.hardware ? "direct" : "none",
    timeout: Math.min(120000, token.expires * 1000 - Date.now()),
  }});
  if (!(credential instanceof PublicKeyCredential) ||
      !(credential.response instanceof AuthenticatorAttestationResponse)) throw new Error("Registration cancelled");
  const response = credential.response;
  const spki = response.getPublicKey();
  if (!spki || response.getPublicKeyAlgorithm() !== -7) throw new Error("Expected ES256 registration");
  const body = utf8.encode(JSON.stringify({
    identity: encode(identity), deviceKey: encode(deviceKey), keyPackage: encode(keyPackage),
    credentialId: encode(new Uint8Array(credential.rawId)), publicKeySpki: encode(new Uint8Array(spki)),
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
    const packet = new Uint8Array(16 + sealed.byteLength);
    packet.set(utf8.encode("RLP1"));
    packet.set(iv, 4);
    packet.set(new Uint8Array(sealed), 16);
    return packet;
  } finally {
    secret.fill(0);
    body.fill(0);
  }
}
