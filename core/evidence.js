// Ed25519 signing for evidence packs (Node only).
// A signature proves the pack was produced by the holder of the signing key and has
// not been altered since. It does not prove the findings themselves are true.

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { canonicalize } from "./reports.js";

export function loadSigningKey(pem) {
  if (pem) {
    const privateKey = createPrivateKey(pem.replace(/\\n/g, "\n"));
    return { privateKey, publicKey: createPublicKey(privateKey), ephemeral: false };
  }
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return { privateKey, publicKey, ephemeral: true };
}

export function publicKeyPem(publicKey) {
  return publicKey.export({ type: "spki", format: "pem" }).toString();
}

export function keyId(publicKey) {
  const der = publicKey.export({ type: "spki", format: "der" });
  return `ed25519:${createHash("sha256").update(der).digest("hex").slice(0, 16)}`;
}

export function sha256(text) {
  return createHash("sha256").update(text).digest("hex");
}

export function signPack(pack, key) {
  const body = { ...pack };
  delete body.signature;
  const canonical = canonicalize(body);
  return {
    ...body,
    signature: {
      alg: "Ed25519",
      canonicalization: "RFC8785-JCS (sorted keys, no whitespace)",
      key_id: keyId(key.publicKey),
      ephemeral_key: key.ephemeral,
      payload_sha256: sha256(canonical),
      value: sign(null, Buffer.from(canonical), key.privateKey).toString("base64"),
    },
  };
}

export function verifyPack(pack, publicKeyInput) {
  if (!pack?.signature?.value) return { valid: false, reason: "pack has no signature" };
  const publicKey = typeof publicKeyInput === "string" ? createPublicKey(publicKeyInput) : publicKeyInput;
  const body = { ...pack };
  delete body.signature;
  const canonical = canonicalize(body);
  if (pack.signature.key_id && pack.signature.key_id !== keyId(publicKey)) {
    return { valid: false, reason: `key mismatch: pack signed by ${pack.signature.key_id}, verifying with ${keyId(publicKey)}` };
  }
  const ok = verify(null, Buffer.from(canonical), publicKey, Buffer.from(pack.signature.value, "base64"));
  return ok
    ? { valid: true, key_id: keyId(publicKey), payload_sha256: sha256(canonical) }
    : { valid: false, reason: "signature does not match payload (pack was modified or signed by another key)" };
}
