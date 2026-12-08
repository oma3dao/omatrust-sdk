import { afterEach, describe, expect, it, vi } from "vitest";
import { Wallet } from "ethers";
import { exportJWK, generateKeyPair, SignJWT, base64url } from "jose";
import {
  verifyLinkedIdentifierProofs,
  verifyKeyBindingProofs,
  type SchemaProofVerificationOptions,
} from "../src/reputation/index";
import { jwkToDidJwk } from "../src/identity/jwk";
import { buildEvmDidPkh } from "../src/identity/did";
import { createPopEip712Proof } from "../src/reputation/proof/pop-eip712";
import { calculateTransferAmount } from "../src/reputation/proof/tx-encoded-value";
import type { ProofWrapper, PopJwsProof } from "../src/reputation/types";

const a = new Wallet("0x" + "11".repeat(32));
const b = new Wallet("0x" + "22".repeat(32));
const outsider = new Wallet("0x" + "33".repeat(32));
const didA = buildEvmDidPkh(1, a.address);
const didB = buildEvmDidPkh(1, b.address);
const web = "did:web:example.com";
const url = "https://example.com/.well-known/did.json";
const hash = "0x" + "ab".repeat(32);
const now = () => Math.floor(Date.now() / 1000);

async function eip(signer = a, audience = didB, overrides = {}) {
  return createPopEip712Proof({
    signer: signer.address, authorizedEntity: audience, signingPurpose: "shared-control", chainId: 1,
    ...overrides,
  }, async data => signer.signTypedData(
    data.domain as Parameters<Wallet["signTypedData"]>[0],
    data.types as Parameters<Wallet["signTypedData"]>[1],
    data.message as Parameters<Wallet["signTypedData"]>[2],
  ) as Promise<`0x${string}`>);
}

async function jwsKey(alg = "EdDSA") {
  const { publicKey, privateKey } = await generateKeyPair(alg);
  const jwk = { ...await exportJWK(publicKey) };
  const did = jwkToDidJwk(jwk);
  return {
    jwk, did,
    async proof(audience: string, claims = {}, header = {}): Promise<PopJwsProof> {
      return {
        proofType: "pop-jws", proofPurpose: "shared-control",
        proofObject: await new SignJWT({ iss: did, aud: audience, purpose: "shared-control", iat: now(), exp: now() + 600, ...claims })
          .setProtectedHeader({ alg, jwk, ...header }).sign(privateKey),
      };
    },
  };
}

function key(proofs: Array<ProofWrapper | string>, subject = didA, keyId = didB, options: SchemaProofVerificationOptions = {}) {
  return verifyKeyBindingProofs({ attestation: { subject, keyId, proofs }, ...options });
}
function link(proofs: Array<ProofWrapper | string>, subject = didA, linkedId = didB, options: SchemaProofVerificationOptions = {}) {
  return verifyLinkedIdentifierProofs({ attestation: { subject, linkedId, proofs }, ...options });
}
function document(jwk: Record<string, unknown>, did = web) {
  return { id: did, verificationMethod: [{ id: `${did}#key-1`, controller: did, publicKeyJwk: jwk }] };
}
function fetchDocument(doc: unknown, status = 200) {
  return vi.fn<typeof fetch>().mockResolvedValue(new Response(JSON.stringify(doc), { status }));
}
const evidence = (location = url): ProofWrapper => ({ proofType: "evidence-pointer", proofPurpose: "shared-control", proofObject: { url: location } });

afterEach(() => vi.restoreAllMocks());

describe("EIP-712 schema authorization", () => {
  it("verifies a bidirectional link and returns named checks", async () => {
    expect(await link([await eip(), await eip(b, didA)])).toMatchObject({
      valid: true, checks: { subjectProved: true, linkedProved: true }, reasons: [],
    });
  });
  it("verifies controller authorization without requiring key possession", async () => {
    expect(await key([await eip()])).toMatchObject({ valid: true, checks: { controllerProved: true, keyPossessionProved: false } });
  });
  it("reports optional key possession", async () => {
    expect(await key([await eip(), await eip(b, didA)])).toMatchObject({ valid: true, checks: { controllerProved: true, keyPossessionProved: true } });
  });
  it("rejects key possession without controller authorization", async () => {
    expect(await key([await eip(b, didA)])).toMatchObject({ valid: false, checks: { controllerProved: false, keyPossessionProved: true } });
  });
  it("rejects a missing link side", async () => {
    expect(await link([await eip()])).toMatchObject({ valid: false, checks: { subjectProved: true, linkedProved: false } });
  });
  it("rejects a valid signature from the wrong wallet", async () => {
    expect((await key([await eip(outsider)])).valid).toBe(false);
  });
  it.each(["subject", "linked"])("rejects %s proof authorizing an unrelated identity", async side => {
    const proofs = side === "subject" ? [await eip(a, web), await eip(b, didA)] : [await eip(), await eip(b, web)];
    const result = await link(proofs);
    expect(result.valid).toBe(false);
    expect(result.proofChecks.some(check => !check.valid)).toBe(true);
  });
  it("rejects wrong key authorization", async () => {
    expect((await key([await eip(a, web)])).valid).toBe(false);
  });
  it("does not ignore an invalid extra proof", async () => {
    expect((await key([await eip(), await eip(outsider)])).valid).toBe(false);
  });
  it("rejects a tampered signed message", async () => {
    const proof = await eip();
    proof.proofObject.message.authorizedEntity = web;
    expect((await key([proof], didA, web)).valid).toBe(false);
  });
  it("rejects a signed signer field that differs from recovered signer", async () => {
    expect((await key([await eip(a, didB, { signer: b.address })])).valid).toBe(false);
  });
  it.each([
    { creationTimestamp: now() - 100, expirationTimestamp: now() - 1 },
    { creationTimestamp: now() - 100, expirationTimestamp: now() },
    { creationTimestamp: now() + 100, expirationTimestamp: now() + 600 },
    { expirationTimestamp: 0 },
    { signingPurpose: "commercial-tx" },
    { chainId: 10 },
  ])("rejects invalid signed context %j", async overrides => {
    expect((await key([await eip(a, didB, overrides)])).valid).toBe(false);
  });
  it("accepts EVM address casing without discarding chain identity", async () => {
    expect((await key([await eip()], `did:pkh:eip155:1:${a.address}`)).valid).toBe(true);
    expect((await key([await eip()], buildEvmDidPkh(10, a.address))).valid).toBe(false);
  });
  it("parses JSON-encoded decoded EAS proof entries", async () => {
    expect((await key([JSON.stringify(await eip())])).valid).toBe(true);
  });
});

describe("JWS cryptography and identity matching", () => {
  it("verifies a real Ed25519 bidirectional link", async () => {
    const first = await jwsKey();
    const second = await jwsKey();
    expect((await link([await first.proof(second.did), await second.proof(first.did)], first.did, second.did)).valid).toBe(true);
  });
  it.each(["EdDSA", "ES256"])("verifies %s key binding and optional key possession", async alg => {
    const first = await jwsKey(alg);
    const second = await jwsKey(alg);
    const result = await key([await first.proof(second.did), await second.proof(first.did)], first.did, second.did);
    expect(result).toMatchObject({ valid: true, checks: { controllerProved: true, keyPossessionProved: true } });
  });
  it("rejects forged issuer claims signed by a different key", async () => {
    const owner = await jwsKey();
    const attacker = await jwsKey();
    expect((await key([await attacker.proof(didB, { iss: owner.did })], owner.did)).valid).toBe(false);
  });
  it("rejects fake signatures even with correct issuer and public JWK", async () => {
    const owner = await jwsKey();
    const proof = await owner.proof(didB);
    const parts = proof.proofObject.split(".");
    parts[2] = base64url.encode(new Uint8Array(64));
    proof.proofObject = parts.join(".");
    expect((await key([proof], owner.did)).valid).toBe(false);
  });
  it("rejects tampered audiences", async () => {
    const owner = await jwsKey();
    const proof = await owner.proof(didB);
    const parts = proof.proofObject.split(".");
    parts[1] = base64url.encode(JSON.stringify({ iss: owner.did, aud: web, purpose: "shared-control", iat: now(), exp: now() + 600 }));
    proof.proofObject = parts.join(".");
    expect((await key([proof], owner.did, web)).valid).toBe(false);
  });
  it.each([
    { exp: now() - 1 }, { exp: now() }, { exp: "tomorrow" }, { exp: null },
    { iat: now() + 100 }, { nbf: now() + 100 }, { purpose: "commercial-tx" },
    { aud: "did:web:other.example" }, { iss: "did:jwk:invalid" },
  ])("rejects invalid JWS claims %j", async claims => {
    const owner = await jwsKey();
    expect((await key([await owner.proof(didB, claims)], owner.did)).valid).toBe(false);
  });
  it("checks publicKeyJwk against keyId", async () => {
    const bound = await jwsKey();
    const other = await jwsKey();
    const attestation = { subject: didA, keyId: bound.did, proofs: [await eip(a, bound.did)], publicKeyJwk: bound.jwk };
    expect((await verifyKeyBindingProofs({ attestation })).valid).toBe(true);
    expect((await verifyKeyBindingProofs({ attestation: { ...attestation, publicKeyJwk: other.jwk } })).valid).toBe(false);
  });
});

describe("did:web controller and evidence verification", () => {
  it("verifies an embedded JWK against the subject's own DID document", async () => {
    const owner = await jwsKey();
    const fetcher = fetchDocument(document(owner.jwk));
    expect((await key([await owner.proof(didB, { iss: web })], web, didB, { fetch: fetcher })).valid).toBe(true);
    expect(fetcher).toHaveBeenCalledWith(url, expect.objectContaining({ redirect: "error" }));
  });
  it("resolves a kid and verifies its signature and subject authorization", async () => {
    const owner = await jwsKey();
    const fetcher = fetchDocument(document(owner.jwk));
    const proof = await owner.proof(didB, { iss: web }, { jwk: undefined, kid: `${web}#key-1` });
    expect((await key([proof], web, didB, { fetch: fetcher })).valid).toBe(true);
    expect(fetcher).toHaveBeenCalledTimes(1);
  });
  it("rejects an embedded key absent from the subject document", async () => {
    const owner = await jwsKey();
    const attacker = await jwsKey();
    expect((await key([await attacker.proof(didB, { iss: web })], web, didB, { fetch: fetchDocument(document(owner.jwk)) })).valid).toBe(false);
  });
  it("verifies did:web EIP-712 controller authorization with chain identity", async () => {
    const doc = { id: web, verificationMethod: [
      { id: "#solana", controller: web, blockchainAccountId: "solana:mainnet:some-key" },
      { id: "#wallet", controller: web, blockchainAccountId: `eip155:1:${a.address}` },
    ] };
    expect((await key([await eip()], web, didB, { fetch: fetchDocument(doc) })).valid).toBe(true);
    doc.verificationMethod[1].blockchainAccountId = `eip155:10:${a.address}`;
    expect((await key([await eip()], web, didB, { fetch: fetchDocument(doc) })).valid).toBe(false);
  });
  it("fetches evidence and verifies the bound JWK, without claiming key possession", async () => {
    const bound = await jwsKey();
    const result = await key([evidence()], web, bound.did, { fetch: fetchDocument(document(bound.jwk)) });
    expect(result).toMatchObject({ valid: true, checks: { controllerProved: true, keyPossessionProved: false } });
  });
  it("verifies EVM key references in evidence", async () => {
    const doc = { id: web, verificationMethod: [{ id: "#wallet", controller: web, blockchainAccountId: `eip155:1:${b.address}` }] };
    expect((await key([evidence()], web, didB, { fetch: fetchDocument(doc) })).valid).toBe(true);
  });
  it.each(["https://attacker.example/.well-known/did.json", "http://example.com/.well-known/did.json", "https://example.com/arbitrary.txt"])("rejects uncontrolled evidence URL %s without fetching", async location => {
    const fetcher = fetchDocument({});
    expect((await key([evidence(location)], web, didB, { fetch: fetcher })).valid).toBe(false);
    expect(fetcher).not.toHaveBeenCalled();
  });
  it.each([
    { id: web, verificationMethod: [] },
    { id: "did:web:attacker.example", verificationMethod: [] },
    { id: web, verificationMethod: [{ id: "#wallet", controller: "did:web:attacker.example", blockchainAccountId: `eip155:1:${b.address}` }] },
  ])("rejects evidence without subject authorization %j", async doc => {
    expect((await key([evidence()], web, didB, { fetch: fetchDocument(doc) })).valid).toBe(false);
  });
  it("returns failure reasons on HTTP and network failures", async () => {
    expect((await key([evidence()], web, didB, { fetch: fetchDocument({}, 404) })).reasons.join()).toContain("404");
    const fetcher = vi.fn<typeof fetch>().mockRejectedValue(new Error("offline"));
    expect((await key([evidence()], web, didB, { fetch: fetcher })).reasons.join()).toContain("offline");
  });
  it("supports path-based did:web evidence", async () => {
    const bound = await jwsKey();
    const subject = "did:web:example.com:team";
    const fetcher = fetchDocument(document(bound.jwk, subject));
    expect((await key([evidence("https://example.com/team/did.json")], subject, bound.did, { fetch: fetcher })).valid).toBe(true);
  });
  it("resolves a path-based did:web kid", async () => {
    const owner = await jwsKey();
    const subject = "did:web:example.com:team";
    const fetcher = fetchDocument(document(owner.jwk, subject));
    const proof = await owner.proof(didB, { iss: subject }, { jwk: undefined, kid: `${subject}#key-1` });
    expect((await key([proof], subject, didB, { fetch: fetcher })).valid).toBe(true);
    expect(fetcher).toHaveBeenCalledWith("https://example.com/team/did.json", expect.anything());
  });
  it("does not accept an EVM issuer claim as proof of an unrelated JWK", async () => {
    const attacker = await jwsKey();
    expect((await key([await attacker.proof(didB, { iss: didA })])).valid).toBe(false);
  });
  it.each(["did:web:example.com:..:other", "did:web:example.com%5Cattacker", "did:web:example.com:team%2Fother"])("rejects ambiguous did:web resolution %s", async subject => {
    const fetcher = fetchDocument({});
    expect((await key([evidence()], subject, didB, { fetch: fetcher })).valid).toBe(false);
    expect(fetcher).not.toHaveBeenCalled();
  });
  it("does not accept evidence as a Linked Identifier signature", async () => {
    expect((await link([evidence(), await eip(b, web)], web)).valid).toBe(false);
  });
});

describe("transaction proof verification", () => {
  function transaction(type: "tx-encoded-value" | "tx-interaction" = "tx-encoded-value") {
    const proof: ProofWrapper = { proofType: type, proofPurpose: type === "tx-interaction" ? "commercial-tx" : "shared-control", proofObject: { chainId: "eip155:1", txHash: hash } };
    const tx = { hash, chainId: 1n, from: a.address, to: b.address, value: calculateTransferAmount(didA, didB, 1, "shared-control") };
    const provider = {
      getNetwork: vi.fn().mockResolvedValue({ chainId: 1n }),
      getTransaction: vi.fn().mockResolvedValue(tx),
      getTransactionReceipt: vi.fn().mockResolvedValue({ status: 1, blockNumber: 100 }),
      getCode: vi.fn().mockResolvedValue("0x6000"),
    };
    return { proof, tx, provider };
  }
  it.each(["tx-encoded-value", "tx-interaction"] as const)("verifies %s sender and recipient with a reciprocal proof", async type => {
    const { proof, provider } = transaction(type);
    expect((await link([proof, await eip(b, didA)], didA, didB, { provider })).valid).toBe(true);
  });
  it("does not infer recipient control from a transfer", async () => {
    const { proof, provider } = transaction();
    expect(await link([proof], didA, didB, { provider })).toMatchObject({ valid: false, checks: { subjectProved: true, linkedProved: false } });
  });
  it("requires a provider", async () => {
    expect((await link([transaction().proof])).reasons.join()).toContain("Provider is required");
  });
  it.each(["sender", "recipient", "amount", "chain", "hash", "missing"])("rejects wrong transaction %s", async field => {
    const { proof, tx, provider } = transaction();
    if (field === "sender") tx.from = outsider.address;
    if (field === "recipient") tx.to = outsider.address;
    if (field === "amount") tx.value += 1n;
    if (field === "chain") tx.chainId = 10n;
    if (field === "hash") tx.hash = "0x" + "00".repeat(32);
    if (field === "missing") provider.getTransaction.mockResolvedValue(null);
    expect((await link([proof, await eip(b, didA)], didA, didB, { provider })).valid).toBe(false);
  });
  it("rejects a provider connected to a different chain", async () => {
    const { proof, provider } = transaction();
    provider.getNetwork.mockResolvedValue({ chainId: 10n });
    expect((await link([proof], didA, didB, { provider })).reasons.join()).toContain("Provider chain mismatch");
  });
  it.each([null, { status: 0, blockNumber: 100 }])("rejects pending or failed transactions %j", async receipt => {
    const { proof, provider } = transaction();
    provider.getTransactionReceipt.mockResolvedValue(receipt);
    expect((await link([proof], didA, didB, { provider })).reasons.join()).toContain("pending or failed");
  });
  it("rejects interaction with an EOA", async () => {
    const { proof, provider } = transaction("tx-interaction");
    provider.getCode.mockResolvedValue("0x");
    expect((await link([proof], didA, didB, { provider })).reasons.join()).toContain("not a contract");
  });
  it("does not accept transaction proofs for Key Binding", async () => {
    const { proof, provider } = transaction();
    expect((await key([proof], didA, didB, { provider })).valid).toBe(false);
  });
});

describe("untrusted input", () => {
  it("exports the same verifiers through the browser entry point", async () => {
    const browser = await import("../src/reputation/index.browser");
    expect(browser.verifyLinkedIdentifierProofs).toBe(verifyLinkedIdentifierProofs);
    expect(browser.verifyKeyBindingProofs).toBe(verifyKeyBindingProofs);
  });
  it.each([null, {}, { subject: didA, keyId: didB, proofs: [] }, { subject: didA, keyId: didB, proofs: "[]" }])("returns structured failure for invalid data %j", async attestation => {
    const result = await verifyKeyBindingProofs({ attestation: attestation as never });
    expect(result.valid).toBe(false);
    expect(result.reasons.length).toBeGreaterThan(0);
  });
  it.each([null, "invalid-json", {}, { proofType: "pop-eip712", proofObject: {} }, { proofType: "pop-jws", proofObject: "not.a.signature" }, { proofType: "x402-offer", proofObject: {} }])("returns proof failure for malformed/unsupported proof %j", async proof => {
    expect((await key([proof as never])).proofChecks[0].valid).toBe(false);
  });
  it("enforces optional wrapper expiration", async () => {
    expect((await key([{ ...await eip(), expiresAt: now() - 1 }])).valid).toBe(false);
  });
});
