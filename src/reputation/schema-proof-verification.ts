import { getAddress, type Provider } from "ethers";
import { parseDidPkh } from "../identity/did";
import { didJwkToJwk, publicJwkEquals, validatePublicJwk } from "../identity/jwk";
import { getOmaTrustProofEip712Types, verifyEip712Signature } from "./proof/eip712";
import { verifyX402JwsArtifact } from "./proof/x402-jws";
import { calculateTransferAmount } from "./proof/tx-encoded-value";
import type { Did, PopEip712Proof, ProofWrapper } from "./types";

/** Decoded schema fields; proofs may be JSON strings from an EAS string[] field. */
export interface LinkedIdentifierData {
  subject: Did;
  linkedId: Did;
  proofs: Array<ProofWrapper | string>;
  attester?: string;
}

export interface KeyBindingData {
  subject: Did;
  keyId: Did;
  publicKeyJwk?: Record<string, unknown>;
  proofs: Array<ProofWrapper | string>;
  attester?: string;
}

export interface SchemaProofVerificationOptions {
  /** Must be connected to the chain declared in transaction proofs. */
  provider?: Pick<Provider, "getNetwork" | "getTransaction" | "getTransactionReceipt" | "getCode">;
  /** Optional fetch implementation for did:web documents and evidence. */
  fetch?: typeof globalThis.fetch;
}

export interface SchemaProofCheck {
  proofIndex: number;
  proofType: string;
  valid: boolean;
  reason?: string;
}

export interface SchemaProofVerificationResult {
  valid: boolean;
  reasons: string[];
  /** Detailed diagnostics; every supplied proof must pass. */
  proofChecks: SchemaProofCheck[];
}

export interface LinkedIdentifierProofVerificationResult extends SchemaProofVerificationResult {
  checks: { subjectProved: boolean; linkedProved: boolean };
}

export interface KeyBindingProofVerificationResult extends SchemaProofVerificationResult {
  checks: { controllerProved: boolean; keyPossessionProved: boolean };
}

type Context = ReturnType<typeof createContext>;
type VerifiedSigner = {
  audience: string;
  matches: (did: string) => Promise<boolean>;
};

function requireCondition(condition: unknown, reason: string): asserts condition {
  if (!condition) throw new Error(reason);
}

function object(value: unknown): Record<string, unknown> {
  requireCondition(value && typeof value === "object" && !Array.isArray(value), "Expected an object");
  return value as Record<string, unknown>;
}

function evmIdentity(did: string): { address: string; chainId: bigint } {
  const parsed = parseDidPkh(did);
  requireCondition(parsed?.namespace === "eip155" && /^[1-9]\d*$/.test(parsed.chainId), "Expected an EVM did:pkh");
  return { address: getAddress(parsed.address), chainId: BigInt(parsed.chainId) };
}

function sameDid(a: string, b: string): boolean {
  if (a === b) return true;
  try {
    const left = evmIdentity(a);
    const right = evmIdentity(b);
    return left.address === right.address && left.chainId === right.chainId;
  } catch {
    return false;
  }
}

/** Resolve only the DID's own HTTPS document, including did:web path components. */
function documentUrl(did: string): string {
  requireCondition(did.startsWith("did:web:") && !/[?#]/.test(did), "Expected a did:web subject");
  const [host, ...path] = did.slice(8).split(":").map(decodeURIComponent);
  requireCondition(host && !/[\\/@?#\s]/.test(host), "Invalid did:web host");
  requireCondition(path.every(part => part && part !== "." && part !== ".." && !/[\\/?#]/.test(part)), "Invalid did:web path");
  const url = new URL(`https://${host}/${path.length ? path.map(encodeURIComponent).join("/") + "/did.json" : ".well-known/did.json"}`);
  requireCondition(!url.username && !url.password, "Invalid did:web authority");
  return url.href;
}

function createContext(options: SchemaProofVerificationOptions) {
  const documents = new Map<string, Promise<Record<string, unknown>>>();
  const fetcher = options.fetch ?? globalThis.fetch;
  async function document(did: string): Promise<Record<string, unknown>> {
    let pending = documents.get(did);
    if (!pending) {
      pending = (async () => {
        const response = await fetcher(documentUrl(did), { redirect: "error", headers: { Accept: "application/json" } });
        requireCondition(response.ok, `DID document fetch failed (${response.status})`);
        const doc = object(await response.json());
        requireCondition(doc.id === did, "DID document id does not match subject");
        return doc;
      })();
      documents.set(did, pending);
    }
    return pending;
  }
  return { ...options, document };
}

function methods(doc: Record<string, unknown>, did: string): Record<string, unknown>[] {
  requireCondition(Array.isArray(doc.verificationMethod), "DID document has no verification methods");
  return doc.verificationMethod.map(object).filter(method =>
    method.controller === did && typeof method.id === "string" &&
    (method.id.startsWith(`${did}#`) || method.id.startsWith("#"))
  );
}

async function jwkMatches(jwk: Record<string, unknown>, did: string, context: Context): Promise<boolean> {
  if (did.startsWith("did:jwk:")) return publicJwkEquals(jwk, didJwkToJwk(did));
  if (did.startsWith("did:web:")) {
    return methods(await context.document(did), did).some(method =>
      validatePublicJwk(method.publicKeyJwk).valid && publicJwkEquals(jwk, object(method.publicKeyJwk))
    );
  }
  return false;
}

async function addressMatches(address: string, chainId: bigint, did: string, context: Context): Promise<boolean> {
  if (did.startsWith("did:web:")) {
    return methods(await context.document(did), did).some(method => {
      if (typeof method.blockchainAccountId !== "string") return false;
      try {
        const candidate = evmIdentity(`did:pkh:${method.blockchainAccountId}`);
        return candidate.address === address && candidate.chainId === chainId;
      } catch {
        // A DID document may also list non-EVM accounts.
        return false;
      }
    });
  }
  if (!did.startsWith("did:pkh:")) return false;
  const candidate = evmIdentity(did);
  return candidate.address === address && candidate.chainId === chainId;
}

function timeWindow(issued: unknown, expires: unknown, now: number): void {
  requireCondition(typeof issued === "number" && Number.isSafeInteger(issued) && issued >= 0 && issued <= now, "Invalid or future proof creation time");
  requireCondition(typeof expires === "number" && Number.isSafeInteger(expires) && expires > now && expires > issued, "Proof expired or invalid expiration time");
}

async function signatureSigner(proof: ProofWrapper, context: Context, now: number): Promise<VerifiedSigner> {
  if (proof.proofType === "pop-eip712") {
    const { domain, message, signature } = (proof as PopEip712Proof).proofObject;
    requireCondition(domain.name === "OMATrust Proof" && domain.version === "1", "Unexpected EIP-712 domain");
    requireCondition(Number.isSafeInteger(domain.chainId) && domain.chainId > 0, "Invalid EIP-712 chain");
    timeWindow(message.creationTimestamp, message.expirationTimestamp, now);
    requireCondition(message.signingPurpose === "shared-control", "Proof purpose must be shared-control");
    requireCondition(typeof message.authorizedEntity === "string", "Missing authorizedEntity");
    const result = verifyEip712Signature({ domain, types: getOmaTrustProofEip712Types().types, message }, signature);
    requireCondition(result.valid && result.signer, "Invalid EIP-712 signature");
    const signer = getAddress(result.signer);
    requireCondition(signer === getAddress(message.signer), "Recovered signer does not match signed signer field");
    return { audience: message.authorizedEntity, matches: did => addressMatches(signer, BigInt(domain.chainId), did, context) };
  }
  requireCondition(proof.proofType === "pop-jws" && typeof proof.proofObject === "string", "Unsupported signature proof");
  const result = await verifyX402JwsArtifact({ format: "jws", signature: proof.proofObject }, {
    resolveOptions: { fetchDidDocument: domain => context.document(`did:web:${domain}`) },
  });
  if (!result.valid) throw new Error(result.error?.message ?? "JWS verification failed");
  const payload = object(result.payload);
  timeWindow(payload.iat, payload.exp, now);
  requireCondition(payload.nbf === undefined || (typeof payload.nbf === "number" && payload.nbf <= now), "Proof is not yet valid");
  requireCondition(payload.purpose === "shared-control", "Proof purpose must be shared-control");
  requireCondition(typeof payload.iss === "string" && typeof payload.aud === "string", "Missing JWS issuer or audience");
  requireCondition(await jwkMatches(result.publicKeyJwk, payload.iss, context), "JWS signing key does not match issuer");
  const issuer = payload.iss;
  return { audience: payload.aud, matches: async did => sameDid(issuer, did) && await jwkMatches(result.publicKeyJwk, did, context) };
}

async function transactionSigner(proof: ProofWrapper, context: Context): Promise<VerifiedSigner> {
  const provider = context.provider;
  requireCondition(provider, "Provider is required for transaction proofs");
  const value = object(proof.proofObject);
  requireCondition(typeof value.chainId === "string" && /^eip155:[1-9]\d*$/.test(value.chainId), "Invalid transaction chain");
  requireCondition(typeof value.txHash === "string" && /^0x[0-9a-fA-F]{64}$/.test(value.txHash), "Invalid transaction hash");
  const chainId = BigInt(value.chainId.slice(7));
  requireCondition((await provider.getNetwork()).chainId === chainId, "Provider chain mismatch");
  const tx = await provider.getTransaction(value.txHash);
  requireCondition(tx && tx.to && tx.from, "Transaction not found or missing sender/recipient");
  requireCondition(tx.chainId === chainId && tx.hash.toLowerCase() === value.txHash.toLowerCase(), "Transaction chain or hash mismatch");
  const receipt = await provider.getTransactionReceipt(value.txHash);
  requireCondition(receipt?.status === 1, "Transaction is pending or failed");
  if (proof.proofType === "tx-interaction") {
    const code = await provider.getCode(tx.to, receipt.blockNumber);
    requireCondition(code !== "0x" && code !== "0x0", "Interaction target is not a contract");
  } else {
    requireCondition(proof.proofPurpose === "shared-control", "Encoded-value proof purpose must be shared-control");
  }
  const recipient = `did:pkh:eip155:${chainId}:${tx.to.toLowerCase()}`;
  const sender = `did:pkh:eip155:${chainId}:${tx.from.toLowerCase()}`;
  return {
    audience: recipient,
    matches: async did => {
      const identity = evmIdentity(did);
      if (identity.address !== getAddress(tx.from) || identity.chainId !== chainId) return false;
      if (proof.proofType === "tx-encoded-value") {
        requireCondition(tx.value === calculateTransferAmount(did, recipient, Number(chainId), "shared-control"), "Transaction amount mismatch");
      }
      return sameDid(sender, did);
    },
  };
}

async function evidenceAuthorizes(proof: ProofWrapper, subject: string, keyId: string, context: Context): Promise<void> {
  const value = object(proof.proofObject);
  requireCondition(typeof value.url === "string" && new URL(value.url).href === documentUrl(subject), "Evidence must be the subject's own DID document");
  await context.document(subject);
  if (keyId.startsWith("did:jwk:")) {
    requireCondition(await jwkMatches(didJwkToJwk(keyId), subject, context), "Evidence does not authorize keyId");
  } else {
    const identity = evmIdentity(keyId);
    requireCondition(await addressMatches(identity.address, identity.chainId, subject, context), "Evidence does not authorize keyId");
  }
}

async function verifySchema(
  params: SchemaProofVerificationOptions & { attestation: LinkedIdentifierData | KeyBindingData },
  kind: "link" | "key",
) {
  const reasons: string[] = [];
  const proofChecks: SchemaProofCheck[] = [];
  let subjectProved = false;
  let counterpartProved = false;
  const context = createContext(params);
  const now = Math.floor(Date.now() / 1000);
  try {
    const data = object(params.attestation);
    const subject = data.subject;
    const counterpart = kind === "link" ? data.linkedId : data.keyId;
    requireCondition(typeof subject === "string" && subject.startsWith("did:") && typeof counterpart === "string" && counterpart.startsWith("did:"), `subject and ${kind === "link" ? "linkedId" : "keyId"} are required DIDs`);
    if (kind === "key" && data.publicKeyJwk !== undefined) {
      requireCondition(validatePublicJwk(data.publicKeyJwk).valid && counterpart.startsWith("did:jwk:") && publicJwkEquals(object(data.publicKeyJwk), didJwkToJwk(counterpart)), "publicKeyJwk does not match keyId");
    }
    requireCondition(Array.isArray(data.proofs) && data.proofs.length > 0, "At least one proof is required");
    for (let i = 0; i < data.proofs.length; i++) {
      let proofType = "unknown";
      try {
        const raw = data.proofs[i];
        const proof = object(typeof raw === "string" ? JSON.parse(raw) : raw) as ProofWrapper;
        requireCondition(typeof proof.proofType === "string", "Missing proofType");
        proofType = proof.proofType;
        if (proof.expiresAt !== undefined) requireCondition(Number.isSafeInteger(proof.expiresAt) && proof.expiresAt > now, "Proof wrapper expired");
        if (proof.issuedAt !== undefined) requireCondition(Number.isSafeInteger(proof.issuedAt) && proof.issuedAt >= 0 && proof.issuedAt <= now, "Invalid proof wrapper creation time");
        if (proof.proofPurpose !== undefined && proof.proofType !== "tx-interaction") requireCondition(proof.proofPurpose === "shared-control", "Proof purpose must be shared-control");
        if (proof.proofType === "evidence-pointer") {
          requireCondition(kind === "key", "Evidence pointers are only supported for Key Binding");
          await evidenceAuthorizes(proof, subject, counterpart, context);
          subjectProved = true;
        } else {
          const isTx = proof.proofType === "tx-encoded-value" || proof.proofType === "tx-interaction";
          requireCondition(!isTx || kind === "link", "Transaction proofs are only supported for Linked Identifier");
          const signer = isTx ? await transactionSigner(proof, context) : await signatureSigner(proof, context, now);
          const fromSubject = sameDid(signer.audience, counterpart) && await signer.matches(subject);
          const fromCounterpart = sameDid(signer.audience, subject) && await signer.matches(counterpart);
          requireCondition(fromSubject || fromCounterpart, "Proof signer or audience does not match the claimed authorization");
          subjectProved ||= fromSubject;
          counterpartProved ||= fromCounterpart;
        }
        proofChecks.push({ proofIndex: i, proofType, valid: true });
      } catch (error) {
        const reason = error instanceof Error ? error.message : "Proof verification failed";
        proofChecks.push({ proofIndex: i, proofType, valid: false, reason });
        reasons.push(`Proof ${i}: ${reason}`);
      }
    }
  } catch (error) {
    reasons.push(error instanceof Error ? error.message : "Invalid attestation data");
  }
  if (!subjectProved) reasons.push(kind === "link" ? "No proof demonstrates control by subject" : "No proof demonstrates that subject authorized the key binding");
  if (kind === "link" && !counterpartProved) reasons.push("No proof demonstrates control by linkedId");
  return { valid: reasons.length === 0, reasons, proofChecks, subjectProved, counterpartProved };
}

/**
 * Verify mutual authorization between the decoded subject and linkedId.
 * Transaction proofs prove the sender's side only; the recipient must also prove control.
 * All supplied proofs must pass. This checks proofs, not EAS revocation/schema validity.
 */
export async function verifyLinkedIdentifierProofs(
  params: SchemaProofVerificationOptions & { attestation: LinkedIdentifierData },
): Promise<LinkedIdentifierProofVerificationResult> {
  const { subjectProved, counterpartProved, ...result } = await verifySchema(params, "link");
  return { ...result, checks: { subjectProved, linkedProved: counterpartProved } };
}

/**
 * Verify subject authorization of keyId, optionally with key possession.
 * did:web authorization uses its current DID document. Evidence pointers must reference
 * that exact document and list the key in a verification method controlled by subject.
 */
export async function verifyKeyBindingProofs(
  params: SchemaProofVerificationOptions & { attestation: KeyBindingData },
): Promise<KeyBindingProofVerificationResult> {
  const { subjectProved, counterpartProved, ...result } = await verifySchema(params, "key");
  return { ...result, checks: { controllerProved: subjectProved, keyPossessionProved: counterpartProved } };
}
