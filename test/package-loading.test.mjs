// Run with native Node against dist, not through Vitest's dependency transforms.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { test } from "node:test";
import { Wallet } from "ethers";
import { exportJWK, generateKeyPair, SignJWT } from "jose";

const require = createRequire(import.meta.url);
const paths = ["", "/identity", "/identity/did", "/reputation", "/app-registry", "/widgets"];

test("published browser targets exist and exclude the Node require bridge", async () => {
  const manifestPath = require.resolve("@oma3/omatrust/package.json");
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  for (const target of Object.values(manifest.exports["./reputation"].browser)) {
    const code = await readFile(resolve(dirname(manifestPath), target), "utf8");
    assert.ok(code.includes("verifyLinkedIdentifierProofs"));
    assert.ok(!code.includes('"node:module"'));
  }
});

for (const format of ["ESM", "CommonJS"]) {
  const load = format === "ESM" ? name => import(name) : name => require(name);

  test(`${format}: every public entry point loads in native Node`, async () => {
    for (const path of paths) {
      const api = await load(`@oma3/omatrust${path}`);
      assert.ok(Object.keys(api).length > 0, `Empty export: ${path || "."}`);
    }
  });

  test(`${format}: artifact CID helpers execute`, async () => {
    const identity = await load("@oma3/omatrust/identity");
    const content = new TextEncoder().encode("package-loading regression");
    const did = await identity.artifactDidFromBytes(content);
    assert.match(did, /^did:artifact:b/);
    assert.equal((await identity.verifyDidArtifact(did, content)).valid, true);
  });

  test(`${format}: EAS schema encoding and decoding execute`, async () => {
    const api = await load("@oma3/omatrust/reputation");
    const schema = "string subject, uint256 score";
    const data = { subject: "did:web:example.com", score: 42n };
    assert.deepEqual(api.decodeAttestationData(schema, api.encodeAttestationData(schema, data)), data);
  });

  test(`${format}: issue #26 verifies real EIP-712 and Ed25519 proofs`, async () => {
    const api = await load("@oma3/omatrust/reputation");
    const identity = await load("@oma3/omatrust/identity");
    const wallet = new Wallet("0x" + "11".repeat(32));
    const subject = identity.buildEvmDidPkh(1, wallet.address);
    const { publicKey, privateKey } = await generateKeyPair("EdDSA");
    const jwk = await exportJWK(publicKey);
    const keyId = identity.jwkToDidJwk(jwk);
    const controllerProof = await api.createPopEip712Proof({
      signer: wallet.address, authorizedEntity: keyId, signingPurpose: "shared-control", chainId: 1,
    }, data => wallet.signTypedData(data.domain, data.types, data.message));
    const now = Math.floor(Date.now() / 1000);
    const keyProof = {
      proofType: "pop-jws",
      proofObject: await new SignJWT({ iss: keyId, aud: subject, purpose: "shared-control", iat: now, exp: now + 600 })
        .setProtectedHeader({ alg: "EdDSA", jwk }).sign(privateKey),
    };
    const proofs = [controllerProof, keyProof];
    const binding = await api.verifyKeyBindingProofs({ attestation: { subject, keyId, proofs } });
    assert.equal(binding.valid, true, binding.reasons.join("; "));
    assert.deepEqual(binding.checks, { controllerProved: true, keyPossessionProved: true });
    const link = await api.verifyLinkedIdentifierProofs({ attestation: { subject, linkedId: keyId, proofs } });
    assert.equal(link.valid, true, link.reasons.join("; "));
  });
}
