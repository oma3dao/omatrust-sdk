# @oma3/omatrust

Framework-agnostic TypeScript SDK for OMATrust.

- Scope: `@oma3/omatrust`

## Install

Install current published package:

```bash
npm install @oma3/omatrust ethers
```

Install the current `alpha` tag explicitly:

```bash
npm install @oma3/omatrust@alpha ethers
```

If you want to pin an exact version:

```bash
npm install @oma3/omatrust@0.1.0-alpha.14 ethers
```

If you use the reputation module, also install EAS SDK:

```bash
npm install @ethereum-attestation-service/eas-sdk
```

## Module Map

- `@oma3/omatrust/identity`
  - DID normalization and hashing
  - DID address derivation
  - CAIP-10 / CAIP-2 helpers
  - JSON canonicalization helpers
  - did:artifact construction and verification
  - DID method migration (did:ethr → did:pkh, did:key → did:jwk)
- `@oma3/omatrust/reputation`
  - attestation submit/delegated flows
  - attestation query + verification
  - proof creation/verification helpers
  - schema-aware proof verification (linked identifier, key binding)
  - controller witness client
- `@oma3/omatrust/app-registry`
  - ERC-8004 helpers
  - interface bitmap/status/version helpers
  - trait hashing + metadata keys
  - data hash verification

- Check current dist-tags:

```bash
npm dist-tag ls @oma3/omatrust
```

## Schema-aware proof verification

```ts
import {
  verifyLinkedIdentifierProofs,
  verifyKeyBindingProofs,
} from "@oma3/omatrust/reputation";

const link = await verifyLinkedIdentifierProofs({
  attestation: { subject, linkedId, proofs }, // Decoded schema fields
  provider, // Required only for transaction proofs; ethers v6 provider
});
// link: { valid, checks: { subjectProved, linkedProved }, reasons, proofChecks }

const binding = await verifyKeyBindingProofs({
  attestation: { subject, keyId, proofs },
});
// binding: { valid, checks: { controllerProved, keyPossessionProved }, reasons, proofChecks }
```

Both functions verify cryptographic signatures and match signers to the claimed
identities. They support `pop-eip712` for EVM `did:pkh` identities and `pop-jws`
for `did:jwk` identities, including Solana Ed25519 keys (`alg: EdDSA`). JWS proofs
must carry an embedded public `jwk` or a resolvable `did:web` key reference in
`kid`. The signed issuer must match the signing key; an `iss` claim alone is
insufficient. Proofs must authorize the opposite identity with the
`shared-control` purpose and have a current signed creation/expiration window.

Linked Identifier requires both directions of authorization. It also supports
`tx-encoded-value` (including the prescribed transfer amount) and `tx-interaction`
(to a contract). Transactions must be mined successfully on the provider's chain
and match the claimed sender and recipient. A transaction proves only its sender's
side; it does not prove that the recipient controls the destination.

For Key Binding, subject authorization is required; key possession is optional
and reported separately. A `did:web` subject can authorize a signing key through
its current DID document. An `evidence-pointer` must reference that subject's
exact HTTPS DID document, with no redirects, and identify the bound key through
a verification method controlled by the subject. Arbitrary evidence pages and
unresolved controller methods are rejected. DID document IDs must match the
subject. Optional `publicKeyJwk` must match a `did:jwk` keyId.

Pass proofs as objects or JSON strings from decoded EAS `string[]` fields. Every
supplied proof must pass; `proofChecks` provides indexed diagnostics. These
functions verify proof semantics, not EAS schema identity, attestation revocation,
or attestation expiry; check those separately when verifying a full attestation.

**API change:** these functions now return promises and take
`{ attestation, provider? }` instead of decoded fields directly. Await the result,
use the named `checks` booleans, and use `proofChecks` for per-proof diagnostics.

## Documentation

Use the OMATrust developer docs as the canonical source for quick starts and API examples:

- [SDK Getting Started](https://github.com/oma3dao/developer-docs/blob/main/docs/sdk/getting-started.md)
- [SDK Guides](https://github.com/oma3dao/developer-docs/blob/main/docs/sdk/guides.md)
- [Reputation SDK Reference](https://github.com/oma3dao/developer-docs/blob/main/docs/sdk/api-reference/reputation-sdk.md)
- [Identity SDK Reference](https://github.com/oma3dao/developer-docs/blob/main/docs/sdk/api-reference/identity-sdk.md)
- [App Registry SDK Reference](https://github.com/oma3dao/developer-docs/blob/main/docs/app-registry/registry-sdk-reference.md)

## Development checks

Run `npm run test:ci` for type checking, unit tests with coverage, and package
loading checks. `npm run test:package` rebuilds the distribution and tests every
public Node entry point with native ESM imports and CommonJS `require()`, including
schema encoding, CID helpers, and signed proof verification. It also checks that
the browser artifacts are present and exclude the Node compatibility bridge.

## Notes

- No React/Next/wallet framework dependency is required.
- Consumers provide signer/provider instances.
- Chain config (RPC URLs, deployed addresses, schema UIDs) is consumer-supplied.

## Release Notes

- Prereleases are published with the `alpha` dist-tag.
- Stable releases are published with the `latest` dist-tag.
- Install explicit prerelease:

```bash
npm install @oma3/omatrust@alpha
```

- Install latest stable:

```bash
npm install @oma3/omatrust
```

## License

MIT
