import { defineConfig } from "tsup";

const shared = {
  format: ["esm", "cjs"] as Array<"esm" | "cjs">,
  // ESM-only dependencies cannot remain require() calls in the CJS output.
  // Keep ethers external so consumers share their provider/signer implementation.
  noExternal: ["jose", /^multiformats(?:\/|$)/],
  dts: true,
  sourcemap: true,
  splitting: false,
  treeshake: true,
  minify: false,
  // npm run build cleans once before these targets run in parallel.
  clean: false,
  outDir: "dist"
};

export default defineConfig([{
  ...shared,
  entry: [
    "src/identity/index.ts",
    "src/identity/did-core.ts",
    "src/app-registry/index.ts",
    "src/widgets/index.ts"
  ],
}, {
  ...shared,
  entry: ["src/index.ts", "src/reputation/index.ts"],
  // EAS's native ESM entry has incompatible named imports from CommonJS lodash.
  noExternal: [...shared.noExternal, "@ethereum-attestation-service/eas-sdk"],
  // Its bundled CommonJS contract factories still require the external ethers peer.
  banner: ({ format }) => format === "esm" ? {
    js: 'import { createRequire as __omaCreateRequire } from "node:module"; const require = __omaCreateRequire(import.meta.url);',
  } : undefined,
}, {
  ...shared,
  entry: { "reputation/index.browser": "src/reputation/index.browser.ts" },
  platform: "browser",
}]);
