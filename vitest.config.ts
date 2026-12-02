import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";

const pkg = (p: string) => fileURLToPath(new URL(p, import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      "@batonhq/spec": pkg("./packages/spec/src/index.ts"),
      "@batonhq/redact": pkg("./packages/redact/src/index.ts"),
      "@batonhq/core": pkg("./packages/core/src/index.ts"),
      "@batonhq/sdk": pkg("./packages/sdk/src/index.ts"),
    },
  },
  test: {
    include: ["packages/*/test/**/*.test.ts", "apps/*/test/**/*.test.ts"],
    testTimeout: 30000,
  },
});
