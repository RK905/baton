import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";

const pkg = (p: string) => fileURLToPath(new URL(p, import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      "@geeksdobyte/baton-spec": pkg("./packages/spec/src/index.ts"),
      "@geeksdobyte/baton-redact": pkg("./packages/redact/src/index.ts"),
      "@geeksdobyte/baton-core": pkg("./packages/core/src/index.ts"),
      "@geeksdobyte/baton-sdk": pkg("./packages/sdk/src/index.ts"),
    },
  },
  test: {
    include: ["packages/*/test/**/*.test.ts", "apps/*/test/**/*.test.ts"],
    testTimeout: 30000,
  },
});
