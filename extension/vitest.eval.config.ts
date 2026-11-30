import { defineConfig } from "vitest/config";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL(".", import.meta.url));

// Accuracy evaluation: `pnpm --filter @scamshield/extension eval`
// Optional: EVAL_DATASET=path/to/labelled.csv adds a report-only run.
export default defineConfig({
  resolve: {
    alias: {
      "@shared": resolve(root, "../shared/src"),
      "@": resolve(root, "src"),
    },
  },
  test: {
    environment: "node",
    include: ["eval/**/*.eval.ts"],
    testTimeout: 120_000,
  },
});
