// Bundles src/ into dist/worker.js: one file, so it can be uploaded as a single Worker module.
import { build } from "esbuild";
await build({
  entryPoints: ["src/index.js"],
  bundle: true,
  format: "esm",
  target: "es2022",
  outfile: "dist/worker.js",
  loader: { ".html": "text", ".sql": "text", ".webp": "binary", ".png": "binary" },
  legalComments: "none",
  banner: { js: "// Mailvyo (MIT license) https://mailvyo.com" },
  logLevel: "warning",
});
console.log("built dist/worker.js");
