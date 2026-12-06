import { defineConfig } from "vite";
import solidPlugin from "vite-plugin-solid";
import tailwindcss from "@tailwindcss/vite";
import fs from "fs";
import path from "path";
import license, { type Dependency } from "rollup-plugin-license";

// One minimal package.json per bundled npm package, copied into the web image under
// /usr/share/ocidex-web/node_modules. The bundle has no node_modules of its own, so
// without these an image scan (syft's javascript-package-cataloger) finds only the apk
// packages and every bundled dependency is invisible to SBOMs and vulnerability matching.
const bundledManifestDir = path.resolve(import.meta.dirname, "build/bundled/node_modules");

function writeBundledManifests(deps: Dependency[]): void {
  fs.rmSync(bundledManifestDir, { recursive: true, force: true });
  for (const d of deps) {
    if (!d.name || !d.version) continue;
    // name@version keeps two versions of one package apart (multipleVersions below).
    const dir = path.join(bundledManifestDir, `${d.name}@${d.version}`);
    fs.mkdirSync(dir, { recursive: true });
    const manifest = { name: d.name, version: d.version, license: d.license ?? undefined };
    fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify(manifest, null, 2) + "\n");
  }
}

export default defineConfig({
  plugins: [
    tailwindcss(),
    solidPlugin(),
    // License texts of every third-party package in the bundle, served at
    // /third-party-licenses.txt and copied to /licenses in the web image (ocidex-9rqq).
    // A bundled package with no license fails the build.
    license({
      thirdParty: {
        output: [
          path.resolve(import.meta.dirname, "dist/third-party-licenses.txt"),
          writeBundledManifests,
        ],
        multipleVersions: true,
        allow: { test: () => true, failOnUnlicensed: true },
      },
    }),
  ],
  resolve: {
    alias: {
      "~": path.resolve(import.meta.dirname, "./src"),
    },
  },
  build: {
    target: "esnext",
    outDir: "dist",
  },
  server: {
    port: 3000,
    host: true,
    allowedHosts: true,
    proxy: {
      // changeOrigin:false so the API sees the original Host header
      // (matters for OAuth's post-login redirect, which is derived from r.Host).
      "/api":    { target: "http://localhost:8080", changeOrigin: false },
      "/auth":   { target: "http://localhost:8080", changeOrigin: false },
      "/health": { target: "http://localhost:8080", changeOrigin: false },
      "/ready":  { target: "http://localhost:8080", changeOrigin: false },
    },
  },
  test: {
    environment: "node",
    environmentMatchGlobs: [
      ["**/*.test.tsx", "happy-dom"],
    ],
  },
});
