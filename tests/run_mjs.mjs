// editorconfig-checker-disable-file
// Node harness for the verify.mjs <-> verify.py parity test. Takes a bundle
// .tar.gz path, runs the browser/Node verifier core, prints the JSON summary
// (same shape verify.py prints on stdout).
import { readFileSync } from "node:fs";
import { verifyTarGz } from "../verify.mjs";

const path = process.argv[2];
if (!path) {
  console.error("usage: run_mjs.mjs <bundle.tar.gz>");
  process.exit(2);
}
const bytes = new Uint8Array(readFileSync(path));
const summary = await verifyTarGz(bytes);
process.stdout.write(JSON.stringify(summary));
