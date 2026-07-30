// editorconfig-checker-disable-file
// Command genhtml inlines chain/verify.mjs into the self-contained,
// zero-install chain/verify.html (the drag-and-drop browser verifier shipped
// in every Auditor Export bundle). Run via `task generate:verify-html`; the
// auditorexport drift test fails if verify.html is stale.
//
// verify.html is fully self-contained (no external scripts, styles, or fonts)
// so it runs offline from file:// on any OS with a browser — no Python, no
// install. The verification logic is verify.mjs verbatim (parity-tested against
// verify.py); this shell only adds the drop UI + report rendering.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const marker = "/*__VERIFY_MJS_SOURCE__*/"

func main() {
	dir := "packages/auditorexport/chain"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	mjs, err := os.ReadFile(filepath.Join(dir, "verify.mjs")) // #nosec G304 G703 -- dir is a build-time generator arg, not untrusted
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "genhtml:", err)
		os.Exit(1)
	}
	html := strings.Replace(shell, marker, string(mjs), 1)
	out := filepath.Join(dir, "verify.html")
	if err := os.WriteFile(out, []byte(html), 0o600); err != nil { // #nosec G304 G703 -- generator arg, not untrusted
		_, _ = fmt.Fprintln(os.Stderr, "genhtml:", err)
		os.Exit(1)
	}
	_, _ = fmt.Fprintln(os.Stdout, "wrote", out)
}

const shell = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Verify: Kanonik Auditor Export</title>
<style>
  :root { color-scheme: light dark; --bg:#ffffff; --ink:#111418; --soft:#5b6470; --line:#e3e7ec; --card:#f6f8fa; --ok:#137a4b; --fail:#b3261e; --warn:#8a5b00; --accent:#176d67; }
  @media (prefers-color-scheme: dark){ :root { --bg:#0e1116; --ink:#e6eaef; --soft:#9aa4b0; --line:#232a33; --card:#161b22; --ok:#3fb27f; --fail:#f2665c; --warn:#d9a441; --accent:#4bb3ac; } }
  *{box-sizing:border-box} html,body{margin:0}
  body{background:var(--bg);color:var(--ink);font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;padding:2rem 1rem}
  main{max-width:760px;margin:0 auto}
  h1{font-size:1.5rem;margin:0 0 .25rem} .lede{color:var(--soft);margin:0 0 1.5rem;font-size:1rem}
  #drop{display:block;border:2px dashed var(--line);border-radius:14px;background:var(--card);padding:2.5rem 1.5rem;text-align:center;cursor:pointer;transition:border-color .15s,background .15s}
  #drop.hover{border-color:var(--accent);background:color-mix(in srgb,var(--accent) 8%,var(--card))}
  #drop strong{display:block;font-size:1.05rem;margin-bottom:.35rem}
  #drop small{color:var(--soft)}
  input[type=file]{display:none}
  .banner{margin:1.5rem 0 1rem;padding:1rem 1.15rem;border-radius:12px;font-weight:600;display:flex;align-items:center;gap:.6rem}
  .banner .st{font:600 .8rem/1 ui-monospace,monospace;letter-spacing:.08em;text-transform:uppercase;padding:.3rem .55rem;border-radius:999px}
  .PASS{background:color-mix(in srgb,var(--ok) 14%,transparent)} .PASS .st{background:var(--ok);color:#fff}
  .FAIL{background:color-mix(in srgb,var(--fail) 14%,transparent)} .FAIL .st{background:var(--fail);color:#fff}
  .DEGRADED{background:color-mix(in srgb,var(--warn) 14%,transparent)} .DEGRADED .st{background:var(--warn);color:#fff}
  .trust{color:var(--soft);font-size:.95rem;margin:.25rem 0 1rem}
  .check{border:1px solid var(--line);border-radius:10px;padding:.8rem 1rem;margin:.5rem 0;background:var(--card)}
  .check .row{display:flex;align-items:center;gap:.6rem}
  .mk{font:600 .72rem/1 ui-monospace,monospace;padding:.25rem .5rem;border-radius:6px;letter-spacing:.06em}
  .mk.PASS{background:var(--ok);color:#fff} .mk.FAIL{background:var(--fail);color:#fff} .mk.DEGRADED{background:var(--warn);color:#fff}
  .check code{font:.9rem ui-monospace,monospace;color:var(--ink)}
  .note,.anom{color:var(--soft);font-size:.9rem;margin:.35rem 0 0 .2rem}
  .anom{color:var(--fail)}
  footer{color:var(--soft);font-size:.82rem;margin-top:2rem;border-top:1px solid var(--line);padding-top:1rem}
</style>
</head>
<body>
<main>
  <h1>Verify this Auditor Export</h1>
  <p class="lede">Drag the bundle in. Everything runs in your browser. No install, no upload, no internet.</p>
  <label id="drop" for="file">
    <strong>Drop the bundle .tar.gz here</strong>
    <small>or click to choose it. Nothing leaves this page.</small>
    <input id="file" type="file" accept=".gz,.tgz,.tar,application/gzip">
  </label>
  <div id="report"></div>
  <footer>
    You do not need to trust Kanonik to verify this bundle. This page runs the
    same eight checks as <code>chain/verify.py</code>: hash-chain integrity, the
    FIPS chain-root signature (WebCrypto ECDSA&nbsp;P-384), Verifier-verdict
    presence, separation of duties, skill provenance, reproducibility tuples,
    prompt integrity, and file checksums, using only your browser's built-in
    cryptography. The source is right here in this file; read it.
  </footer>
</main>
<script type="module">
` + marker + `

// ── UI glue (self-contained; not part of the parity-tested core) ──────────────
const drop = document.getElementById("drop");
const fileInput = document.getElementById("file");
const report = document.getElementById("report");

function esc(s){ return String(s).replace(/[&<>]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;"}[c])); }

function render(summary){
  const o = summary.overall_status;
  let html = '<div class="banner ' + o + '"><span class="st">' + o + '</span>' +
    '<span>' + ({PASS:"Bundle verified.",FAIL:"Verification FAILED, see below.",DEGRADED:"Verified, with caveats."}[o] || o) + '</span></div>';
  html += '<p class="trust">Even on a FAIL, you still do not need to trust the vendor. The bundle is the thing that is bad, and this page proved it.</p>';
  for (const c of summary.checks){
    html += '<div class="check"><div class="row"><span class="mk ' + c.status + '">' +
      ({PASS:"ok",FAIL:"FAIL",DEGRADED:"warn"}[c.status] || "?") + '</span><code>' + esc(c.check) +
      '</code> <span style="color:var(--soft)">(' + c.count + ' item' + (c.count===1?"":"s") + ')</span></div>';
    for (const n of (c.notes||[])) html += '<div class="note">' + esc(n) + '</div>';
    for (const a of (c.anomalies||[])) html += '<div class="anom">' + esc(a.kind) + ': ' + esc(a.message||"") + '</div>';
    html += '</div>';
  }
  report.innerHTML = html;
}

async function handle(file){
  report.innerHTML = '<p class="trust">Verifying ' + esc(file.name) + ' …</p>';
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    const summary = await verifyTarGz(bytes);
    render(summary);
  } catch (e){
    report.innerHTML = '<div class="banner FAIL"><span class="st">error</span><span>Could not read this bundle: ' + esc(e.message||e) + '</span></div>';
  }
}

fileInput.addEventListener("change", e => { if (e.target.files[0]) handle(e.target.files[0]); });
["dragenter","dragover"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add("hover"); }));
["dragleave","drop"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove("hover"); }));
drop.addEventListener("drop", e => { const f = e.dataTransfer.files[0]; if (f) handle(f); });
</script>
</body>
</html>
`
