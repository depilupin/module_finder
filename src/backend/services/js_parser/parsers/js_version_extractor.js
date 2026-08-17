const fs = require("fs");
const path = require("path");

// CDN patterns: captures (packageName, version)
const CDN_PATTERNS = [
  /https?:\/\/cdn\.jsdelivr\.net\/npm\/([^@/\s]+)@?([\d.]*)/,
  /https?:\/\/unpkg\.com\/([^@/\s]+)@?([\d.]*)/,
  /https?:\/\/cdnjs\.cloudflare\.com\/ajax\/libs\/([^/\s]+)\/([\d.]*)/,
  /https?:\/\/cdn\.skypack\.dev\/([^@/\s]+)@?([\d.]*)/,
  /https?:\/\/esm\.sh\/([^@/\s]+)@?([\d.]*)/,
  /https?:\/\/esm\.run\/([^@/\s]+)@?([\d.]*)/,
];

/**
 * Walks a meriyah AST (JSON) and extracts dependencies + versions.
 *
 * @param {string|object} inputAstOrObject - Path to JSON AST or in-memory AST object
 * @param {string} mapsFile                - Path to write the .maps file
 * @param {string} [sourceFilename]        - Original source URL for the output
 * @param {string} [depType]               - Type field for JSONL ("js", "source", etc.)
 */
function extractDependencies(inputAstOrObject, mapsFile, sourceFilename, depType) {
  depType = depType || "js";
  let ast;
  if (typeof inputAstOrObject === "string") {
    ast = JSON.parse(fs.readFileSync(path.resolve(inputAstOrObject), "utf-8"));
  } else {
    ast = inputAstOrObject;
  }
  const results = [];

  const mapsToExtract = new Set();

  function add(dep, version, line) {
    if (!dep || typeof dep !== "string") return;
    dep = dep.split("?")[0].split("#")[0].trim().replace(/[?#:/]+$/, "");
    if (dep.length <= 3) return; // skip short names

    // skip non-JS file/asset references
    if (/\.(css|html|wasm|svg|png|jpg|jpeg|gif|ico|woff|woff2|ttf|eot|md)$/i.test(dep)) return; 

    const isLocalJs = dep.endsWith(".js") || dep.endsWith(".mjs") || dep.endsWith(".cjs") || dep.startsWith("./") || dep.startsWith("../") || dep.startsWith("/");

    if (isLocalJs) {
       try {
           let baseUrl = sourceFilename; 
           if (baseUrl && baseUrl.startsWith("http")) {
               // Strip query parameters and hashes from the base URL so new URL() resolves safely
               baseUrl = baseUrl.split("?")[0].split("#")[0];
               const resolved = new URL(dep, baseUrl);
               let mapUrl = resolved.href;
               if (!mapUrl.endsWith(".map")) {
                   if (!/\.(js|mjs|cjs)$/.test(mapUrl)) {
                       mapUrl += ".js";
                   }
                   mapUrl += ".map";
               }
               mapsToExtract.add(mapUrl);
           }
       } catch(e) {}
       return; // DO NOT output this as a dependency!
    } else {
        // skip internal app/plugin path aliases
        if (/^(discourse|app|src|components|plugins|lib|@\/|~\/)/i.test(dep)) return; 
        // skip strings containing invalid package characters
        if (/[?!=$;*~]/.test(dep)) return; 
    }

    results.push({ dep, version: version || "", line: line || 0 });
  }

  function line(node) {
    return node?.loc?.start?.line || 0;
  }

  function checkCdn(str, ln) {
    for (const pat of CDN_PATTERNS) {
      const m = str.match(pat);
      if (m) { add(m[1], m[2], ln); return; }
    }
  }

  function walk(node) {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) { node.forEach(walk); return; }

    const t = node.type;

    // ImportDeclaration: import x from "react"
    if (t === "ImportDeclaration" && node.source?.value) {
      add(node.source.value, "", line(node));
    }

    // ImportExpression: import("react")
    if (t === "ImportExpression" && node.source?.value) {
      add(node.source.value, "", line(node));
    }

    // CallExpression: require(), define(), System.import(), importScripts()
    if (t === "CallExpression") {
      const c = node.callee;
      const args = node.arguments || [];

      // require("axios")
      if (c?.name === "require" && args[0]?.value) {
        add(args[0].value, "", line(node));
      }

      // define(["react", "vue"])
      if (c?.name === "define") {
        for (const a of args) {
          if (a.type === "ArrayExpression") {
            for (const el of a.elements || []) {
              if (typeof el?.value === "string") add(el.value, "", line(node));
            }
          }
        }
      }

      // System.import("vue")
      if (c?.type === "MemberExpression" && c.object?.name === "System" &&
        c.property?.name === "import" && args[0]?.value) {
        add(args[0].value, "", line(node));
      }

      // importScripts("firebase.js")
      if (c?.name === "importScripts") {
        for (const a of args) {
          if (typeof a?.value === "string") add(a.value, "", line(node));
        }
      }
    }

    // new URL("./a.js", import.meta.url)
    if (t === "NewExpression" && node.callee?.name === "URL") {
      const args = node.arguments || [];
      const second = args[1];
      if (typeof args[0]?.value === "string" &&
        second?.type === "MemberExpression" &&
        second.object?.type === "MetaProperty" &&
        second.property?.name === "url") {
        add(args[0].value, "", line(node));
      }
    }

    // CDN URLs in string literals
    if (t === "Literal" && typeof node.value === "string") {
      checkCdn(node.value, line(node));
    }

    // X.version = "18.2.0"
    if (t === "AssignmentExpression" && node.left?.type === "MemberExpression" &&
      node.left.property?.name === "version" && node.left.object?.name &&
      node.right?.value) {
      add(node.left.object.name, String(node.right.value), line(node));
    }

    // recurse
    for (const k of Object.keys(node)) {
      if (k === "type" || k === "loc" || k === "range" || k === "start" || k === "end") continue;
      walk(node[k]);
    }
  }

  walk(ast);

  // deduplicate: keep one entry per dep, prefer the one with a version
  const seen = new Map();
  for (const r of results) {
    const existing = seen.get(r.dep);
    if (!existing || (!existing.version && r.version)) {
      seen.set(r.dep, r);
    }
  }
  const unique = Array.from(seen.values());

  // write JSONL output to stdout for Python to capture
  let fname = sourceFilename;
  if (!fname && typeof inputAstOrObject === "string") {
    fname = path.basename(inputAstOrObject, ".json");
  } else if (!fname) {
    fname = "unknown";
  }
  const out = [];
  for (const r of unique) {
    out.push(JSON.stringify({type: depType, filename: fname, dependency: r.dep, version: r.version || ""}));
  }
  if (out.length) {
    console.log(out.join("\n"));
  }

  if (mapsToExtract.size > 0) {
    for (const m of mapsToExtract) {
      console.log(JSON.stringify({ type: "_map_discovery", url: m }));
    }
  }
}

// CLI: node js_version_extractor.js <ast.json> <source_filename> [type]
if (require.main === module) {
  const args = process.argv.slice(2);
  if (args.length < 2) {
    console.error("Usage: node js_version_extractor.js <ast.json> <source_filename> [type]");
    process.exit(1);
  }
  extractDependencies(args[0], null, args[1], args[2]);
}

module.exports = { extractDependencies };
