const fs = require("fs");
const path = require("path");

// Top 60 most common 2-3 letter npm packages
const TOP_SHORT_NPM_PACKAGES = new Set([
  "ws", "qs", "ms", "co", "ip", "is", "me", "du", "rm", "cp", "mv",
  "got", "ora", "ejs", "del", "tar", "nan", "tap", "ava", "box", "pad",
  "rim", "uid", "zip", "xml", "csv", "dns", "url", "net", "tls", "ncp",
  "cpx", "cpy", "nyc", "sem", "env", "bus", "bar", "cli", "log", "arg",
  "run", "cmd", "dom", "css", "svg", "png", "jpg", "bin", "raw", "hex",
  "b64", "md5", "sha", "crc", "rsa", "jwt", "key", "ssh", "ssl", "tcp",
  "udp", "ftp", "sql", "orm", "api", "app", "dev", "doc", "lib", "src"
]);

// Known popular library identifiers that can have global .version properties
const KNOWN_LIBRARY_GLOBAL_NAMES = new Set([
  "react", "reactdom", "vue", "angular", "jquery", "$", "bootstrap",
  "lodash", "_", "backbone", "moment", "dayjs", "axios", "redux",
  "rxjs", "ember", "preact", "chart", "d3", "three", "katex",
  "mathjax", "leaflet", "mapboxgl", "codemirror", "ace", "tinymce",
  "ckeditor", "videojs"
]);

// Generic variables that frequently have .version property assigned in application code
const BLOCKED_VERSION_OBJECTS = new Set([
  "api", "config", "schema", "state", "doc", "app", "options", "data",
  "manifest", "form", "protocol", "version", "build", "release", "self",
  "this", "window", "global", "exports", "module", "root", "pkg", "item",
  "node", "element", "component", "service", "model", "env", "settings",
  "header", "request", "response", "res", "req", "user", "client", "server",
  "db", "database", "table", "file", "util", "helper", "common", "view",
  "page", "route", "router", "nav", "menu", "tab", "dialog", "modal",
  "event", "action", "store", "context"
]);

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
  const internallyDefinedModules = new Set();
  const knownImportedIdentifiers = new Map();

  const AMD_PSEUDO_MODULES = new Set([
    "exports", "require", "module", "global", "window", "this", "self",
    "bold", "italic", "underline", "line-through", "system", "file", "root"
  ]);

  function add(dep, version, line, versionSource = "runtime") {
    if (!dep || typeof dep !== "string") return;
    // Strip query strings, hashes, and any boundary punctuation
    dep = dep.split("?")[0].split("#")[0].trim();
    dep = dep.replace(/^[@]?[.:,;\-_/!*#]+/, (m) => m.startsWith('@') ? '@' : '').replace(/[.:,;\-_/!*#]+$/, '');
    if (!dep) return;

    const lowerDep = dep.toLowerCase();

    // 1. Skip short names unless in curated allowlist
    if (dep.length <= 3 && !TOP_SHORT_NPM_PACKAGES.has(lowerDep)) {
      return;
    }

    // 2. Skip AMD & common language pseudomodules
    if (AMD_PSEUDO_MODULES.has(lowerDep)) {
      return;
    }

    // 3. Skip template placeholder strings like {Your neeeded plugin}
    if (/\{.*?\}/.test(dep)) {
      return;
    }

    // 4. Skip dot-separated PascalCase identifiers / class names (e.g. LiveOrder.Model, Cart.Detailed.View)
    if (/^[A-Z][a-zA-Z0-9]*\.[A-Z]/.test(dep)) {
      return;
    }

    // 5. Skip modules defined internally within the same AMD bundle
    if (internallyDefinedModules.has(dep)) {
      return;
    }

    // 6. Skip non-JS file/asset references and client-side view templates
    if (/\.(css|scss|sass|less|html|htm|wasm|svg|png|jpg|jpeg|gif|ico|webp|woff|woff2|ttf|eot|otf|md|markdown|tpl|hbs|handlebars|mustache|ejs|pug|dust|njk|tmpl|template|json|xml|yaml|yml|txt|csv|tsv|sql)$/i.test(dep)) {
      return;
    }

    const isLocalJs = dep.endsWith(".js") || dep.endsWith(".mjs") || dep.endsWith(".cjs") || dep.startsWith("./") || dep.startsWith("../") || dep.startsWith("/");

    if (isLocalJs) {
       try {
           let baseUrl = sourceFilename; 
           if (baseUrl && baseUrl.startsWith("http")) {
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
        // 7. Unscoped npm packages cannot have 2 or more slashes (e.g. vault/adapters/auth-config/_base)
        if (!dep.startsWith("@")) {
          const slashes = (dep.match(/\//g) || []).length;
          if (slashes >= 2) return;
        }

        // 8. Skip internal app/plugin/frontend/framework path aliases
        if (/^(discourse|app|src|components|plugins|lib|models|services|hooks|views|utils|helpers|common|styles|store|routes|context|constants|features|pages|layouts|assets|static|locales|core|config|adapters|serializers|controllers|templates|mixins|modifiers|initializers|instance-initializers|macros|forms|decorators|transforms|@\/|~\/)/i.test(dep)) {
          return;
        }

        // 9. Skip strings containing invalid package characters
        if (/[?!=$;*~]/.test(dep)) return; 
    }

    const normalizedVersion = version || "";
    const confidence = normalizedVersion ? 0.96 : 0.6;
    const evidenceBySource = {
      import: "IMPORT",
      "dynamic_import": "DYNAMIC_IMPORT",
      require: "REQUIRE",
      "require.resolve": "REQUIRE_RESOLVE",
      "import.meta.resolve": "DYNAMIC_IMPORT",
      "system.import": "DYNAMIC_IMPORT",
      importScripts: "DYNAMIC_IMPORT",
      define: "AMD_IMPORT",
      importmap: "IMPORT_MAP",
      cdn: "CDN_URL",
      license: "LICENSE",
      runtime: "RUNTIME_VERSION",
      bundler: "BUNDLER_RUNTIME",
      url: "ASSET_URL",
    };
    results.push({
      dep,
      version: normalizedVersion,
      line: line || 0,
      versionSource: versionSource || "runtime",
      confidence,
      evidence: [evidenceBySource[versionSource] || "RUNTIME"],
    });
  }

  function line(node) {
    return node?.loc?.start?.line || 0;
  }

  function checkCdn(str, ln) {
    for (const pat of CDN_PATTERNS) {
      const m = str.match(pat);
      if (m) { add(m[1], m[2], ln, "cdn"); return; }
    }
  }

  const BUNDLER_RUNTIME_PATTERNS = [
    { name: "webpack", patterns: [/__webpack_require__/, /webpackJsonp/, /webpackRuntime/, /webpackChunk/, /webpack/gi] },
    { name: "vite", patterns: [/__vite__/, /vite\/client/, /vite/gi] },
    { name: "rollup", patterns: [/rollupPlugin/, /rollup/, /@rollup/gi] },
    { name: "parcel", patterns: [/parcelRequire/, /parcel/, /@parcel/gi] },
    { name: "esbuild", patterns: [/__esbuild/, /esbuild/, /esbuild/gi] },
    { name: "rspack", patterns: [/rspack/, /__rspack__/gi] },
    { name: "turbopack", patterns: [/turbopack/, /__turbo/, /@vercel\/turbopack/gi] },
  ];

  function detectBundlerRuntime(value) {
    if (typeof value !== "string") return [];
    const normalized = value.toLowerCase();
    const hits = [];
    for (const entry of BUNDLER_RUNTIME_PATTERNS) {
      if (entry.patterns.some((regex) => regex.test(value))) {
        hits.push(entry.name);
      }
    }
    if (!hits.length && /importmap|imports\s*:\s*\{/.test(normalized)) {
      hits.push("importmap");
    }
    return hits;
  }

  function maybeAddImportMap(value, ln) {
    if (typeof value !== "string") return;
    try {
      const parsed = JSON.parse(value);
      const candidates = [];
      const walkImportMap = (node) => {
        if (!node || typeof node !== "object") return;
        if (Array.isArray(node)) {
          for (const item of node) walkImportMap(item);
          return;
        }
        if (node.imports && typeof node.imports === "object") {
          for (const [name, dep] of Object.entries(node.imports)) {
            if (typeof dep === "string") candidates.push({ dep, source: "importmap" });
            if (typeof dep === "object" && dep && typeof dep.default === "string") candidates.push({ dep: dep.default, source: "importmap" });
          }
        }
        if (node.scopes && typeof node.scopes === "object") {
          for (const scope of Object.values(node.scopes)) walkImportMap(scope);
        }
        for (const child of Object.values(node)) {
          if (child && typeof child === "object") walkImportMap(child);
        }
      };
      walkImportMap(parsed);
      for (const candidate of candidates) add(candidate.dep, "", ln, candidate.source || "importmap");
    } catch (_) {
      // Value is not valid JSON, ignore.
    }
  }

  function walk(node) {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) { node.forEach(walk); return; }

    const t = node.type;

    // Track VariableDeclarator: const React = require("react")
    if (t === "VariableDeclarator" && node.id?.type === "Identifier" && node.init?.type === "CallExpression") {
      const c = node.init.callee;
      const args = node.init.arguments || [];
      if (c?.name === "require" && typeof args[0]?.value === "string") {
        knownImportedIdentifiers.set(node.id.name, args[0].value);
      }
    }

    // ImportDeclaration: import x from "react"
    if (t === "ImportDeclaration" && node.source?.value) {
      const pkg = node.source.value;
      add(pkg, "", line(node), "import");
      if (Array.isArray(node.specifiers)) {
        for (const spec of node.specifiers) {
          if (spec?.local?.name) {
            knownImportedIdentifiers.set(spec.local.name, pkg);
          }
        }
      }
    }

    // ImportExpression: import("react")
    if (t === "ImportExpression" && node.source?.value) {
      add(node.source.value, "", line(node), "dynamic_import");
    }

    // CallExpression: require(), define(), System.import(), importScripts(), require.resolve()
    if (t === "CallExpression") {
      const c = node.callee;
      const args = node.arguments || [];

      // require("axios")
      if (c?.name === "require" && args[0]?.value) {
        add(args[0].value, "", line(node), "require");
      }

      // require.resolve("axios")
      if (c?.type === "MemberExpression" && c.object?.name === "require" && c.property?.name === "resolve") {
        for (const a of args) {
          if (typeof a?.value === "string") add(a.value, "", line(node), "require.resolve");
        }
      }

      // import.meta.resolve("axios")
      if (c?.type === "MemberExpression" && c.object?.type === "MetaProperty" && c.object.meta?.name === "import" && c.property?.name === "resolve") {
        for (const a of args) {
          if (typeof a?.value === "string") add(a.value, "", line(node), "import.meta.resolve");
        }
      }

      // define(["react", "vue"]) or define("module/name", ["dep1", "dep2"], ...)
      if (c?.name === "define") {
        if (typeof args[0]?.value === "string") {
          internallyDefinedModules.add(args[0].value);
        }
        for (const a of args) {
          if (a.type === "ArrayExpression") {
            for (const el of a.elements || []) {
              if (typeof el?.value === "string") add(el.value, "", line(node), "define");
            }
          }
        }
      }

      // System.import("vue")
      if (c?.type === "MemberExpression" && c.object?.name === "System" &&
        c.property?.name === "import" && args[0]?.value) {
        add(args[0].value, "", line(node), "system.import");
      }

      // importScripts("firebase.js")
      if (c?.name === "importScripts") {
        for (const a of args) {
          if (typeof a?.value === "string") add(a.value, "", line(node), "importScripts");
        }
      }
    }

    // Import maps can be configured as JSON in <script type="importmap"> ... </script>
    if (t === "Literal" && typeof node.value === "string") {
      const runtimeHits = detectBundlerRuntime(node.value);
      for (const runtime of runtimeHits) add(runtime, "", line(node), "bundler");
      maybeAddImportMap(node.value, line(node));
      checkCdn(node.value, line(node));
    }

    // new URL("./a.js", import.meta.url)
    if (t === "NewExpression" && node.callee?.name === "URL") {
      const args = node.arguments || [];
      const second = args[1];
      if (typeof args[0]?.value === "string" &&
        second?.type === "MemberExpression" &&
        second.object?.type === "MetaProperty" &&
        second.property?.name === "url") {
        add(args[0].value, "", line(node), "url");
      }
    }

    // CDN URLs in string literals
    if (t === "Literal" && typeof node.value === "string") {
      checkCdn(node.value, line(node));
    }

    // X.version = "18.2.0"
    if (t === "AssignmentExpression" && node.left?.type === "MemberExpression" &&
      node.left.property?.name === "version" && node.left.object?.name &&
      node.right?.value !== undefined) {
      const objName = node.left.object.name;
      const verVal = String(node.right.value).trim();

      // Only accept if version looks like a semantic version
      if (/^\d+(\.\d+)*(-[a-zA-Z0-9.-]+)?$/.test(verVal)) {
        if (node.isLicenseDep || node.left.object.isLicenseDep) {
          add(objName, verVal, line(node), "license");
        } else {
          const lowerObj = objName.toLowerCase();
          if (!BLOCKED_VERSION_OBJECTS.has(lowerObj)) {
            if (knownImportedIdentifiers.has(objName)) {
              const actualPkg = knownImportedIdentifiers.get(objName);
              add(actualPkg, verVal, line(node), "runtime");
            } else if (KNOWN_LIBRARY_GLOBAL_NAMES.has(lowerObj)) {
              const mapped = lowerObj === "$" ? "jquery" : (lowerObj === "_" ? "lodash" : lowerObj);
              add(mapped, verVal, line(node), "runtime");
            }
          }
        }
      }
    }

    // recurse
    for (const k of Object.keys(node)) {
      if (k === "type" || k === "loc" || k === "range" || k === "start" || k === "end") continue;
      walk(node[k]);
    }
  }

  walk(ast);

  // Deduplicate by dependency while retaining all extraction evidence.
  const seen = new Map();
  for (const r of results) {
    const existing = seen.get(r.dep);
    if (!existing) {
      seen.set(r.dep, r);
    } else {
      existing.evidence = Array.from(new Set([...(existing.evidence || []), ...(r.evidence || [])]));
      if (!existing.version && r.version) {
        existing.version = r.version;
        existing.versionSource = r.versionSource;
        existing.confidence = r.confidence;
      }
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
    out.push(JSON.stringify({
      type: depType,
      filename: fname,
      dependency: r.dep,
      version: r.version || "",
      versionSource: r.versionSource || "runtime",
      confidence: typeof r.confidence === "number" ? r.confidence : (r.version ? 0.96 : 0.6),
      evidence: r.evidence || ["RUNTIME"],
      sourceEndpoint: fname,
    }));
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
