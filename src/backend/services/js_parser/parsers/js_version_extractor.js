const fs = require("fs");
const path = require("path");

// Real npm packages with 1–2 character names. Shorter specifiers from weak sources
// are almost always minifier noise, so anything not listed here is dropped.
const TOP_SHORT_NPM_PACKAGES = new Set([
  "ws", "qs", "ms", "co", "ip", "is", "me", "du", "rm", "cp", "mv", "d3", "pg", "ky",
  // 3-letter names kept for weak (non-import) evidence sources
  "got", "ora", "ejs", "del", "tar", "nan", "tap", "ava", "box", "pad",
  "rim", "uid", "zip", "xml", "csv", "dns", "url", "net", "tls", "ncp",
  "cpx", "cpy", "nyc", "sem", "env", "bus", "bar", "cli", "log", "arg",
  "run", "cmd", "dom", "css", "svg", "png", "jpg", "bin", "raw", "hex",
  "b64", "md5", "sha", "crc", "rsa", "jwt", "key", "ssh", "ssl", "tcp",
  "udp", "ftp", "sql", "orm", "api", "app", "dev", "doc", "lib", "src",
  "vue", "zod", "joi", "yup", "jss", "ace", "pug", "koa", "hbs",
]);

// Evidence kinds that come from real module-specifier syntax. These name exactly
// what a package manager would install, so 3-character names are trusted.
const SPECIFIER_SOURCES = new Set([
  "import", "dynamic_import", "require", "require.resolve", "import.meta.resolve",
  "system.import", "importScripts", "define", "importmap", "url",
]);

// Known popular library identifiers that can have global .version properties
// (identifier -> npm package name).
const KNOWN_LIBRARY_GLOBAL_NAMES = new Map([
  ["react", "react"], ["reactdom", "react-dom"], ["vue", "vue"], ["angular", "angular"],
  ["jquery", "jquery"], ["$", "jquery"], ["bootstrap", "bootstrap"], ["lodash", "lodash"],
  ["_", "lodash"], ["backbone", "backbone"], ["moment", "moment"], ["dayjs", "dayjs"],
  ["axios", "axios"], ["redux", "redux"], ["rxjs", "rxjs"], ["ember", "ember-source"],
  ["preact", "preact"], ["chart", "chart.js"], ["d3", "d3"], ["three", "three"],
  ["katex", "katex"], ["mathjax", "mathjax"], ["leaflet", "leaflet"], ["mapboxgl", "mapbox-gl"],
  ["codemirror", "codemirror"], ["ace", "ace-builds"], ["tinymce", "tinymce"],
  ["ckeditor", "ckeditor"], ["videojs", "video.js"], ["swiper", "swiper"], ["gsap", "gsap"],
  ["handlebars", "handlebars"], ["highcharts", "highcharts"], ["echarts", "echarts"],
]);

// License-banner names that differ from the npm package name.
const BANNER_NAME_ALIASES = new Map([
  ["vue.js", "vue"], ["moment.js", "moment"], ["d3.js", "d3"], ["three.js", "three"],
  ["backbone.js", "backbone"], ["underscore.js", "underscore"], ["knockout.js", "knockout"],
  ["require.js", "requirejs"], ["ember.js", "ember-source"], ["angular.js", "angular"],
  ["angularjs", "angular"], ["react.js", "react"], ["jquery.js", "jquery"], ["popper.js", "@popperjs/core"],
  ["lodash.js", "lodash"], ["alpine.js", "alpinejs"], ["handlebars.js", "handlebars"],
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

// Bare specifiers that are app-internal path aliases, never registry packages,
// either exactly or as the first path segment ("components/Header").
const ALIAS_ROOT_RE = /^(?:discourse|app|src|components|plugins|lib|models|services|hooks|views|utils|helpers|common|styles|store|routes|context|constants|features|pages|layouts|assets|static|locales|core|config|adapters|serializers|controllers|templates|mixins|modifiers|initializers|instance-initializers|macros|forms|decorators|transforms)(?:\/|$)/i;

// CDN patterns: captures (packageName, version). npm-backed CDNs report npm names.
const NPM_CDN_PATTERNS = [
  /https?:\/\/cdn\.jsdelivr\.net\/npm\/((?:@[^@/\s"'`]+\/)?[^@/\s"'`]+)(?:@([0-9][\w.+-]*))?/,
  /https?:\/\/unpkg\.com\/((?:@[^@/\s"'`]+\/)?[^@/\s"'`]+)(?:@([0-9][\w.+-]*))?/,
  /https?:\/\/cdn\.skypack\.dev\/((?:@[^@/\s"'`]+\/)?[^@/\s"'`]+)(?:@([0-9][\w.+-]*))?/,
  /https?:\/\/esm\.sh\/(?:v\d+\/)?((?:@[^@/\s"'`]+\/)?[^@/\s"'`]+)(?:@([0-9][\w.+-]*))?/,
  /https?:\/\/esm\.run\/((?:@[^@/\s"'`]+\/)?[^@/\s"'`]+)(?:@([0-9][\w.+-]*))?/,
];
// cdnjs library names are cdnjs identifiers, not necessarily npm names.
const CDNJS_PATTERN = /https?:\/\/cdnjs\.cloudflare\.com\/ajax\/libs\/([^/\s"'`]+)\/([0-9][\w.+-]*)/;

// Bundler fingerprints, evaluated once against the whole source text.
const BUNDLER_FINGERPRINTS = [
  { name: "webpack", re: /__webpack_require__|webpackChunk|webpackJsonp/ },
  { name: "vite", re: /\/@vite\/client|__vite__|__vitePreload|import\.meta\.hot/ },
  { name: "parcel", re: /parcelRequire|\$parcel\$/ },
  { name: "esbuild", re: /__esbuild_|\b__toESM\b/ },
  { name: "@rspack/core", re: /__rspack_require__|__rspack__/ },
];

const EVIDENCE_BY_SOURCE = {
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
  cdnjs: "CDNJS_URL",
  license: "LICENSE",
  runtime: "RUNTIME_VERSION",
  bundler: "BUNDLER_RUNTIME",
  url: "ASSET_URL",
};

const AMD_PSEUDO_MODULES = new Set([
  "exports", "require", "module", "global", "window", "this", "self",
  "bold", "italic", "underline", "line-through", "system", "file", "root"
]);

const NON_JS_ASSET_RE = /\.(css|scss|sass|less|styl|html|htm|wasm|svg|png|jpg|jpeg|gif|ico|webp|avif|woff|woff2|ttf|eot|otf|md|markdown|tpl|hbs|handlebars|mustache|ejs|pug|dust|njk|tmpl|template|json|xml|yaml|yml|txt|csv|tsv|sql|vue|svelte|graphql|gql)$/i;

/** Reduce a bare specifier to its package root: "lodash/fp" -> "lodash", "@a/b/c" -> "@a/b". */
function packageRoot(spec) {
  const parts = spec.split("/");
  if (spec.startsWith("@")) {
    return parts.length >= 2 && parts[1] ? `${parts[0]}/${parts[1]}` : "";
  }
  return parts[0];
}

/**
 * Walks a meriyah AST (JSON) and extracts dependencies + versions.
 *
 * @param {string|object} inputAstOrObject - Path to JSON AST or in-memory AST object
 * @param {string} mapsFile                - Unused (kept for CLI compatibility)
 * @param {string} [sourceFilename]        - Original source URL for the output
 * @param {string} [depType]               - Type field for JSONL ("js", "source", etc.)
 * @param {string} [sourceText]            - Raw source, used for bundler fingerprinting
 */
function extractDependencies(inputAstOrObject, mapsFile, sourceFilename, depType, sourceText) {
  depType = depType || "js";
  let ast;
  if (typeof inputAstOrObject === "string") {
    ast = JSON.parse(fs.readFileSync(path.resolve(inputAstOrObject), "utf-8"));
  } else {
    ast = inputAstOrObject;
  }
  const results = [];
  const jsToExtract = new Set();
  const internallyDefinedModules = new Set();
  const knownImportedIdentifiers = new Map();

  const baseUrl = (sourceFilename && /^https?:\/\//i.test(sourceFilename))
    ? sourceFilename.split("#")[0]
    : null;
  let baseHost = null;
  let baseRootDomain = null;
  try {
    baseHost = baseUrl ? new URL(baseUrl).hostname.toLowerCase() : null;
    if (baseHost) {
      const parts = baseHost.split(".");
      baseRootDomain = parts.length >= 2 ? parts.slice(-2).join(".") : baseHost;
    }
  } catch (_) {
    baseHost = null;
  }

  const ALLOWED_ASSET_CDN_SUFFIXES = [
    ".cloudfront.net", ".s3.amazonaws.com", ".storage.googleapis.com",
    ".akamaized.net", ".fastly.net", ".azureedge.net", ".cdn.cloudflare.net",
  ];

  function isAllowedAssetHost(hostname) {
    if (!hostname || !baseHost) return false;
    const h = hostname.toLowerCase();
    if (h === baseHost) return true;
    if (baseRootDomain && h.endsWith("." + baseRootDomain)) return true;
    return ALLOWED_ASSET_CDN_SUFFIXES.some((sfx) => h.endsWith(sfx));
  }

  function record(dep, version, ln, versionSource) {
    const normalizedVersion = version || "";
    results.push({
      dep,
      version: normalizedVersion,
      line: ln || 0,
      versionSource: versionSource || "runtime",
      confidence: normalizedVersion ? 0.96 : (SPECIFIER_SOURCES.has(versionSource) ? 0.8 : 0.6),
      evidence: [EVIDENCE_BY_SOURCE[versionSource] || "RUNTIME"],
    });
  }

  /** Same-root-domain or static-CDN module: queue the JS file itself for parsing. */
  function queueLocalModule(spec) {
    if (!baseUrl) return;
    try {
      const resolved = new URL(spec, baseUrl);
      if (!/^https?:$/.test(resolved.protocol) || !isAllowedAssetHost(resolved.hostname)) return;
      resolved.hash = "";
      if (/\.(?:js|mjs|cjs)$/i.test(resolved.pathname)) {
        jsToExtract.add(resolved.href);
      }
    } catch (_) {
      // invalid URL, ignore
    }
  }

  /** Add a dependency found in a module specifier or other evidence source. */
  function add(rawDep, version, ln, versionSource = "runtime", forceSpecifier = false) {
    if (!rawDep || typeof rawDep !== "string") return;
    let spec = rawDep.trim().split("#")[0].split("?")[0].trim();
    if (!spec) return;

    const isSpecifier = forceSpecifier || SPECIFIER_SOURCES.has(versionSource);

    // importScripts() and new URL(..., import.meta.url) take URL paths, and AMD
    // ids ending in .js are file paths — none of these name registry packages.
    if (versionSource === "importScripts" || versionSource === "url" ||
        (versionSource === "define" && /\.(?:js|mjs|cjs)$/i.test(spec))) {
      if (/^https?:\/\//i.test(spec)) checkCdn(spec, ln);
      queueLocalModule(spec);
      return;
    }

    if (isSpecifier) {
      // Relative / absolute / URL specifiers reference files, not registry packages.
      if (/^(?:\.{1,2}\/|\/|[a-z][a-z0-9+.-]*:\/\/)/i.test(spec)) {
        if (/^https?:\/\//i.test(spec)) {
          checkCdn(spec, ln);
        }
        queueLocalModule(spec);
        return;
      }
      if (spec === "." || spec === "..") return;
      // node: builtins and data:/blob: URLs
      if (/^(?:data|blob|node|virtual|vite|webpack):/i.test(spec)) {
        if (/^node:/i.test(spec)) record(spec, version, ln, versionSource);
        return;
      }
      // Bundler/TS path aliases (@/x, ~/x, #internal) and template placeholders
      if (/^(?:@\/|~\/|~|#|\$)/.test(spec) || /[{}]/.test(spec)) return;
      if (AMD_PSEUDO_MODULES.has(spec.toLowerCase())) return;
      if (internallyDefinedModules.has(spec)) return;
      // Dot-separated PascalCase identifiers / class names (e.g. LiveOrder.Model)
      if (/^[A-Z][a-zA-Z0-9]*\.[A-Z]/.test(spec)) return;
      if (NON_JS_ASSET_RE.test(spec)) return;
      // Unscoped npm subpaths are fine ("lodash/fp"), but 2+ slashes are app paths
      if (!spec.startsWith("@") && (spec.match(/\//g) || []).length >= 2) return;
      if (ALIAS_ROOT_RE.test(spec)) return;
      if (/[?!=$;*~\s'"`<>\\|]/.test(spec)) return;

      const root = packageRoot(spec);
      if (!root) return;
      if (root.length <= 2 && !TOP_SHORT_NPM_PACKAGES.has(root.toLowerCase())) return;
      record(root, version, ln, versionSource);
      return;
    }

    // Weak evidence sources (license banners, runtime globals, CDN URLs, bundlers)
    let dep = spec.replace(/^[.:,;\-_/!*#]+/, "").replace(/[.:,;\-_/!*#]+$/, "");
    if (!dep) return;
    if (versionSource === "license") {
      dep = dep.toLowerCase();
      dep = BANNER_NAME_ALIASES.get(dep) || dep;
    }
    if (/[{}\s?!=$;*~'"`<>\\|]/.test(dep)) return;
    if (AMD_PSEUDO_MODULES.has(dep.toLowerCase())) return;
    if (dep.length <= 3 && !TOP_SHORT_NPM_PACKAGES.has(dep.toLowerCase()) && versionSource !== "cdn") return;
    if (!dep.startsWith("@") && dep.includes("/")) return;
    record(dep, version, ln, versionSource);
  }

  function line(node) {
    return node?.loc?.start?.line || 0;
  }

  function checkCdn(str, ln) {
    if (typeof str !== "string" || !str.includes("://")) return;
    for (const pat of NPM_CDN_PATTERNS) {
      const m = str.match(pat);
      if (m) { add(m[1], m[2] || "", ln, "cdn"); return; }
    }
    const m = str.match(CDNJS_PATTERN);
    if (m) add(m[1], m[2] || "", ln, "cdnjs");
  }

  function maybeAddImportMap(value, ln) {
    if (typeof value !== "string") return;
    const trimmed = value.trim();
    if (trimmed[0] !== "{" || !trimmed.includes('"imports"')) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (_) {
      return;
    }
    const visitImports = (imports) => {
      if (!imports || typeof imports !== "object") return;
      for (const [specifier, target] of Object.entries(imports)) {
        // The key is the bare specifier code imports; the value is where it loads from.
        if (!specifier.endsWith("/")) add(specifier, "", ln, "importmap");
        if (typeof target === "string") checkCdn(target, ln);
      }
    };
    visitImports(parsed.imports);
    if (parsed.scopes && typeof parsed.scopes === "object") {
      for (const scope of Object.values(parsed.scopes)) visitImports(scope);
    }
  }

  function visit(node) {
    const t = node.type;

    // Track VariableDeclarator: const React = require("react")
    if (t === "VariableDeclarator" && node.id?.type === "Identifier" && node.init?.type === "CallExpression") {
      const c = node.init.callee;
      const args = node.init.arguments || [];
      if (c?.name === "require" && typeof args[0]?.value === "string") {
        knownImportedIdentifiers.set(node.id.name, args[0].value);
      }
    }

    // ImportDeclaration / re-exports: import x from "react"; export * from "react"
    if ((t === "ImportDeclaration" || t === "ExportAllDeclaration" || t === "ExportNamedDeclaration") &&
        typeof node.source?.value === "string") {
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
    if (t === "ImportExpression" && typeof node.source?.value === "string") {
      add(node.source.value, "", line(node), "dynamic_import");
    }

    // CallExpression: require(), define(), System.import(), importScripts(), require.resolve()
    if (t === "CallExpression") {
      const c = node.callee;
      const args = node.arguments || [];

      if (c?.name === "require" && typeof args[0]?.value === "string") {
        add(args[0].value, "", line(node), "require");
      }

      if (c?.type === "MemberExpression" && c.object?.name === "require" && c.property?.name === "resolve") {
        for (const a of args) {
          if (typeof a?.value === "string") add(a.value, "", line(node), "require.resolve");
        }
      }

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
          if (a?.type === "ArrayExpression") {
            for (const el of a.elements || []) {
              if (typeof el?.value === "string") add(el.value, "", line(node), "define");
            }
          }
        }
      }

      if (c?.type === "MemberExpression" && c.object?.name === "System" &&
        c.property?.name === "import" && typeof args[0]?.value === "string") {
        add(args[0].value, "", line(node), "system.import");
      }

      if (c?.name === "importScripts") {
        for (const a of args) {
          if (typeof a?.value === "string") add(a.value, "", line(node), "importScripts");
        }
      }
    }

    // String literals: import maps and CDN URLs
    if (t === "Literal" && typeof node.value === "string") {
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

    // X.version = "18.2.0"
    if (t === "AssignmentExpression" && node.left?.type === "MemberExpression" &&
      node.left.property?.name === "version" && node.left.object?.name &&
      node.right?.value !== undefined && node.right?.value !== null) {
      const objName = node.left.object.name;
      const verVal = String(node.right.value).trim();

      if (/^\d+(\.\d+)+(-[a-zA-Z0-9.-]+)?$/.test(verVal)) {
        if (node.isLicenseDep || node.left.object.isLicenseDep) {
          add(objName, verVal, line(node), "license");
        } else {
          const lowerObj = objName.toLowerCase();
          if (!BLOCKED_VERSION_OBJECTS.has(lowerObj)) {
            if (knownImportedIdentifiers.has(objName)) {
              const actualPkg = knownImportedIdentifiers.get(objName);
              add(actualPkg, verVal, line(node), "runtime", true);
            } else if (KNOWN_LIBRARY_GLOBAL_NAMES.has(lowerObj)) {
              add(KNOWN_LIBRARY_GLOBAL_NAMES.get(lowerObj), verVal, line(node), "runtime");
            }
          }
        }
      }
    }
  }

  // Iterative pre-order walk: deeply nested minified bundles would overflow the
  // call stack with recursion. Skip child-key iteration on leaf AST node types
  // (~65% of nodes in minified bundles) and avoid allocating Object.keys() arrays.
  const LEAF_TYPES = new Set([
    "Identifier", "Literal", "NumericLiteral", "StringLiteral", "BooleanLiteral",
    "NullLiteral", "RegExpLiteral", "BigIntLiteral", "ThisExpression", "Super",
    "EmptyStatement", "DebuggerStatement", "BreakStatement", "ContinueStatement",
    "TemplateElement", "PrivateIdentifier", "MetaProperty", "JSXText", "JSXIdentifier",
  ]);
  const SKIP_KEYS = new Set(["type", "loc", "range", "start", "end", "raw", "span"]);
  const stack = [ast];
  while (stack.length) {
    const node = stack.pop();
    if (!node || typeof node !== "object") continue;
    if (Array.isArray(node)) {
      for (let i = node.length - 1; i >= 0; i--) {
        const el = node[i];
        if (el && typeof el === "object") stack.push(el);
      }
      continue;
    }
    const nt = node.type;
    if (typeof nt === "string") {
      visit(node);
      if (LEAF_TYPES.has(nt)) continue;
    }
    const children = [];
    for (const k in node) {
      if (SKIP_KEYS.has(k)) continue;
      const child = node[k];
      if (child && typeof child === "object") children.push(child);
    }
    for (let i = children.length - 1; i >= 0; i--) {
      stack.push(children[i]);
    }
  }

  if (typeof sourceText === "string" && sourceText) {
    for (const { name, re } of BUNDLER_FINGERPRINTS) {
      if (re.test(sourceText)) record(name, "", 0, "bundler");
    }
  }

  // Deduplicate by dependency while retaining all extraction evidence.
  const seen = new Map();
  for (const r of results) {
    const existing = seen.get(r.dep);
    if (!existing) {
      seen.set(r.dep, r);
    } else {
      existing.evidence = Array.from(new Set([...(existing.evidence || []), ...(r.evidence || [])]));
      existing.confidence = Math.max(existing.confidence || 0, r.confidence || 0);
      if (!existing.version && r.version) {
        existing.version = r.version;
        existing.versionSource = r.versionSource;
        existing.confidence = Math.max(existing.confidence, r.confidence);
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
      confidence: r.confidence,
      evidence: r.evidence || ["RUNTIME"],
      sourceEndpoint: fname,
    }));
  }
  for (const u of jsToExtract) {
    if (u !== baseUrl) out.push(JSON.stringify({ type: "_js_discovery", url: u }));
  }
  if (out.length) {
    console.log(out.join("\n"));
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
