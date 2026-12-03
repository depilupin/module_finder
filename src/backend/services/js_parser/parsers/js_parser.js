const fs = require("fs");
const path = require("path");
const { parseModule, parseScript } = require("meriyah");
const { extractDependencies } = require("./js_version_extractor.js");

let _oxcParseSync = null;
try {
  // Optional Rust N-API ESTree parser (10x-20x faster than JS Meriyah when installed)
  _oxcParseSync = require("oxc-parser").parseSync;
} catch (_) {
  _oxcParseSync = null;
}

const _ESM_HINT_RE = /\b(?:import|export)\b/;

/**
 * Regex-based fallback scanner that builds AST nodes for the 9 target patterns
 * when strict AST parsers fail due to malformed, obfuscated, or mixed ESM/sloppy syntax.
 */
function fallbackScan(source) {
  const body = [];
  const lines = source.split("\n");

  lines.forEach((lineText, idx) => {
    const lineNum = idx + 1;
    const loc = { start: { line: lineNum, column: 0 }, end: { line: lineNum, column: lineText.length } };

    // 1. ImportDeclaration: import ... from "dep" or import "dep"
    for (const m of lineText.matchAll(/import\s+(?:[\s\S]*?\s+from\s+)?["']([^"']+)["']/g)) {
      if (!m[0].includes("import(")) {
        body.push({
          type: "ImportDeclaration",
          source: { type: "Literal", value: m[1], raw: `"${m[1]}"` },
          specifiers: [],
          loc
        });
      }
    }

    // 2. ImportExpression: import("dep")
    for (const m of lineText.matchAll(/import\s*\(\s*["']([^"']+)["']\s*\)/g)) {
      body.push({
        type: "ImportExpression",
        source: { type: "Literal", value: m[1], raw: `"${m[1]}"` },
        loc
      });
    }

    // 3. require("dep")
    for (const m of lineText.matchAll(/require\s*\(\s*["']([^"']+)["']\s*\)/g)) {
      body.push({
        type: "CallExpression",
        callee: { type: "Identifier", name: "require" },
        arguments: [{ type: "Literal", value: m[1], raw: `"${m[1]}"` }],
        loc
      });
    }

    // 4. define(["dep1", "dep2"])
    for (const m of lineText.matchAll(/define\s*\(\s*\[([^\]]+)\]/g)) {
      const deps = Array.from(m[1].matchAll(/["']([^"']+)["']/g)).map(x => ({ type: "Literal", value: x[1] }));
      body.push({
        type: "CallExpression",
        callee: { type: "Identifier", name: "define" },
        arguments: [{ type: "ArrayExpression", elements: deps }],
        loc
      });
    }

    // 5. System.import("dep")
    for (const m of lineText.matchAll(/System\s*\.\s*import\s*\(\s*["']([^"']+)["']\s*\)/g)) {
      body.push({
        type: "CallExpression",
        callee: {
          type: "MemberExpression",
          object: { type: "Identifier", name: "System" },
          property: { type: "Identifier", name: "import" }
        },
        arguments: [{ type: "Literal", value: m[1], raw: `"${m[1]}"` }],
        loc
      });
    }

    // 6. importScripts("dep")
    for (const m of lineText.matchAll(/importScripts\s*\(\s*["']([^"']+)["']\s*\)/g)) {
      body.push({
        type: "CallExpression",
        callee: { type: "Identifier", name: "importScripts" },
        arguments: [{ type: "Literal", value: m[1], raw: `"${m[1]}"` }],
        loc
      });
    }

    // 7. new URL("dep", import.meta.url)
    for (const m of lineText.matchAll(/new\s+URL\s*\(\s*["']([^"']+)["']\s*,\s*import\.meta\.url\s*\)/g)) {
      body.push({
        type: "NewExpression",
        callee: { type: "Identifier", name: "URL" },
        arguments: [
          { type: "Literal", value: m[1], raw: `"${m[1]}"` },
          { type: "MemberExpression", object: { type: "MetaProperty" }, property: { type: "Identifier", name: "url" } }
        ],
        loc
      });
    }

    // 8. CDN URLs
    const cdnPats = [
      /https?:\/\/cdn\.jsdelivr\.net\/npm\/[^@/\s]+@?[\d.]*/g,
      /https?:\/\/unpkg\.com\/[^@/\s]+@?[\d.]*/g,
      /https?:\/\/cdnjs\.cloudflare\.com\/ajax\/libs\/[^/\s]+\/[\d.]*/g,
      /https?:\/\/cdn\.skypack\.dev\/[^@/\s]+@?[\d.]*/g,
      /https?:\/\/esm\.sh\/[^@/\s]+@?[\d.]*/g,
      /https?:\/\/esm\.run\/[^@/\s]+@?[\d.]*/g
    ];
    for (const pat of cdnPats) {
      for (const match of lineText.matchAll(pat)) {
        body.push({ type: "Literal", value: match[0], raw: `"${match[0]}"`, loc });
      }
    }

    // 9. React.version = "18.2.0"
    for (const m of lineText.matchAll(/([A-Za-z0-9_$]+)\s*\.\s*version\s*=\s*["']([^"']+)["']/g)) {
      body.push({
        type: "AssignmentExpression",
        left: {
          type: "MemberExpression",
          object: { type: "Identifier", name: m[1] },
          property: { type: "Identifier", name: "version" }
        },
        right: { type: "Literal", value: m[2], raw: `"${m[2]}"` },
        loc
      });
    }
  });

  return { type: "Program", sourceType: "module", body };
}

const BLOCKED_LICENSE_TERMS = new Set([
  "apache", "mit", "bsd", "gpl", "lgpl", "mpl", "isc", "copyright", "corp", "corporation",
  "llc", "inc", "ltd", "gmbh", "ecmascript", "unicode", "rfc", "w3c", "iso", "ansi",
  "standard", "specification", "version", "@version", "release", "build", "draft", "level",
  "license", "@license", "preserve", "@preserve", "author", "@author", "all", "rights",
  "reserved", "date", "year", "packaged", "bundle", "compiler", "runtime", "minified",
  "this", "http", "https", "www", "github", "gitlab", "source", "file", "project",
  "free", "pro", "icons", "fonts", "core", "edition", "commercial", "community", "loader",
  "full", "plugin", "plugins", "theme", "themes", "ui", "assets", "dist", "node", "npm",
  "chrome", "firefox", "safari", "edge", "ie", "opera", "android", "ios", "es", "es5", "es6",
  "unicode-", "cc-by", "ofl", "sil", "apache-2", "lgpl-2", "gpl-2", "gpl-3", "v", "and", "or",
]);
const STRICT_SEMVER_REGEX = /^\d+\.\d+(\.\d+)?(-[a-zA-Z0-9.-]+)?$/;

/**
 * Parses a JavaScript file using meriyah with fallback strategies
 * and regex pattern extraction so AST generation never fails.
 *
 * @param {string} base64Source - Base64 encoded JavaScript string
 * @param {string} sourceUrl  - Original URL of the file
 * @param {string} depType    - Type field for JSONL ("js", "source", etc.)
 */
function parseJSSource(source, sourceUrl, depType) {
  if (!source) return;

  // Handle HTML document downloads (e.g. 404/500 pages saved as .js)
  if (/^\s*<(?:!DOCTYPE|html|head|body|div)/i.test(source)) {
    const scripts = [];
    const scriptRegex = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
    let match;
    while ((match = scriptRegex.exec(source)) !== null) {
      if (match[1].trim()) scripts.push(match[1]);
    }
    if (scripts.length > 0) {
      source = scripts.join("\n;\n");
    } else {
      // Pure HTML error page with no inline script -> empty AST
      const emptyAst = { type: "Program", sourceType: "module", body: [] };
      extractDependencies(emptyAst, null, sourceUrl, depType, "");
      return;
    }
  }

  // Avoid allocating a second full copy of large bundles when nothing needs stripping
  let cleanSource = source;
  if (cleanSource.startsWith("#!")) {
    cleanSource = cleanSource.replace(/^#!.*/, "");
  }
  if (cleanSource.includes("<!--")) {
    cleanSource = cleanSource.replace(/<!--[\s\S]*?-->/g, "");
  }

  // Collect comments during Meriyah's single tokenization pass (avoids an expensive
  // second multi-MB regex scan over the whole bundle and prevents false matches on "https://").
  const collectedComments = [];
  const onComment = (type, value) => {
    if (type === "MultiLine") {
      collectedComments.push("/*" + value + "*/");
    } else {
      collectedComments.push("//" + value);
    }
  };

  // Common options shared across all parse strategies.
  // loc: false cuts Meriyah AST memory & parse CPU by ~30% (line numbers aren't emitted).
  const common = {
    loc: false,
    next: true,         // stage-3 proposals
    jsx: true,          // JSX support
    globalReturn: true, // allow top-level return (scripts/CommonJS)
    onComment,
  };

  const preferModule = _ESM_HINT_RE.test(cleanSource);
  const strategies = [];

  if (_oxcParseSync) {
    strategies.push({
      name: "oxc-native",
      fn: () => {
        const res = _oxcParseSync("bundle.jsx", cleanSource, {
          sourceType: preferModule ? "module" : "unambiguous",
        });
        if (!res || !res.program || (res.errors && res.errors.length > 0)) {
          throw new Error("oxc parse error");
        }
        const program = typeof res.program === "string" ? JSON.parse(res.program) : res.program;
        if (!program || program.type !== "Program" || !Array.isArray(program.body)) {
          throw new Error("unexpected oxc AST shape");
        }
        if (Array.isArray(res.comments)) {
          for (const c of res.comments) {
            if (c && typeof c.value === "string") {
              collectedComments.push(c.type === "Block" ? "/*" + c.value + "*/" : "//" + c.value);
            }
          }
        }
        return program;
      },
    });
  }

  const modStrat = {
    name: "module-loose",
    fn: () => parseModule(cleanSource, { ...common, module: true, webcompat: true }),
  };
  const scriptStrat = {
    name: "script-loose",
    fn: () => parseScript(cleanSource, { ...common, module: false, webcompat: true }),
  };
  // Try parseScript FIRST when the bundle has no `import`/`export` keywords, avoiding a
  // full 2x parse penalty on classic/UMD/Webpack sloppy-mode bundles.
  if (preferModule) {
    strategies.push(modStrat, scriptStrat);
  } else {
    strategies.push(scriptStrat, modStrat);
  }

  let ast = null;
  let usedStrategy = null;

  for (const strategy of strategies) {
    collectedComments.length = 0;
    try {
      ast = strategy.fn();
      usedStrategy = strategy.name;
      break;
    } catch (_) {
      // strategy failed – try next strategy
    }
  }

  // If AST parsers fail (e.g. due to syntax errors or mixed ESM/sloppy code), use fallback AST scanner
  if (!ast) {
    usedStrategy = "fallback-regex";
    collectedComments.length = 0;
    ast = fallbackScan(cleanSource);
  }

  // Extract license comments and search for JS Maps.
  // When AST parsing succeeded, `collectedComments` already holds every real JS comment
  // from tokenization; only fall back to regex scanning when `fallbackScan` was used.
  const licenseDeps = [];
  let sawSourceMapComment = false;

  function emitSourceMapDiscovery(comment) {
    if (!sourceUrl) return;
    const mapMatch = /[#@]\s*sourceMappingURL\s*=\s*(\S+?)\s*(?:\*\/)?\s*$/i.exec(comment);
    if (!mapMatch) return;
    sawSourceMapComment = true;

    const candidate = mapMatch[1].trim();
    if (!candidate || /^data:/i.test(candidate)) return;

    try {
      const mapUrl = new URL(candidate, sourceUrl).href;
      if (/^https?:/i.test(mapUrl)) {
        console.log(JSON.stringify({ type: "_map_discovery", url: mapUrl }));
      }
    } catch (e) {
      // invalid URL, ignore
    }
  }

  function processComment(comment) {
    // JS Map Extraction
    if (comment.includes("sourceMappingURL")) emitSourceMapDiscovery(comment);

    // License Extraction
    if (!comment.startsWith("/*!") && !comment.includes("@license") && !comment.includes("@preserve")) {
      return;
    }
    const nameVerRegex = /(@?[a-zA-Z][a-zA-Z0-9_\-\.\@\/]{1,})\s*(?:v|version\s+|@version\s+|@)?(\d+\.\d+(?:\.\d+)?(?:-[a-zA-Z0-9\.]+)?)/ig;
    let nvMatch;
    while ((nvMatch = nameVerRegex.exec(comment)) !== null) {
      let depName = nvMatch[1];
      const depVer = nvMatch[2];

      // Strip leading/trailing punctuation cleanly
      depName = depName.replace(/^[.:,;\-_/!*#]+/, "").replace(/[-_.:,;\/!*#@]+$/, '');
      if (!depName || depName.length < 2) continue;

      // Font Awesome check
      if (/font\s*awesome/i.test(comment) && (depName.toLowerCase() === "free" || depName.toLowerCase() === "pro")) {
        depName = "@fortawesome/fontawesome-free";
      }

      if (BLOCKED_LICENSE_TERMS.has(depName.toLowerCase())) continue;
      if (!STRICT_SEMVER_REGEX.test(depVer)) continue;

      // Inject as an AssignmentExpression marked with isLicenseDep so js_version_extractor natively picks it up
      licenseDeps.push({
          type: "AssignmentExpression",
          isLicenseDep: true,
          left: {
            type: "MemberExpression",
            object: { type: "Identifier", name: depName, isLicenseDep: true },
            property: { type: "Identifier", name: "version" }
          },
          right: { type: "Literal", value: depVer },
          loc: { start: { line: 1, column: 0 }, end: { line: 1, column: 0 } }
      });
    }
  }

  if (usedStrategy !== "fallback-regex") {
    for (let i = 0; i < collectedComments.length; i++) {
      processComment(collectedComments[i]);
    }
  } else {
    const commentRegex = /(?:\/\*[\s\S]*?\*\/)|(?:\/\/[^\r\n]*)/g;
    let match;
    while ((match = commentRegex.exec(source)) !== null) {
      processComment(match[0]);
    }
  }

  // Many builds ship "hidden" source maps (no sourceMappingURL comment). Probe the
  // conventional sibling location once per bundle.
  if (!sawSourceMapComment && depType === "js" && sourceUrl && /^https?:/i.test(sourceUrl)) {
    try {
      const u = new URL(sourceUrl);
      if (/\.(?:js|mjs|cjs)$/i.test(u.pathname)) {
        u.pathname += ".map";
        u.search = "";
        u.hash = "";
        console.log(JSON.stringify({ type: "_map_discovery", url: u.href, speculative: true }));
      }
    } catch (_) {
      // ignore
    }
  }

  // Static lazy-chunk discovery (no headless browser needed):
  // 1) Next.js _buildManifest.js / _next/static/chunks/*.js references
  // 2) Webpack runtime chunk hash maps ({0:"a1b2c3",1:"d4e5f6"}[e] + ".js")
  if (sourceUrl && /^https?:/i.test(sourceUrl)) {
    try {
      const discoveredChunks = new Set();
      const base = new URL(sourceUrl);

      // Next.js static chunks (e.g. "static/chunks/pages/admin-3f8a.js" or "/_next/static/chunks/...")
      const nextChunkRe = /["']((?:\/_next\/)?static\/chunks\/[^"'\s<>]+\.(?:js|mjs|cjs))["']/g;
      let cm;
      while ((cm = nextChunkRe.exec(source)) !== null && discoveredChunks.size < 200) {
        let p = cm[1];
        if (!p.startsWith("/")) p = "/_next/" + p;
        try {
          discoveredChunks.add(new URL(p, base.origin).href);
        } catch (_) {}
      }

      // Webpack chunk map: ({0:"vendor",1:"admin"}[e]||e) + "." + {0:"abc12345",1:"def67890"}[e] + ".js"
      const pubMatch = /\.__webpack_require__\.p\s*=\s*["']([^"']+)["']|\b\w\.p\s*=\s*["']([^"']*\/)["']/.exec(source);
      const pubBase = pubMatch ? (pubMatch[1] || pubMatch[2]) : base.pathname.replace(/[^/]+$/, "");
      const wpMapRe = /\{((?:\s*(?:["']?\w+["']?)\s*:\s*["'][a-f0-9]{6,20}["']\s*,?){2,})\}\s*\[\s*\w+\s*\]\s*\+\s*["'](?:\.chunk)?\.js["']/gi;
      let wm;
      while ((wm = wpMapRe.exec(source)) !== null && discoveredChunks.size < 200) {
        const pairRe = /["']?(\w+)["']?\s*:\s*["']([a-f0-9]{6,20})["']/gi;
        let pm;
        while ((pm = pairRe.exec(wm[1])) !== null && discoveredChunks.size < 200) {
          const chunkFile = `${pm[1]}.${pm[2]}.js`;
          try {
            discoveredChunks.add(new URL(pubBase + chunkFile, base).href);
          } catch (_) {}
        }
      }

      for (const chunkUrl of discoveredChunks) {
        if (chunkUrl !== sourceUrl) {
          console.log(JSON.stringify({ type: "_js_discovery", url: chunkUrl, speculative: true }));
        }
      }
    } catch (_) {
      // ignore chunk extraction errors
    }
  }

  if (ast && licenseDeps.length > 0) {
    if (ast.body && Array.isArray(ast.body)) {
      ast.body.push(...licenseDeps);
    } else if (ast.program && ast.program.body && Array.isArray(ast.program.body)) {
      ast.program.body.push(...licenseDeps);
    }
  }

  // Pass directly in memory! No JSON to disk.
  extractDependencies(ast, null, sourceUrl, depType, source);
}

function parseJS(base64Source, sourceUrl, depType) {
  let source;
  try {
    source = Buffer.from(base64Source, "base64").toString("utf-8");
  } catch (e) {
    source = "";
  }
  parseJSSource(source, sourceUrl, depType);
}

// --- CLI entry point ---
if (require.main === module) {
  const args = process.argv.slice(2);
  
  if (args[0] === "--daemon") {
    const readline = require("readline");
    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stdout,
      terminal: false
    });

    let currentBuffer = "";

    rl.on("line", (line) => {
      if (!line.trim()) return;
      try {
        if (line.startsWith("EXECUTE_FILE|")) {
          // Format: EXECUTE_FILE|sourceUrl|depType|filePath
          const withoutPrefix = line.slice("EXECUTE_FILE|".length);
          const lastPipe = withoutPrefix.lastIndexOf("|");
          const filePath = withoutPrefix.slice(lastPipe + 1);
          const header = withoutPrefix.slice(0, lastPipe);
          const headerPipe = header.lastIndexOf("|");
          const sourceUrl = header.slice(0, headerPipe);
          const depType = header.slice(headerPipe + 1);
          const source = fs.readFileSync(filePath, "utf-8");
          parseJSSource(source, sourceUrl, depType);
          console.log("IPC_DONE");
        } else if (line.startsWith("CHUNK|")) {
          // Format: CHUNK|sourceUrl|depType|base64Chunk
          // sourceUrl may contain '|', so locate the chunk using the last two '|' chars
          // (depType and base64 data never contain '|').
          const withoutPrefix = line.slice("CHUNK|".length);
          const lastPipe = withoutPrefix.lastIndexOf("|");
          currentBuffer += withoutPrefix.slice(lastPipe + 1);
        } else if (line.startsWith("EXECUTE|")) {
          // Format: EXECUTE|sourceUrl|depType
          // depType is a simple word (js/source) and never contains '|',
          // so split on the last '|' to correctly handle URLs that contain '|'.
          const withoutPrefix = line.slice("EXECUTE|".length);
          const lastPipe = withoutPrefix.lastIndexOf("|");
          const sourceUrl = withoutPrefix.slice(0, lastPipe);
          const depType   = withoutPrefix.slice(lastPipe + 1);
          parseJS(currentBuffer, sourceUrl, depType);
          currentBuffer = "";
          console.log("IPC_DONE");
        } else {
          // Legacy Format: base64Source|sourceUrl|depType
          const parts = line.split("|");
          if (parts.length >= 3) {
            parseJS(parts[0], parts[1], parts[2]);
          }
          console.log("IPC_DONE");
        }
      } catch (err) {
        currentBuffer = "";
        console.error(JSON.stringify({ error: String(err && err.message || err) }));
        console.log("IPC_DONE");
      }
    });
  } else {
    if (args.length < 3) {
      console.error("Usage: node js_parser.js <base64_source> <source_url> <type>");
      process.exit(1);
    }
    parseJS(args[0], args[1], args[2]);
  }
}

module.exports = { parseJS };
