const fs = require("fs");
const path = require("path");
const { parseModule, parseScript } = require("meriyah");
const { extractDependencies } = require("./js_version_extractor.js");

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
function parseJS(base64Source, sourceUrl, depType) {
  let source;
  try {
    source = Buffer.from(base64Source, 'base64').toString('utf-8');
  } catch (e) {
    source = "";
  }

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

  // Sanitize source code
  const cleanSource = source.replace(/^#!.*/, "").replace(/<!--[\s\S]*?-->/g, "");

  // Common options shared across all parse strategies
  const common = {
    loc: true,          // line numbers only; ranges/raw are unused and cost memory
    next: true,         // stage-3 proposals
    jsx: true,          // JSX support
    globalReturn: true, // allow top-level return (scripts/CommonJS)
  };

  const strategies = [
    {
      name: "module-loose",
      fn: () => parseModule(cleanSource, { ...common, module: true, webcompat: true }),
    },
    {
      name: "script-loose",
      fn: () => parseScript(cleanSource, { ...common, module: false, webcompat: true }),
    },
  ];

  let ast = null;
  let usedStrategy = null;

  for (const strategy of strategies) {
    try {
      ast = strategy.fn();
      usedStrategy = strategy.name;
      break;
    } catch (_) {
      // strategy failed – try next strategy
    }
  }

  // If Meriyah parsers fail (e.g. due to syntax errors or mixed ESM/sloppy code), use fallback AST scanner
  if (!ast) {
    usedStrategy = "fallback-regex";
    ast = fallbackScan(cleanSource);
  }

  // Extract license comments globally and search for JS Maps
  const licenseDeps = [];
  const commentRegex = /(?:\/\*[\s\S]*?\*\/)|(?:\/\/[^\r\n]*)/g;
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

  let match;
  while ((match = commentRegex.exec(source)) !== null) {
    const comment = match[0];

    // JS Map Extraction
    if (comment.includes("sourceMappingURL")) emitSourceMapDiscovery(comment);

    // License Extraction
    if (!comment.startsWith("/*!") && !comment.includes("@license") && !comment.includes("@preserve")) {
      continue;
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
        if (line.startsWith("CHUNK|")) {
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
