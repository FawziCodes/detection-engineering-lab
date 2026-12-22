// Parses every KQL query with Microsoft's own Kusto language service and checks it against the
// Sentinel table schemas in tables.json: unknown columns, wrong types and syntax errors all fail.
//
//   node check.js            check rules/sentinel and the workbook
//   node check.js file.kql   check specific files

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const root = path.resolve(__dirname, "..", "..");
const lib = path.join(__dirname, "node_modules", "@kusto", "language-service-next");
for (const f of ["bridge.min.js", "Kusto.Language.Bridge.min.js"]) {
  vm.runInThisContext(fs.readFileSync(path.join(lib, f), "utf8"), { filename: f });
}
const { Kusto, System } = globalThis;
const Sym = Kusto.Language.Symbols;

function globals() {
  const tables = JSON.parse(fs.readFileSync(path.join(__dirname, "tables.json"), "utf8"));
  const list = [];
  for (const [name, cols] of Object.entries(tables)) {
    const schema = Object.entries(cols).map(([c, t]) => `['${c}']: ${t}`).join(", ");
    list.push(new Sym.TableSymbol.$ctor7(name, `(${schema})`, null));
  }
  const db = new Sym.DatabaseSymbol.ctor("sentinel", list);
  return Kusto.Language.GlobalState.Default.WithDatabase(db);
}
const state = globals();

function check(label, query) {
  const code = Kusto.Language.KustoCode.ParseAndAnalyze(query, state);
  let bad = 0;
  for (const d of toArray(code.GetDiagnostics())) {
    if (d.Severity !== "Error" && d.Severity !== "Warning") continue;
    bad++;
    const line = query.slice(0, d.Start).split("\n").length;
    console.log(`${d.Severity.toUpperCase()} ${label}:${line} ${d.Message}`);
  }
  return bad;
}

function toArray(ro) {
  const out = [];
  const n = System.Array.getCount(ro, Kusto.Language.Diagnostic);
  for (let i = 0; i < n; i++) out.push(System.Array.getItem(ro, i, Kusto.Language.Diagnostic));
  return out;
}

function* walk(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) yield* walk(p);
    else if (e.name.endsWith(".kql")) yield p;
  }
}

// Workbook parameters are filled in by Sentinel at run time. Substitute harmless literals.
function workbookQueries(file) {
  const out = [];
  const visit = (node, trail) => {
    if (Array.isArray(node)) node.forEach((n, i) => visit(n, `${trail}[${i}]`));
    else if (node && typeof node === "object") {
      if (typeof node.query === "string") {
        const q = node.query
          .replace(/\{TimeRange:grain\}/g, "1h")
          .replace(/\{TimeRange\}/g, "> ago(1d)")
          .replace(/\{Rule\}/g, "'a', 'b'");
        out.push([`${path.relative(root, file)} ${node.title || trail}`, q]);
      }
      for (const [k, v] of Object.entries(node)) if (k !== "query") visit(v, `${trail}.${k}`);
    }
  };
  visit(JSON.parse(fs.readFileSync(file, "utf8")), "");
  return out;
}

const args = process.argv.slice(2);
const files = args.length ? args : [...walk(path.join(root, "rules", "sentinel"))];
let bad = 0;
let count = 0;
for (const f of files) {
  count++;
  bad += check(path.relative(root, path.resolve(f)), fs.readFileSync(f, "utf8"));
}
const workbook = path.join(root, "dashboards", "sentinel", "detection-overview.workbook.json");
if (!args.length && fs.existsSync(workbook)) {
  for (const [label, q] of workbookQueries(workbook)) {
    count++;
    bad += check(label, q);
  }
}
console.log(`${count} KQL queries checked, ${bad} problems`);
process.exit(bad ? 1 : 0);
