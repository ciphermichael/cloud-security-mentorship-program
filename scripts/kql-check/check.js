// Check every .kql file with Microsoft's KQL parser: node check.js FOLDER...
//
// Each query is checked against the nearest schema.json, in its own folder, in
// a "data" folder beside it, or in the same places further up. Wrong syntax,
// unknown columns and many type mistakes are errors.
"use strict";

const fs = require("node:fs");
const path = require("node:path");
require("@kusto/language-service-next/bridge.min.js");
require("@kusto/language-service-next/Kusto.Language.Bridge.min.js");
const { GlobalState, KustoCode } = Kusto.Language;
const { DatabaseSymbol, TableSymbol } = Kusto.Language.Symbols;

function findQueries(folder) {
  return fs.readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(folder, entry.name);
    if (entry.isDirectory()) {
      return ["node_modules", ".venv", ".git", "legacy"].includes(entry.name) ? [] : findQueries(full);
    }
    return entry.name.endsWith(".kql") ? [full] : [];
  });
}

function findSchema(file) {
  for (let folder = path.resolve(path.dirname(file)); ; folder = path.dirname(folder)) {
    for (const place of [folder, path.join(folder, "data")]) {
      const schema = path.join(place, "schema.json");
      if (fs.existsSync(schema)) return JSON.parse(fs.readFileSync(schema, "utf8"));
    }
    if (folder === path.dirname(folder)) throw new Error(`no schema.json for ${file}`);
  }
}

function diagnose(text, schema) {
  const tables = Object.entries(schema).map(([name, columns]) =>
    TableSymbol.From(`(${Object.entries(columns).map(([c, t]) => `${c}: ${t}`).join(", ")})`).WithName(name));
  const database = new DatabaseSymbol.$ctor1("logs", tables);
  const code = KustoCode.ParseAndAnalyze(text, GlobalState.Default.WithDatabase(database));
  const found = code.GetDiagnostics();
  const errors = [];
  for (let i = 0; i < found.Count; i += 1) {
    const item = found.getItem(i);
    if (item.Severity === "Error") {
      errors.push(`line ${text.slice(0, item.Start).split("\n").length}: ${item.Message}`);
    }
  }
  return errors;
}

module.exports = { diagnose };

if (require.main === module) {
  const files = process.argv.slice(2).flatMap(findQueries);
  let bad = files.length === 0 ? 1 : 0;
  for (const file of files) {
    for (const error of diagnose(fs.readFileSync(file, "utf8"), findSchema(file))) {
      console.log(`${file}: ${error}`);
      bad += 1;
    }
  }
  console.log(`Checked ${files.length} KQL file(s): ${bad} problem(s).`);
  process.exitCode = bad ? 1 : 0;
}
