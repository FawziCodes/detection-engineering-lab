// Validates dashboards/splunk/detection-overview.json against Splunk's own published schemas:
// the dashboard structure, every panel's options, and that each reference points at something real.

const fs = require("fs");
const path = require("path");
const Ajv = require("ajv").default;
const { defaultSchema } = require("@splunk/dashboard-definition");
const schemas = require("@splunk/visualization-schemas");

const root = path.resolve(__dirname, "..", "..");
const file = process.argv[2] || path.join(root, "dashboards", "splunk", "detection-overview.json");
const dashboard = JSON.parse(fs.readFileSync(file, "utf8"));
const ajv = new Ajv({ strict: false, allErrors: true, allowUnionTypes: true });
const problems = [];

function validate(label, schema, value) {
  const run = ajv.compile(schema);
  if (run(value)) return;
  for (const e of run.errors) {
    const extra = e.params.additionalProperty ? ` (${e.params.additionalProperty})` : "";
    problems.push(`${label}${e.instancePath}: ${e.message}${extra}`);
  }
}

// The dashboard uses the single-page layout every Splunk 9 release reads. The published schema covers
// the newer tabbed one, which is the same layout wrapped in a tab.
const { globalInputs, ...page } = dashboard.layout;
const tabbed = { globalInputs, tabs: { items: [{ layoutId: "main" }] }, layoutDefinitions: { main: page } };
validate("dashboard", defaultSchema, { ...dashboard, layout: tabbed });

const OPTIONS = {
  "splunk.bar": schemas.barOptionsSchema,
  "splunk.column": schemas.columnOptionsSchema,
  "splunk.singlevalue": schemas.singleValueOptionsSchema,
  "splunk.table": schemas.tableOptionsSchema,
};
for (const [id, viz] of Object.entries(dashboard.visualizations)) {
  if (!OPTIONS[viz.type]) {
    problems.push(`${id}: no schema for ${viz.type}`);
    continue;
  }
  const schema = { type: "object", properties: OPTIONS[viz.type], additionalProperties: false };
  validate(id, schema, viz.options);
  for (const source of Object.values(viz.dataSources)) {
    if (!dashboard.dataSources[source]) problems.push(`${id}: unknown data source ${source}`);
  }
}
for (const [id, source] of Object.entries(dashboard.dataSources)) {
  const parent = source.options.extend;
  if (parent && !dashboard.dataSources[parent]) problems.push(`${id}: extends unknown ${parent}`);
}
const placed = new Set(dashboard.layout.structure.map((s) => s.item));
for (const id of Object.keys(dashboard.visualizations)) {
  if (!placed.has(id)) problems.push(`${id}: not on the layout`);
}
for (const id of placed) if (!dashboard.visualizations[id]) problems.push(`layout: unknown panel ${id}`);

problems.forEach((p) => console.log(`ERROR ${p}`));
console.log(`${Object.keys(dashboard.visualizations).length} Splunk panels checked, ${problems.length} problems`);
process.exit(problems.length ? 1 : 0);
