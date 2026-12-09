// Checks the page's charts and surfaces can be drawn: every value they plot,
// at the default workload and at the extremes of every slider, is finite and
// positive, as a log scale needs.
//
//   node design/models/cgka-scaling/check.js
const fs = require("fs");
const path = require("path");

const dir = __dirname;
const model = fs.readFileSync(path.join(dir, "model.js"), "utf8");
const html = fs.readFileSync(path.join(dir, "index.html"), "utf8");
const page = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]).join("\n");
new Function(page);

// The model and the chart and surface definitions, without the DOM.
const charts = page.slice(0, page.indexOf("function el("));
const surfaces = page.slice(page.indexOf("const METRICS"), page.indexOf("const cssColor"));
const ctx = new Function(`${model}\n${charts}\n${surfaces}\nreturn { STRATEGIES, CHARTS, METRICS, AXES };`)();

const workloads = [
  { n: 32, k: 20, g: 5, removals: 1, pcsDays: 30, horizon: 12, offline: 1, shape: "synced", prune: false, signPairwise: false },
  { n: 4096, k: 1000, g: 50, removals: 10, pcsDays: 1, horizon: 36, offline: 12, shape: "blank", prune: true, signPairwise: true },
  { n: 4, k: 1, g: 1, removals: 0, pcsDays: 363, horizon: 1, offline: 0.25, shape: "concurrent", prune: false, signPairwise: false },
];

let points = 0;
const bad = [];
const check = (where, v) => {
  points++;
  if (!(Number.isFinite(v) && v > 0)) bad.push(`${where}: ${v}`);
};
for (const w of workloads) {
  for (const c of ctx.CHARTS) for (const x of c.xs(w)) for (const s of ctx.STRATEGIES) check(`${c.id} ${s.key} x=${x}`, c.y(s, w, x));
  for (const [mk, m] of Object.entries(ctx.METRICS))
    for (const [ak, a] of Object.entries(ctx.AXES))
      for (const y of a.y.values(w)) for (const x of a.x.values(w)) for (const s of ctx.STRATEGIES)
        check(`${mk} ${ak} ${s.key} x=${x} y=${y}`, m.f(s, a.at(w, x, y)));
}
console.log(`${points} values, ${bad.length} not plottable`);
bad.slice(0, 10).forEach((b) => console.log("  " + b));
process.exit(bad.length ? 1 : 0);
