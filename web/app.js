// Watchpost // operations terminal. Zero dependencies, zero network calls.
// Data contract: window.WP_PAYLOAD (board.json or wall.json) and optional window.WP_WALL.
// No built-in data: an absent payload renders an explicit empty state.
"use strict";

/* ---------------- helpers ---------------- */
const $q = (s) => document.querySelector(s);
const pad = (n) => String(n).padStart(2, "0");
const NOW = Date.now();
function el(tag, attrs, ...kids){
  const e = document.createElement(tag);
  if (attrs) for (const [k, v] of Object.entries(attrs)){
    if (v === null || v === undefined) continue;
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "text") e.textContent = v;
    else e.setAttribute(k, v);
  }
  for (const k of kids.flat()){
    if (k === null || k === undefined || k === false) continue;
    e.append(typeof k === "object" ? k : document.createTextNode(String(k)));
  }
  return e;
}
const NS = "http://www.w3.org/2000/svg";
function svEl(tag, attrs, ...kids){
  const e = document.createElementNS(NS, tag);
  if (attrs) for (const [k, v] of Object.entries(attrs)) if (v !== null) e.setAttribute(k, v);
  for (const k of kids.flat()) if (k) e.append(k);
  return e;
}
function icon(d){ return svEl("path", { d, fill: "none", stroke: "currentColor", "stroke-width": "1.6",
  "stroke-linecap": "round", "stroke-linejoin": "round" }); }
function svgI(d){ const s = svEl("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" }, icon(d)); return s; }
const fmtAge = (m) => {
  if (m === null || m === undefined || !isFinite(m)) return "NEVER";
  return m < 60 ? m + "m" : (m < 1440 ? Math.floor(m / 60) + "h" + pad(Math.floor(m % 60)) + "m" : Math.floor(m / 1440) + "d");
};
const fmtAgeAgo = (m) => { const a = fmtAge(m); return a === "NEVER" ? a : a + " AGO"; };
const agoMin = (ts) => Math.max(0, Math.round((Date.now() - ts) / 6e4));
function fmtKm(km){ return km < 900 ? Math.round(km) + " km" : (km / 111).toFixed(0) + " nm*"; } // *rough, for ring labels
function havKm(a, b){
  const R = 6371, toR = Math.PI / 180;
  const dLat = (b[0] - a[0]) * toR, dLon = (b[1] - a[1]) * toR;
  const s = Math.sin(dLat / 2) ** 2 + Math.cos(a[0] * toR) * Math.cos(b[0] * toR) * Math.sin(dLon / 2) ** 2;
  return 2 * R * Math.asin(Math.sqrt(s));
}
function catColors(){
  const s = getComputedStyle(document.documentElement), v = (n) => s.getPropertyValue(n).trim();
  return { news: v("--cyan") || "#35e7ff", vuln: v("--mag") || "#ff3d81", scene: v("--amber") || "#ffb454", raw: v("--dim") || "#5a7186" };
}
const TCON_COLORS = ["#2ee6a8", "#7ddb6c", "#ffb454", "#ff8f4d", "#ff4d6a"];

/* ---------------- payload ---------------- */
const WP = window.WP_PAYLOAD || null;
const WALL_ONLY = window.WP_WALL === true || (WP && WP.wall === true) || location.pathname === "/wall";
const NODE = (WP && typeof WP.node === "string" && WP.node) ? WP.node : "POST-01";
const BUILD = (WP && typeof WP.build === "number" && isFinite(WP.build)) ? WP.build : 0;
const CATS = ["news", "vuln", "scene", "raw"];
const DOMS = ["cyber", "geo", "net", "sensor"];
const normCat = (c) => CATS.includes(c) ? c : "raw";
const normDom = (d) => DOMS.includes(d) ? d : "cyber";
function normLl(v){
  return Array.isArray(v) && v.length === 2 && typeof v[0] === "number" && typeof v[1] === "number" &&
    isFinite(v[0]) && isFinite(v[1]) ? [v[0], v[1]] : null;
}
const strOr = (v, d) => typeof v === "string" ? v : (d === undefined ? "" : d);
const strList = (v) => Array.isArray(v) ? v.filter((x) => typeof x === "string" && x.length > 0) : [];
const numOr = (v, d) => (typeof v === "number" && isFinite(v)) ? v : d;
const clampInt = (v, lo, hi, d) => Math.max(lo, Math.min(hi, Math.round(numOr(v, d))));
const clamp01 = (v) => Math.max(0, Math.min(1, numOr(v, 0)));
const isObj = (v) => !!v && typeof v === "object" && !Array.isArray(v);
const intOr = (v, d) => Math.max(0, Math.round(numOr(v, d)));
const countOr = (v, d) => Array.isArray(v) ? v.length : intOr(v, d);
const countFromIds = (v) => Array.isArray(v) ? v.length : intOr(v, 0);
function msNum(v){
  if (typeof v === "number" && isFinite(v)) return v < 1e12 ? v * 1000 : v;
  if (typeof v === "string" && v){ const t = Date.parse(v); if (isFinite(t)) return t; }
  return 0;
}
function normCorr(c){
  if (!c || typeof c !== "object") return null;
  const cls = strOr(c.classification, "").trim();
  return {
    asset_id: strOr(c.asset_id, ""),
    event_id: strOr(c.event_id, ""),
    rule: strOr(c.rule, ""),
    classification: cls || "CORRELATED",
    confidence: clamp01(c.confidence),
    evidence: strOr(c.evidence, ""),
    title: strOr(c.title, ""),
    ts: msNum(c.ts),
    hot: numOr(c.hot, 0),
    category: normCat(c.category),
    source: strOr(c.source, ""),
  };
}
function normDependency(d){
  if (!d || typeof d !== "object") return null;
  return { id: strOr(d.id, ""), kind: strOr(d.kind, ""), reason: strOr(d.reason, "") };
}
function normImpact(i){
  if (!i || typeof i !== "object") return null;
  return {
    asset_id: strOr(i.asset_id, ""),
    depth: clampInt(i.depth, 0, 99, 0),
    path: strList(i.path),
    criticality: clampInt(i.criticality, 0, 5, 0),
  };
}
function normHitMatch(m){
  if (!isObj(m)) return null;
  const assetId = strOr(m.asset_id, "");
  if (!assetId) return null;
  return {
    asset_id: assetId,
    name: strOr(m.name, ""),
    kind: strOr(m.kind, ""),
    criticality: clampInt(m.criticality, 0, 5, 0),
    owner: strOr(m.owner, ""),
    location: strOr(m.location, ""),
    tags: strList(m.tags),
    rule: strOr(m.rule, ""),
    confidence: clamp01(m.confidence),
    evidence: strOr(m.evidence, ""),
    impact_count: clampInt(m.impact_count, 0, 9999, 0),
  };
}
function normHitImpacted(row){
  if (!isObj(row)) return null;
  const assetId = strOr(row.asset_id, "");
  if (!assetId) return null;
  return {
    asset_id: assetId,
    depth: clampInt(row.depth, 0, 99, 0),
    criticality: clampInt(row.criticality, 0, 5, 0),
    path: strList(row.path),
    via: strList(row.via),
  };
}
function normHitBlast(b){
  const raw = isObj(b) ? b : {};
  return {
    affected_count: clampInt(raw.affected_count, 0, 99999, 0),
    critical_affected: clampInt(raw.critical_affected, 0, 99999, 0),
    max_depth: clampInt(raw.max_depth, 0, 99, 0),
    impacted: Array.isArray(raw.impacted) ? raw.impacted.map(normHitImpacted).filter(Boolean) : [],
    spofs: strList(raw.spofs),
  };
}
function normHit(h){
  if (!isObj(h)) return null;
  const id = strOr(h.id, "");
  if (!id) return null;
  return {
    id,
    title: strOr(h.title, ""),
    ts: msNum(h.ts),
    category: normCat(h.category),
    source: strOr(h.source, ""),
    hot: numOr(h.hot, 0),
    tags: strList(h.tags),
    entities: strList(h.entities),
    matched_count: clampInt(h.matched_count, 0, 9999, 0),
    is_kev: h.is_kev === true,
    matches: Array.isArray(h.matches) ? h.matches.map(normHitMatch).filter(Boolean) : [],
    blast_radius: normHitBlast(h.blast_radius),
    headline: strOr(h.headline, ""),
  };
}
function normHitSummary(s){
  const raw = isObj(s) ? s : {};
  return {
    total: clampInt(raw.total, 0, 999999, 0),
    kev: clampInt(raw.kev, 0, 999999, 0),
    matched_assets: clampInt(raw.matched_assets, 0, 999999, 0),
    critical_assets: clampInt(raw.critical_assets, 0, 999999, 0),
    affected_assets: clampInt(raw.affected_assets, 0, 999999, 0),
    top_event_id: strOr(raw.top_event_id, ""),
    top_title: strOr(raw.top_title, ""),
  };
}
function normAsset(a){
  if (!a || typeof a !== "object") return null;
  const id = strOr(a.id, "");
  if (!id) return null;
  const name = strOr(a.name, "") || id;
  return {
    id,
    name,
    kind: strOr(a.kind, "") || "asset",
    criticality: clampInt(a.criticality, 1, 5, 1),
    owner: strOr(a.owner, ""),
    location: strOr(a.location, ""),
    software: strList(a.software),
    packages: strList(a.packages),
    cpes: strList(a.cpes),
    asns: strList(a.asns),
    indicators: strList(a.indicators),
    tags: strList(a.tags),
    cves: strList(a.cves),
    source: strOr(a.source, ""),
    dependencies: Array.isArray(a.dependencies) ? a.dependencies.map(normDependency).filter(Boolean) : [],
    dependents: strList(a.dependents),
    impact: Array.isArray(a.impact) ? a.impact.map(normImpact).filter(Boolean) : [],
    correlations: Array.isArray(a.correlations) ? a.correlations.map(normCorr).filter(Boolean) : [],
  };
}
function normEdge(e){
  if (!e || typeof e !== "object") return null;
  const from = strOr(e.from, ""), to = strOr(e.to, "");
  if (!from || !to) return null;
  return { from, to, kind: strOr(e.kind, ""), reason: strOr(e.reason, ""), source: strOr(e.source, "") };
}
function normAttackPath(p){
  if (!isObj(p)) return null;
  const entry = strOr(p.entry, ""), target = strOr(p.target, ""), path = strList(p.path);
  if (!entry && !target && !path.length) return null;
  return {
    entry, target, path,
    techniques: strList(p.techniques),
    depth: clampInt(p.depth, 0, 99, 0),
    target_criticality: clampInt(p.target_criticality, 0, 5, 0),
    classification: strOr(p.classification, "").trim() || "SIMULATED",
    assumptions: strList(p.assumptions),
  };
}
function normIncidentBasis(x){
  if (!isObj(x)) return null;
  const a = strOr(x.a, ""), b = strOr(x.b, ""), shared = strList(x.shared_assets);
  if (!a && !b && !shared.length) return null;
  return { a, b, shared_assets: shared };
}
function normIncidentEvent(e){
  if (!isObj(e)) return null;
  let matched = strList(e.matched_assets);
  if (!matched.length && Array.isArray(e.matched)) matched = strList(e.matched);
  let impacted = strList(e.impacted_assets);
  if (!impacted.length && Array.isArray(e.impacted)){
    impacted = e.impacted.map((x) => isObj(x) ? strOr(x.asset_id, "") : strOr(x, "")).filter(Boolean);
  }
  const eventId = strOr(e.event_id, "") || strOr(e.id, "");
  const title = strOr(e.title, "");
  if (!eventId && !title && !matched.length && !impacted.length) return null;
  return {
    event_id: eventId,
    title,
    ts: msNum(e.ts),
    hot: numOr(e.hot, 0),
    category: strOr(e.category, ""),
    source: strOr(e.source, ""),
    matched_assets: matched,
    impacted_assets: impacted,
  };
}
function normIncident(x){
  if (!isObj(x)) return null;
  const id = strOr(x.id, "");
  const events = Array.isArray(x.events) ? x.events.map(normIncidentEvent).filter(Boolean) : [];
  let eventIds = strList(x.event_ids);
  if (!eventIds.length) eventIds = events.map((e) => e.event_id).filter(Boolean);
  const basis = Array.isArray(x.basis) ? x.basis.map(normIncidentBasis).filter(Boolean) : [];
  let shared = strList(x.shared_assets);
  if (!shared.length && basis.length){
    const seen = new Set();
    shared = [];
    for (const row of basis) for (const a of row.shared_assets) if (!seen.has(a)){ seen.add(a); shared.push(a); }
  }
  const impacted = strList(x.impacted_assets);
  let affected = strList(x.affected_assets);
  if (!affected.length){
    const seen = new Set();
    for (const a of [...shared, ...impacted, ...events.flatMap((e) => e.matched_assets)]){
      if (!seen.has(a)){ seen.add(a); affected.push(a); }
    }
  }
  if (!id && !events.length && !eventIds.length && !affected.length && !impacted.length && !shared.length) return null;
  return {
    id,
    classification: strOr(x.classification, "").trim() || "INFERRED",
    event_ids: eventIds,
    events,
    basis,
    shared_assets: shared,
    affected_assets: affected,
    impacted_assets: impacted,
    critical_impacted: clampInt(x.critical_impacted, 0, 9999, 0),
    max_depth: clampInt(x.max_depth, 0, 99, 0),
    spofs: strList(x.spofs),
    window_hours: numOr(x.window_hours, 0),
    assumptions: strList(x.assumptions),
  };
}
function normScenarioImpact(im){
  if (!isObj(im)) return null;
  const assetId = strOr(im.asset_id, "");
  if (!assetId) return null;
  return {
    asset_id: assetId,
    depth: clampInt(im.depth, 0, 99, 0),
    path: strList(im.path),
    criticality: clampInt(im.criticality, 0, 5, 0),
    via: strList(im.via),
  };
}
function normScenarioResult(r){
  const raw = isObj(r) ? r : {};
  const impacted = Array.isArray(raw.impacted) ? raw.impacted.map(normScenarioImpact).filter(Boolean) : [];
  const affected = strList(raw.affected);
  const failed = strList(raw.failed);
  const maxDepth = impacted.reduce((m, row) => Math.max(m, row.depth), 0);
  const critFromImpacted = impacted.filter((row) => row.criticality >= 4).length;
  return {
    failed,
    prevented: countFromIds(raw.prevented),
    protected: countFromIds(raw.protected),
    impacted,
    affected,
    affected_count: countOr(raw.affected_count, affected.length),
    impacted_count: countOr(raw.impacted_count, impacted.length),
    critical_affected: countOr(raw.critical_affected, critFromImpacted),
    max_depth: clampInt(raw.max_depth, 0, 99, maxDepth),
    spofs: strList(raw.spofs),
    classification: strOr(raw.classification, "").trim() || "SIMULATED",
  };
}
function normIntervention(iv){
  if (!isObj(iv)) return null;
  const id = strOr(iv.id, ""), name = strOr(iv.name, "");
  if (!id && !name) return null;
  const red = isObj(iv.reduction) ? iv.reduction : {};
  return {
    id, name,
    type: strOr(iv.type, ""),
    assets: strList(iv.assets),
    assumption: strOr(iv.assumption, ""),
    result: normScenarioResult(iv.result),
    reduction: { affected: Math.round(numOr(red.affected, 0)), critical: Math.round(numOr(red.critical, 0)) },
    best: iv.best === true,
  };
}
function normRankedEffect(raw){
  const r = isObj(raw) ? raw : {};
  return {
    affected_reduction: clampInt(r.affected_reduction, 0, 99999, 0),
    critical_reduction: clampInt(r.critical_reduction, 0, 99999, 0),
    delay_hours: clampInt(r.delay_hours, 0, 99999999, 0),
    critical_delay_hours: clampInt(r.critical_delay_hours, 0, 99999999, 0),
  };
}
function normRankedSummary(raw){
  const r = isObj(raw) ? raw : {};
  return {
    affected_count: clampInt(r.affected_count, 0, 99999, 0),
    critical_affected: clampInt(r.critical_affected, 0, 99999, 0),
    new_after_hour_zero: clampInt(r.new_after_hour_zero, 0, 99999, 0),
    first_spread_hour: nullableInt(r.first_spread_hour),
  };
}
function normRankedCandidate(c){
  if (!isObj(c)) return null;
  const id = strOr(c.id, ""), name = strOr(c.name, "");
  if (!id && !name) return null;
  return {
    id, name,
    type: strOr(c.type, ""),
    assets: strList(c.assets),
    assumption: strOr(c.assumption, ""),
    apply_hour: clampInt(c.apply_hour, 0, 720, 0),
  };
}
function normRankedPick(raw){
  if (!isObj(raw)) return null;
  const id = strOr(raw.id, ""), name = strOr(raw.name, "");
  if (!id && !name) return null;
  return {
    rank: clampInt(raw.rank, 1, 9999, 1),
    id, name,
    type: strOr(raw.type, ""),
    assets: strList(raw.assets),
    assumption: strOr(raw.assumption, ""),
    apply_hour: clampInt(raw.apply_hour, 0, 720, 0),
    marginal: normRankedEffect(raw.marginal),
    cumulative: normRankedEffect(raw.cumulative),
    summary: normRankedSummary(raw.summary),
  };
}
function normRanked(raw){
  if (!isObj(raw)) return null;
  const picks = Array.isArray(raw.picks) ? raw.picks.map(normRankedPick).filter(Boolean) : [];
  const rawOutcome = isObj(raw.outcome) ? raw.outcome : {};
  const rawWeights = isObj(raw.weights) ? raw.weights : {};
  const note = strOr(rawWeights.note, "");
  return {
    classification: strOr(raw.classification, "").trim() || "SIMULATED",
    hours: clampInt(raw.hours, 0, 720, 72),
    apply_hour: clampInt(raw.apply_hour, 0, 720, 0),
    entries: strList(raw.entries),
    budget: clampInt(raw.budget, 0, 12, 2),
    picks_count: clampInt(raw.picks_count, 0, 12, picks.length),
    candidates: Array.isArray(raw.candidates) ? raw.candidates.map(normRankedCandidate).filter(Boolean) : [],
    baseline: normRankedSummary(raw.baseline),
    picks,
    outcome: {
      selected_ids: strList(rawOutcome.selected_ids),
      unpicked_ids: strList(rawOutcome.unpicked_ids),
      remaining_budget: clampInt(rawOutcome.remaining_budget, 0, 12, 0),
      ...normRankedSummary(rawOutcome),
    },
    total: normRankedEffect(raw.total),
    weights_note: note || "Modeled traversal hours, not probabilities.",
    assumptions: strList(raw.assumptions),
  };
}
function normScenario(sc){
  if (!isObj(sc)) return null;
  const id = strOr(sc.id, ""), name = strOr(sc.name, "");
  if (!id && !name) return null;
  const interventions = Array.isArray(sc.interventions) ? sc.interventions.map(normIntervention).filter(Boolean) : [];
  let best = (typeof sc.best_intervention === "string" && sc.best_intervention) ? sc.best_intervention : null;
  if (!best){ const b = interventions.find((iv) => iv.best); if (b && b.id) best = b.id; }
  const durRaw = intOr(sc.duration_min, 720);
  const durationMin = durRaw > 0 ? durRaw : 720;
  return {
    id, name,
    description: strOr(sc.description, ""),
    failures: strList(sc.failures),
    classification: strOr(sc.classification, "").trim() || "SIMULATED",
    baseline: normScenarioResult(sc.baseline),
    interventions,
    best_intervention: best,
    assumptions: strList(sc.assumptions),
    duration_min: durationMin,
    recovery: normRecovery(sc.recovery, durationMin),
    ranked: normRanked(sc.ranked),
  };
}
function nullableInt(v){
  return (typeof v === "number" && isFinite(v)) ? Math.max(0, Math.round(v)) : null;
}
function normRecoveryAsset(a){
  if (!isObj(a)) return null;
  const assetId = strOr(a.asset_id, "");
  if (!assetId) return null;
  const st = strOr(a.status, "").trim();
  return {
    asset_id: assetId,
    direct_failed: a.direct_failed === true,
    criticality: clampInt(a.criticality, 0, 5, 0),
    recovered_at_min: nullableInt(a.recovered_at_min),
    status: (st === "recovered" || st === "after_horizon" || st === "unknown") ? st : "unknown",
    downtime_min: intOr(a.downtime_min, 0),
    critical: a.critical === true,
  };
}
function normTimelineRow(t){
  if (!isObj(t)) return null;
  const down = strList(t.down);
  const crit = strList(t.critical_down);
  return {
    minute: intOr(t.minute, 0),
    down,
    down_count: countOr(t.down_count, down.length),
    critical_down: crit,
    critical_count: countOr(t.critical_count, crit.length),
  };
}
function normCostBucket(b){
  if (!isObj(b)) return null;
  return {
    downtime_cost: Math.max(0, numOr(b.downtime_cost, 0)),
    critical_downtime_cost: Math.max(0, numOr(b.critical_downtime_cost, 0)),
    asset_hours: Math.max(0, numOr(b.asset_hours, 0)),
    critical_asset_hours: Math.max(0, numOr(b.critical_asset_hours, 0)),
    downtime_minutes: intOr(b.downtime_minutes, 0),
    critical_downtime_minutes: intOr(b.critical_downtime_minutes, 0),
    known_assets: strList(b.known_assets),
  };
}
function normVariantCost(c){
  if (!isObj(c)) return null;
  const byCurrency = {};
  if (isObj(c.by_currency)){
    for (const cur of Object.keys(c.by_currency)){
      if (!/^[A-Z]{3}$/.test(cur)) continue;
      const bucket = normCostBucket(c.by_currency[cur]);
      if (bucket) byCurrency[cur] = bucket;
    }
  }
  let currencies = strList(c.currencies).filter((cur) => /^[A-Z]{3}$/.test(cur));
  if (!currencies.length) currencies = Object.keys(byCurrency).sort();
  return {
    classification: strOr(c.classification, "").trim() || "SIMULATED",
    label: strOr(c.label, "") || "SIMULATED model arithmetic, not probability.",
    affected_count: clampInt(c.affected_count, 0, 99999, 0),
    currencies,
    by_currency: byCurrency,
    mixed_currencies: c.mixed_currencies === true,
    unknown_assets: strList(c.unknown_assets),
    unknown_critical_assets: strList(c.unknown_critical_assets),
    assumptions: strList(c.assumptions),
  };
}
function normVariant(v){
  if (!isObj(v)) return null;
  const assets = Array.isArray(v.assets) ? v.assets.map(normRecoveryAsset).filter(Boolean) : [];
  const timeline = Array.isArray(v.timeline) ? v.timeline.map(normTimelineRow).filter(Boolean) : [];
  return {
    affected: strList(v.affected),
    failed: strList(v.failed),
    assets,
    timeline,
    downtime_minutes: intOr(v.downtime_minutes, 0),
    critical_downtime_minutes: intOr(v.critical_downtime_minutes, 0),
    asset_hours: Math.max(0, numOr(v.asset_hours, 0)),
    critical_asset_hours: Math.max(0, numOr(v.critical_asset_hours, 0)),
    first_recovery_min: nullableInt(v.first_recovery_min),
    full_recovery_min: nullableInt(v.full_recovery_min),
    unrecovered: strList(v.unrecovered),
    unknown_recovery: strList(v.unknown_recovery),
    classification: strOr(v.classification, "").trim() || "SIMULATED",
    cost: normVariantCost(v.cost),
  };
}
function normRecoveryIntervention(iv){
  if (!isObj(iv)) return null;
  const id = strOr(iv.id, ""), name = strOr(iv.name, "");
  if (!id && !name) return null;
  return {
    id, name,
    type: strOr(iv.type, ""),
    result: normVariant(iv.result),
    downtime_reduction_minutes: intOr(iv.downtime_reduction_minutes, 0),
    critical_downtime_reduction_minutes: intOr(iv.critical_downtime_reduction_minutes, 0),
  };
}
function normCrewAsset(a){
  if (!isObj(a)) return null;
  const assetId = strOr(a.asset_id, "");
  if (!assetId) return null;
  const st = strOr(a.status, "").trim();
  const crewRaw = a.crew;
  const crew = (typeof crewRaw === "number" && isFinite(crewRaw) && crewRaw >= 1)
    ? Math.min(16, Math.round(crewRaw)) : null;
  return {
    asset_id: assetId,
    direct_failed: a.direct_failed === true,
    criticality: clampInt(a.criticality, 0, 5, 0),
    crew,
    start_min: nullableInt(a.start_min),
    end_min: nullableInt(a.end_min),
    restore_min: nullableInt(a.restore_min),
    recovered_at_min: nullableInt(a.recovered_at_min),
    status: (st === "recovered" || st === "after_horizon" || st === "unknown") ? st : "unknown",
    downtime_min: intOr(a.downtime_min, 0),
    critical: a.critical === true,
  };
}
function normCrewVariant(v){
  if (!isObj(v)) return null;
  const assets = Array.isArray(v.assets) ? v.assets.map(normCrewAsset).filter(Boolean) : [];
  const timeline = Array.isArray(v.timeline) ? v.timeline.map(normTimelineRow).filter(Boolean) : [];
  return {
    affected: strList(v.affected),
    failed: strList(v.failed),
    crews: clampInt(v.crews, 1, 16, 1),
    priority: strList(v.priority),
    priority_rule: strOr(v.priority_rule, ""),
    assets,
    timeline,
    makespan_min: nullableInt(v.makespan_min),
    downtime_minutes: intOr(v.downtime_minutes, 0),
    critical_downtime_minutes: intOr(v.critical_downtime_minutes, 0),
    asset_hours: Math.max(0, numOr(v.asset_hours, 0)),
    critical_asset_hours: Math.max(0, numOr(v.critical_asset_hours, 0)),
    first_recovery_min: nullableInt(v.first_recovery_min),
    full_recovery_min: nullableInt(v.full_recovery_min),
    unrecovered: strList(v.unrecovered),
    unknown_recovery: strList(v.unknown_recovery),
    downtime_delta_minutes: intOr(v.downtime_delta_minutes, 0),
    critical_downtime_delta_minutes: intOr(v.critical_downtime_delta_minutes, 0),
    asset_hours_delta: Math.max(0, numOr(v.asset_hours_delta, 0)),
    critical_asset_hours_delta: Math.max(0, numOr(v.critical_asset_hours_delta, 0)),
    classification: strOr(v.classification, "").trim() || "SIMULATED",
    cost: normVariantCost(v.cost),
  };
}
function normCrewIntervention(iv){
  if (!isObj(iv)) return null;
  const id = strOr(iv.id, ""), name = strOr(iv.name, "");
  if (!id && !name) return null;
  const result = normCrewVariant(iv.result);
  if (!result) return null;
  return { id, name, type: strOr(iv.type, ""), result };
}
function normCrewSchedule(raw){
  if (!isObj(raw)) return null;
  const baseline = normCrewVariant(raw.baseline);
  if (!baseline) return null;
  const interventions = Array.isArray(raw.interventions)
    ? raw.interventions.map(normCrewIntervention).filter(Boolean) : [];
  return {
    crews: clampInt(raw.crews, 1, 16, baseline.crews),
    priority_rule: strOr(raw.priority_rule, baseline.priority_rule),
    baseline,
    interventions,
    classification: strOr(raw.classification, "").trim() || "SIMULATED",
    assumptions: strList(raw.assumptions),
  };
}
function normRecovery(r, fallbackHorizon){
  if (!isObj(r)) return null;
  const fallback = intOr(fallbackHorizon, 720);
  const horizon = intOr(r.horizon_min, fallback > 0 ? fallback : 720);
  return {
    scenario_id: strOr(r.scenario_id, ""),
    horizon_min: horizon > 0 ? horizon : (fallback > 0 ? fallback : 720),
    baseline: normVariant(r.baseline),
    interventions: Array.isArray(r.interventions) ? r.interventions.map(normRecoveryIntervention).filter(Boolean) : [],
    best_downtime_intervention: (typeof r.best_downtime_intervention === "string" && r.best_downtime_intervention) ? r.best_downtime_intervention : null,
    classification: strOr(r.classification, "").trim() || "SIMULATED",
    assumptions: strList(r.assumptions),
    crew_schedule: normCrewSchedule(r.crew_schedule),
  };
}
function normSpreadSnapshot(s){
  if (!isObj(s)) return null;
  const affected = strList(s.affected);
  return {
    hour: clampInt(s.hour, 0, 10000, 0),
    affected,
    affected_count: countOr(s.affected_count, affected.length),
    critical_affected: clampInt(s.critical_affected, 0, 9999, 0),
    new_affected: strList(s.new_affected),
  };
}
function normSpread(r){
  if (!isObj(r)) return null;
  const snapshots = Array.isArray(r.snapshots) ? r.snapshots.map(normSpreadSnapshot).filter(Boolean) : [];
  const rawSummary = isObj(r.summary) ? r.summary : {};
  const rawWeights = isObj(r.weights) ? r.weights : {};
  const entries = strList(r.entries);
  const last = snapshots.length ? snapshots[snapshots.length - 1] : null;
  const note = strOr(rawWeights.note, "");
  return {
    classification: strOr(r.classification, "").trim() || "SIMULATED",
    hours: clampInt(r.hours, 0, 720, 72),
    entries,
    apply_hour: clampInt(r.apply_hour, 0, 720, 0),
    snapshots,
    weights_note: note || "Modeled traversal hours, not probabilities.",
    assumptions: strList(r.assumptions),
    summary: {
      entry_count: countOr(rawSummary.entry_count, entries.length),
      affected_count: countOr(rawSummary.affected_count, last ? last.affected_count : 0),
      critical_affected: clampInt(rawSummary.critical_affected, 0, 9999, last ? last.critical_affected : 0),
      new_after_hour_zero: clampInt(rawSummary.new_after_hour_zero, 0, 9999, 0),
      first_spread_hour: nullableInt(rawSummary.first_spread_hour),
    },
  };
}
function normMemoryComparison(c){
  if (!isObj(c)) return null;
  const outcomeId = strOr(c.outcome_id, ""), predictionId = strOr(c.prediction_id, "");
  const kind = strOr(c.kind, ""), subjectId = strOr(c.subject_id, "");
  const predicted = strList(c.predicted_affected), actual = strList(c.actual_affected);
  let missed = strList(c.missed_affected);
  if (!Array.isArray(c.missed_affected) && predicted.length && actual.length)
    missed = actual.filter((id) => !predicted.includes(id));
  let falseAff = strList(c.false_affected);
  if (!Array.isArray(c.false_affected) && predicted.length && actual.length)
    falseAff = predicted.filter((id) => !actual.includes(id));
  if (!outcomeId && !predictionId && !kind && !subjectId && !predicted.length && !actual.length && !missed.length && !falseAff.length) return null;
  const st = strOr(c.status, "").trim().toLowerCase();
  return {
    outcome_id: outcomeId,
    prediction_id: predictionId,
    kind, subject_id: subjectId,
    observed_at: msNum(c.observed_at),
    predicted_affected: predicted,
    actual_affected: actual,
    missed_affected: missed,
    false_affected: falseAff,
    status: st === "match" ? "match" : (st === "mismatch" ? "mismatch" : "unknown"),
    notes: strOr(c.notes, ""),
  };
}
function normMemoryCorrection(c){
  if (!isObj(c)) return null;
  const id = strOr(c.id, ""), outcomeId = strOr(c.outcome_id, ""), predictionId = strOr(c.prediction_id, "");
  const kind = strOr(c.kind, ""), subjectId = strOr(c.subject_id, ""), assetId = strOr(c.asset_id, "");
  const suggestion = strOr(c.suggestion, "");
  if (!id && !outcomeId && !predictionId && !kind && !subjectId && !assetId && !suggestion) return null;
  return {
    id, outcome_id: outcomeId, prediction_id: predictionId, kind, subject_id: subjectId,
    type: strOr(c.type, "").trim(),
    asset_id: assetId, suggestion,
    review_only: true,
  };
}
function normFederationItem(it){
  if (!isObj(it)) return null;
  const id = strOr(it.id, ""), peer = strOr(it.peer, "");
  const domain = strOr(it.domain, ""), category = strOr(it.category, "");
  if (!id && !peer && !domain && !category) return null;
  return {
    id, peer,
    received_at: msNum(it.received_at),
    origin_generated_at: msNum(it.origin_generated_at),
    ts: msNum(it.ts),
    domain, category,
    hot: numOr(it.hot, 0),
  };
}
function nullableNum(v){
  return (typeof v === "number" && isFinite(v)) ? v : null;
}
function normBacktestComparison(c){
  if (!isObj(c)) return null;
  const outcomeId = strOr(c.outcome_id, ""), predictionId = strOr(c.prediction_id, "");
  const kind = strOr(c.kind, ""), subjectId = strOr(c.subject_id, "");
  const predicted = strList(c.predicted_affected), actual = strList(c.actual_affected);
  let missed = strList(c.missed_affected);
  if (!Array.isArray(c.missed_affected) && predicted.length && actual.length)
    missed = actual.filter((id) => !predicted.includes(id));
  let falseAff = strList(c.false_affected);
  if (!Array.isArray(c.false_affected) && predicted.length && actual.length)
    falseAff = predicted.filter((id) => !actual.includes(id));
  if (!outcomeId && !predictionId && !kind && !subjectId && !predicted.length && !actual.length) return null;
  const st = strOr(c.status, "").trim().toLowerCase();
  const counts = isObj(c.asset_counts) ? c.asset_counts : {};
  return {
    outcome_id: outcomeId,
    prediction_id: predictionId,
    kind, subject_id: subjectId,
    prediction_recorded_at: msNum(c.prediction_recorded_at),
    observed_at: msNum(c.observed_at),
    lead_minutes: intOr(c.lead_minutes, 0),
    predicted_affected: predicted,
    actual_affected: actual,
    missed_affected: missed,
    false_affected: falseAff,
    status: st === "match" ? "match" : (st === "mismatch" ? "mismatch" : "unknown"),
    confidence: nullableNum(c.confidence),
    notes: strOr(c.notes, ""),
    asset_counts: {
      true_positive: intOr(counts.true_positive, 0),
      false_positive: intOr(counts.false_positive, 0),
      false_negative: intOr(counts.false_negative, 0),
    },
  };
}
function normBacktestCorrection(c){
  if (!isObj(c)) return null;
  const id = strOr(c.id, ""), outcomeId = strOr(c.outcome_id, "");
  const predictionId = strOr(c.prediction_id, "");
  const kind = strOr(c.kind, ""), subjectId = strOr(c.subject_id, "");
  const assetId = strOr(c.asset_id, ""), suggestion = strOr(c.suggestion, "");
  if (!id && !outcomeId && !predictionId && !kind && !subjectId && !assetId && !suggestion) return null;
  return {
    id, outcome_id: outcomeId, prediction_id: predictionId, kind, subject_id: subjectId,
    type: strOr(c.type, "").trim(), asset_id: assetId, suggestion,
    review_only: true,
  };
}
function normCalibrationBin(b){
  if (!isObj(b)) return null;
  const label = strOr(b.label, "");
  if (!label && b.lower === undefined && b.upper === undefined) return null;
  const st = strOr(b.status, "").trim().toLowerCase();
  return {
    label: label || "BIN",
    lower: numOr(b.lower, 0),
    upper: numOr(b.upper, 1),
    upper_inclusive: b.upper_inclusive === true,
    compared: intOr(b.compared, 0),
    matched: intOr(b.matched, 0),
    mismatched: intOr(b.mismatched, 0),
    status: st === "observing_only" ? "observing_only" : "insufficient_data",
    observed_match_fraction: nullableNum(b.observed_match_fraction),
  };
}
function normCalibration(raw){
  if (!isObj(raw)) return { present: false, status: "insufficient_data", min_bin_sample: 0,
    bins: [], confidence_missing: 0, accuracy_claim: false, caveat: "" };
  const st = strOr(raw.status, "").trim().toLowerCase();
  return {
    present: true,
    status: st === "observing_only" ? "observing_only" : "insufficient_data",
    min_bin_sample: intOr(raw.min_bin_sample, 0),
    bins: Array.isArray(raw.bins) ? raw.bins.map(normCalibrationBin).filter(Boolean) : [],
    confidence_missing: intOr(raw.confidence_missing, 0),
    accuracy_claim: raw.accuracy_claim === true,
    caveat: strOr(raw.caveat, ""),
  };
}
function normBacktestSummary(raw){
  const r = isObj(raw) ? raw : {};
  const counts = isObj(r.asset_counts) ? r.asset_counts : {};
  const leads = isObj(r.lead_minutes) ? r.lead_minutes : {};
  const st = strOr(r.validation_status, "").trim().toLowerCase();
  const cal = strOr(r.calibration_status, "").trim().toLowerCase();
  return {
    predictions: intOr(r.predictions, 0),
    outcomes: intOr(r.outcomes, 0),
    compared: intOr(r.compared, 0),
    matched: intOr(r.matched, 0),
    mismatched: intOr(r.mismatched, 0),
    skipped_lookahead: intOr(r.skipped_lookahead, 0),
    unmatched_outcomes: intOr(r.unmatched_outcomes, 0),
    corrections: intOr(r.corrections, 0),
    min_validation_sample: intOr(r.min_validation_sample, 0),
    validation_status: st === "observing_only" ? "observing_only" : (st || "unvalidated"),
    calibration_status: cal === "observing_only" ? "observing_only" : (cal || "unvalidated"),
    accuracy_claim: r.accuracy_claim === true,
    caveat: strOr(r.caveat, ""),
    as_of: msNum(r.as_of),
    asset_counts: {
      true_positive: intOr(counts.true_positive, 0),
      false_positive: intOr(counts.false_positive, 0),
      false_negative: intOr(counts.false_negative, 0),
    },
    lead_minutes: {
      min: nullableNum(leads.min),
      median: nullableNum(leads.median),
      max: nullableNum(leads.max),
    },
  };
}
function normFederationKey(k){
  if (!isObj(k)) return null;
  const id = strOr(k.id, "");
  if (!id) return null;
  const st = strOr(k.status, "").trim().toLowerCase();
  return {
    id,
    status: (st === "active" || st === "retired" || st === "revoked") ? st : "unknown",
    created_at: msNum(k.created_at),
    peer: strOr(k.peer, ""),
    fingerprint: strOr(k.fingerprint, ""),
    has_file: k.has_file === true,
  };
}
function normFederationPeer(p){
  if (!isObj(p)) return null;
  const name = strOr(p.name, "");
  if (!name) return null;
  return {
    name,
    inbox_url: strOr(p.inbox_url, ""),
    bundle_url: strOr(p.bundle_url, ""),
    token_configured: p.token_configured === true,
    key_ids: strList(p.key_ids),
  };
}
function normFederationStatus(raw){
  if (!isObj(raw)) return { present: false, local_peer: "", local_key_id: "", keys: [], peers: [] };
  return {
    present: true,
    local_peer: strOr(raw.local_peer, ""),
    local_key_id: strOr(raw.local_key_id, ""),
    keys: Array.isArray(raw.keys) ? raw.keys.map(normFederationKey).filter(Boolean) : [],
    peers: Array.isArray(raw.peers) ? raw.peers.map(normFederationPeer).filter(Boolean) : [],
  };
}
const rawItems = (WP && Array.isArray(WP.items)) ? WP.items : [];
const items = rawItems.filter((i) => i && typeof i === "object").map((i) => ({
  ...i,
  id: typeof i.id === "string" ? i.id : "",
  src: typeof i.src === "string" ? i.src : "",
  cat: normCat(i.cat),
  dom: normDom(i.dom),
  title: typeof i.title === "string" ? i.title : "",
  body: typeof i.body === "string" ? i.body : "",
  ts: typeof i.ts === "number" && isFinite(i.ts) ? (i.ts < 1e12 ? i.ts * 1000 : i.ts) : 0,
  hot: typeof i.hot === "number" && isFinite(i.hot) ? i.hot : 0,
  tags: Array.isArray(i.tags) ? i.tags.filter((t) => typeof t === "string") : [],
  entities: Array.isArray(i.entities) ? i.entities.filter((t) => typeof t === "string") : [],
  actor: typeof i.actor === "string" && i.actor ? i.actor : null,
  ll: normLl(i.ll),
  priv: i.priv === true,
  classification: typeof i.classification === "string" && i.classification ? i.classification : "OBSERVED",
  matched_assets: strList(i.matched_assets),
}));
const feeds = (WP && Array.isArray(WP.feeds)) ? WP.feeds.filter((f) => f && typeof f === "object") : [];
const services = (WP && Array.isArray(WP.services)) ? WP.services.filter((s) => s && typeof s === "object") : [];
const actors = (WP && Array.isArray(WP.actors)) ? WP.actors.filter((a) => a && typeof a === "object") : [];
const locations = (WP && Array.isArray(WP.locations)) ? WP.locations.filter((l) => l && typeof l === "object") : [];
const rawHist = (WP && WP.hist && typeof WP.hist === "object") ? WP.hist : {};
const hist = {
  news: Array.isArray(rawHist.news) ? rawHist.news : [],
  vuln: Array.isArray(rawHist.vuln) ? rawHist.vuln : [],
  scene: Array.isArray(rawHist.scene) ? rawHist.scene : [],
  raw: Array.isArray(rawHist.raw) ? rawHist.raw : [],
};
const assets = (WP && Array.isArray(WP.assets) ? WP.assets : []).map(normAsset).filter(Boolean);
const rawAssetEdges = (WP && Array.isArray(WP.asset_edges) ? WP.asset_edges : []).map(normEdge).filter(Boolean);
const assetEdges = rawAssetEdges.length ? rawAssetEdges : assets.flatMap((a) =>
  a.dependencies.filter((d) => d.id).map((d) => ({ from: a.id, to: d.id, kind: d.kind, reason: d.reason, source: a.source })));
const rawCorrelations = (WP && Array.isArray(WP.correlations) ? WP.correlations : []).map(normCorr).filter(Boolean);
const correlations = (() => {
  const src = rawCorrelations.length ? rawCorrelations : assets.flatMap((a) => a.correlations);
  const seen = new Set(), out = [];
  for (const c of src){
    const key = c.asset_id + "|" + c.event_id + "|" + c.rule;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(c);
  }
  return out;
})();
const assetSummary = (() => {
  const raw = (WP && WP.asset_summary && typeof WP.asset_summary === "object" && !Array.isArray(WP.asset_summary)) ? WP.asset_summary : {};
  const byKind = {};
  const rawKind = (raw.by_kind && typeof raw.by_kind === "object" && !Array.isArray(raw.by_kind)) ? raw.by_kind : null;
  if (rawKind) for (const [k, v] of Object.entries(rawKind)) if (typeof v === "number" && isFinite(v)) byKind[String(k)] = v;
  if (!Object.keys(byKind).length) for (const a of assets) byKind[a.kind] = (byKind[a.kind] || 0) + 1;
  const correlatedIds = new Set(correlations.map((c) => c.asset_id).filter(Boolean));
  return {
    total: Math.max(0, Math.round(numOr(raw.total, assets.length))),
    critical: Math.max(0, Math.round(numOr(raw.critical, assets.filter((a) => a.criticality >= 4).length))),
    correlated_assets: Math.max(0, Math.round(numOr(raw.correlated_assets, correlatedIds.size))),
    correlations: Math.max(0, Math.round(numOr(raw.correlations, correlations.length))),
    by_kind: byKind,
    spofs: strList(raw.spofs),
  };
})();
const assetById = new Map(assets.map((a) => [a.id, a]));
const assetName = (id) => { const a = assetById.get(id); return a ? a.name : (id || "?"); };
const hitsSorted = ((WP && Array.isArray(WP.hits) ? WP.hits : []).map(normHit).filter(Boolean))
  .sort((a, b) =>
    (a.is_kev === b.is_kev ? 0 : (a.is_kev ? -1 : 1)) ||
    b.blast_radius.critical_affected - a.blast_radius.critical_affected ||
    b.blast_radius.affected_count - a.blast_radius.affected_count ||
    b.hot - a.hot ||
    a.id.localeCompare(b.id));
const hitSummary = normHitSummary(WP ? WP.hit_summary : null);
const attackPaths = ((WP && Array.isArray(WP.attack_paths)) ? WP.attack_paths : []).map(normAttackPath).filter(Boolean);
const attackSummary = (() => {
  const raw = (WP && isObj(WP.attack_summary)) ? WP.attack_summary : {};
  const uniq = (vals) => { const seen = new Set(), out = []; for (const v of vals) if (v && !seen.has(v)){ seen.add(v); out.push(v); } return out; };
  const entries = strList(raw.entries).length ? strList(raw.entries) : uniq(attackPaths.map((p) => p.entry));
  const targets = strList(raw.targets).length ? strList(raw.targets) : uniq(attackPaths.map((p) => p.target));
  const techniques = strList(raw.techniques).length ? strList(raw.techniques) : uniq(attackPaths.flatMap((p) => p.techniques));
  const maxDepth = attackPaths.reduce((m, p) => Math.max(m, p.depth), 0);
  return {
    paths: countOr(raw.paths, attackPaths.length),
    entries, targets,
    max_depth: clampInt(raw.max_depth, 0, 99, maxDepth),
    techniques,
  };
})();
const incidents = ((WP && Array.isArray(WP.incidents)) ? WP.incidents : []).map(normIncident).filter(Boolean);
const incidentSummary = (() => {
  const raw = (WP && isObj(WP.incident_summary)) ? WP.incident_summary : {};
  let events = 0, maxDepth = 0;
  const affected = new Set();
  for (const inc of incidents){
    events += Math.max(inc.events.length, inc.event_ids.length);
    for (const a of inc.affected_assets) affected.add(a);
    for (const a of inc.impacted_assets) affected.add(a);
    maxDepth = Math.max(maxDepth, inc.max_depth);
  }
  return {
    count: countOr(raw.count, incidents.length),
    events: countOr(raw.events, events),
    affected_assets: countOr(raw.affected_assets, affected.size),
    max_depth: clampInt(raw.max_depth, 0, 99, maxDepth),
  };
})();
const scenarios = ((WP && Array.isArray(WP.scenarios)) ? WP.scenarios : []).map(normScenario).filter(Boolean)
  .sort((a, b) => a.id.localeCompare(b.id) || a.name.localeCompare(b.name));
const scenarioSummary = (() => {
  const raw = (WP && isObj(WP.scenario_summary)) ? WP.scenario_summary : {};
  let best = [];
  if (Array.isArray(raw.best)){
    for (const row of raw.best){
      if (!isObj(row)) continue;
      const scenarioId = strOr(row.scenario_id, ""), interventionId = strOr(row.intervention_id, "");
      if (scenarioId && interventionId) best.push({ scenario_id: scenarioId, intervention_id: interventionId });
    }
  }
  if (!best.length){
    for (const sc of scenarios) if (sc.id && sc.best_intervention){
      best.push({ scenario_id: sc.id, intervention_id: sc.best_intervention });
    }
  }
  const improved = scenarios.filter((sc) => sc.interventions.some((iv) =>
    iv.reduction.affected > 0 || iv.reduction.critical > 0)).length;
  return {
    count: countOr(raw.count, scenarios.length),
    with_improvement: countOr(raw.with_improvement, improved),
    best,
  };
})();
const bestPairs = new Set(scenarioSummary.best.map((r) => r.scenario_id + "|" + r.intervention_id));
const spreadRaw = (WP && isObj(WP.spread) && Array.isArray(WP.spread.snapshots)) ? WP.spread : null;
const spread = normSpread(spreadRaw);
const spreadSummary = (spread && spread.summary) ? spread.summary : {
  entry_count: 0,
  affected_count: 0,
  critical_affected: 0,
  new_after_hour_zero: 0,
  first_spread_hour: null,
};
const memoryRaw = (WP && isObj(WP.memory)) ? WP.memory : {};
const memorySummaryRaw = (WP && isObj(WP.memory_summary)) ? WP.memory_summary : {};
const memoryComparisons = (() => {
  const src = Array.isArray(memoryRaw.comparisons) ? memoryRaw.comparisons :
    (Array.isArray(memorySummaryRaw.comparisons) ? memorySummaryRaw.comparisons : []);
  return src.map(normMemoryComparison).filter(Boolean);
})();
const memoryCorrections = (() => {
  const src = Array.isArray(memoryRaw.corrections) ? memoryRaw.corrections :
    (Array.isArray(memorySummaryRaw.corrections) ? memorySummaryRaw.corrections : []);
  return src.map(normMemoryCorrection).filter(Boolean);
})();
const memorySummary = (() => {
  const raw = isObj(memoryRaw.summary) ? memoryRaw.summary :
    (isObj(memorySummaryRaw.summary) ? memorySummaryRaw.summary :
      (isObj(memorySummaryRaw) && ("validation_status" in memorySummaryRaw || "predictions" in memorySummaryRaw ||
        "outcomes" in memorySummaryRaw || "compared" in memorySummaryRaw) ? memorySummaryRaw : {}));
  const mismatchedFallback = memoryComparisons.filter((c) => c.status === "mismatch").length;
  const matchedFallback = memoryComparisons.filter((c) => c.status === "match").length;
  return {
    predictions: intOr(raw.predictions, 0),
    outcomes: intOr(raw.outcomes, 0),
    compared: intOr(raw.compared, memoryComparisons.length),
    matched: intOr(raw.matched, matchedFallback),
    mismatched: intOr(raw.mismatched, mismatchedFallback),
    corrections: intOr(raw.corrections, memoryCorrections.length),
    unmatched_outcomes: intOr(raw.unmatched_outcomes, 0),
    min_validation_sample: intOr(raw.min_validation_sample, 0),
    validation_status: strOr(raw.validation_status, "").trim() || "UNVALIDATED",
    accuracy_claim: raw.accuracy_claim === true,
    caveat: strOr(raw.caveat, ""),
  };
})();
const federation = (() => {
  const raw = (WP && isObj(WP.federation)) ? WP.federation : null;
  if (!raw) return { present: false, count: 0, peers: [], items: [] };
  const items = Array.isArray(raw.items) ? raw.items.map(normFederationItem).filter(Boolean) : [];
  let peers = strList(raw.peers);
  if (!peers.length){
    const seen = new Set();
    for (const it of items) if (it.peer && !seen.has(it.peer)){ seen.add(it.peer); peers.push(it.peer); }
  }
  return { present: true, count: countOr(raw.count, items.length), peers, items };
})();
const backtestRaw = (WP && isObj(WP.backtest)) ? WP.backtest : {};
const backtestSummaryRaw = (WP && isObj(WP.backtest_summary)) ? WP.backtest_summary :
  (isObj(backtestRaw.summary) ? backtestRaw.summary : {});
const backtestId = strOr(backtestRaw.id, "");
const backtestSummary = normBacktestSummary(backtestSummaryRaw);
const backtestComparisons = (Array.isArray(backtestRaw.comparisons) ? backtestRaw.comparisons : [])
  .map(normBacktestComparison).filter(Boolean);
const backtestCorrections = (Array.isArray(backtestRaw.corrections) ? backtestRaw.corrections : [])
  .map(normBacktestCorrection).filter(Boolean);
const calibrationRaw = (WP && isObj(WP.calibration)) ? WP.calibration :
  (isObj(backtestRaw.calibration) ? backtestRaw.calibration : {});
const calibration = normCalibration(calibrationRaw);
const federationStatus = normFederationStatus(WP ? WP.federation_status : null);

/* ---------------- engagement journal ---------------- */
function normEngEvidence(ev){
  if (!isObj(ev)) return null;
  const type = strOr(ev.type, "");
  if (type === "observed_event"){
    return { type, classification: "OBSERVED", event_id: strOr(ev.event_id, ""),
      title: strOr(ev.title, ""), ts: strOr(ev.ts, ""), rule: strOr(ev.rule, ""),
      confidence: clamp01(ev.confidence), evidence: strOr(ev.evidence, "") };
  }
  if (type === "modeled_path"){
    return { type, classification: "SIMULATED", entry: strOr(ev.entry, ""),
      target: strOr(ev.target, ""), path: strList(ev.path),
      depth: clampInt(ev.depth, 0, 99, 0), techniques: strList(ev.techniques) };
  }
  if (type === "verified_fired"){
    return { type, classification: "OBSERVED", event_id: strOr(ev.event_id, ""),
      title: strOr(ev.title, ""), at: strOr(ev.at, ""), note: strOr(ev.note, "") };
  }
  return null;
}
function normEngTtp(row){
  if (!isObj(row)) return null;
  const technique = strOr(row.technique, "").trim().toUpperCase();
  if (!technique) return null;
  const status = row.status === "covered" ? "covered" : (row.status === "missed" ? "missed" : "");
  const missed = status === "missed" || (status !== "covered" && row.would_have_missed === true);
  const cls = strOr(row.classification, "").trim().toUpperCase();
  return {
    technique,
    name: strOr(row.name, ""),
    target: strOr(row.target, ""),
    used_at: strOr(row.used_at, ""),
    description: strOr(row.description, ""),
    status: missed ? "missed" : "covered",
    classification: ["OBSERVED", "SIMULATED", "NONE"].includes(cls) ? cls : "NONE",
    evidence: Array.isArray(row.evidence) ? row.evidence.map(normEngEvidence).filter(Boolean) : [],
    would_have_missed: missed,
    miss_reason: strOr(row.miss_reason, ""),
  };
}
function normEngFired(row){
  if (!isObj(row)) return null;
  return {
    technique: strOr(row.technique, "").trim().toUpperCase(),
    target: strOr(row.target, ""),
    at: strOr(row.at, ""),
    event_id: strOr(row.event_id, ""),
    source: strOr(row.source, ""),
    note: strOr(row.note, ""),
    verified: row.verified === true,
    matched_ttp_indexes: Array.isArray(row.matched_ttp_indexes)
      ? row.matched_ttp_indexes.map((x) => intOr(x, 0)) : [],
    verification_reason: strOr(row.verification_reason, ""),
  };
}
function normEngagement(row){
  if (!isObj(row)) return null;
  const id = strOr(row.id, "");
  if (!id) return null;
  const raw = isObj(row.score) ? row.score : {};
  const status = strOr(row.status, "");
  return {
    id,
    name: strOr(row.name, "") || id,
    status: ["planned", "active", "closed"].includes(status) ? status : "planned",
    authorization: strOr(row.authorization, ""),
    started_at: strOr(row.started_at, ""),
    ended_at: strOr(row.ended_at, ""),
    targets: strList(row.targets),
    notes: strOr(row.notes, ""),
    ttps: Array.isArray(row.ttps) ? row.ttps.map(normEngTtp).filter(Boolean) : [],
    fired: Array.isArray(row.fired) ? row.fired.map(normEngFired).filter(Boolean) : [],
    score: {
      ttp_uses: clampInt(raw.ttp_uses, 0, 99999, 0),
      covered: clampInt(raw.covered, 0, 99999, 0),
      missed: clampInt(raw.missed, 0, 99999, 0),
      coverage_fraction: typeof raw.coverage_fraction === "number" && isFinite(raw.coverage_fraction)
        ? raw.coverage_fraction : null,
      fired_recorded: clampInt(raw.fired_recorded, 0, 99999, 0),
      fired_verified: clampInt(raw.fired_verified, 0, 99999, 0),
      fired_unverified: clampInt(raw.fired_unverified, 0, 99999, 0),
      accuracy_claim: raw.accuracy_claim === true,
      caveat: strOr(raw.caveat, ""),
    },
    headline: strOr(row.headline, ""),
  };
}
function normEngagementSummary(s){
  const raw = isObj(s) ? s : {};
  return {
    operations: clampInt(raw.operations, 0, 99999, 0),
    ttp_uses: clampInt(raw.ttp_uses, 0, 99999, 0),
    covered: clampInt(raw.covered, 0, 99999, 0),
    missed: clampInt(raw.missed, 0, 99999, 0),
    coverage_fraction: typeof raw.coverage_fraction === "number" && isFinite(raw.coverage_fraction)
      ? raw.coverage_fraction : null,
    by_technique: Array.isArray(raw.by_technique) ? raw.by_technique.filter(isObj).map((row) => ({
      technique: strOr(row.technique, "").trim().toUpperCase(),
      uses: clampInt(row.uses, 0, 99999, 0),
      covered: clampInt(row.covered, 0, 99999, 0),
      missed: clampInt(row.missed, 0, 99999, 0),
    })).filter((row) => row.technique) : [],
    fired_recorded: clampInt(raw.fired_recorded, 0, 99999, 0),
    fired_verified: clampInt(raw.fired_verified, 0, 99999, 0),
    fired_unverified: clampInt(raw.fired_unverified, 0, 99999, 0),
    operations_with_missed: clampInt(raw.operations_with_missed, 0, 99999, 0),
    accuracy_claim: raw.accuracy_claim === true,
    caveat: strOr(raw.caveat, ""),
  };
}
const engagements = ((WP && Array.isArray(WP.engagements)) ? WP.engagements : [])
  .map(normEngagement).filter(Boolean);
const engagementSummary = normEngagementSummary(WP ? WP.engagement_summary : null);

/* ---------------- opsec exposure normalization ---------------- */
function normExposureChange(row){
  if (!isObj(row)) return null;
  return {
    type: strOr(row.type, ""),
    level: strOr(row.level, "info"),
    target: strOr(row.target, ""),
    detail: strOr(row.detail, ""),
    header: strOr(row.header, ""),
    before: typeof row.before === "string" ? row.before : null,
    after: typeof row.after === "string" ? row.after : null,
  };
}
function normExposureFinding(row){
  if (!isObj(row)) return null;
  return {
    id: strOr(row.id, ""),
    level: strOr(row.level, "info"),
    target: strOr(row.target, ""),
    detail: strOr(row.detail, ""),
  };
}
function normExposureDnsRow(raw){
  const row = isObj(raw) ? raw : {};
  const ch = isObj(row.changes) ? row.changes : {};
  const side = (k) => {
    const s = isObj(ch[k]) ? ch[k] : {};
    return { added: strList(s.added), removed: strList(s.removed) };
  };
  const ptr = {};
  if (isObj(row.ptr)) for (const [k, val] of Object.entries(row.ptr)) ptr[String(k)] = strOr(val, "");
  return {
    a: strList(row.a),
    aaaa: strList(row.aaaa),
    ptr,
    error: strOr(row.error, "") || null,
    changes: { a: side("a"), aaaa: side("aaaa"), ptr: side("ptr") },
  };
}
function normExposureCtEntry(raw){
  const row = isObj(raw) ? raw : {};
  return {
    id: strOr(row.id, ""),
    common_name: strOr(row.common_name, ""),
    name_value: strList(row.name_value),
    issuer_name: strOr(row.issuer_name, ""),
    not_before: strOr(row.not_before, "") || null,
    not_after: strOr(row.not_after, "") || null,
    new: row.new === true,
  };
}
function normExposureCtRow(raw){
  const row = isObj(raw) ? raw : {};
  return {
    entries: (Array.isArray(row.entries) ? row.entries : []).map(normExposureCtEntry),
    count: intOr(row.count, 0),
    new_count: intOr(row.new_count, 0),
    removed: strList(row.removed),
    error: strOr(row.error, "") || null,
  };
}
function normExposureHttpRow(raw){
  const row = isObj(raw) ? raw : {};
  const headers = {};
  if (isObj(row.headers)) for (const [k, val] of Object.entries(row.headers))
    if (typeof val === "string") headers[String(k)] = val;
  return {
    url: strOr(row.url, ""),
    status: numOr(row.status, null),
    headers,
    set_cookie_insecure: row.set_cookie_insecure === true,
    error: strOr(row.error, "") || null,
    findings: (Array.isArray(row.findings) ? row.findings : []).map(normExposureFinding).filter(Boolean),
    changes: (Array.isArray(row.changes) ? row.changes : []).map(normExposureChange).filter(Boolean),
  };
}
function normExposureTlsRow(raw){
  const row = isObj(raw) ? raw : {};
  const status = ["ok", "expiring", "expired", "error"].includes(row.status) ? row.status : "error";
  return {
    host: strOr(row.host, ""),
    port: numOr(row.port, null),
    fingerprint: strOr(row.fingerprint, ""),
    subject: strOr(row.subject, ""),
    issuer: strOr(row.issuer, ""),
    not_before: strOr(row.not_before, "") || null,
    not_after: strOr(row.not_after, "") || null,
    days_remaining: numOr(row.days_remaining, null),
    error: strOr(row.error, "") || null,
    previous_status: strOr(row.previous_status, "") || null,
    status_changed: row.status_changed === true,
    status,
    findings: (Array.isArray(row.findings) ? row.findings : []).map(normExposureFinding).filter(Boolean),
  };
}
function normExposureAsnRow(raw){
  const row = isObj(raw) ? raw : {};
  const ch = isObj(row.changes) ? row.changes : {};
  return {
    prefixes: strList(row.prefixes),
    error: strOr(row.error, "") || null,
    changes: { added: strList(ch.added), removed: strList(ch.removed) },
  };
}
function normExposureSummary(raw){
  const s = isObj(raw) ? raw : {};
  return {
    targets: intOr(s.targets, 0), domains: intOr(s.domains, 0), ips: intOr(s.ips, 0),
    asns: intOr(s.asns, 0), endpoints: intOr(s.endpoints, 0), certs: intOr(s.certs, 0),
    ct_entries: intOr(s.ct_entries, 0), new_ct: intOr(s.new_ct, 0),
    dns_changes: intOr(s.dns_changes, 0), header_changes: intOr(s.header_changes, 0),
    certs_ok: intOr(s.certs_ok, 0), certs_expiring: intOr(s.certs_expiring, 0),
    certs_expired: intOr(s.certs_expired, 0), certs_error: intOr(s.certs_error, 0),
    asn_changes: intOr(s.asn_changes, 0), changes: intOr(s.changes, 0),
    findings: intOr(s.findings, 0), errors: intOr(s.errors, 0),
  };
}
function exposureSectionMap(raw, normalize){
  const out = {};
  if (isObj(raw)) for (const [k, val] of Object.entries(raw))
    if (isObj(val)) out[String(k)] = normalize(val);
  return out;
}
function normExposure(raw, summaryRaw){
  const rep = isObj(raw) ? raw : {};
  const tg = isObj(rep.targets) ? rep.targets : {};
  return {
    configured: rep.configured === true,
    api: strOr(rep.api, ""),
    generated_at: strOr(rep.generated_at, ""),
    snapshot_id: strOr(rep.snapshot_id, ""),
    snapshot_at: strOr(rep.snapshot_at, ""),
    targets: {
      domains: strList(tg.domains), ips: strList(tg.ips), asns: strList(tg.asns),
      certs: strList(tg.certs), endpoints: strList(tg.endpoints),
    },
    dns: exposureSectionMap(rep.dns, normExposureDnsRow),
    ct: exposureSectionMap(rep.ct, normExposureCtRow),
    http: exposureSectionMap(rep.http, normExposureHttpRow),
    tls: exposureSectionMap(rep.tls, normExposureTlsRow),
    asn: exposureSectionMap(rep.asn, normExposureAsnRow),
    changes: (Array.isArray(rep.changes) ? rep.changes : []).map(normExposureChange).filter(Boolean),
    findings: (Array.isArray(rep.findings) ? rep.findings : []).map(normExposureFinding).filter(Boolean),
    summary: normExposureSummary(isObj(rep.summary) ? rep.summary : summaryRaw),
    caveat: strOr(rep.caveat, ""),
  };
}
const exposure = normExposure(WP && isObj(WP.exposure) ? WP.exposure : null,
  WP && isObj(WP.exposure_summary) ? WP.exposure_summary : null);
const exposureSummary = exposure.summary;

/* ---------------- verify / enrich / providers ---------------- */
function normVerifyChange(raw){
  if (!isObj(raw)) return null;
  return {
    level: strOr(raw.level, "info"),
    type: strOr(raw.type, "change"),
    target: strOr(raw.target, ""),
    detail: strOr(raw.detail, ""),
  };
}
function normVerifyFinding(raw){
  if (!isObj(raw)) return null;
  return {
    level: strOr(raw.level, "info"),
    target: strOr(raw.target, ""),
    detail: strOr(raw.detail, ""),
  };
}
function normVerifyResult(raw){
  if (!isObj(raw)) return null;
  const tls = isObj(raw.tls) ? raw.tls : {};
  return {
    target_id: strOr(raw.target_id, ""),
    host: strOr(raw.host, ""),
    ports: (Array.isArray(raw.ports) ? raw.ports : []).filter(isObj).map((row) => ({
      port: intOr(row.port, 0), state: strOr(row.state, "error"),
      detail: strOr(row.detail, ""),
    })),
    tls: { status: strOr(tls.status, "unknown"), issuer: strOr(tls.issuer, ""),
      not_after: strOr(tls.not_after, ""), error: strOr(tls.error, "") },
    http: (Array.isArray(raw.http) ? raw.http : []).filter(isObj).map((row) => ({
      url: strOr(row.url, ""),
      status: typeof row.status === "number" ? row.status : null,
      error: strOr(row.error, ""),
    })),
  };
}
function normVerify(raw){
  const rep = isObj(raw) ? raw : {};
  const tg = isObj(rep.targets) ? rep.targets : {};
  const s = isObj(rep.summary) ? rep.summary : {};
  return {
    configured: rep.configured === true,
    generated_at: strOr(rep.generated_at, ""),
    run_id: strOr(rep.run_id, ""),
    run_at: strOr(rep.run_at, ""),
    previous_run_id: strOr(rep.previous_run_id, ""),
    targets: { count: intOr(tg.count, 0), ids: strList(tg.ids) },
    results: (Array.isArray(rep.results) ? rep.results : []).map(normVerifyResult).filter(Boolean),
    changes: (Array.isArray(rep.changes) ? rep.changes : []).map(normVerifyChange).filter(Boolean),
    findings: (Array.isArray(rep.findings) ? rep.findings : []).map(normVerifyFinding).filter(Boolean),
    summary: {
      targets: intOr(s.targets, 0),
      ports_open: intOr(s.ports_open, 0), ports_closed: intOr(s.ports_closed, 0),
      ports_error: intOr(s.ports_error, 0),
      targets_unreachable: intOr(s.targets_unreachable, 0),
      certs_ok: intOr(s.certs_ok, 0), certs_expiring: intOr(s.certs_expiring, 0),
      certs_expired: intOr(s.certs_expired, 0), certs_error: intOr(s.certs_error, 0),
      http_ok: intOr(s.http_ok, 0), http_error: intOr(s.http_error, 0),
      changes: intOr(s.changes, 0), findings: intOr(s.findings, 0),
    },
    caveat: strOr(rep.caveat, ""),
  };
}
const verify = normVerify(WP && isObj(WP.verify) ? WP.verify : null);
const verifySummary = verify.summary;

function normEnrichEntry(raw){
  if (!isObj(raw)) return null;
  const ep = isObj(raw.epss) ? raw.epss : null;
  const ex = isObj(raw.exploits) ? raw.exploits : {};
  const rows = Array.isArray(ex.entries) ? ex.entries.filter(isObj) : [];
  return {
    cve: strOr(raw.cve, ""),
    epss: ep ? { score: Number(ep.score) || 0, percentile: Number(ep.percentile) || 0,
      date: strOr(ep.date, ""), fetched_at: strOr(ep.fetched_at, "") } : null,
    epss_stale: raw.epss_stale === true,
    exploits: {
      count: intOr(ex.count, 0), verified_count: intOr(ex.verified_count, 0),
      entries: rows.map((row) => ({
        id: strOr(row.id, ""), description: strOr(row.description, ""),
        date_published: strOr(row.date_published, ""), verified: row.verified === true,
        type: strOr(row.type, ""), platform: strOr(row.platform, ""),
      })),
    },
    index_stale: raw.index_stale === true,
  };
}
function normEnrich(raw){
  const rep = isObj(raw) ? raw : {};
  const s = isObj(rep.summary) ? rep.summary : {};
  return {
    generated_at: strOr(rep.generated_at, ""),
    caveat: strOr(rep.caveat, ""),
    epss_model_version: strOr(rep.epss_model_version, ""),
    epss_score_date: strOr(rep.epss_score_date, ""),
    index_built_at: strOr(rep.index_built_at, ""),
    index_stale: rep.index_stale === true,
    truncated: rep.truncated === true,
    entries: (Array.isArray(rep.entries) ? rep.entries : []).map(normEnrichEntry).filter(Boolean),
    summary: { cves: intOr(s.cves, 0), tracked: intOr(s.tracked, 0),
      with_epss: intOr(s.with_epss, 0), with_exploits: intOr(s.with_exploits, 0),
      stale_epss: intOr(s.stale_epss, 0), index_stale: s.index_stale === true },
  };
}
const enrich = normEnrich(WP && isObj(WP.enrich) ? WP.enrich : null);
const enrichSummary = enrich.summary;

function normProviders(raw){
  const rep = isObj(raw) ? raw : {};
  const s = isObj(rep.summary) ? rep.summary : {};
  const prov = isObj(rep.providers) ? rep.providers : {};
  const providers = {};
  for (const [name, item] of Object.entries(prov))
    if (isObj(item)) providers[name] = {
      configured: item.configured === true, key_env: strOr(item.key_env, ""),
      subject: strOr(item.subject, ""), note: strOr(item.note, ""),
    };
  const results = (Array.isArray(rep.results) ? rep.results : []).filter(isObj).map((row) => ({
    subject: strOr(row.subject, ""), provider: strOr(row.provider, ""),
    status: strOr(row.status, "error"), facts: isObj(row.facts) ? row.facts : {},
    detail: strOr(row.detail, ""), fetched_at: strOr(row.fetched_at, ""),
    stale: row.stale === true,
  }));
  return {
    generated_at: strOr(rep.generated_at, ""),
    caveat: strOr(rep.caveat, ""),
    providers,
    results,
    summary: { providers_configured: intOr(s.providers_configured, 0),
      providers_total: intOr(s.providers_total, 0), subjects: intOr(s.subjects, 0),
      records: intOr(s.records, 0), ok: intOr(s.ok, 0), stale: intOr(s.stale, 0) },
  };
}
const providers = normProviders(WP && isObj(WP.providers) ? WP.providers : null);
const providersSummary = providers.summary;


/* ---------------- state ---------------- */
const state = { view: "ops", q: "", cat: "all", dom: "all", rel: false, sort: { k: "ts", dir: -1 },
  feedOpen: null, hub: 0, locIdx: 0, sel: null, buildLeft: 900, wallTimer: null, wallScene: 0, wallLeft: 15,
  assetSel: null };

const THEMES = ["deck", "phosphor", "arctic", "nightfire", "nv"];
function applyTheme(t){
  if (t === "deck") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = t;
  try { localStorage.setItem("wp-theme", t); } catch (e) {}
  const b = $q("#themebtn"); if (b) b.textContent = t.toUpperCase();
}
function cycleTheme(){
  const cur = THEMES.indexOf(document.documentElement.dataset.theme || "deck");
  applyTheme(THEMES[(cur + 1) % THEMES.length]);
  render();
}

/* ---------------- derived intel ---------------- */
const isHot = (it) => it.hot >= 70;
function vulnActive24(){ return items.filter((i) => i.cat === "vuln" && isHot(i) && agoMin(i.ts) < 1440).length; }
function isStaleFeed(f){
  if (!f) return false;
  if (f.ageMin === null || f.ageMin === undefined || !isFinite(f.ageMin)) return true;
  return f.ageMin > (Number(f.interval) || 0) * 2;
}
function staleFeeds(){ return feeds.filter(isStaleFeed); }
function downServices(){ return services.filter((s) => s.state === "DOWN"); }
function serviceStats(){
  const ss = (WP && WP.service_summary && typeof WP.service_summary === "object") ? WP.service_summary : null;
  if (ss){
    const num = (v) => typeof v === "number" && isFinite(v) ? v : 0;
    return { up: num(ss.up), down: num(ss.down), unknown: num(ss.unknown), total: num(ss.total) };
  }
  const up = services.filter((s) => s.state === "UP").length;
  const down = services.filter((s) => s.state === "DOWN").length;
  return { up, down, unknown: services.length - up - down, total: services.length };
}
function threatcon(){
  const stats = serviceStats();
  const sc = Math.min(10, vulnActive24() * 1.5 + stats.down * 1.5 +
    staleFeeds().length * 0.7 + Math.min(items.filter((i) => isHot(i) && agoMin(i.ts) < 1440).length, 4) * 0.6);
  const score = Math.round(sc * 10) / 10;
  const lvl = score <= 1 ? 0 : score <= 2.5 ? 1 : score <= 5 ? 2 : score <= 7.5 ? 3 : 4;
  const names = ["NOMINAL", "GUARDED", "ELEVATED", "HIGH", "CRITICAL"];
  return { score, lvl, name: names[lvl], color: TCON_COLORS[lvl] };
}
function loc(){ return state.locIdx < locations.length ? locations[state.locIdx] : null; }
function nearKm(){
  const L = loc(); if (!L) return null;
  let best = Infinity, item = null;
  for (const i of items){ if (!i.ll) continue; const d = havKm([L.lat, L.lon], i.ll); if (d < best){ best = d; item = i; } }
  return item ? { km: best, item } : null;
}
function pir(){
  const v = vulnActive24(), st = staleFeeds(), dn = downServices(), stats = serviceStats(), near = nearKm();
  const surge = actors.slice().sort((a, b) => (b.delta || 0) - (a.delta || 0))[0];
  const qs = [
    { q: "Actively exploited critical vuln in last 24h?", a: v > 0 ? "YES" : "NO", cls: v > 0 ? "yes" : "no",
      ev: v + " vuln items hot under 24h", go: () => { state.cat = "vuln"; state.view = "timeline"; route(); } },
    { q: "Any collector stale beyond 2x interval?", a: st.length ? "YES" : "NO", cls: st.length ? "warn" : "no",
      ev: st.length ? st.map((f) => f.name).join(", ") : "all collectors fresh", go: () => { state.view = "feeds"; route(); } },
    { q: "Service unavailable right now?", a: stats.down ? "YES" : "NO", cls: stats.down ? "yes" : "no",
      ev: stats.down ? (dn.length ? dn.map((s) => s.name).join(", ") : stats.down + " DOWN") : stats.up + "/" + stats.total + " UP",
      go: () => { state.view = "status"; route(); } },
  ];
  if (near) qs.push({ q: "Geolocated incident within 250 km of " + loc().name + "?",
    a: near.km <= 250 ? "YES" : "NO", cls: near.km <= 250 ? "yes" : "no",
    ev: "nearest: " + fmtKm(near.km) + " - " + near.item.title.slice(0, 44), go: () => { state.view = "map"; route(); } });
  if (surge && surge.delta > 25) qs.push({ q: "Actor activity surge on watchlist?", a: "YES", cls: "warn",
    ev: "@" + surge.name + " " + (surge.delta > 0 ? "+" : "") + surge.delta + "% in 24h", go: () => { state.view = "actors"; route(); } });
  // cross-domain correlation: 2+ domains reporting in one cell; UNKNOWN when geo coverage is thin
  const geo24 = items.filter((i) => i.ll && agoMin(i.ts) < 1440);
  if (geo24.length < 6) qs.push({ q: "Multiple domains reporting the same region?", a: "UNKNOWN", cls: "unk",
    ev: "only " + geo24.length + " geolocated items in 24h - coverage too thin to answer", go: () => { state.view = "map"; route(); } });
  else {
    const cell = (i) => Math.round(i.ll[0] / 2) + "," + Math.round(i.ll[1] / 2);
    const byc = {}; for (const i of geo24) (byc[cell(i)] = byc[cell(i)] || new Set()).add(i.dom);
    const hit = Object.entries(byc).find(([, s]) => s.size >= 2);
    qs.push({ q: "Multiple domains reporting the same region?", a: hit ? "YES" : "NO", cls: hit ? "warn" : "no",
      ev: hit ? "cell " + hit[0] + ": " + [...hit[1]].join("+") : "no cell has 2+ domains in 24h", go: () => { state.view = "map"; route(); } });
  }
  const assetQ = "Any monitored asset correlated with active intelligence?";
  if (assetSummary.total === 0){
    qs.push({ q: assetQ, a: "UNKNOWN", cls: "unk", ev: "no asset inventory loaded",
      go: () => { location.hash = "#/assets"; route(); } });
  } else if (correlations.length > 0){
    const top = correlations.slice().sort((a, b) => b.confidence - a.confidence || b.hot - a.hot ||
      b.ts - a.ts || a.asset_id.localeCompare(b.asset_id) || a.rule.localeCompare(b.rule))[0];
    qs.push({ q: assetQ, a: "YES", cls: "warn",
      ev: correlations.length + " correlation" + (correlations.length === 1 ? "" : "s") + " - " +
        assetName(top.asset_id) + " / " + (top.rule || "rule"),
      go: () => { state.assetSel = top.asset_id || null; location.hash = "#/assets"; route(); } });
  } else {
    qs.push({ q: assetQ, a: "NO", cls: "no", ev: assetSummary.total + " assets monitored, no correlations",
      go: () => { location.hash = "#/assets"; route(); } });
  }
  return qs;
}

/* ---------------- small visual components ---------------- */
function hbars(hot){ // activity meter: 6 bars
  const b = el("div", { class: "hbar", title: "heat " + hot });
  for (let i = 0; i < 6; i++){
    const on = hot >= (i + 1) * 100 / 6;
    b.append(el("i", { class: on && hot >= 70 ? "hi" : "", style: "height:" + (4 + i * 2) + "px;opacity:" + (on ? 1 : 0.18) }));
  }
  return b;
}
function traceSVG(code, w, h){ // signal trace: one cell per scheduled pull. 1 ok, 2 slow, 3 fail
  const str = Array.isArray(code) ? code.join("") : (typeof code === "string" ? code : "");
  const cells = Math.max(1, str.length), cw = w / cells;
  const s = svEl("svg", { class: "trace", viewBox: "0 0 " + w + " " + h, width: w, height: h, role: "img",
    "aria-label": "collection trace" });
  const s2 = getComputedStyle(document.documentElement);
  const cols = { "1": s2.getPropertyValue("--green").trim(), "2": s2.getPropertyValue("--amber").trim(), "3": s2.getPropertyValue("--red").trim() };
  for (let i = 0; i < str.length; i++){
    const dig = str[i];
    const c = dig === "2" ? "2" : dig === "3" ? "3" : "1";
    const dim = c === "1" ? 0.5 : 0.95;
    s.append(svEl("rect", { x: (i * cw).toFixed(2), y: c === "1" ? h * 0.35 : 0, width: Math.max(1, cw - 1).toFixed(2),
      height: c === "1" ? h * 0.65 : h, fill: cols[c], opacity: dim }));
  }
  return s;
}
function sparkSVG(vals, w, h, col){
  const vv = Array.isArray(vals) && vals.length ? vals.filter((v) => typeof v === "number" && isFinite(v)) : [0];
  const data = vv.length ? vv : [0];
  const max = Math.max(...data, 1);
  const pts = data.map((v, i) => (i / Math.max(1, data.length - 1)) * w + "," + (h - 2 - (v / max) * (h - 4))).join(" ");
  return svEl("svg", { class: "spark", viewBox: "0 0 " + w + " " + h, width: w, height: h },
    svEl("polyline", { points: pts, fill: "none", stroke: col, "stroke-width": 1.4 }));
}
function latBars(lat){ // latency history: 10 samples
  const arr = Array.isArray(lat) ? lat : [];
  const max = Math.max(...arr.filter(Boolean), 1);
  const b = el("div", { class: "hbar", style: "height:16px" });
  for (const v of arr){
    b.append(el("i", { style: "height:" + (v ? Math.max(2, Math.min(16, (v / max) * 16)) : 2) + "px;" +
      (v ? "background:var(--cyan-dim)" : "background:var(--red);opacity:.8") }));
  }
  return b;
}
function gaugeSVG(t){
  const w = 190, h = 104, r = 78, cx = w / 2, cy = h - 6;
  const s = svEl("svg", { id: "gauge", viewBox: "0 0 " + w + " " + h, width: w, height: h, role: "img",
    "aria-label": "threatcon score " + t.score });
  const arc = (r2, a0, a1, stroke, wd) => {
    const p0x = cx + r2 * Math.cos(Math.PI * a0), p0y = cy + r2 * Math.sin(Math.PI * a0);
    const p1x = cx + r2 * Math.cos(Math.PI * a1), p1y = cy + r2 * Math.sin(Math.PI * a1);
    return svEl("path", { d: "M" + p0x.toFixed(1) + " " + p0y.toFixed(1) + " A" + r2 + " " + r2 + " 0 " +
      (a1 - a0 > 0.5 ? 1 : 0) + " 1 " + p1x.toFixed(1) + " " + p1y.toFixed(1), fill: "none", stroke, "stroke-width": wd });
  };
  s.append(arc(r, -1, 0, "var(--line)", 7));
  for (let i = 0; i < 5; i++) s.append(arc(r, -1 + i * 0.2 + 0.02, -1 + (i + 1) * 0.2 - 0.02, TCON_COLORS[i], 3));
  s.append(arc(r, -1, -1 + (t.score / 10) * 1, t.color, 7));
  const na = -1 + (t.score / 10) * 1;
  s.append(svEl("circle", { cx: cx + r * Math.cos(na), cy: cy + r * Math.sin(na), r: 4, fill: t.color }));
  return s;
}

/* ---------------- world map ---------------- */
const WP_MAP = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\n00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\n00000000000000000000000000000000000000000000000000000001110000000000000000000000000000000000000000000000000000000000000000000000000000000000\n00000000000000000000000000000000010111111111011111111111111111111000000000000000000000000000000000000000001100000000000000000000000000000000\n00000000000000000000000000100110101111111011111111111111111111000000000000011000000000000000000000000000000001100000000000000000000000000000\n00000000000000000000000001111011001000000000000111111111111111000000000000000000000000000000011000000000001111111100000000011100000000000000\n00000000000000000000001110000001010101010000000011111111111110000000000000000000000000000001000000000111111111111111001100000100000000000000\n00000000111000000000000011111100010111111110000001111111111101000000000000000001110000000001000011011111111111111111111111111111111100000000\n10000011111111111111111110001000111101001111000001111111110000000000000000001111111110010011111111111111111111111111111111111111111111111111\n01110111111111111111111111111111111100000111000001111110000001110000000000011110111100111111111111111111111111111111111111111111111111111111\n00000011111111111111111111111111111000000011100000111100000000000000000001111011111111111111111111111111111111111111111111111111111111111111\n00000011111101111111111111111111100000001110000000001000000000000000000011111001011111111111111111111111111111111111111111111111110001100000\n00000000011000000011111111111111110000001111110000000000000000000000100000110001111111111111111111111111111111111111111111111000000110000000\n00000000000000000001111111111111111110001111111000000000000000000000100001100011111111111111111111111111111111111111111111100000001110000000\n00000000000000000000111111111111111111011111111100000000000000000011111011111111111111111111111111111111111111111111111111111100000100000000\n00000000000000000000111111111111111111111111000000000000000000000000000111111111111111111111111111111111111111111111111111111100000000000000\n00000000000000000000001111111111111111111111100011000000000000000000011111111111111111111111111111111111111111111111111111110100000000000000\n00000000000000000000001111111111111111111111010000000000000000000000011111101111100111111111111111111111111111111111111111100000000000000000\n00000000000000000000001111111111111111111100000000000000000000000001111001110111100000111111111111111111111111111111111110001100000000000000\n00000000000000000000001111111111111111111000000000000000000000000011110001000010111111111111111111111111111111111111111100001000000000000000\n00000000000000000000001111111111111111110000000000000000000000000001100000010010011111111111111111111111111111111111010100001000000000000000\n00000000000000000000000111111111111111110000000000000000000000000001111111000000000011111111111111111111111111111111000101110000000000000000\n00000000000000000000000001111111111111100000000000000000000000000011111111110010000011111111111111111111111111111111100000000000000000000000\n00000000000000000000000001111111101000000000000000000000000000000011111111111111111111111011111111111111111111111111100000000000000000000000\n00000000000000000000000000011111000000100000000000000000000000000111111111111111111011111001111111111111111111111111100000000000000000000000\n00000000000000000000000000001111000000000000000000000000000000001111111111111111111101111101000011111111111111111111000000000000000000000000\n00000000000000000000000000000111000000010000000000000000000000011111111111111111111101111111100001111111101111111100000000000000000000000000\n00000000010000000000000000000111100100000010000000000000000000001111111111111111111100111111000000111110001111101000000000000000000000000000\n00000000000000000000000000000001111100000000000000000000000000001111111111111111111110011110000000011100000111110000010000000000000000000000\n00000000000000000000000000000000001111000000000000000000000000011111111111111111111111011000000000011000000011110000010000000000000000000000\n00000000000000000000000000000000000010000000000000000000000000001111111111111111111111100100000000011000000010110000010000000000000000000000\n00000000000000000000000000000000000001011111110000000000000000000111111111111111111111111100000000001100000010000000000000000000000000000000\n00000000000000000000000000000000000000001111111100000000000000000011111111111111111111111000000000000100000001000001001000000000000000000000\n00000000000000000000000000000000000000001111111111000000000000000000000000111111111111110000000000000000000001000011000000000000000000000000\n00000000000000000000000000000000000000011111111111100000000000000000000000111111111111100000000000000000000011101111001000000000000000000000\n00000000000000000000000000000000000000011111111111110000000000000000000001111111111111000000000000000000000001100110110001000000000000000000\n00000000000000000000000000000000000000011111111111111110000000000000000000111111111110000000000000000000000000100000110000111100000000000000\n00000000000000000000000000000000000000011111111111111111000000000000000000011111111110000000000000000000000000010000000000001110001000000000\n00000000000000000000000000000000000000011111111111111111000000000000000000011111111110000000000000000000000000000001001000000101000000000000\n00000000000000000000000000000000000000001111111111111110000000000000000000011111111111000000000000000000000000000000000000000100000000000000\n00000000000000000000000000000000000000001111111111111110000000000000000000011111111111000000000000000000000000000000000111100100000000000000\n00000000000000000000000000000000000000000011111111111110000000000000000000011111111110011000000000000000000000000000001111110110000000000001\n00000000000000000000000000000000000000000001111111111110000000000000000000011111111100011000000000000000000000000000011111111110000000000000\n00000000000000000000000000000000000000000001111111111100000000000000000000011111111100011000000000000000000000000001111111111111000000100000\n00000000000000000000000000000000000000000001111111110000000000000000000000001111111100010000000000000000000000000011111111111111100000000000\n00000000000000000000000000000000000000000011111111100000000000000000000000001111111000000000000000000000000000000011111111111111110000000000\n00000000000000000000000000000000000000000011111111100000000000000000000000000111110000000000000000000000000000000001111111111111110000000000\n00000000000000000000000000000000000000000011111111000000000000000000000000000111100000000000000000000000000000000001111100111111100000000000\n00000000000000000000000000000000000000000011111010000000000000000000000000000000000000000000000000000000000000000001000000011111100000000000\n00000000000000000000000000000000000000000111111100000000000000000000000000000000000000000000000000000000000000000000000000001111000000000000\n00000000000000000000000000000000000000000111110000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010\n00000000000000000000000000000000000000000011100000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000100\n00000000000000000000000000000000000000000111100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000011000\n00000000000000000000000000000000000000000111000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\n00000000000000000000000000000000000000000110000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\n00000000000000000000000000000000000000000110000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\n00000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\n00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\n00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\n00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\n00000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\n00000000000000000000000000000000000000000000100000000000000000000000000000000000000000011111111110000111111111111111111111111110000000000000\n00000000000000000000000000000000000000000010110000000000000000000000000011111111111111111111111110111111111111111111111111111111111110000000\n00000000000000000000000000000011000110000011110000000000000000001111111111111111111111111111111111111111111111111111111111111111111111110000\n00000000000001111111111111111111111111111111000000000000000000111111111111111111111111111111111111111111111111111111111111111111111111000000\n00000010011111111111111111111111111111110000000000011000111111111111111111111111111111111111111111111111111111111111111111111111111111100000\n00000000000011111111111111111111111111111110000000000000111111111111111111111111111111111111111111111111111111111111111111111111111100000000\n00000000001111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111110000\n11111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111\n11111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111"; // injected at build: rows of 0/1, -180..180 top-down
function worldSVG(opts){
  const rows = WP_MAP.split("\n").filter((r) => r.length > 0);
  const H = rows.length, W = rows[0].length;
  const s = svEl("svg", { class: "world", viewBox: "0 0 " + W + " " + H, preserveAspectRatio: "xMidYMid meet" });
  for (let gy = 0; gy < H; gy++) for (let gx = 0; gx < W; gx++)
    if (rows[gy][gx] === "1") s.append(svEl("rect", { x: gx, y: gy, width: 1, height: 1, class: "land" }));
  for (let gx = 0; gx <= W; gx += 28) s.append(svEl("line", { x1: gx, y1: 0, x2: gx, y2: H, class: "grat" }));
  for (let gy = 0; gy <= H; gy += 14) s.append(svEl("line", { x1: 0, y1: gy, x2: W, y2: gy, class: "grat" }));
  const px = (ll) => [(ll[1] + 180) / 360 * W, (90 - ll[0]) / 180 * H];
  const L = loc();
  if (L){
    const [x, y] = px([L.lat, L.lon]);
    for (const r of [5, 10, 16]) s.append(svEl("circle", { cx: x, cy: y, r, class: "ring" }));
    s.append(svEl("path", { d: "M" + (x - 2.4) + " " + y + "h4.8M" + x + " " + (y - 2.4) + "v4.8", class: "home" }));
    const t = svEl("text", { x: x + 2.8, y: y - 2.2, class: "homelbl" }); t.textContent = L.name; s.append(t);
  }
  const CC = catColors();
  for (const it of opts.markers){
    if (!it.ll) continue;
    const [x, y] = px(it.ll);
    if (isHot(it)) s.append(svEl("circle", { cx: x, cy: y, r: 2.6, class: "hotring", stroke: CC[it.cat] }));
    const c = svEl("circle", { cx: x, cy: y, r: isHot(it) ? 1.3 : 0.9, fill: CC[it.cat], class: "m" });
    const ttl = svEl("title"); ttl.textContent = it.src + " - " + it.title; c.append(ttl);
    c.addEventListener("click", () => { state.sel = it; render(); });
    s.append(c);
  }
  return s;
}
function mapLegend(){
  const CC = catColors();
  return el("div", { class: "maplegend" },
    ...Object.entries({ news: "NEWS", vuln: "VULN", scene: "SCENE", raw: "RAW" }).map(([k, v]) =>
      el("span", {}, el("i", { style: "background:" + CC[k] }), v)),
    el("span", { style: "margin-left:auto", text: items.filter((i) => i.ll).length + " GEO ITEMS / " +
      (loc() ? "RINGS @ " + loc().name : "NO LOCATION") }));
}

/* ---------------- views ---------------- */
const itemsSorted = () => items.slice().sort((a, b) => b.ts - a.ts);
const passQ = (it) => {
  if (!state.q) return true;
  const q = state.q.toLowerCase();
  return it.title.toLowerCase().includes(q) || it.src.toLowerCase().includes(q) ||
    it.tags.join(" ").toLowerCase().includes(q) || (it.actor || "").toLowerCase().includes(q);
};
const fmtWhen = (ts) => state.rel ? fmtAge(agoMin(ts)) + " ago"
  : (function(d){ return pad(d.getUTCHours()) + ":" + pad(d.getUTCMinutes()) + " UTC"; })(new Date(ts));

function tconChip(big){
  const t = threatcon();
  return el("div", { id: "tcon", title: "composite 0-10 from hot vulns, dead services, stale feeds",
    onclick(){ state.view = "status"; route(); } },
    el("span", { class: "lvl", style: "color:" + t.color, text: t.name }),
    el("span", { class: "sc", text: t.score.toFixed(1) + "/10" }));
}
function qcardRows(){
  return pir().map((p) => el("div", { class: "qcard", onclick: p.go },
    el("div", { class: "q", text: p.q }), el("div", { class: "a " + p.cls, text: p.a }),
    el("div", { class: "ev", text: p.ev })));
}
function srow(it){
  return el("div", { class: "srow", onclick(){ state.sel = it; state.view = "map"; route(); } },
    el("span", { class: "tm", text: fmtWhen(it.ts) }),
    el("div", {}, el("div", { class: "ttl", text: it.title }),
      el("div", { style: "margin-top:3px" }, el("span", { class: "tag cat-" + it.cat, text: it.cat }),
        el("span", { class: "tag", style: "margin-left:4px", text: it.src }),
        matchBadge(it, true))));
}

function viewOps(v){
  const t = threatcon();
  const streamItems = itemsSorted().filter((i) => state.dom === "all" || i.dom === state.dom).slice(0, 14);
  const stream = el("div", { id: "stream" },
    ...(streamItems.length ? streamItems.map(srow) : [el("div", { class: "empty", text: "NO ITEMS IN STREAM" })]));
  const mapPanel = el("div", { class: "panel" },
    el("div", { class: "plabel" }, "SITUATION MAP", el("span", { class: "r", text: "ITEMS WITH COORDS" })),
    el("div", { class: "mapbox" }, worldSVG({ markers: itemsSorted().filter((i) => (state.cat === "all" || i.cat === state.cat) && passQ(i)) })),
    mapLegend());
  const sel = state.sel ? el("div", { class: "panel" },
    el("div", { class: "plabel" }, "SELECTED CONTACT", el("button", { class: "r", style: "cursor:pointer;color:var(--dim)",
      onclick(){ state.sel = null; render(); } }, "CLEAR")),
    el("div", { class: "pad" },
      el("div", { style: "font-family:var(--sans);font-size:14px;line-height:1.4", text: state.sel.title }),
      el("div", { style: "margin-top:6px;display:flex;gap:6px;flex-wrap:wrap" },
        el("span", { class: "tag cat-" + state.sel.cat, text: state.sel.cat }),
        el("span", { class: "tag", text: state.sel.src }),
        state.sel.actor ? el("span", { class: "tag actor", text: "@" + state.sel.actor }) : null,
        state.sel.ll ? el("span", { class: "tag", text: state.sel.ll[0].toFixed(2) + ", " + state.sel.ll[1].toFixed(2) }) : null),
      el("div", { style: "margin-top:6px;color:var(--dim);font-size:10.5px", text: state.sel.body }))) : null;
  const gaugePanel = el("div", { class: "panel" },
    el("div", { class: "plabel" }, "THREATCON", el("span", { class: "r", text: "COMPOSITE 0-10" })),
    gaugeSVG(t),
    el("div", { style: "text-align:center;font-family:var(--sans);font-size:22px;letter-spacing:.14em;color:" + t.color, text: t.name }),
    el("div", { style: "text-align:center;font-size:9px;color:var(--dim);padding:2px 0 10px",
      text: "SCORE " + t.score.toFixed(1) + " / BUILD #" + BUILD + " / NODE " + NODE }));
  v.append(el("div", { class: "ops" },
    el("div", { class: "col" }, el("div", { class: "panel" },
      el("div", { class: "plabel" }, "LIVE STREAM", el("span", { class: "led" }), el("span", { class: "r", text: "AUTO" })),
      stream)),
    el("div", { class: "col" }, mapPanel, sel),
    el("div", { class: "col" }, gaugePanel,
      el("div", { class: "panel" }, el("div", { class: "plabel" }, "PRIORITY QUESTIONS"), ...qcardRows()))));
}

function viewMap(v){
  const passD = (i) => state.dom === "all" || i.dom === state.dom;
  const shown = itemsSorted().filter((i) => (state.cat === "all" || i.cat === state.cat) && passD(i) && passQ(i));
  const chips = el("div", { class: "chips" }, ...[["all", "ALL"], ["news", "NEWS"], ["vuln", "VULN"], ["scene", "SCENE"], ["raw", "RAW"]].map(([k, l]) =>
    el("button", { class: state.cat === k ? "on" : "", onclick(){ state.cat = k; render(); } }, l)),
    el("span", { style: "width:1px;height:16px;background:var(--line);margin:0 4px" }),
    ...[["all", "ALL DOMAINS"], ["cyber", "CYBER"], ["geo", "GEO"], ["net", "NETWORK"], ["sensor", "SENSOR"]].map(([k, l]) =>
      el("button", { class: state.dom === k ? "on" : "", onclick(){ state.dom = k; render(); } }, l)));
  const geo = shown.filter((i) => i.ll);
  v.append(el("div", { class: "bar" }, chips,
    el("span", { class: "hint", text: geo.length + " GEO ITEMS IN FILTER (of " + items.filter((i) => i.ll).length + ")" }),
    el("span", { class: "hint", style: "margin-left:auto", text: "LOC: " + (loc() ? loc().name : "ALL") + " (click LOC in top bar)" })),
    el("div", { class: "panel" }, el("div", { class: "plabel" }, "SITUATION MAP"),
      el("div", { class: "mapbox" }, worldSVG({ markers: geo })), mapLegend()));
  const right = state.sel ? el("div", { class: "grid2" },
    el("div", { class: "panel" }, el("div", { class: "plabel" }, "SELECTED CONTACT"),
      el("div", { class: "pad", style: "font-family:var(--sans);font-size:14px", text: state.sel.title }),
      el("div", { class: "pad", style: "color:var(--dim);font-size:10.5px;padding-top:0", text: state.sel.body })),
    el("div", { class: "panel" }, el("div", { class: "plabel" }, "CLASS BREAKDOWN"),
      el("div", { class: "pad" }, ...["news", "vuln", "scene", "raw"].map((c) =>
        el("div", { class: "frow" }, el("span", { class: "nm", text: c.toUpperCase() }),
          el("span", { class: "age", text: String(geo.filter((i) => i.cat === c).length) })))))) :
    el("div", { class: "hint", text: "Click a marker to inspect a contact." });
  v.append(right);
}

function viewTimeline(v){
  const chips = el("div", { class: "chips" }, ...[["all", "ALL"], ["news", "NEWS"], ["vuln", "VULN"], ["scene", "SCENE"], ["raw", "RAW"]].map(([k, l]) =>
    el("button", { class: state.cat === k ? "on" : "", onclick(){ state.cat = k; render(); } }, l)));
  v.append(chips);
  const shown = itemsSorted().filter((i) => (state.cat === "all" || i.cat === state.cat) && passQ(i));
  if (!shown.length){ v.append(el("div", { class: "panel empty" }, "NO ITEMS MATCH")); return; }
  let lastDay = "";
  for (const it of shown){
    const day = new Date(it.ts).toISOString().slice(0, 10);
    if (day !== lastDay){ lastDay = day; v.append(el("div", { class: "tlday" }, day)); }
    v.append(itemCard(it));
  }
}
function itemCard(it){
  const card = el("div", { class: "item cat-" + it.cat, onclick(e){
    if (e.target.classList.contains("tag")) return;
    card.classList.toggle("open");
  } },
    el("div", { class: "meta" }, el("span", { text: fmtWhen(it.ts) }),
      el("span", { class: "src", text: it.src }), it.priv ? el("span", { class: "tag priv", text: "PRIVATE" }) : null),
    el("div", {}, el("div", { class: "ttl", text: it.title }),
      el("div", { class: "body", text: it.body }),
      el("div", { class: "foot" },
        el("span", { class: "tag cat-" + it.cat, text: it.cat }),
        matchBadge(it),
        ...it.tags.map((t) => el("span", { class: "tag", text: t })),
        it.actor ? el("span", { class: "tag actor", text: "@" + it.actor, style: "cursor:pointer", title: "filter by actor",
          onclick(e){ e.stopPropagation(); gotoActor(it.actor); } }) : null,
        it.ll ? el("span", { class: "tag", text: "GEO", title: it.ll.join(", ") }) : null)),
    el("div", { class: "hot" }, hbars(it.hot)));
  return card;
}
function gotoActor(name){ state.q = name; location.hash = "#/timeline"; route(); const q = $q("#q"); if (q) q.value = name; }

function viewTrends(v){
  const days = Array.from({ length: 14 }, (_, i) => 13 - i);
  const cols = ["news", "vuln", "scene", "raw"];
  const cnt = (d, c) => (hist[c] && typeof hist[c][d] === "number") ? hist[c][d] : 0;
  const maxStack = Math.max(...days.map((d) => cols.reduce((s, c) => s + cnt(d, c), 0)), 1);
  const W = 720, H = 150, bw = W / 14 - 8;
  const CC = catColors();
  const chart = svEl("svg", { class: "chart", viewBox: "0 0 " + W + " " + (H + 22),
    role: "img", "aria-label": "items per day by category, 14 days" });
  for (let g = 1; g <= 3; g++){
    const yy = H - (g / 4) * H;
    chart.append(svEl("line", { x1: 0, x2: W, y1: yy, y2: yy, stroke: "var(--line2)", "stroke-dasharray": "2 4" }));
    const yt = svEl("text", { x: 2, y: yy - 3, class: "axlabel" }); yt.textContent = Math.round(maxStack * g / 4); chart.append(yt);
  }
  days.forEach((d, i) => {
    const grp = svEl("g", { class: "bar" });
    const t = svEl("title"); t.textContent = (d === 0 ? "today" : "-" + d + "d") + ": " + cols.reduce((s, c) => s + cnt(d, c), 0) + " items"; grp.append(t);
    let y = H;
    cols.forEach((c) => {
      const n = cnt(d, c); if (!n) return;
      const hgt = (n / maxStack) * H;
      grp.append(svEl("rect", { x: i * (W / 14) + 4, y: y - hgt, width: bw, height: Math.max(2, hgt), fill: CC[c] }));
      y -= hgt;
    });
    chart.append(grp);
    const lbl = svEl("text", { x: i * (W / 14) + 4 + bw / 2, y: H + 15, "text-anchor": "middle", "font-size": 8, fill: "var(--dim)" });
    lbl.textContent = d === 0 ? "T" : "-" + d; chart.append(lbl);
  });
  const hot24 = items.filter((i) => isHot(i) && agoMin(i.ts) < 1440).length;
  v.append(el("div", { class: "grid2" },
    el("div", { class: "panel" },
      el("div", { class: "plabel" }, "VOLUME BY CATEGORY", el("span", { class: "r", text: "14 DAYS" })),
      el("div", { class: "pad" }, chart,
        el("div", { class: "legend", style: "display:flex;gap:12px;margin-top:8px;font-size:9px;color:var(--dim)" },
          ...cols.map((c) => el("span", {}, el("i", { style: "display:inline-block;width:8px;height:8px;background:" + CC[c] + ";margin-right:4px" }), c))))),
    el("div", { class: "panel" },
      el("div", { class: "plabel" }, "SIGNAL NOTES", el("span", { class: "r", text: "DERIVED" })),
      el("div", { pad: "", style: "padding:10px" },
        el("div", { class: "frow" }, el("span", { class: "nm", text: "HOT ITEMS LAST 24H" }), el("span", { class: "age", text: String(hot24) })),
        el("div", { class: "frow" }, el("span", { class: "nm", text: "VULN SHARE LAST 3D" }),
          el("span", { class: "age", text: Math.round(100 * days.slice(-3).reduce((s, d) => s + cnt(d, "vuln"), 0) /
            Math.max(1, days.slice(-3).reduce((s, d) => s + cols.reduce((x, c) => x + cnt(d, c), 0), 0))) + "%" })),
        el("div", { class: "frow" }, el("span", { class: "nm", text: "PEAK DAY" }),
          el("span", { class: "age", text: "-" + days[days.map((d) => cols.reduce((s, c) => s + cnt(d, c), 0)).indexOf(Math.max(...days.map((d) => cols.reduce((s, c) => s + cnt(d, c), 0))))] + "d" })),
        el("div", { class: "hint", style: "margin-top:8px", text: "Derived from build history only; no server calls." })))));
}

function viewActors(v){
  if (!actors.length){
    v.append(el("div", { class: "panel" },
      el("div", { class: "plabel" }, "WATCHLIST"),
      el("div", { class: "empty", text: "NO ACTORS CONFIGURED" })));
    return;
  }
  const tb = el("tbody");
  for (const a of actors){
    const delta = typeof a.delta === "number" && isFinite(a.delta) ? a.delta : 0;
    tb.append(el("tr", { style: "cursor:pointer", onclick(){ gotoActor(a.name || ""); } },
      el("td", { style: "color:var(--mag);font-family:var(--sans);font-size:13px" }, a.name || ""),
      el("td", { style: "color:var(--dim)" }, a.desc || ""),
      el("td", {}, a.items24 || 0),
      el("td", { style: "color:" + (delta > 0 ? "var(--red)" : "var(--green)") }, (delta > 0 ? "+" : "") + delta + "%"),
      el("td", { style: "color:var(--dim)" }, a.cats || ""),
      el("td", { style: "width:120px" }, sparkSVG(a.spark, 120, 24, catColors().news))));
  }
  v.append(el("div", { class: "panel" }, el("div", { class: "plabel" }, "WATCHLIST"),
    el("table", {}, el("thead", {}, el("tr", {}, ...["ACTOR", "ROLE", "24H ITEMS", "VS PRIOR", "CATEGORY MIX", "24H PULSE"].map((h) => el("th", {}, h)))), tb)));
  const hub = actors.slice().sort((a, b) => (b.items24 || 0) - (a.items24 || 0))[state.hub || 0] || actors[0];
  const hubName = (hub && hub.name) ? String(hub.name) : "";
  const links = (hub && hub.links && typeof hub.links === "object") ? hub.links : {};
  const nodes = [];
  for (const c of (Array.isArray(links.cves) ? links.cves : [])) nodes.push({ l: String(c), k: "CVE" });
  for (const t of (Array.isArray(links.tags) ? links.tags : [])) nodes.push({ l: String(t), k: "TAG" });
  for (const s of (Array.isArray(links.srcs) ? links.srcs : [])) nodes.push({ l: (feeds.find((f) => f.id === s) || { name: String(s) }).name, k: "SRC" });
  const W = 560, H = 210, cx = W / 2, cy = H / 2;
  const g = svEl("svg", { class: "graph", viewBox: "0 0 " + W + " " + H, width: "100%", role: "img",
    "aria-label": "relationship map" });
  nodes.forEach((n, i) => {
    const ang = (i / nodes.length) * Math.PI * 2 - Math.PI / 2;
    const rx = 200, ry = 82;
    const x = cx + rx * Math.cos(ang), y = cy + ry * Math.sin(ang);
    g.append(svEl("line", { x1: cx, y1: cy, x2: x, y2: y, class: "edge" }));
    const c = svEl("circle", { cx: x, cy: y, r: 2.4, class: "node", fill: n.k === "CVE" ? "var(--mag)" : "var(--cyan)" });
    c.addEventListener("click", () => { state.q = n.l; location.hash = "#/timeline"; route(); const q = $q("#q"); if (q) q.value = n.l; });
    const ttl = svEl("title"); ttl.textContent = n.k + ": " + n.l; c.append(ttl); g.append(c);
    const t = svEl("text", { x, y: y - 6, "text-anchor": "middle" }); t.textContent = n.l.length > 18 ? n.l.slice(0, 17) + "\u2026" : n.l; g.append(t);
  });
  const hubC = svEl("circle", { cx, cy, r: 5, class: "hub" }); g.append(hubC);
  const hubT = svEl("text", { x: cx, y: cy + 14, "text-anchor": "middle", "font-size": 9, fill: "var(--text)" });
  hubT.textContent = "@" + hubName; g.append(hubT);
  v.append(el("div", { class: "panel" },
    el("div", { class: "plabel" }, "RELATIONSHIP MAP",
      el("span", { class: "r" }, ...actors.map((a, i) => el("button", { class: "chip", style: "margin-left:4px",
        onclick(){ state.hub = i; render(); } }, a.name))),
    el("div", { class: "pad graphwrap" }, g),
    el("div", { class: "hint pad", text: "Static layout from build data. Click a node to filter the timeline. Click an actor name to recenter." }))));
}

function viewFeeds(v){
  const tb = el("tbody");
  const now24 = items.length;
  for (const f of feeds){
    const stale = isStaleFeed(f);
    const health = f.health === "err" ? ["ERR", "err"] : stale ? ["STALE", "warn"] : ["OK", "ok"];
    const row = el("tr", { class: "feedrow " + (f.health === "err" ? "err" : stale ? "warn" : "") },
      el("td", {}, el("div", { class: "fname", text: f.name || "" }), el("div", { class: "fsub", text: "CLASS " + (f.cls || "FEED") + " / EVERY " + (f.interval || 0) + "M" })),
      el("td", {}, "+" + (f.new24 || 0)),
      el("td", {}, fmtAgeAgo(f.ageMin)),
      el("td", {}, traceSVG(f.pulls, 96, 12)),
      el("td", {}, traceSVG(f.up, 96, 12)),
      el("td", { style: "color:var(--dim);max-width:240px", text: f.latest || "" }),
      el("td", {}, el("span", { class: "hchip " + health[1], text: health[0] })));
    row.addEventListener("click", () => { state.feedOpen = state.feedOpen === f.id ? null : f.id; render(); });
    tb.append(row);
    if (state.feedOpen === f.id){
      const recent = itemsSorted().filter((i) => i.src === f.name).slice(0, 3);
      tb.append(el("tr", { class: "fdetail" }, el("td", { colspan: 7 },
        el("div", { style: "display:flex;gap:24px;flex-wrap:wrap;margin-bottom:6px" },
          el("span", {}, "UPTIME 24H ", traceSVG(f.up, 160, 10)),
          el("span", {}, "PULL LATENCY ", traceSVG(f.pulls, 160, 10))),
        ...(recent.length ? recent.map((i) => el("div", { class: "fitem" },
          el("b", { text: i.title }), " \u2014 " + fmtWhen(i.ts))) :
          [el("div", { class: "fitem", text: "NO ITEMS FROM THIS SOURCE IN CURRENT BUILD." })]))));
    }
  }
  v.append(el("div", { class: "hint", style: "margin-bottom:8px", text: "SOURCE REGISTRY / CLICK A ROW FOR ACTIVITY" }));
  v.append(el("div", { class: "panel" }, el("div", { class: "plabel" }, "FEEDS", el("span", { class: "r", text: feeds.length + " SOURCES / " + now24 + " ITEMS" })),
    el("table", {}, el("thead", {}, el("tr", {}, ...["SOURCE", "NEW 24H", "LAST PULL", "PULL TRACE", "UPTIME TRACE", "LATEST", "HEALTH"].map((h) => el("th", {}, h)))), tb)));
}

function viewStatus(v){
  const stats = serviceStats();
  const cfresh = feeds.length - staleFeeds().length;
  const t = threatcon();
  const kpi = (k, val, cls, sub) => el("div", { class: "kpi" },
    el("div", { class: "k", text: k }),
    el("div", { class: "v " + (cls || ""), text: val }),
    el("div", { class: "s", text: sub }));
  const kpis = el("div", { class: "kpis" },
    kpi("SERVICES", pad(stats.up) + "/" + pad(stats.total), stats.down ? "crit" : "ok",
      stats.down ? stats.down + " unavailable" : (stats.unknown ? stats.unknown + " unknown" : "all up")),
    kpi("COLLECTORS", pad(cfresh) + "/" + pad(feeds.length), cfresh < feeds.length ? "warn" : "ok",
      staleFeeds().length ? staleFeeds().length + " stale" : "all fresh"),
    kpi("INTEL ITEMS", String(items.length), "", items.filter(isHot).length + " hot"),
    kpi("THREATCON", t.name, "", "SCORE " + t.score.toFixed(1) + " / BUILD #" + BUILD));
  kpis.children[3].firstElementChild.nextElementSibling.style.color = t.color;
  v.append(kpis);
  const dn = downServices();
  if (stats.down){
    const worst = itemsSorted().find(isHot);
    v.append(el("div", { class: "incstrip" },
      el("span", { class: "h", text: "!! INCIDENT" }),
      el("span", { class: "t", text: (dn.length ? dn.map((s) => s.name).join(", ") : stats.down + " SERVICE(S)") + " DOWN" + (worst ? " - hot intel running: " + worst.title : "") }),
      el("span", { class: "ago", text: "DETECT " + fmtWhen(NOW - 41 * 6e4) })));
  }
  const stb = el("tbody");
  for (const s of services){
    const lc = s.state !== "UP" ? "down" : s.ms > 40 ? "mid" : "";
    const st = s.state === "UP" ? "UP" : s.state === "DOWN" ? "DOWN" : "UNKNOWN";
    stb.append(el("tr", {},
      el("td", { style: "font-family:var(--sans);font-size:13px" }, s.name || ""),
      el("td", { style: "color:var(--dim)" }, s.probe || ""),
      el("td", {}, latBars(s.lat || [])),
      el("td", { class: "latnum " + lc, text: (s.ms === null || s.ms === undefined) ? "\u2014" : s.ms + " ms" }),
      el("td", {}, el("span", { class: "hchip " + (st === "UP" ? "ok" : st === "DOWN" ? "err" : "warn"), text: st }))));
  }
  const rows = feeds.map((f) => {
    const interval = Number(f.interval) || 0;
    const stale = isStaleFeed(f);
    const cls = !stale ? "" : ((f.ageMin === null || f.ageMin === undefined || f.ageMin > interval * 3) ? "bad" : "mid");
    return el("div", { class: "frow" },
      el("span", { class: "nm", text: f.name || "" }),
      el("span", {}, traceSVG(f.pulls, 60, 9)),
      el("span", { class: "age " + cls, text: fmtAge(f.ageMin) }));
  });
  const telemetry = el("div", { class: "panel" },
    el("div", { class: "plabel" }, "SERVICE TELEMETRY", el("span", { class: "r", text: "LAST 10 PROBES" })),
    el("table", {},
      el("thead", {}, el("tr", {}, el("th", {}, "TARGET"), el("th", {}, "PROBE"), el("th", {}, "LATENCY"), el("th", {}, "NOW"), el("th", {}, "STATE"))),
      stb));
  const freshness = el("div", { class: "panel" },
    el("div", { class: "plabel" }, "COLLECTOR FRESHNESS", el("span", { class: "r", text: "SINCE LAST PULL" })),
    el("div", { class: "pad" }, el("div", { class: "freshcol" }, ...rows)));
  v.append(el("div", { class: "grid2" }, telemetry, freshness));
}
function viewArchive(v){
  const cat = el("select", { "aria-label": "Category filter", onchange(e){ state.cat = e.target.value; render(); } },
    ...[["all", "ALL CATEGORIES"], ["news", "NEWS"], ["vuln", "VULN"], ["scene", "SCENE"], ["raw", "RAW"]].map(([k, l]) =>
      el("option", { value: k, selected: k === state.cat }, l)));
  const btn = el("button", { class: "btn", onclick(){ exportJSON(); } }, "Export JSON");
  const shown = itemsSorted().filter((i) => (state.cat === "all" || i.cat === state.cat) && passQ(i));
  const SK = { ts: (a, b) => a.ts - b.ts, src: (a, b) => a.src.localeCompare(b.src), cat: (a, b) => a.cat.localeCompare(b.cat), title: (a, b) => a.title.localeCompare(b.title) };
  shown.sort((a, b) => SK[state.sort.k](a, b) * state.sort.dir);
  const head = (key, label) => el("th", { style: "cursor:pointer", onclick(){
      if (state.sort.k === key) state.sort.dir = -state.sort.dir; else { state.sort.k = key; state.sort.dir = 1; }
      render(); } }, label + (state.sort.k === key ? (state.sort.dir === 1 ? " \u2191" : " \u2193") : ""));
  const tb = el("tbody");
  shown.forEach((it) => tb.append(el("tr", {},
    el("td", {}, fmtWhen(it.ts)), el("td", { style: "color:var(--dim)" }, it.src),
    el("td", {}, el("span", { class: "tag cat-" + it.cat, text: it.cat })),
    el("td", {}, it.title))));
  v.append(el("div", { class: "bar" }, cat, btn, el("span", { class: "hint", text: "click a header to sort" })),
    el("div", { class: "panel" }, el("div", { class: "plabel" }, "Archive", el("span", { class: "r", text: shown.length + " OF " + items.length })),
      el("table", {}, el("thead", {}, el("tr", {}, head("ts", "Time"), head("src", "Source"), head("cat", "Cat"), head("title", "Title"))), tb)));
}

/* ---------------- assets ---------------- */
function trunc(s, n){
  const t = String(s === null || s === undefined ? "" : s);
  return t.length > n ? t.slice(0, Math.max(1, n - 1)) + "\u2026" : t;
}
function critClass(c){ return "crit-" + clampInt(c, 1, 5, 1); }
function critMeter(c){
  const n = clampInt(c, 1, 5, 1);
  return el("span", { class: "critmeter crit-" + n, title: "criticality " + n + " of 5", "aria-label": "criticality " + n + " of 5" },
    ...Array.from({ length: 5 }, (_, i) => el("i", { class: i < n ? "on" : "" })));
}
function matchBadge(it, small){
  if (!it || !Array.isArray(it.matched_assets) || !it.matched_assets.length) return null;
  const n = it.matched_assets.length;
  return el("span", { class: "tag match" + (small ? " small" : ""), text: "ASSET MATCH " + n,
    title: "matched assets: " + it.matched_assets.join(", "),
    onclick(e){ e.stopPropagation(); state.assetSel = it.matched_assets[0]; location.hash = "#/assets"; route(); } });
}
function assetCorrs(a){
  const map = new Map();
  for (const c of a.correlations) map.set(c.asset_id + "|" + c.event_id + "|" + c.rule, c);
  for (const c of correlations) if (c.asset_id === a.id) map.set(c.asset_id + "|" + c.event_id + "|" + c.rule, c);
  return [...map.values()];
}
function corrRow(c){
  const cls = c.classification || "CORRELATED";
  const conf = Math.round(clamp01(c.confidence) * 100) + "%";
  const age = c.ts ? fmtAgeAgo(agoMin(c.ts)) : "NO TIME";
  const hot = Math.round(c.hot);
  const src = [c.source, c.category, c.event_id].filter(Boolean).join(" / ");
  return el("div", { class: "corr" },
    el("div", { class: "corr-top" },
      el("span", { class: "tag corr-class", text: cls }),
      el("span", { class: "corr-conf", text: conf }),
      el("span", { class: "corr-rule", text: c.rule || "UNSPECIFIED RULE" }),
      el("span", { class: "corr-hot" + (c.hot >= 70 ? " hot" : ""), text: "HOT " + hot }),
      el("span", { class: "corr-age", text: age })),
    el("div", { class: "corr-title", text: c.title || ("EVENT " + (c.event_id || "UNKNOWN")) }),
    c.evidence ? el("div", { class: "corr-ev", text: c.evidence }) : null,
    src ? el("div", { class: "corr-src", text: src }) : null);
}
function depChip(id, kind, reason){
  const exists = assetById.has(id);
  const attrs = { class: "dep-chip" + (exists ? " clickable" : ""), title: reason || id };
  if (exists) attrs.onclick = (e) => { if (e && e.stopPropagation) e.stopPropagation(); state.assetSel = id; render(); };
  return el("span", attrs, el("b", { text: assetName(id) }),
    kind ? el("span", { class: "dep-kind", text: kind }) : null,
    reason ? el("span", { class: "dep-reason", text: reason }) : null);
}
function assetCard(a){
  const corrs = assetCorrs(a);
  const deps = a.dependencies.map((d) => depChip(d.id, d.kind, d.reason));
  const dependents = a.dependents.map((id) => depChip(id, "", ""));
  const impact = a.impact.slice().sort((x, y) => x.depth - y.depth || y.criticality - x.criticality ||
    x.asset_id.localeCompare(y.asset_id));
  const impactEls = [];
  for (const im of impact.slice(0, 3)){
    const path = im.path.length ? im.path.map(assetName) : [assetName(im.asset_id)];
    impactEls.push(el("div", { class: "impact-item" },
      el("b", { text: assetName(im.asset_id) }),
      "  depth " + im.depth + " / crit " + im.criticality,
      el("div", { class: "impact-path", text: "path: " + path.join(" > ") })));
  }
  if (impact.length > 3) impactEls.push(el("div", { class: "hint", text: "+" + (impact.length - 3) + " more impacted assets" }));
  const row = (label, vals, emptyText) => el("div", { class: "asset-row" },
    el("span", { class: "lbl", text: label }),
    el("div", { class: "vals" }, ...(vals.length ? vals : [el("span", { class: "none", text: emptyText || "NONE" })])));
  const chips = (arr, cls) => arr.map((v) => el("span", { class: "tag" + (cls ? " " + cls : ""), text: v }));
  const meta = [];
  if (a.owner) meta.push(el("span", {}, "OWNER ", el("b", { text: a.owner })));
  if (a.location) meta.push(el("span", {}, "LOC ", el("b", { text: a.location })));
  if (a.source) meta.push(el("span", {}, "SOURCE ", el("b", { text: a.source })));
  return el("div", { class: "asset-card " + critClass(a.criticality) + (state.assetSel === a.id ? " sel" : ""),
      "data-asset": a.id },
    el("div", { class: "asset-head" },
      el("span", { class: "asset-name", text: a.name }),
      el("span", { class: "asset-id", text: a.id }),
      el("span", { class: "tag asset-kind", text: a.kind }),
      el("span", { class: "critwrap" }, critMeter(a.criticality),
        el("span", { class: "critlabel", text: "CRIT " + a.criticality + "/5" })),
      el("button", { class: "abtn", onclick(e){ e.stopPropagation();
        state.assetSel = state.assetSel === a.id ? null : a.id; render(); } },
        state.assetSel === a.id ? "CLEAR" : "FOCUS")),
    meta.length ? el("div", { class: "asset-meta" }, ...meta) : null,
    a.software.length ? row("SOFTWARE", chips(a.software)) : null,
    a.packages.length ? row("PACKAGES", chips(a.packages)) : null,
    a.cpes.length ? row("CPES", chips(a.cpes)) : null,
    a.asns.length ? row("ASNS", chips(a.asns)) : null,
    a.cves.length ? row("CVES", chips(a.cves, "cve")) : null,
    a.indicators.length ? row("INDICATORS", chips(a.indicators)) : null,
    a.tags.length ? row("TAGS", chips(a.tags)) : null,
    row("DEPENDS ON", deps, "NO DEPENDENCIES"),
    row("DEPENDENTS", dependents, "NO DEPENDENTS"),
    row("IMPACT", impactEls, "NO DOWNSTREAM IMPACT"),
    row("CORRELATIONS", corrs.length ? [el("div", { class: "corr-list" }, ...corrs.map(corrRow))] : [], "NO CORRELATIONS"));
}
function assetEdgeList(){
  const ids = new Set(assets.map((a) => a.id));
  const seen = new Set(), out = [];
  for (const e of assetEdges){
    if (!ids.has(e.from) || !ids.has(e.to) || e.from === e.to) continue;
    const key = e.from + ">" + e.to + ">" + e.kind;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(e);
  }
  return out;
}
function assetGraph(){
  const W = 760, H = 460, cx = W / 2, cy = H / 2, rx = 300, ry = 168;
  const ordered = assets.slice().sort((a, b) => b.criticality - a.criticality ||
    a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
  const pos = new Map();
  ordered.forEach((a, i) => {
    const ang = ordered.length === 1 ? -Math.PI / 2 : (i / ordered.length) * Math.PI * 2 - Math.PI / 2;
    pos.set(a.id, [cx + rx * Math.cos(ang), cy + ry * Math.sin(ang)]);
  });
  const g = svEl("svg", { class: "assetmap", viewBox: "0 0 " + W + " " + H, width: "100%", role: "img",
    "aria-label": "asset dependency map" });
  const edges = assetEdgeList();
  const dirSet = new Set(edges.map((e) => e.from + ">" + e.to));
  for (const e of edges){
    const p0 = pos.get(e.from), p1 = pos.get(e.to);
    if (!p0 || !p1) continue;
    const dx = p1[0] - p0[0], dy = p1[1] - p0[1];
    const len = Math.hypot(dx, dy) || 1;
    const ux = dx / len, uy = dy / len;
    const reciprocal = dirSet.has(e.to + ">" + e.from);
    const off = reciprocal ? 6 : 0;
    const ox = -uy * off, oy = ux * off;
    const sx = p0[0] + ux * 15 + ox, sy = p0[1] + uy * 15 + oy;
    const tx = p1[0] - ux * 17 + ox, ty = p1[1] - uy * 17 + oy;
    const ang = Math.atan2(dy, dx);
    const size = 7.5;
    const a1x = tx - size * Math.cos(ang - 0.45), a1y = ty - size * Math.sin(ang - 0.45);
    const a2x = tx - size * Math.cos(ang + 0.45), a2y = ty - size * Math.sin(ang + 0.45);
    const line = svEl("line", { x1: sx.toFixed(1), y1: sy.toFixed(1), x2: tx.toFixed(1), y2: ty.toFixed(1), class: "aedge" });
    const arrow = svEl("polygon", { points: tx.toFixed(1) + "," + ty.toFixed(1) + " " + a1x.toFixed(1) + "," + a1y.toFixed(1) +
      " " + a2x.toFixed(1) + "," + a2y.toFixed(1), class: "aarrow" });
    const ttl = svEl("title");
    ttl.textContent = e.from + " -> " + e.to + (e.kind ? " (" + e.kind + ")" : "") +
      (e.reason ? ": " + e.reason : "") + (e.source ? " [" + e.source + "]" : "");
    g.append(svEl("g", { class: "edgeg" }, line, arrow, ttl));
  }
  for (const a of ordered){
    const p = pos.get(a.id);
    const x = p[0], y = p[1];
    const selected = state.assetSel === a.id;
    const corrs = assetCorrs(a);
    const ng = svEl("g", { class: "anode " + critClass(a.criticality) + (selected ? " sel" : "") +
      (corrs.length ? " hascorr" : "") });
    const ttl = svEl("title");
    ttl.textContent = a.name + " [" + a.id + "] - " + a.kind + ", criticality " + a.criticality +
      (corrs.length ? ", " + corrs.length + " correlations" : "");
    ng.append(ttl, svEl("circle", { cx: x.toFixed(1), cy: y.toFixed(1), r: selected ? 17 : 14 }));
    if (corrs.length) ng.append(svEl("circle", { cx: (x + 11).toFixed(1), cy: (y - 11).toFixed(1), r: 3, class: "corrdot" }));
    const lbl = svEl("text", { x: x.toFixed(1), y: (y + 29).toFixed(1), "text-anchor": "middle" });
    lbl.textContent = trunc(a.name, 16);
    const sub = svEl("text", { x: x.toFixed(1), y: (y + 40).toFixed(1), "text-anchor": "middle", class: "asub" });
    sub.textContent = trunc(a.kind, 12) + " / C" + a.criticality;
    ng.append(lbl, sub);
    ng.addEventListener("click", () => { state.assetSel = a.id; render(); });
    g.append(ng);
  }
  return g;
}
function viewAssets(v){
  if (!assets.length){
    v.append(el("div", { class: "panel" },
      el("div", { class: "plabel" }, "ASSET INVENTORY", el("span", { class: "r", text: "NO DATA" })),
      el("div", { class: "empty" },
        el("div", { class: "empty-title", text: "NO ASSET INVENTORY" }),
        el("div", { class: "empty-sub", text: "Add feeds/assets.csv and feeds/dependencies.csv, then run board.py to build the asset graph." }))));
    return;
  }
  const kcell = (k, val, cls, sub) => el("div", { class: "kpi" },
    el("div", { class: "k", text: k }),
    el("div", { class: "v " + (cls || ""), text: val }),
    el("div", { class: "s", text: sub }));
  const kindEntries = Object.entries(assetSummary.by_kind).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const spofNames = assetSummary.spofs.map(assetName);
  const summary = el("div", { class: "panel" },
    el("div", { class: "plabel" }, "ASSET POSTURE", el("span", { class: "r", text: "INVENTORY + CORRELATION" })),
    el("div", { class: "pad" },
      el("div", { class: "asset-kpis" },
        kcell("ASSETS", String(assetSummary.total), "", assets.length + " loaded"),
        kcell("CRITICAL", String(assetSummary.critical), assetSummary.critical ? "crit" : "", "criticality 4-5"),
        kcell("CORRELATED ASSETS", String(assetSummary.correlated_assets), assetSummary.correlated_assets ? "warn" : "", "matched to intel"),
        kcell("CORRELATIONS", String(assetSummary.correlations), assetSummary.correlations ? "warn" : "", "active links"),
        kcell("SPOF", String(assetSummary.spofs.length), assetSummary.spofs.length ? "warn" : "", "single points of failure")),
      el("div", { class: "kindrow" },
        el("span", { class: "kindlabel", text: "BY KIND" }),
        ...(kindEntries.length ? kindEntries.map(([k, n]) =>
          el("span", { class: "kindstat" }, el("b", { text: String(n) }), " " + k)) :
          [el("span", { class: "none", text: "NONE" })])),
      spofNames.length ? el("div", { class: "kindrow spofrow" },
        el("span", { class: "kindlabel", text: "SPOF" }),
        ...spofNames.map((n) => el("span", { class: "tag spof-tag", text: n }))) : null));
  const edges = assetEdgeList();
  const graph = assetGraph();
  const legend = el("div", { class: "maplegend assetlegend" },
    ...[5, 4, 3, 2, 1].map((c) => el("span", {}, el("i", { class: "critdot crit-" + c }), "C" + c)),
    el("span", {}, el("i", { class: "corrdot-mark" }), "CORRELATED"),
    el("span", { style: "margin-left:auto", text: "CLICK NODE TO SELECT" +
      (state.assetSel ? " - " + trunc(assetName(state.assetSel), 20) : "") }));
  v.append(summary,
    el("div", { class: "panel asset-map-panel" },
      el("div", { class: "plabel" }, "DEPENDENCY MAP",
        el("span", { class: "r", text: assets.length + " NODES / " + edges.length + " EDGES" })),
      el("div", { class: "assetmapbox" }, graph),
      legend));
  const sorted = assets.slice().sort((a, b) => b.criticality - a.criticality ||
    a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
  let selCard = null;
  const cards = sorted.map((a) => {
    const card = assetCard(a);
    if (a.id === state.assetSel) selCard = card;
    return card;
  });
  v.append(el("div", { class: "panel" },
    el("div", { class: "plabel" }, "ASSET INVENTORY",
      el("span", { class: "r" }, el("span", { text: sorted.length + " ASSETS" }),
        state.assetSel ? el("button", { class: "abtn", style: "margin-left:8px",
          onclick(){ state.assetSel = null; render(); } }, "SHOW ALL") : null)),
    el("div", { class: "pad assetlist" }, ...cards)));
  if (selCard && typeof selCard.scrollIntoView === "function"){
    try { selCard.scrollIntoView({ block: "center" }); } catch (e) {}
  }
}

/* ---------------- hits ---------------- */
function hitCard(hit){
  const matchCount = hit.matches.length;
  const top = (hit.is_kev ? "KEV // " : "") + "MATCHES " + matchCount +
    (matchCount === 1 ? " ASSET" : " ASSETS");
  const meta = [];
  if (hit.source) meta.push(el("span", {}, "SRC ", el("b", { text: hit.source })));
  meta.push(el("span", {}, "WHEN ", el("b", { text: fmtWhen(hit.ts) })));
  if (hit.hot) meta.push(el("span", {}, "HOT ", el("b", { text: String(hit.hot) })));
  if (hit.category) meta.push(el("span", { class: "tag cat-" + hit.category, text: hit.category.toUpperCase() }));
  for (const t of hit.tags.slice(0, 6)) meta.push(el("span", { class: "tag", text: t }));
  const matchRows = hit.matches.map((m) => el("div", { class: "hit-match" },
    assetChip(m.asset_id),
    el("span", { class: "hit-rule", text: m.rule }),
    el("span", { class: "hit-conf " + (m.confidence >= 0.85 ? "crit" : m.confidence >= 0.7 ? "warn" : ""),
      text: Math.round(m.confidence * 100) + "%" }),
    el("span", { class: "hit-evidence", text: m.evidence }),
    m.impact_count ? el("span", { class: "hit-impact", text: "impact " + m.impact_count }) : null));
  const blast = hit.blast_radius;
  const impactedRows = blast.impacted.map((row) => el("div", { class: "hit-impacted" },
    assetChip(row.asset_id),
    el("span", { class: "hit-depth", text: "depth " + row.depth }),
    el("span", { class: "hit-crit " + (row.criticality >= 4 ? "crit" : ""), text: "crit " + row.criticality }),
    row.path.length ? el("span", { class: "hit-path", text: row.path.map(assetName).join(" > ") }) : null,
    blast.spofs.indexOf(row.asset_id) >= 0 ? el("span", { class: "spof-mark", text: "SPOF" }) : null));
  return el("div", { class: "hit-card" + (hit.is_kev ? " kev" : "") },
    el("div", { class: "hit-topline" },
      el("span", { class: "hit-verdict", text: top }),
      el("span", { class: "hit-blastsum", text: "BLAST " + blast.affected_count +
        " / CRIT " + blast.critical_affected + " / DEPTH " + blast.max_depth })),
    el("div", { class: "hit-title" }, el("b", { text: hit.title || hit.id }),
      " ", el("span", { class: "hit-id", text: hit.id })),
    hit.headline ? el("div", { class: "hit-headline", text: hit.headline }) : null,
    meta.length ? el("div", { class: "hit-meta" }, ...meta) : null,
    el("div", { class: "hit-section" },
      el("span", { class: "kindlabel", text: "MATCHED ASSETS" }),
      el("div", { class: "hit-matches" }, ...matchRows)),
    el("div", { class: "hit-section" },
      el("span", { class: "kindlabel", text: "BLAST RADIUS" }),
      blast.impacted.length ? el("div", { class: "hit-blast" }, ...impactedRows) :
        el("div", { class: "hint", text: "NO ADDITIONAL IMPACT BEYOND MATCHED ASSETS" })));
}
function viewHits(v){
  const kcell = (k, val, cls, sub) => el("div", { class: "kpi" },
    el("div", { class: "k", text: k }),
    el("div", { class: "v " + (cls || ""), text: val }),
    el("div", { class: "s", text: sub }));
  v.append(el("div", { class: "kpis hits-kpis" },
    kcell("HITS", String(hitsSorted.length), hitsSorted.length ? "warn" : "", "events matching assets"),
    kcell("KEV HITS", String(hitSummary.kev), hitSummary.kev ? "crit" : "", "known exploited"),
    kcell("MATCHED ASSETS", String(hitSummary.matched_assets), hitSummary.matched_assets ? "warn" : "", "distinct assets matched"),
    kcell("CRITICAL AFFECTED", String(hitSummary.critical_assets), hitSummary.critical_assets ? "crit" : "", "criticality 4-5 in blast radius")));
  if (!hitsSorted.length){
    v.append(el("div", { class: "panel" },
      el("div", { class: "plabel" }, "HITS", el("span", { class: "r", text: "NO DATA" })),
      el("div", { class: "empty" },
        el("div", { class: "empty-title", text: "NO HITS" }),
        el("div", { class: "empty-sub", text: "No correlated events. Add feeds/assets.csv with packages, cpes and asns, then run board.py to match intel against the asset graph." }))));
    return;
  }
  const cards = hitsSorted.map(hitCard);
  v.append(el("div", { class: "panel" },
    el("div", { class: "plabel" }, "INTEL MATCHES",
      el("span", { class: "r", text: hitsSorted.length + " EVENTS / " + hitSummary.affected_assets + " AFFECTED" })),
    el("div", { class: "pad hitslist" }, ...cards)));
}

/* ---------------- opsec exposure ---------------- */
function exposureLevelCls(level){
  return level === "critical" ? "crit" : (level === "warning" ? "warn" : "info");
}
function exposureGuardBanner(){
  return el("div", { class: "panel exposure-guard", role: "note" },
    el("span", { class: "guard-badge", text: "OBSERVED // NO RISK SCORE" }),
    el("span", { class: "guard-caveat",
      text: exposure.caveat || "Observed exposure signals from stored snapshots. No risk score is computed." }));
}
function exposureKpi(k, val, cls, sub){
  return el("div", { class: "kpi" },
    el("div", { class: "k", text: k }),
    el("div", { class: "v " + (cls || ""), text: val }),
    el("div", { class: "s", text: sub }));
}
function exposureTargetChips(){
  const groups = [["DOMAINS", exposure.targets.domains], ["IPS", exposure.targets.ips],
    ["ASNS", exposure.targets.asns], ["CERTS", exposure.targets.certs],
    ["ENDPOINTS", exposure.targets.endpoints]];
  return groups.map(([label, vals]) => el("div", { class: "exp-target-row" },
    el("span", { class: "exp-target-lbl", text: label }),
    vals.length ? vals.map((val) => el("span", { class: "tag", text: val }))
      : el("span", { class: "exp-none", text: "NONE" })));
}
function exposureChangeRow(row){
  return el("div", { class: "exp-change " + exposureLevelCls(row.level) },
    el("span", { class: "exp-change-level", text: row.level.toUpperCase() }),
    el("span", { class: "exp-change-type", text: (row.type || "change").toUpperCase() }),
    el("span", { class: "exp-change-target", text: row.target }),
    el("span", { class: "exp-change-detail", text: row.detail }),
    row.header ? el("span", { class: "exp-change-header", text: row.header + ": " +
      (row.before === null ? "(none)" : row.before) + " -> " +
      (row.after === null ? "(none)" : row.after) }) : null);
}
function exposureFindingRow(row){
  return el("div", { class: "exp-finding " + exposureLevelCls(row.level) },
    el("span", { class: "exp-change-level", text: row.level.toUpperCase() }),
    el("span", { class: "exp-change-target", text: row.target }),
    el("span", { class: "exp-finding-id", text: row.id }),
    el("span", { class: "exp-change-detail", text: row.detail }));
}
function exposureDnsCard(domain, row){
  const lines = [];
  if (row.a.length) lines.push(el("div", { class: "exp-rec" },
    el("span", { class: "exp-rec-kind", text: "A" }), el("span", { text: row.a.join(", ") })));
  if (row.aaaa.length) lines.push(el("div", { class: "exp-rec" },
    el("span", { class: "exp-rec-kind", text: "AAAA" }), el("span", { text: row.aaaa.join(", ") })));
  const ptrEntries = Object.entries(row.ptr);
  if (ptrEntries.length) lines.push(el("div", { class: "exp-rec" },
    el("span", { class: "exp-rec-kind", text: "PTR" }),
    el("span", { text: ptrEntries.map(([ip, name]) => ip + " -> " + (name || "(no name)")).join(", ") })));
  const deltas = [];
  for (const kind of ["a", "aaaa", "ptr"]){
    for (const addr of row.changes[kind].added) deltas.push(el("span", { class: "exp-delta add", text: "+ " + kind.toUpperCase() + " " + addr }));
    for (const addr of row.changes[kind].removed) deltas.push(el("span", { class: "exp-delta del", text: "- " + kind.toUpperCase() + " " + addr }));
  }
  return el("div", { class: "exp-card" + (row.error ? " err" : "") },
    el("div", { class: "exp-card-head" },
      el("span", { class: "exp-card-name", text: domain }),
      row.error ? el("span", { class: "exp-badge err", text: "ERROR" }) : null),
    row.error ? el("div", { class: "exp-card-error", text: row.error }) : null,
    ...(lines.length ? lines : [el("div", { class: "exp-none", text: "NO RECORDS" })]),
    deltas.length ? el("div", { class: "exp-card-changes" }, ...deltas) : null);
}
function exposureCtCard(domain, row){
  const entries = row.entries.map((entry) => el("div", { class: "exp-ct-entry" + (entry.new ? " new" : "") },
    el("div", { class: "exp-ct-top" },
      el("span", { class: "exp-ct-cn", text: entry.common_name || "(no CN)" }),
      entry.new ? el("span", { class: "exp-badge new", text: "NEW" }) : null),
    el("div", { class: "exp-ct-meta" },
      el("span", { text: "NAMES " + (entry.name_value.length ? entry.name_value.join(", ") : "(none)") }),
      el("span", { text: "ISSUER " + (entry.issuer_name || "(none)") }),
      el("span", { text: "NOT_AFTER " + (entry.not_after || "(unknown)") }))));
  const capped = row.count > row.entries.length;
  return el("div", { class: "exp-card" + (row.error ? " err" : "") },
    el("div", { class: "exp-card-head" },
      el("span", { class: "exp-card-name", text: domain }),
      el("span", { class: "exp-card-stat", text: "COUNT " + row.count + " / NEW " + row.new_count }),
      capped ? el("span", { class: "exp-card-stat", text: "CAPPED // SHOWING " + row.entries.length }) : null,
      row.error ? el("span", { class: "exp-badge err", text: "ERROR" }) : null),
    row.error ? el("div", { class: "exp-card-error", text: row.error }) : null,
    row.removed.length ? el("div", { class: "exp-card-changes" },
      ...row.removed.map((id) => el("span", { class: "exp-delta del", text: "-CT " + id }))) : null,
    entries.length ? el("div", { class: "exp-ct-list" }, ...entries)
      : (row.error ? null : el("div", { class: "exp-none", text: "NO CT ENTRIES" })));
}
function exposureHttpCard(endpointId, row){
  const findings = row.findings.map((f) => el("span", { class: "exp-badge " + exposureLevelCls(f.level), text: f.id }));
  const changes = row.changes.map((c) => el("div", { class: "exp-change " + exposureLevelCls(c.level) },
    el("span", { class: "exp-change-level", text: c.level.toUpperCase() }),
    el("span", { class: "exp-change-target", text: c.header }),
    el("span", { class: "exp-change-detail", text: (c.before === null ? "(none)" : c.before) + " -> " +
      (c.after === null ? "(none)" : c.after) })));
  const headerNames = Object.keys(row.headers);
  return el("div", { class: "exp-card" + (row.error ? " err" : "") },
    el("div", { class: "exp-card-head" },
      el("span", { class: "exp-card-name", text: endpointId }),
      el("span", { class: "exp-card-stat", text: "STATUS " + (row.status === null ? "-" : String(row.status)) }),
      row.set_cookie_insecure ? el("span", { class: "exp-badge warn", text: "INSECURE COOKIE" }) : null,
      row.error ? el("span", { class: "exp-badge err", text: "ERROR" }) : null),
    el("div", { class: "exp-card-url", text: row.url || "(no url)" }),
    row.error ? el("div", { class: "exp-card-error", text: row.error }) : null,
    findings.length ? el("div", { class: "exp-badge-row" }, ...findings) : null,
    changes.length ? el("div", { class: "exp-card-changes" }, ...changes) : null,
    headerNames.length ? el("div", { class: "exp-hdr-wrap" },
      el("table", { class: "exp-hdr-table" },
        el("thead", {}, el("tr", {}, ...["HEADER", "VALUE"].map((h) => el("th", {}, h)))),
        el("tbody", {}, ...headerNames.map((name) => el("tr", {},
          el("td", { class: "exp-hdr-name", text: name }),
          el("td", { class: "exp-hdr-value", text: row.headers[name] })))))
        )
      : el("div", { class: "exp-none", text: "NO SELECTED HEADERS" }));
}
function exposureTlsCard(certId, row){
  return el("div", { class: "exp-card" },
    el("div", { class: "exp-card-head" },
      el("span", { class: "exp-card-name", text: certId }),
      el("span", { class: "exp-cert-status " + row.status, text: row.status.toUpperCase() }),
      row.status_changed && row.previous_status ? el("span", { class: "exp-card-stat", text: "WAS " + row.previous_status.toUpperCase() }) : null),
    el("div", { class: "exp-card-meta" },
      el("span", { text: (row.host || "?") + ":" + (row.port === null ? "?" : String(row.port)) }),
      el("span", { text: "DAYS " + (row.days_remaining === null ? "?" : String(row.days_remaining)) }),
      el("span", { text: "ISSUER " + (row.issuer || "(none)") }),
      el("span", { text: "NOT_AFTER " + (row.not_after || "(unknown)") }),
      row.subject ? el("span", { text: "SUBJECT " + row.subject }) : null,
      row.fingerprint ? el("span", { class: "exp-fp", text: row.fingerprint }) : null),
    row.error ? el("div", { class: "exp-card-error", text: row.error }) : null,
    row.findings.length ? el("div", { class: "exp-badge-row" },
      ...row.findings.map((f) => el("span", { class: "exp-badge " + exposureLevelCls(f.level), text: f.id }))) : null);
}
function exposureAsnCard(asn, row){
  const deltas = [];
  for (const p of row.changes.added) deltas.push(el("span", { class: "exp-delta add", text: "+ " + p }));
  for (const p of row.changes.removed) deltas.push(el("span", { class: "exp-delta del", text: "- " + p }));
  return el("div", { class: "exp-card" + (row.error ? " err" : "") },
    el("div", { class: "exp-card-head" },
      el("span", { class: "exp-card-name", text: asn }),
      row.error ? el("span", { class: "exp-badge err", text: "ERROR" }) : null),
    row.error ? el("div", { class: "exp-card-error", text: row.error }) : null,
    deltas.length ? el("div", { class: "exp-card-changes" }, ...deltas) : null,
    row.prefixes.length ? el("div", { class: "exp-prefixes" },
      ...row.prefixes.map((p) => el("span", { class: "tag", text: p })))
      : el("div", { class: "exp-none", text: "NO PREFIXES" }));
}
function viewOpsec(v){
  const s = exposureSummary;
  const targetCount = exposure.targets.domains.length + exposure.targets.ips.length +
    exposure.targets.asns.length + exposure.targets.certs.length + exposure.targets.endpoints.length;
  v.append(el("div", { class: "kpis exposure-kpis" },
    exposureKpi("TARGETS", String(targetCount), "", "domains, ips, asns, certs, endpoints"),
    exposureKpi("CHANGES", String(s.changes), s.changes ? "warn" : "",
      "dns " + s.dns_changes + ", headers " + s.header_changes + ", asn " + s.asn_changes),
    exposureKpi("FINDINGS", String(s.findings), s.findings ? "warn" : "", "header and certificate findings"),
    exposureKpi("CERTS", String(s.certs), s.certs_expired ? "crit" : (s.certs_expiring ? "warn" : ""),
      "ok " + s.certs_ok + ", expiring " + s.certs_expiring + ", expired " + s.certs_expired),
    exposureKpi("CT", String(s.ct_entries), s.new_ct ? "warn" : "", "new since previous: " + s.new_ct),
    exposureKpi("ERRORS", String(s.errors), s.errors ? "warn" : "", "fetch or parse failures")));
  if (!exposure.configured && !exposure.snapshot_id){
    v.append(el("div", { class: "panel" },
      el("div", { class: "plabel" }, "OPSEC EXPOSURE", el("span", { class: "r", text: "NO DATA" })),
      el("div", { class: "empty" },
        el("div", { class: "empty-title", text: "NO OPSEC CONFIG" }),
        el("div", { class: "empty-sub", text: "Create feeds/exposure.json (python3 tools/exposure.py template), then run python3 tools/exposure.py collect or import a snapshot JSON. The board shows observed exposure signals only, with no risk score." }))));
    return;
  }
  v.append(exposureGuardBanner());
  v.append(el("div", { class: "panel" },
    el("div", { class: "plabel" }, "TARGETS",
      el("span", { class: "r", text: exposure.snapshot_id ?
        exposure.snapshot_id + " // " + exposure.snapshot_at : "NO SNAPSHOT YET" })),
    el("div", { class: "pad" },
      ...exposureTargetChips(),
      exposure.snapshot_id ? null : el("div", { class: "hint", text: "NO SNAPSHOT YET // RUN tools/exposure.py COLLECT" }))));
  v.append(el("div", { class: "panel" },
    el("div", { class: "plabel" }, "CHANGES",
      el("span", { class: "r", text: exposure.changes.length + " VS PREVIOUS SNAPSHOT" })),
    el("div", { class: "pad exp-list" }, ...(exposure.changes.length ? exposure.changes.map(exposureChangeRow)
      : [el("div", { class: "exp-none", text: "NO CHANGES VS PREVIOUS SNAPSHOT" })]))));
  v.append(el("div", { class: "panel" },
    el("div", { class: "plabel" }, "FINDINGS",
      el("span", { class: "r", text: exposure.findings.length + " OPEN" })),
    el("div", { class: "pad exp-list" }, ...(exposure.findings.length ? exposure.findings.map(exposureFindingRow)
      : [el("div", { class: "exp-none", text: "NO FINDINGS" })]))));
  const dnsIds = Object.keys(exposure.dns).sort();
  v.append(el("div", { class: "panel" },
    el("div", { class: "plabel" }, "DNS / DOMAINS", el("span", { class: "r", text: dnsIds.length + " TARGETS" })),
    el("div", { class: "pad exp-list" }, ...(dnsIds.length ? dnsIds.map((d) => exposureDnsCard(d, exposure.dns[d]))
      : [el("div", { class: "exp-none", text: "NO DNS TARGETS" })]))));
  const ctIds = Object.keys(exposure.ct).sort();
  v.append(el("div", { class: "panel" },
    el("div", { class: "plabel" }, "CERTIFICATE TRANSPARENTY", el("span", { class: "r", text: ctIds.length + " DOMAINS" })),
    el("div", { class: "pad exp-list" }, ...(ctIds.length ? ctIds.map((d) => exposureCtCard(d, exposure.ct[d]))
      : [el("div", { class: "exp-none", text: "NO CT TARGETS" })]))));
  const httpIds = Object.keys(exposure.http).sort();
  v.append(el("div", { class: "panel" },
    el("div", { class: "plabel" }, "HTTP ENDPOINTS", el("span", { class: "r", text: httpIds.length + " ENDPOINTS" })),
    el("div", { class: "pad exp-list" }, ...(httpIds.length ? httpIds.map((id) => exposureHttpCard(id, exposure.http[id]))
      : [el("div", { class: "exp-none", text: "NO HTTP TARGETS" })]))));
  const tlsIds = Object.keys(exposure.tls).sort();
  v.append(el("div", { class: "panel" },
    el("div", { class: "plabel" }, "CERTIFICATES", el("span", { class: "r", text: tlsIds.length + " CERTS" })),
    el("div", { class: "pad exp-list" }, ...(tlsIds.length ? tlsIds.map((id) => exposureTlsCard(id, exposure.tls[id]))
      : [el("div", { class: "exp-none", text: "NO CERT TARGETS" })]))));
  const asnIds = Object.keys(exposure.asn).sort();
  v.append(el("div", { class: "panel" },
    el("div", { class: "plabel" }, "ASN PREFIXES", el("span", { class: "r", text: asnIds.length + " ASNS" })),
    el("div", { class: "pad exp-list" }, ...(asnIds.length ? asnIds.map((a) => exposureAsnCard(a, exposure.asn[a]))
      : [el("div", { class: "exp-none", text: "NO ASN TARGETS" })]))));
}

/* ---------------- consequence ---------------- */
function assetChip(id, cls){
  const known = assetById.has(id);
  const name = assetName(id);
  const title = (known ? name + " [" + id + "]" : (id || "?")) + " - open in ASSETS";
  return el("button", { class: "path-chip" + (cls ? " " + cls : "") + (known ? " known" : " unknown"),
      title, "data-asset": id,
      onclick(e){ if (e && e.stopPropagation) e.stopPropagation(); state.assetSel = id; location.hash = "#/assets"; route(); } },
    el("span", { class: "chip-name", text: name }),
    known && name !== id ? el("span", { class: "chip-id", text: id }) : null);
}
function classBadge(cls){
  const label = strOr(cls, "").trim() || "SIMULATED";
  return el("span", { class: "class-badge classification-badge " + label.toLowerCase(),
    title: "classification " + label, text: label });
}
function assumptionBlock(list, collapsible){
  if (!Array.isArray(list) || !list.length) return null;
  const items = el("ul", { class: "assumption-list" }, ...list.map((a) => el("li", { text: a })));
  if (collapsible){
    return el("details", { class: "assumptions" },
      el("summary", { text: "ASSUMPTIONS (" + list.length + ")" }), items);
  }
  return el("div", { class: "assumptions" },
    el("span", { class: "assumption-label", text: "ASSUMPTIONS" }), items);
}
const fmtSigned = (n) => { const v = Math.round(numOr(n, 0)); return (v > 0 ? "+" : "") + v; };
function fmtDurMin(min){
  const n = Math.max(0, Math.round(numOr(min, 0)));
  if (n < 60) return n + "M";
  const h = Math.floor(n / 60), mm = n % 60;
  return mm ? h + "H" + pad(mm) + "M" : h + "H";
}
function fmtTimelineMin(min){
  const n = Math.max(0, Math.round(numOr(min, 0)));
  if (n === 0) return "0H";
  if (n < 60) return n + "M";
  if (n % 60 === 0) return (n / 60) + "H";
  return Math.floor(n / 60) + "H" + pad(n % 60) + "M";
}
function fmtSavedDur(min){
  const n = Math.round(numOr(min, 0));
  if (n > 0) return "+" + fmtDurMin(n);
  if (n < 0) return "-" + fmtDurMin(-n);
  return "0M";
}
const fmtHours = (n) => {
  const v = Math.max(0, numOr(n, 0));
  return (Math.abs(v - Math.round(v)) < 0.05 ? String(Math.round(v)) : v.toFixed(1)) + "h";
};
function fmtMoney(n){
  const v = Math.max(0, numOr(n, 0));
  return v.toFixed(2);
}
function fmtCostBrief(cost){
  if (!cost) return "-";
  if (!cost.currencies.length)
    return cost.affected_count > 0 ? "UNKNOWN" : "0.00";
  const parts = cost.currencies.map((cur) => {
    const b = cost.by_currency[cur];
    return b ? cur + " " + fmtMoney(b.downtime_cost) : cur;
  });
  if (cost.unknown_assets.length) parts.push("UNKNOWN " + cost.unknown_assets.length);
  if (cost.mixed_currencies) parts.push("MIXED CURRENCIES");
  return parts.join(" / ");
}
function recoveryTable(rec){
  const tb = el("tbody");
  for (const iv of rec.interventions){
    const res = iv.result;
    const isBest = !!rec.best_downtime_intervention && rec.best_downtime_intervention === iv.id;
    tb.append(el("tr", { class: "recovery-item-row" + (isBest ? " best" : "") },
      el("td", { class: "iv-name" },
        el("div", { class: "iv-title" },
          el("span", { text: iv.name || iv.id || "INTERVENTION" }),
          isBest ? el("span", { class: "best-badge best-downtime", text: "BEST-DOWNTIME" }) : null),
        iv.type ? el("div", { class: "iv-assumption", text: iv.type }) : null),
      el("td", { text: res ? fmtDurMin(res.downtime_minutes) : "-" }),
      el("td", { class: res && res.critical_downtime_minutes ? "crit-cell" : "",
        text: res ? fmtDurMin(res.critical_downtime_minutes) : "-" }),
      el("td", { text: res ? fmtCostBrief(res.cost) : "-" }),
      el("td", { class: "reduction" + (iv.downtime_reduction_minutes > 0 ? " positive" : ""),
        text: fmtSavedDur(iv.downtime_reduction_minutes) }),
      el("td", { class: "reduction" + (iv.critical_downtime_reduction_minutes > 0 ? " positive" : ""),
        text: fmtSavedDur(iv.critical_downtime_reduction_minutes) })));
  }
  return el("div", { class: "recovery-wrap" },
    el("table", { class: "recovery-table" },
      el("thead", {}, el("tr", {}, ...["INTERVENTION", "DOWNTIME", "CRITICAL DOWNTIME", "COST", "SAVED", "CRITICAL SAVED"]
        .map((h) => el("th", {}, h)))),
      tb));
}
function costBlock(cost, title){
  if (!cost) return null;
  const box = el("div", { class: "cost-block" },
    el("div", { class: "cost-head" },
      el("span", { class: "meta-lbl", text: title || "DOWNTIME COST" }),
      classBadge(cost.classification || "SIMULATED")),
    el("div", { class: "cost-note", text: cost.label || "SIMULATED model arithmetic, not probability." }),
    el("div", { class: "cost-note", text: "NO CURRENCY CONVERSION // feeds/costs.csv // SIMULATED ARITHMETIC, NOT PROBABILITY" }));
  const currencies = cost.currencies.filter((cur) => cost.by_currency[cur]);
  if (currencies.length){
    const rows = el("div", { class: "cost-currencies" });
    for (const cur of currencies){
      const b = cost.by_currency[cur];
      rows.append(el("div", { class: "cost-cur" },
        el("span", { class: "cost-cur-code", text: cur }),
        el("span", { class: "inc-stat", text: "DOWNTIME COST " + fmtMoney(b.downtime_cost) }),
        el("span", { class: "inc-stat" + (b.critical_downtime_cost ? " crit" : ""),
          text: "CRITICAL COST " + fmtMoney(b.critical_downtime_cost) }),
        el("span", { class: "inc-stat", text: "PRICED ASSETS " + b.known_assets.length })));
    }
    box.append(rows);
  } else if (cost.affected_count > 0){
    box.append(el("div", { class: "hint", style: "margin-top:6px", text: "NO KNOWN COST ROWS" }));
  } else {
    box.append(el("div", { class: "hint", style: "margin-top:6px", text: "NO AFFECTED ASSETS // COST 0.00" }));
  }
  if (cost.mixed_currencies)
    box.append(el("div", { class: "cost-mixed", text: "MIXED CURRENCIES // SUBTOTALS PER CURRENCY // NO CONVERSION" }));
  if (cost.unknown_assets.length)
    box.append(el("div", { class: "cost-unknown" },
      el("span", { class: "meta-lbl", text: "UNKNOWN COST ASSETS" }),
      el("span", { class: "inc-stat crit", text: String(cost.unknown_assets.length) }),
      ...cost.unknown_assets.map((id) => assetChip(id))));
  else
    box.append(el("div", { class: "cost-unknown", text: "ALL AFFECTED ASSETS HAVE COST ROWS" }));
  const assump = assumptionBlock(cost.assumptions, true);
  if (assump) box.append(assump);
  return box;
}
function recoveryBlock(sc){
  const rec = sc.recovery;
  if (!rec) return null;
  const box = el("div", { class: "recovery-block" },
    el("div", { class: "recovery-head" },
      el("span", { class: "meta-lbl", text: "RECOVERY PLANNING" }),
      classBadge(rec.classification || "SIMULATED"),
      el("span", { class: "inc-stat", text: "HORIZON " + fmtDurMin(rec.horizon_min) })));
  const b = rec.baseline;
  if (!b){
    box.append(el("div", { class: "hint", style: "margin-top:6px", text: "NO RECOVERY BASELINE" }));
  } else {
    const fullTxt = b.full_recovery_min === null ? "NOT FULLY RECOVERED" : "FULL RECOVERY T+" + fmtTimelineMin(b.full_recovery_min);
    box.append(el("div", { class: "recovery-baseline" },
      el("span", { class: "inc-stat", text: "ASSET-HOURS " + fmtHours(b.asset_hours) }),
      el("span", { class: "inc-stat", text: "CRITICAL ASSET-HOURS " + fmtHours(b.critical_asset_hours) }),
      el("span", { class: "inc-stat", text: "DOWNTIME " + fmtDurMin(b.downtime_minutes) }),
      el("span", { class: "inc-stat", text: "CRITICAL DOWNTIME " + fmtDurMin(b.critical_downtime_minutes) }),
      el("span", { class: "inc-stat" + (b.full_recovery_min === null ? " crit" : ""), text: fullTxt }),
      el("span", { class: "inc-stat" + (b.unrecovered.length ? " crit" : ""),
        text: "UNRECOVERED " + b.unrecovered.length }),
      b.unknown_recovery.length ? el("span", { class: "inc-stat",
        text: "UNKNOWN " + b.unknown_recovery.length }) : null));
    if (b.timeline.length){
      const rows = b.timeline.slice().sort((x, y) => x.minute - y.minute);
      const tl = el("div", { class: "recovery-timeline" });
      for (const row of rows){
        const ids = row.down.length ? row.down : row.critical_down;
        const shownIds = ids.slice(0, 4);
        const extra = ids.length - shownIds.length;
        tl.append(el("div", { class: "recovery-trow" },
          el("span", { class: "rt-time", text: "T+" + fmtTimelineMin(row.minute) }),
          el("span", { class: "inc-stat", text: "DOWN " + row.down_count }),
          el("span", { class: "inc-stat" + (row.critical_count ? " crit" : ""), text: "CRITICAL " + row.critical_count }),
          el("div", { class: "rt-assets" }, ...shownIds.map((id) => assetChip(id)),
            extra > 0 ? el("span", { class: "hint", text: "+" + extra + " more" }) : null)));
      }
      box.append(el("div", { class: "recovery-tl-wrap" },
        el("span", { class: "meta-lbl", text: "TIMELINE" }), tl));
    }
  }
  const cb = costBlock(b ? b.cost : null, "DOWNTIME COST");
  if (cb) box.append(cb);
  if (rec.interventions.length) box.append(recoveryTable(rec));
  else box.append(el("div", { class: "hint", style: "margin-top:6px", text: "NO RECOVERY INTERVENTIONS DEFINED" }));
  const crew = crewScheduleBlock(sc.recovery);
  if (crew) box.append(crew);
  const assump = assumptionBlock(rec.assumptions, true);
  if (assump) box.append(assump);
  return box;
}
function crewScheduleBlock(rec){
  const cs = rec && rec.crew_schedule;
  if (!cs) return null;
  const box = el("div", { class: "crew-block" },
    el("div", { class: "crew-head" },
      el("span", { class: "meta-lbl", text: "CREW SCHEDULE" }),
      classBadge(cs.classification || "SIMULATED"),
      el("span", { class: "inc-stat", text: "CREWS " + cs.crews })),
    el("div", { class: "crew-note",
      text: "SIMULATED // CREWS DO NOT TRAVEL // NO SKILLS OR PROBABILITY // ONE ASSET = ONE CREW FOR restore_min" }),
    cs.priority_rule ? el("div", { class: "crew-rule", text: cs.priority_rule }) : null);
  const b = cs.baseline;
  if (!b){
    box.append(el("div", { class: "hint", style: "margin-top:6px", text: "NO CREW SCHEDULE" }));
    return box;
  }
  const mk = b.makespan_min === null ? "UNKNOWN" : fmtTimelineMin(b.makespan_min);
  box.append(el("div", { class: "crew-summary" },
    el("span", { class: "inc-stat", text: "MAKESPAN " + mk }),
    el("span", { class: "inc-stat",
      text: "SCHEDULED CRITICAL DOWNTIME " + fmtDurMin(b.critical_downtime_minutes) }),
    el("span", { class: "inc-stat", text: "CRITICAL ASSET-HOURS " + fmtHours(b.critical_asset_hours) }),
    el("span", { class: "inc-stat" + (b.critical_downtime_delta_minutes > 0 ? " crit" : ""),
      text: "DELAY VS UNLIMITED +" + fmtDurMin(b.critical_downtime_delta_minutes) }),
    el("span", { class: "inc-stat" + (b.downtime_delta_minutes > 0 ? " crit" : ""),
      text: "DOWNTIME DELTA +" + fmtDurMin(b.downtime_delta_minutes) }),
    b.cost ? el("span", { class: "inc-stat", text: "SCHEDULED COST " + fmtCostBrief(b.cost) }) : null));
  const tasks = b.assets.filter((row) => row.direct_failed);
  if (!tasks.length){
    box.append(el("div", { class: "hint", style: "margin-top:6px", text: "NO DIRECT FAILURES TO SCHEDULE" }));
  } else {
    const tb = el("tbody");
    for (const row of tasks){
      tb.append(el("tr", { class: "crew-task-row" },
        el("td", { class: "iv-name" }, assetChip(row.asset_id)),
        el("td", { text: row.crew === null ? "-" : "CREW " + row.crew }),
        el("td", { text: row.start_min === null ? "-" : "T+" + fmtTimelineMin(row.start_min) }),
        el("td", { text: row.end_min === null ? "-" : "T+" + fmtTimelineMin(row.end_min) }),
        el("td", { text: row.restore_min === null ? "-" : fmtDurMin(row.restore_min) }),
        el("td", { class: row.status === "unknown" ? "crit-cell" : "", text: row.status })));
    }
    box.append(el("div", { class: "crew-wrap" },
      el("table", { class: "crew-table" },
        el("thead", {}, el("tr", {}, ...["ASSET", "CREW", "START", "END", "RESTORE", "STATUS"]
          .map((h) => el("th", {}, h)))),
        tb)));
  }
  if (cs.interventions.length){
    const ivs = el("div", { class: "crew-interventions" });
    for (const iv of cs.interventions){
      const r = iv.result;
      const imk = r.makespan_min === null ? "UNKNOWN" : fmtTimelineMin(r.makespan_min);
      ivs.append(el("div", { class: "crew-iv" },
        el("span", { class: "crew-iv-name", text: iv.name || iv.id || "INTERVENTION" }),
        el("span", { class: "inc-stat", text: "MAKESPAN " + imk }),
        el("span", { class: "inc-stat",
          text: "CRITICAL DOWNTIME " + fmtDurMin(r.critical_downtime_minutes) }),
        el("span", { class: "inc-stat" + (r.critical_downtime_delta_minutes > 0 ? " crit" : ""),
          text: "DELAY VS UNLIMITED +" + fmtDurMin(r.critical_downtime_delta_minutes) }),
        r.cost ? el("span", { class: "inc-stat", text: "COST " + fmtCostBrief(r.cost) }) : null));
    }
    box.append(ivs);
  }
  const assump = assumptionBlock(cs.assumptions, true);
  if (assump) box.append(assump);
  return box;
}
function spreadBlock(){
  if (!spread) return null;
  const box = el("div", { class: "spread-block" },
    el("div", { class: "spread-head" },
      el("span", { class: "meta-lbl", text: "SPREAD OVER TIME" }),
      classBadge(spread.classification || "SIMULATED"),
      el("span", { class: "inc-stat", text: spread.hours + " HOURS" }),
      el("span", { class: "inc-stat", text: spreadSummary.affected_count + " AFFECTED" }),
      el("span", { class: "inc-stat" + (spreadSummary.critical_affected ? " crit" : ""),
        text: spreadSummary.critical_affected + " CRITICAL" })),
    el("div", { class: "spread-note", text: "MODEL WEIGHTS ARE TRAVEL HOURS, NOT PROBABILITIES" }),
    el("div", { class: "spread-note", text: "HOUR 0 = CURRENT STATE // SPREAD FOLLOWS feeds/access.csv" }));
  if (spread.entries.length){
    const shown = spread.entries.slice(0, 8);
    box.append(el("div", { class: "spread-entries" },
      el("span", { class: "meta-lbl", text: "ENTRIES" }),
      ...shown.map((id) => assetChip(id)),
      spread.entries.length > shown.length
        ? el("span", { class: "hint", text: "+" + (spread.entries.length - shown.length) + " more" })
        : null));
  }
  if (!spread.snapshots.length){
    box.append(el("div", { class: "empty" },
      el("div", { class: "empty-title", text: "NO SPREAD TIMELINE" }),
      el("div", { class: "empty-sub", text: "Run board.py to model spread along feeds/access.csv." })));
    return box;
  }
  const tb = el("tbody");
  for (const row of spread.snapshots){
    const shown = row.new_affected.slice(0, 4);
    const extra = row.new_affected.length - shown.length;
    tb.append(el("tr", { class: "spread-row" + (row.new_affected.length ? " new" : "") },
      el("td", { class: "spread-hour", text: "T+" + row.hour + "H" }),
      el("td", { class: "spread-count", text: String(row.affected_count) }),
      el("td", { class: row.critical_affected ? "spread-crit crit-cell" : "spread-crit",
        text: String(row.critical_affected) }),
      el("td", { class: "spread-new" },
        shown.length
          ? el("span", { class: "spread-new-list" },
              ...shown.map((id) => assetChip(id)),
              extra > 0 ? el("span", { class: "hint", text: "+" + extra + " more" }) : null)
          : el("span", { class: "none", text: "-" }))));
  }
  box.append(el("div", { class: "spread-wrap" },
    el("table", { class: "spread-table" },
      el("thead", {}, el("tr", {}, ...["HOUR", "AFFECTED", "CRITICAL", "NEW"]
        .map((h) => el("th", {}, h)))),
      tb)));
  const assump = assumptionBlock(spread.assumptions, true);
  if (assump) box.append(assump);
  return box;
}
function rankedBlock(ranked){
  if (!ranked) return null;
  const box = el("div", { class: "ranked-block" },
    el("div", { class: "ranked-head" },
      el("span", { class: "meta-lbl", text: "RANKED INTERVENTIONS" }),
      classBadge(ranked.classification || "SIMULATED"),
      el("span", { class: "inc-stat", text: "BUDGET " + ranked.budget }),
      el("span", { class: "inc-stat", text: ranked.picks.length + " PICKED" }),
      el("span", { class: "inc-stat", text: "DELAY " + ranked.total.delay_hours + " H" })),
    el("div", { class: "ranked-note",
      text: "GREEDY SEARCH // SCORES RE-RUN AFTER EACH PICK // MODEL HOURS, NOT PROBABILITIES" }));
  if (!ranked.picks.length){
    box.append(el("div", { class: "hint", style: "margin-top:6px", text: "NO RANKED PICKS WITHIN BUDGET" }));
    return box;
  }
  const tb = el("tbody");
  for (const pick of ranked.picks){
    const m = pick.marginal;
    tb.append(el("tr", { class: "ranked-row" },
      el("td", { class: "ranked-rank", text: "#" + pick.rank }),
      el("td", { class: "iv-name" },
        el("div", { class: "iv-title" }, el("span", { text: pick.name || pick.id || "INTERVENTION" })),
        pick.assumption ? el("div", { class: "iv-assumption", text: pick.assumption }) : null,
        pick.assets.length ? el("div", { class: "iv-assets" },
          ...pick.assets.map((id) => assetChip(id))) : null),
      el("td", {}, pick.type ? el("span", { class: "tag", text: pick.type }) : el("span", { class: "none", text: "-" })),
      el("td", { text: String(pick.summary.affected_count) }),
      el("td", { class: pick.summary.critical_affected ? "crit-cell" : "",
        text: String(pick.summary.critical_affected) }),
      el("td", { class: "ranked-delay", text: "+" + m.delay_hours + " H" }),
      el("td", { class: "reduction" + ((m.affected_reduction > 0 || m.critical_reduction > 0) ? " positive" : ""),
        text: fmtSigned(m.affected_reduction) + " affected / " + fmtSigned(m.critical_reduction) + " critical" })));
  }
  box.append(el("div", { class: "ranked-wrap" },
    el("table", { class: "ranked-table" },
      el("thead", {}, el("tr", {}, ...["RANK", "INTERVENTION", "TYPE", "AFFECTED", "CRITICAL", "DELAY H", "MARGINAL"]
        .map((h) => el("th", {}, h)))),
      tb)));
  const assump = assumptionBlock(ranked.assumptions, true);
  if (assump) box.append(assump);
  return box;
}
function viewConsequence(v){
  const kpi = (k, val, cls, sub) => el("div", { class: "kpi" },
    el("div", { class: "k", text: k }),
    el("div", { class: "v " + (cls || ""), text: val }),
    el("div", { class: "s", text: sub }));
  const critIncidents = incidents.filter((i) => i.critical_impacted > 0).length;
  v.append(el("div", { class: "kpis consequence-kpis" },
    kpi("ATTACK PATHS", String(attackSummary.paths), attackSummary.paths ? "warn" : "",
      attackSummary.entries.length + " entries / " + attackSummary.targets.length + " targets"),
    kpi("COMPOUND INCIDENTS", String(incidentSummary.count),
      incidentSummary.count ? (critIncidents ? "crit" : "warn") : "",
      incidentSummary.count ? incidentSummary.events + " events / " + incidentSummary.affected_assets + " affected" : "no correlated compounds"),
    kpi("WHAT-IF SCENARIOS", String(scenarioSummary.count), scenarioSummary.with_improvement ? "warn" : "",
      scenarioSummary.with_improvement + " with improvement"),
    kpi("AFFECTED ASSETS", String(incidentSummary.affected_assets), incidentSummary.affected_assets ? "warn" : "",
      "max depth " + incidentSummary.max_depth)));

  const attackPanel = el("div", { class: "panel consequence-attack" },
    el("div", { class: "plabel" }, "ATTACK PATHS",
      el("span", { class: "r", text: attackPaths.length + " PATHS / MAX DEPTH " + attackSummary.max_depth })));
  if (!attackPaths.length){
    attackPanel.append(el("div", { class: "empty" },
      el("div", { class: "empty-title", text: "NO ATTACK PATHS" }),
      el("div", { class: "empty-sub", text: "Add access edges in feeds/access.csv between assets, then run board.py to simulate attack paths." })));
  } else {
    attackPanel.append(el("div", { class: "path-summary" },
      el("span", { class: "meta-lbl", text: "ENTRIES" }), el("span", { class: "inc-stat", text: String(attackSummary.entries.length) }),
      el("span", { class: "meta-lbl", text: "TARGETS" }), el("span", { class: "inc-stat", text: String(attackSummary.targets.length) }),
      el("span", { class: "meta-lbl", text: "TECHNIQUES" }), el("span", { class: "inc-stat", text: String(attackSummary.techniques.length) })));
    const list = el("div", { class: "path-list" });
    for (const p of attackPaths){
      const chain = p.path.length ? p.path : [p.entry, p.target].filter(Boolean);
      const chainEl = el("div", { class: "path-chain" });
      chain.forEach((id, i) => {
        if (i) chainEl.append(el("span", { class: "path-arrow", text: "\u203a" }));
        chainEl.append(assetChip(id));
      });
      if (!chain.length) chainEl.append(el("span", { class: "none", text: "NO PATH" }));
      list.append(el("div", { class: "path-row attack-path" },
        el("div", { class: "path-head" },
          classBadge(p.classification),
          el("span", { class: "path-depth", text: "DEPTH " + p.depth }),
          p.target_criticality ? el("span", { class: "path-crit" },
            el("span", { class: "meta-lbl", text: "TARGET CRIT" }),
            critMeter(p.target_criticality),
            el("span", { class: "critlabel", text: p.target_criticality + "/5" })) : null,
          ...p.techniques.map((t) => el("span", { class: "tech-badge", text: t }))),
        el("div", { class: "path-line" },
          el("span", { class: "meta-lbl", text: "PATH" }), chainEl),
        consequencePathEnds(p),
        assumptionBlock(p.assumptions, true)));
    }
    attackPanel.append(list);
  }
  v.append(attackPanel);

  const spBlock = spreadBlock();
  if (spBlock) v.append(el("div", { class: "panel consequence-spread" }, spBlock));

  const incidentPanel = el("div", { class: "panel consequence-incidents" },
    el("div", { class: "plabel" }, "COMPOUND INCIDENTS",
      el("span", { class: "r", text: incidentSummary.count + " INCIDENTS / " + incidentSummary.events + " EVENTS" })));
  if (!incidents.length){
    incidentPanel.append(el("div", { class: "empty" },
      el("div", { class: "empty-title", text: "NO COMPOUND INCIDENTS" }),
      el("div", { class: "empty-sub", text: "Requires correlated events that share assets within a time window. Run board.py after correlation to build compound incidents." })));
  } else {
    const list = el("div", { class: "consequence-list" });
    for (const inc of incidents){
      const evCount = Math.max(inc.events.length, inc.event_ids.length);
      const card = el("div", { class: "incident-card" + (inc.critical_impacted ? " critical" : "") },
        el("div", { class: "incident-head" },
          el("span", { class: "incident-id", text: inc.id || "INCIDENT" }),
          classBadge(inc.classification),
          el("span", { class: "inc-stat", text: evCount + " EVENTS" }),
          el("span", { class: "inc-stat", text: inc.shared_assets.length + " SHARED" }),
          el("span", { class: "inc-stat", text: inc.affected_assets.length + " AFFECTED" }),
          el("span", { class: "inc-stat" + (inc.critical_impacted ? " crit" : ""), text: inc.critical_impacted + " CRITICAL" }),
          inc.max_depth ? el("span", { class: "inc-stat", text: "DEPTH " + inc.max_depth }) : null,
          inc.window_hours ? el("span", { class: "inc-stat", text: "WINDOW " + (Math.round(inc.window_hours * 10) / 10) + "H" }) : null));
      if (inc.events.length){
        const evList = el("div", { class: "incident-events" });
        for (const ev of inc.events){
          evList.append(el("div", { class: "incident-event event-row" },
            el("div", { class: "event-head" },
              el("span", { class: "event-title", text: ev.title || ("EVENT " + (ev.event_id || "UNKNOWN")) }),
              ev.hot ? el("span", { class: "event-hot" + (ev.hot >= 70 ? " hot" : ""), text: "HOT " + Math.round(ev.hot) }) : null),
            el("div", { class: "event-meta" },
              ev.source ? el("span", { class: "tag", text: ev.source }) : null,
              ev.category ? el("span", { class: "tag cat-" + normCat(ev.category), text: ev.category }) : null,
              ev.event_id ? el("span", { class: "event-id", text: ev.event_id }) : null,
              ev.ts ? el("span", { class: "event-ts", text: fmtWhen(ev.ts) }) : null),
            ev.matched_assets.length ? el("div", { class: "event-assets" },
              el("span", { class: "meta-lbl", text: "MATCHED" }),
              ...ev.matched_assets.map((id) => assetChip(id))) : null,
            ev.impacted_assets.length ? el("div", { class: "event-assets" },
              el("span", { class: "meta-lbl", text: "IMPACTED" }),
              ...ev.impacted_assets.map((id) => assetChip(id))) : null));
        }
        card.append(evList);
      }
      if (inc.shared_assets.length){
        card.append(el("div", { class: "incident-shared" },
          el("span", { class: "meta-lbl", text: "SHARED ASSETS" }),
          ...inc.shared_assets.map((id) => assetChip(id))));
      }
      if (inc.basis.length){
        card.append(el("div", { class: "basis-block" },
          el("span", { class: "meta-lbl", text: "BASIS" }),
          el("div", { class: "basis-list" }, ...inc.basis.map((row) => el("div", { class: "basis-row" },
            assetChip(row.a), el("span", { class: "basis-link", text: "<->" }), assetChip(row.b),
            row.shared_assets.length ? el("span", { class: "basis-shared" },
              el("span", { class: "meta-lbl", text: "SHARED" }),
              ...row.shared_assets.map((id) => assetChip(id))) : null)))));
      }
      if (inc.spofs.length){
        card.append(el("div", { class: "incident-spofs" },
          el("span", { class: "meta-lbl", text: "SPOF" }),
          ...inc.spofs.map((id) => el("span", { class: "tag spof-tag", text: assetName(id) }))));
      }
      const assump = assumptionBlock(inc.assumptions, false);
      if (assump) card.append(assump);
      list.append(card);
    }
    incidentPanel.append(list);
  }
  v.append(incidentPanel);

  const scenarioPanel = el("div", { class: "panel consequence-whatif" },
    el("div", { class: "plabel" }, "WHAT-IF SCENARIOS",
      el("span", { class: "r", text: scenarioSummary.count + " SCENARIOS / " + scenarioSummary.with_improvement + " IMPROVED" })));
  if (!scenarios.length){
    scenarioPanel.append(el("div", { class: "empty" },
      el("div", { class: "empty-title", text: "NO WHAT-IF SCENARIOS" }),
      el("div", { class: "empty-sub", text: "Add scenario files in feeds/scenarios/*.json and run tools/whatif.py, then rebuild board.json with board.py." })));
  } else {
    const list = el("div", { class: "consequence-list" });
    for (const sc of scenarios){
      const card = el("div", { class: "scenario-card" },
        el("div", { class: "scenario-head" },
          el("span", { class: "scenario-name", text: sc.name || sc.id || "SCENARIO" }),
          sc.id ? el("span", { class: "scenario-id", text: sc.id }) : null,
          classBadge(sc.classification),
          el("span", { class: "inc-stat scenario-duration",
            text: "DURATION " + fmtDurMin(sc.recovery ? sc.recovery.horizon_min : sc.duration_min) })),
        sc.description ? el("div", { class: "scenario-desc", text: sc.description }) : null,
        el("div", { class: "scenario-failures" },
          el("span", { class: "meta-lbl", text: "FAILURES" }),
          ...(sc.failures.length ? sc.failures.map((id) => assetChip(id)) :
            [el("span", { class: "none", text: "NONE" })])),
        el("div", { class: "scenario-baseline" },
          el("span", { class: "baseline-lbl", text: "BASELINE" }),
          el("span", { class: "inc-stat", text: "AFFECTED " + sc.baseline.affected_count }),
          el("span", { class: "inc-stat" + (sc.baseline.critical_affected ? " crit" : ""),
            text: "CRITICAL " + sc.baseline.critical_affected }),
          el("span", { class: "inc-stat", text: "MAX DEPTH " + sc.baseline.max_depth }),
          el("span", { class: "inc-stat", text: "PREVENTED " + sc.baseline.prevented }),
          el("span", { class: "inc-stat", text: "PROTECTED " + sc.baseline.protected })),
        assumptionBlock(sc.assumptions, false));
      if (!sc.interventions.length){
        card.append(el("div", { class: "hint", style: "margin-top:8px", text: "NO INTERVENTIONS DEFINED" }));
      } else {
        const tb = el("tbody");
        for (const iv of sc.interventions){
          const isBest = iv.best || sc.best_intervention === iv.id ||
            bestPairs.has(sc.id + "|" + iv.id);
          const res = iv.result;
          const redAff = iv.reduction.affected, redCrit = iv.reduction.critical;
          tb.append(el("tr", { class: "whatif-row" + (isBest ? " best" : "") },
            el("td", { class: "iv-name" },
              el("div", { class: "iv-title" },
                el("span", { text: iv.name || iv.id || "INTERVENTION" }),
                isBest ? el("span", { class: "best-badge", text: "BEST" }) : null),
              iv.assumption ? el("div", { class: "iv-assumption", text: iv.assumption }) : null,
              iv.assets.length ? el("div", { class: "iv-assets" },
                ...iv.assets.map((id) => assetChip(id))) : null),
            el("td", {}, iv.type ? el("span", { class: "tag", text: iv.type }) : el("span", { class: "none", text: "-" })),
            el("td", { text: String(res.protected) }),
            el("td", { text: String(res.prevented) }),
            el("td", { text: String(res.affected_count) }),
            el("td", { class: res.critical_affected ? "crit-cell" : "", text: String(res.critical_affected) }),
            el("td", { class: "reduction" + ((redAff > 0 || redCrit > 0) ? " positive" : ""),
              text: fmtSigned(redAff) + " affected / " + fmtSigned(redCrit) + " critical" })));
        }
        card.append(el("div", { class: "whatif-wrap" },
          el("table", { class: "whatif-table" },
            el("thead", {}, el("tr", {}, ...["INTERVENTION", "TYPE", "PROTECTED", "PREVENTED", "AFFECTED", "CRITICAL", "REDUCTION"]
              .map((h) => el("th", {}, h)))),
            tb)));
      }
      const rk = rankedBlock(sc.ranked);
      if (rk) card.append(rk);
      const rb = recoveryBlock(sc);
      if (rb) card.append(rb);
      list.append(card);
    }
    scenarioPanel.append(list);
  }
  v.append(scenarioPanel);
}
function consequencePathEnds(p){
  if (!p.entry || !p.target) return null;
  if (p.path.length && p.path.includes(p.entry) && p.path.includes(p.target)) return null;
  return el("div", { class: "path-endpoints" },
    el("span", { class: "meta-lbl", text: "ENTRY" }), assetChip(p.entry),
    el("span", { class: "path-arrow", text: "\u203a" }),
    el("span", { class: "meta-lbl", text: "TARGET" }), assetChip(p.target),
    p.depth ? el("span", { class: "path-depth", text: "DEPTH " + p.depth }) : null);
}

/* ---------------- operational memory ---------------- */
const fmtTimeOr = (v) => v ? fmtWhen(v) : "UNKNOWN";
function memoryEmpty(){
  return !memoryComparisons.length && !memoryCorrections.length &&
    !memorySummary.predictions && !memorySummary.outcomes && !memorySummary.compared &&
    !memorySummary.matched && !memorySummary.mismatched && !memorySummary.corrections;
}
function memoryGuardBanner(){
  const sum = memorySummary;
  const unvalidated = sum.accuracy_claim !== true;
  return el("div", { class: "memory-guard" + (unvalidated ? " unvalidated" : ""), role: "note" },
    el("span", { class: "guard-badge", text: unvalidated ? "NOT A VALIDATED ACCURACY CLAIM" : "ACCURACY CLAIM FLAGGED" }),
    el("span", { class: "guard-item", text: "VALIDATION STATUS: " + sum.validation_status }),
    el("span", { class: "guard-item", text: "MIN VALIDATION SAMPLE: " + sum.min_validation_sample }),
    el("span", { class: "guard-caveat",
      text: sum.caveat || "No validated accuracy claim. Comparisons are review evidence only." }));
}
function memoryCompareCard(c){
  const st = c.status === "match" ? "match" : (c.status === "mismatch" ? "mismatch" : "unknown");
  const label = st === "match" ? "MATCH" : (st === "mismatch" ? "MISMATCH" : "UNKNOWN");
  const subject = c.subject_id ? (assetById.has(c.subject_id) ? assetName(c.subject_id) : c.subject_id) : "";
  const chipsRow = (lbl, ids, cls) => el("div", { class: "mc-row" },
    el("span", { class: "meta-lbl", text: lbl }),
    el("div", { class: "mc-chips" },
      ...(ids.length ? ids.map((id) => assetChip(id, cls)) : [el("span", { class: "none", text: "NONE" })])));
  return el("div", { class: "memory-compare " + st },
    el("div", { class: "mc-head" },
      el("span", { class: "mc-kind", text: (c.kind || "OUTCOME").toUpperCase() }),
      subject ? el("span", { class: "mc-subject", text: subject }) : null,
      el("span", { class: "mem-badge " + st, text: label }),
      el("span", { class: "mc-when", text: fmtTimeOr(c.observed_at) }),
      c.outcome_id ? el("span", { class: "mc-id", text: "OUTCOME " + c.outcome_id }) : null,
      c.prediction_id ? el("span", { class: "mc-id", text: "PREDICTION " + c.prediction_id }) : null),
    chipsRow("PREDICTED", c.predicted_affected, ""),
    chipsRow("ACTUAL", c.actual_affected, ""),
    chipsRow("MISSED", c.missed_affected, "missed"),
    chipsRow("FALSE", c.false_affected, "false-positive"),
    c.notes ? el("div", { class: "mc-notes", text: c.notes }) : null);
}
function memoryCorrectionCard(c){
  const typeLabel = c.type === "missed_impact" ? "MISSED IMPACT" :
    (c.type === "false_impact" ? "FALSE IMPACT" : (c.type || "UNKNOWN").toUpperCase());
  const typeCls = c.type === "missed_impact" ? " missed_impact" : (c.type === "false_impact" ? " false_impact" : "");
  return el("div", { class: "memory-correction" },
    el("div", { class: "mcorr-head" },
      el("span", { class: "review-badge", text: "REVIEW ONLY / NOT APPLIED" }),
      el("span", { class: "mcorr-type" + typeCls, text: typeLabel }),
      c.asset_id ? assetChip(c.asset_id) : el("span", { class: "none", text: "NO ASSET" }),
      c.kind ? el("span", { class: "mc-id", text: c.kind.toUpperCase() }) : null,
      c.outcome_id ? el("span", { class: "mc-id", text: "OUTCOME " + c.outcome_id }) : null,
      c.id ? el("span", { class: "mcorr-id", text: c.id }) : null),
    c.suggestion ? el("div", { class: "mcorr-suggestion", text: c.suggestion }) :
      el("div", { class: "none", text: "NO SUGGESTION" }));
}
function viewMemory(v){
  v.append(memoryGuardBanner());
  if (memoryEmpty()){
    v.append(el("div", { class: "panel memory-panel" },
      el("div", { class: "plabel" }, "OPERATIONAL MEMORY", el("span", { class: "r", text: "NO DATA" })),
      el("div", { class: "empty" },
        el("div", { class: "empty-title", text: "NO OPERATIONAL MEMORY" }),
        el("div", { class: "empty-sub",
          text: "Record prediction outcomes in the memory store, then run python3 tools/memory.py snapshot and rebuild board.json with board.py. Corrections are suggestions for review only." }))));
    return;
  }
  const sum = memorySummary;
  const kpi = (k, val, cls, sub) => el("div", { class: "kpi" },
    el("div", { class: "k", text: k }),
    el("div", { class: "v " + (cls || ""), text: val }),
    el("div", { class: "s", text: sub }));
  v.append(el("div", { class: "kpis memory-kpis" },
    kpi("PREDICTIONS", String(sum.predictions), "", "recorded predictions"),
    kpi("OUTCOMES", String(sum.outcomes), "", sum.unmatched_outcomes + " unmatched"),
    kpi("COMPARED", String(sum.compared), "", sum.matched + " matched / " + sum.mismatched + " mismatched"),
    kpi("MISMATCHED", String(sum.mismatched), sum.mismatched ? "crit" : "", "review suggested"),
    kpi("CORRECTIONS", String(sum.corrections), sum.corrections ? "warn" : "", "review only"),
    kpi("VALIDATION", sum.validation_status, "", "min sample " + sum.min_validation_sample)));
  const compPanel = el("div", { class: "panel memory-compares" },
    el("div", { class: "plabel" }, "PREDICTION VS OUTCOME",
      el("span", { class: "r", text: memoryComparisons.length + " COMPARISONS" })));
  if (!memoryComparisons.length){
    compPanel.append(el("div", { class: "empty", text: "NO COMPARISONS RECORDED" }));
  } else {
    const list = el("div", { class: "memory-list" });
    for (const c of memoryComparisons) list.append(memoryCompareCard(c));
    compPanel.append(list);
  }
  v.append(compPanel);
  const corrPanel = el("div", { class: "panel memory-corrections" },
    el("div", { class: "plabel" }, "SUGGESTED CORRECTIONS",
      el("span", { class: "r", text: memoryCorrections.length + " SUGGESTIONS / REVIEW ONLY" })));
  if (!memoryCorrections.length){
    corrPanel.append(el("div", { class: "empty", text: "NO CORRECTIONS SUGGESTED" }));
  } else {
    const list = el("div", { class: "memory-list" });
    for (const c of memoryCorrections) list.append(memoryCorrectionCard(c));
    corrPanel.append(list);
  }
  v.append(corrPanel);
}

/* ---------------- federation inbox ---------------- */
function federationNotice(){
  return el("div", { class: "federation-notice", role: "note" },
    el("span", { class: "fn-badge", text: "INBOX ONLY" }),
    el("span", { text: "NOTHING IS MERGED INTO EVENTS AUTOMATICALLY. OPERATOR REVIEW REQUIRED." }));
}
function federationStatusPanel(){
  const st = federationStatus;
  const empty = !st.present || (!st.local_peer && !st.local_key_id && !st.keys.length && !st.peers.length);
  const panel = el("div", { class: "panel federation-status" },
    el("div", { class: "plabel" }, "PEER KEYS AND STATUS",
      el("span", { class: "r", text: "REDACTED / NO SECRETS" })));
  if (empty){
    panel.append(el("div", { class: "empty" },
      el("div", { class: "empty-title", text: "NO PEER KEYS CONFIGURED" }),
      el("div", { class: "empty-sub",
        text: "Configure local and peer keys in config/federation/peers.json with the federation key registry, then rebuild board.json with board.py. Only key ids, fingerprints and configured flags appear here." })));
    return panel;
  }
  panel.append(el("div", { class: "fed-local" },
    el("span", { class: "fed-local-item" }, el("span", { class: "meta-lbl", text: "LOCAL PEER" }),
      el("b", { text: st.local_peer || "NONE" })),
    el("span", { class: "fed-local-item" }, el("span", { class: "meta-lbl", text: "LOCAL KEY ID" }),
      el("b", { text: st.local_key_id || "NONE" })),
    el("span", { class: "fed-local-item" }, el("span", { class: "meta-lbl", text: "KEYS" }),
      el("b", { text: String(st.keys.length) })),
    el("span", { class: "fed-local-item" }, el("span", { class: "meta-lbl", text: "PEERS" }),
      el("b", { text: String(st.peers.length) }))));
  const keyTb = el("tbody");
  if (!st.keys.length){
    keyTb.append(el("tr", {}, el("td", { colspan: 6 }, el("span", { class: "none", text: "NO KEYS CONFIGURED" }))));
  } else {
    for (const k of st.keys){
      keyTb.append(el("tr", { class: "fed-key-row" },
        el("td", {}, el("span", { class: "fed-key", text: k.id })),
        el("td", {}, el("span", { class: "fed-key-status " + k.status, text: k.status.toUpperCase() })),
        el("td", { text: k.peer || "-" }),
        el("td", { text: fmtTimeOr(k.created_at) }),
        el("td", {}, el("span", { class: "fed-fingerprint", text: k.fingerprint || "MISSING" })),
        el("td", {}, el("span", { class: "fed-file " + (k.has_file ? "present" : "missing"),
          text: k.has_file ? "PRESENT" : "MISSING" }))));
    }
  }
  panel.append(el("div", { class: "fed-sub-lbl", text: "KEYS" }),
    el("div", { class: "fed-wrap" },
      el("table", { class: "fed-table fed-key-table" },
        el("thead", {}, el("tr", {}, ...["KEY ID", "STATUS", "PEER", "CREATED", "FINGERPRINT", "FILE"]
          .map((h) => el("th", {}, h)))),
        keyTb)));
  const peerTb = el("tbody");
  if (!st.peers.length){
    peerTb.append(el("tr", {}, el("td", { colspan: 5 }, el("span", { class: "none", text: "NO PEERS CONFIGURED" }))));
  } else {
    for (const p of st.peers){
      peerTb.append(el("tr", { class: "fed-peer-row" },
        el("td", {}, el("span", { class: "fed-peer-name", text: p.name })),
        el("td", {}, el("span", { class: "fed-url", text: p.inbox_url || "-" })),
        el("td", {}, el("span", { class: "fed-url", text: p.bundle_url || "-" })),
        el("td", {}, el("span", { class: "fed-token " + (p.token_configured ? "configured" : "missing"),
          text: p.token_configured ? "CONFIGURED" : "NOT CONFIGURED" })),
        el("td", {}, ...(p.key_ids.length ? p.key_ids.map((id) => el("span", { class: "fed-key-id", text: id })) :
          [el("span", { class: "none", text: "NONE" })]))));
    }
  }
  panel.append(el("div", { class: "fed-sub-lbl", text: "PEERS" }),
    el("div", { class: "fed-wrap" },
      el("table", { class: "fed-table fed-peer-table" },
        el("thead", {}, el("tr", {}, ...["PEER", "INBOX URL", "BUNDLE URL", "TOKEN", "KEY IDS"]
          .map((h) => el("th", {}, h)))),
        peerTb)));
  return panel;
}
function viewFederation(v){
  const fed = federation;
  if (!fed.present || (fed.items.length === 0 && fed.count === 0)){
    v.append(el("div", { class: "panel federation-panel" },
      el("div", { class: "plabel" }, "FEDERATION INBOX", el("span", { class: "r", text: "INBOX ONLY" })),
      federationNotice(),
      el("div", { class: "empty" },
        el("div", { class: "empty-title", text: "NO FEDERATED INBOX" }),
        el("div", { class: "empty-sub",
          text: "Run python3 tools/federation.py import ... to stage a peer inbox export, then rebuild board.json with board.py. Items stay inbox only and need operator review." }))));
  } else {
    const kpi = (k, val, cls, sub) => el("div", { class: "kpi" },
      el("div", { class: "k", text: k }),
      el("div", { class: "v " + (cls || ""), text: val }),
      el("div", { class: "s", text: sub }));
    v.append(el("div", { class: "kpis federation-kpis" },
      kpi("INBOX ITEMS", String(fed.count), fed.count ? "warn" : "", fed.items.length + " loaded"),
      kpi("PEERS", String(fed.peers.length), "", "federated sources")),
      federationNotice(),
      el("div", { class: "panel federation-peers" },
        el("div", { class: "plabel" }, "FEDERATION PEERS", el("span", { class: "r", text: fed.peers.length + " PEERS" })),
        el("div", { class: "fed-peers" },
          ...(fed.peers.length ? fed.peers.map((p) => el("span", { class: "tag fed-peer", text: p })) :
            [el("span", { class: "none", text: "NO PEERS" })]))));
    const tb = el("tbody");
    if (!fed.items.length){
      tb.append(el("tr", {}, el("td", { colspan: 6 }, el("span", { class: "none", text: "NO ITEMS IN INBOX" }))));
    } else {
      for (const it of fed.items){
        tb.append(el("tr", { class: "fed-row" },
          el("td", {}, el("div", { class: "fed-peer-name", text: it.peer || "UNKNOWN" }),
            it.id ? el("div", { class: "fed-id", text: it.id }) : null),
          el("td", { text: fmtTimeOr(it.received_at) }),
          el("td", { text: fmtTimeOr(it.origin_generated_at) }),
          el("td", { text: fmtTimeOr(it.ts) }),
          el("td", {},
            el("span", { class: "tag", text: it.domain || "-" }), " ",
            it.category ? el("span", { class: "tag cat-" + normCat(it.category), text: it.category }) : null),
          el("td", {}, el("span", { class: "fed-hot" + (it.hot >= 70 ? " hot" : ""),
            text: String(Math.round(it.hot)) }))));
      }
    }
    v.append(el("div", { class: "panel federation-items" },
      el("div", { class: "plabel" }, "FEDERATION INBOX",
        el("span", { class: "r", text: fed.items.length + " ITEMS / REVIEW REQUIRED" })),
      el("div", { class: "fed-wrap" },
        el("table", { class: "fed-table" },
          el("thead", {}, el("tr", {}, ...["PEER", "RECEIVED", "ORIGIN", "TS", "DOMAIN / CATEGORY", "HOT"]
            .map((h) => el("th", {}, h)))),
          tb))));
  }
  v.append(federationStatusPanel());
}

/* ---------------- backtest and calibration ---------------- */
function backtestEmpty(){
  return !backtestSummary.predictions && !backtestSummary.outcomes &&
    !backtestSummary.compared && !backtestComparisons.length && !backtestCorrections.length;
}
function backtestGuardBanner(){
  const sum = backtestSummary;
  const unvalidated = sum.accuracy_claim !== true && calibration.accuracy_claim !== true;
  const caveat = sum.caveat || calibration.caveat || "No validated accuracy claim. Backtests are review evidence only.";
  return el("div", { class: "backtest-guard" + (unvalidated ? " unvalidated" : ""), role: "note" },
    el("span", { class: "guard-badge", text: unvalidated ? "NOT A VALIDATED ACCURACY CLAIM" : "ACCURACY CLAIM FLAGGED" }),
    el("span", { class: "guard-item", text: "VALIDATION STATUS: " + sum.validation_status }),
    el("span", { class: "guard-item", text: "CALIBRATION STATUS: " + sum.calibration_status }),
    el("span", { class: "guard-item", text: "MIN SAMPLE: " + sum.min_validation_sample }),
    el("span", { class: "guard-caveat", text: caveat }));
}
function fmtLeadMinutes(mins){
  return Math.max(0, Math.round(numOr(mins, 0))) + "M";
}
function backtestCompareCard(c){
  const st = c.status === "match" ? "match" : (c.status === "mismatch" ? "mismatch" : "unknown");
  const label = st === "match" ? "MATCH" : (st === "mismatch" ? "MISMATCH" : "UNKNOWN");
  const subject = c.subject_id ? (assetById.has(c.subject_id) ? assetName(c.subject_id) : c.subject_id) : "";
  const chipsRow = (lbl, ids, cls) => el("div", { class: "bt-row" },
    el("span", { class: "meta-lbl", text: lbl }),
    el("div", { class: "bt-chips" },
      ...(ids.length ? ids.map((id) => assetChip(id, cls)) : [el("span", { class: "none", text: "NONE" })])));
  const conf = (typeof c.confidence === "number" && isFinite(c.confidence)) ? c.confidence.toFixed(2) : "NONE";
  const counts = c.asset_counts || { true_positive: 0, false_positive: 0, false_negative: 0 };
  return el("div", { class: "backtest-compare " + st },
    el("div", { class: "bt-head" },
      el("span", { class: "bt-kind", text: (c.kind || "CONSEQUENCE").toUpperCase() }),
      subject ? el("span", { class: "bt-subject", text: subject }) : null,
      el("span", { class: "bt-badge " + st, text: label }),
      el("span", { class: "bt-when", text: "OBSERVED " + fmtTimeOr(c.observed_at) }),
      c.outcome_id ? el("span", { class: "bt-id", text: "OUTCOME " + c.outcome_id }) : null,
      c.prediction_id ? el("span", { class: "bt-id", text: "PREDICTION " + c.prediction_id }) : null),
    el("div", { class: "bt-meta" },
      el("span", { class: "bt-chip", text: "LEAD " + fmtLeadMinutes(c.lead_minutes) }),
      el("span", { class: "bt-chip", text: "RECORDED " + fmtTimeOr(c.prediction_recorded_at) }),
      el("span", { class: "bt-chip", text: "CONFIDENCE " + conf }),
      el("span", { class: "bt-chip", text: "TP " + counts.true_positive + " / FP " +
        counts.false_positive + " / FN " + counts.false_negative })),
    chipsRow("PREDICTED", c.predicted_affected, ""),
    chipsRow("ACTUAL", c.actual_affected, ""),
    chipsRow("MISSED", c.missed_affected, "missed"),
    chipsRow("FALSE", c.false_affected, "false-positive"),
    c.notes ? el("div", { class: "bt-notes", text: c.notes }) : null);
}
function backtestCorrectionCard(c){
  const typeLabel = c.type === "missed_impact" ? "MISSED IMPACT" :
    (c.type === "false_impact" ? "FALSE IMPACT" : (c.type || "UNKNOWN").toUpperCase());
  const typeCls = c.type === "missed_impact" ? " missed_impact" : (c.type === "false_impact" ? " false_impact" : "");
  return el("div", { class: "bt-correction" },
    el("div", { class: "mcorr-head" },
      el("span", { class: "review-badge", text: "REVIEW ONLY / NOT APPLIED" }),
      el("span", { class: "mcorr-type" + typeCls, text: typeLabel }),
      c.asset_id ? assetChip(c.asset_id) : el("span", { class: "none", text: "NO ASSET" }),
      c.kind ? el("span", { class: "bt-id", text: c.kind.toUpperCase() }) : null,
      c.outcome_id ? el("span", { class: "bt-id", text: "OUTCOME " + c.outcome_id }) : null,
      c.id ? el("span", { class: "mcorr-id", text: c.id }) : null),
    c.suggestion ? el("div", { class: "mcorr-suggestion", text: c.suggestion }) :
      el("div", { class: "none", text: "NO SUGGESTION" }));
}
function calibrationPanel(){
  const cal = calibration;
  const panel = el("div", { class: "panel calibration-panel" },
    el("div", { class: "plabel" }, "CONFIDENCE BINS",
      el("span", { class: "r", text: "CALIBRATION " + cal.status.toUpperCase() })));
  panel.append(el("div", { class: "cal-meta" },
    el("span", { class: "bt-chip", text: "MIN BIN SAMPLE " + cal.min_bin_sample }),
    el("span", { class: "bt-chip", text: "CONFIDENCE MISSING " + cal.confidence_missing }),
    el("span", { class: "cal-claim", text: "ACCURACY CLAIM " + (cal.accuracy_claim ? "FLAGGED" : "FALSE") }),
    cal.caveat ? el("span", { class: "cal-caveat", text: cal.caveat }) : null));
  const tb = el("tbody");
  if (!cal.bins.length){
    tb.append(el("tr", {}, el("td", { colspan: 6 }, el("span", { class: "none", text: "NO CALIBRATION BINS" }))));
  } else {
    for (const b of cal.bins){
      const enough = b.status === "observing_only" &&
        typeof b.observed_match_fraction === "number" && isFinite(b.observed_match_fraction);
      const fracText = enough ? "OBSERVED " + b.observed_match_fraction.toFixed(3) : "INSUFFICIENT DATA";
      tb.append(el("tr", { class: "cal-row " + (enough ? "observing" : "insufficient") },
        el("td", {}, el("span", { class: "cal-label", text: b.label }),
          b.upper_inclusive ? el("span", { class: "cal-incl", text: " UPPER INCLUSIVE" }) : null),
        el("td", { text: String(b.compared) }),
        el("td", { text: String(b.matched) }),
        el("td", { text: String(b.mismatched) }),
        el("td", {}, el("span", { class: "cal-status", text: enough ? "OBSERVING ONLY" : "INSUFFICIENT DATA" })),
        el("td", {}, el("span", { class: "cal-fraction", text: fracText }))));
    }
  }
  panel.append(el("div", { class: "cal-wrap" },
    el("table", { class: "cal-table" },
      el("thead", {}, el("tr", {}, ...["CONFIDENCE BIN", "COMPARED", "MATCHED", "MISMATCHED", "STATUS", "OBSERVED MATCH"]
        .map((h) => el("th", {}, h)))),
      tb)));
  return panel;
}
function viewBacktest(v){
  v.append(backtestGuardBanner());
  if (backtestEmpty()){
    v.append(el("div", { class: "panel backtest-panel" },
      el("div", { class: "plabel" }, "HISTORICAL BACKTEST", el("span", { class: "r", text: "NO DATA" })),
      el("div", { class: "empty" },
        el("div", { class: "empty-title", text: "NO BACKTEST RESULTS" }),
        el("div", { class: "empty-sub",
          text: "Record predictions and outcomes in the memory store, then run python3 tools/backtest.py run --root . and rebuild board.json with board.py. Backtests are review evidence only." }))));
    return;
  }
  const sum = backtestSummary;
  const kpi = (k, val, cls, sub) => el("div", { class: "kpi" },
    el("div", { class: "k", text: k }),
    el("div", { class: "v " + (cls || ""), text: val }),
    el("div", { class: "s", text: sub }));
  v.append(el("div", { class: "kpis backtest-kpis" },
    kpi("PREDICTIONS", String(sum.predictions), "", sum.outcomes + " outcomes"),
    kpi("COMPARED", String(sum.compared), "", sum.matched + " matched / " + sum.mismatched + " mismatched"),
    kpi("MISMATCHED", String(sum.mismatched), sum.mismatched ? "warn" : "", "review suggested"),
    kpi("SKIPPED LOOKAHEAD", String(sum.skipped_lookahead), sum.skipped_lookahead ? "warn" : "", "excluded from replay"),
    kpi("UNMATCHED", String(sum.unmatched_outcomes), "", "outcomes without prediction"),
    kpi("CORRECTIONS", String(sum.corrections), sum.corrections ? "warn" : "", "review only")));
  const leads = sum.lead_minutes;
  const leadText = (typeof leads.min === "number" && typeof leads.median === "number" && typeof leads.max === "number")
    ? fmtLeadMinutes(leads.min) + " / " + fmtLeadMinutes(leads.median) + " / " + fmtLeadMinutes(leads.max) : "UNKNOWN";
  v.append(el("div", { class: "panel backtest-meta" },
    el("div", { class: "plabel" }, "BACKTEST RUN", el("span", { class: "r", text: backtestId || "NO ID" })),
    el("div", { class: "bt-meta" },
      el("span", { class: "bt-chip", text: "AS OF " + fmtTimeOr(sum.as_of) }),
      el("span", { class: "bt-chip", text: "LEAD MINUTES " + leadText }),
      el("span", { class: "bt-chip", text: "ASSET COUNTS TP " + sum.asset_counts.true_positive +
        " / FP " + sum.asset_counts.false_positive + " / FN " + sum.asset_counts.false_negative }),
      el("span", { class: "bt-chip", text: "VALIDATION " + sum.validation_status }),
      el("span", { class: "bt-chip", text: "CALIBRATION " + sum.calibration_status }))));
  const compPanel = el("div", { class: "panel backtest-compares" },
    el("div", { class: "plabel" }, "BACKTEST COMPARISONS",
      el("span", { class: "r", text: backtestComparisons.length + " COMPARISONS" })));
  if (!backtestComparisons.length){
    compPanel.append(el("div", { class: "empty", text: "NO BACKTEST COMPARISONS" }));
  } else {
    const list = el("div", { class: "backtest-list" });
    for (const c of backtestComparisons) list.append(backtestCompareCard(c));
    compPanel.append(list);
  }
  v.append(compPanel, calibrationPanel());
  const corrPanel = el("div", { class: "panel backtest-corrections" },
    el("div", { class: "plabel" }, "SUGGESTED CORRECTIONS",
      el("span", { class: "r", text: backtestCorrections.length + " SUGGESTIONS / REVIEW ONLY" })));
  if (!backtestCorrections.length){
    corrPanel.append(el("div", { class: "empty", text: "NO BACKTEST CORRECTIONS" }));
  } else {
    const list = el("div", { class: "backtest-list" });
    for (const c of backtestCorrections) list.append(backtestCorrectionCard(c));
    corrPanel.append(list);
  }
  v.append(corrPanel);
}

/* ---------------- engagement journal ---------------- */
function engGuardBanner(){
  const caveat = engagementSummary.caveat ||
    "Journal coverage is a review signal, not a detection accuracy claim.";
  return el("div", { class: "backtest-guard" + (engagementSummary.accuracy_claim ? "" : " unvalidated"), role: "note" },
    el("span", { class: "guard-badge", text: "NO ACCURACY CLAIM" }),
    el("span", { class: "guard-item", text: "OPERATIONS: " + engagementSummary.operations }),
    el("span", { class: "guard-item", text: "TTP USES: " + engagementSummary.ttp_uses }),
    el("span", { class: "guard-item", text: "COVERED: " + engagementSummary.covered }),
    el("span", { class: "guard-caveat", text: caveat }));
}
function engKpi(k, val, cls, sub){
  return el("div", { class: "kpi" },
    el("div", { class: "k", text: k }),
    el("div", { class: "v " + (cls || ""), text: val }),
    el("div", { class: "s", text: sub }));
}
function engEvidenceRow(ev){
  if (ev.type === "observed_event"){
    const meta = [ev.event_id ? "EVENT " + ev.event_id : "", ev.ts || "",
      ev.rule ? ev.rule + " " + ev.confidence.toFixed(2) : ""].filter(Boolean).join(" / ");
    return el("div", { class: "eng-ev observed" },
      el("span", { class: "eng-ev-kind", text: "OBSERVED EVENT" }),
      el("span", { class: "eng-ev-main", text: ev.title || ev.event_id || "EVENT" }),
      el("span", { class: "eng-ev-meta", text: meta }));
  }
  if (ev.type === "modeled_path"){
    const chain = ev.path.length ? ev.path.join(" -> ") : ((ev.entry || "?") + " -> " + (ev.target || "?"));
    return el("div", { class: "eng-ev modeled" },
      el("span", { class: "eng-ev-kind", text: "MODELED PATH" }),
      el("span", { class: "eng-ev-main", text: chain }),
      el("span", { class: "eng-ev-meta", text: "DEPTH " + ev.depth + " / " + (ev.techniques.join(", ") || "NO TECHNIQUES") }));
  }
  const meta = [ev.at || "", ev.note].filter(Boolean).join(" / ");
  return el("div", { class: "eng-ev fired" },
    el("span", { class: "eng-ev-kind", text: "VERIFIED FIRED" }),
    el("span", { class: "eng-ev-main", text: ev.event_id ? "EVENT " + ev.event_id : "JOURNAL ENTRY" }),
    el("span", { class: "eng-ev-meta", text: meta }));
}
function engTtpRow(ttp){
  return el("div", { class: "eng-ttp" + (ttp.would_have_missed ? " missed" : "") },
    el("div", { class: "eng-ttp-head" },
      el("span", { class: "eng-technique", text: ttp.technique }),
      ttp.name ? el("span", { class: "eng-tname", text: ttp.name }) : null,
      ttp.target ? assetChip(ttp.target) : null,
      el("span", { class: "eng-status " + (ttp.would_have_missed ? "missed" : "covered"),
        text: ttp.would_have_missed ? "MISSED" : "COVERED" }),
      el("span", { class: "eng-class " + ttp.classification.toLowerCase(), text: ttp.classification }),
      ttp.used_at ? el("span", { class: "eng-when", text: "USED " + fmtTimeOr(ttp.used_at) }) : null),
    ttp.would_have_missed ? el("div", { class: "eng-missed" },
      el("span", { class: "eng-missed-flag", text: "WOULD HAVE MISSED THIS" }),
      el("span", { class: "eng-missed-reason", text: ttp.miss_reason ||
        ("no correlated event, verified fired entry or modeled path covered " +
          ttp.technique + " on " + ttp.target + " in the window") })) : null,
    ttp.description ? el("div", { class: "eng-desc", text: ttp.description }) : null,
    ...((ttp.evidence.length ? ttp.evidence.map(engEvidenceRow)
      : [el("div", { class: "eng-ev none-row" }, el("span", { class: "eng-ev-meta", text: "NO EVIDENCE DETAIL" }))])));
}
function engFiredRow(row){
  return el("div", { class: "eng-fired" + (row.verified ? " verified" : " unverified") },
    el("div", { class: "eng-fired-head" },
      el("span", { class: "eng-fired-state", text: row.verified ? "VERIFIED" : "UNVERIFIED" }),
      el("span", { class: "eng-technique", text: row.technique }),
      row.target ? assetChip(row.target) : null,
      row.event_id ? el("span", { class: "eng-ev-meta", text: "EVENT " + row.event_id }) : null,
      row.at ? el("span", { class: "eng-when", text: fmtTimeOr(row.at) }) : null),
    el("div", { class: "eng-fired-reason", text: row.verification_reason || "NO VERIFICATION RECORDED" }),
    row.note ? el("div", { class: "eng-desc", text: row.note }) : null);
}
function engCard(row){
  const score = row.score;
  const authPresent = !!row.authorization;
  return el("div", { class: "eng-card" + (score.missed ? " has-missed" : "") },
    el("div", { class: "eng-head" },
      el("span", { class: "eng-name", text: row.name }),
      el("span", { class: "eng-id", text: row.id }),
      el("span", { class: "eng-statusbadge " + row.status, text: row.status.toUpperCase() }),
      el("span", { class: "eng-headline", text: row.headline })),
    el("div", { class: "eng-meta" },
      el("span", { class: "eng-auth " + (authPresent ? "on" : "off"),
        text: authPresent ? "WRITTEN AUTHORIZATION ON FILE" : "NO AUTHORIZATION RECORDED" }),
      el("span", { class: "eng-window", text: "WINDOW " + (row.started_at || "?") + " .. " + (row.ended_at || "OPEN") }),
      score.coverage_fraction !== null
        ? el("span", { class: "eng-window", text: "COVERAGE " + score.coverage_fraction.toFixed(2) }) : null),
    authPresent ? el("div", { class: "eng-authtext", text: row.authorization }) : null,
    row.targets.length ? el("div", { class: "eng-targets" }, ...row.targets.map((id) => assetChip(id))) : null,
    row.notes ? el("div", { class: "eng-desc", text: row.notes }) : null,
    el("div", { class: "eng-scoreline", text: "TTP USES " + score.ttp_uses + " / COVERED " + score.covered +
      " / MISSED " + score.missed + " / FIRED VERIFIED " + score.fired_verified + " OF " + score.fired_recorded }),
    el("div", { class: "eng-ttps" }, ...(row.ttps.length ? row.ttps.map(engTtpRow)
      : [el("div", { class: "none", text: "NO TTP USES RECORDED" })])),
    row.fired.length ? el("div", { class: "eng-firedlist" },
      el("div", { class: "eng-subhead", text: "FIRED JOURNAL (" + row.fired.length + ")" }),
      ...row.fired.map(engFiredRow)) : null);
}
function viewEngagement(v){
  v.append(engGuardBanner());
  v.append(el("div", { class: "kpis eng-kpis" },
    engKpi("OPERATIONS", String(engagementSummary.operations), "", "authorized operations"),
    engKpi("TTP USES", String(engagementSummary.ttp_uses), "", "recorded technique uses"),
    engKpi("COVERED", String(engagementSummary.covered), engagementSummary.covered ? "" : "warn",
      "with evidence on the board"),
    engKpi("MISSED", String(engagementSummary.missed), engagementSummary.missed ? "crit" : "",
      "would have missed these"),
    engKpi("FIRED VERIFIED", String(engagementSummary.fired_verified), "",
      "of " + engagementSummary.fired_recorded + " fired entries")));
  if (!engagements.length){
    v.append(el("div", { class: "panel" },
      el("div", { class: "plabel" }, "ENGAGEMENT JOURNAL", el("span", { class: "r", text: "NO DATA" })),
      el("div", { class: "empty" },
        el("div", { class: "empty-title", text: "NO ENGAGEMENTS" }),
        el("div", { class: "empty-sub",
          text: "Add one JSON file per authorized operation under feeds/engagements/, then run board.py. The journal is an offline record: it never runs tools or touches targets." }))));
    return;
  }
  v.append(el("div", { class: "panel" },
    el("div", { class: "plabel" }, "ENGAGEMENT JOURNAL",
      el("span", { class: "r", text: engagementSummary.operations + " OPERATIONS / " +
        engagementSummary.missed + " MISSED TTP USES" })),
    el("div", { class: "pad eng-cards" }, ...engagements.map(engCard))));
}

/* ---------------- wall ---------------- */
function wallScenes(){
  const t = threatcon();
  const pub = itemsSorted().filter((i) => !i.priv).slice(0, 3);
  return [
    () => el("div", { class: "scene" }, ...pub.map((i) => el("div", { class: "bigrow " + i.cat },
      el("div", { class: "src" }, i.src, " ", fmtWhen(i.ts), " ", i.cat.toUpperCase()),
      el("div", { class: "txt", text: i.title })))),
    () => el("div", { class: "scene wcon-scene", style: "align-items:center" },
      el("div", { class: "wcon", style: "color:" + t.color, text: t.name }),
      el("div", { class: "wcon-sub", text: "THREATCON " + t.score.toFixed(1) + " / 10" }),
      ...qcardRows().slice(0, 3).map((c) => { c.style.width = "min(680px, 90%)"; return c; })),
    () => el("div", { class: "scene" }, ...feeds.map((f) => el("div", { class: "frow", style: "font-size:15px;padding:8px 0" },
      el("span", { class: "nm", text: f.name || "" }), traceSVG(f.pulls, 300, 14),
      el("span", { class: "age" + (isStaleFeed(f) ? " bad" : ""), text: fmtAge(f.ageMin) })))),
    () => {
      const days = Array.from({ length: 14 }, (_, i) => 13 - i);
      const cnt = (d) => ["news", "vuln", "scene", "raw"].reduce((s, c) =>
        s + ((hist[c] && typeof hist[c][d] === "number") ? hist[c][d] : 0), 0);
      const mx = Math.max(...days.map(cnt), 1);
      return el("div", { class: "scene whist", style: "align-items:flex-end" },
        ...days.map((d) => el("div", { class: "whist-col", style: "flex:1;text-align:center" },
          el("div", { style: "height:" + Math.round((cnt(d) / mx) * 300) + "px;background:var(--cyan);opacity:.75" }),
          el("div", { style: "font-size:12px;color:var(--dim);margin-top:6px", text: d === 0 ? "T" : "-" + d }))));
    },
  ];
}
function renderWall(){
  const w = $q("#wall"); w.textContent = "";
  const t = threatcon();
  const d = new Date();
  const clock = el("span", { class: "big", text: pad(d.getHours()) + ":" + pad(d.getMinutes()) });
  const wtop = el("div", { class: "wtop" },
    "WATCHPOST // " + NODE,
    el("span", { style: "font-size:12px;margin-left:20px", text: "PUBLIC SCENES ONLY - PRIVATE FIELDS STRIPPED" }),
    el("span", { class: "tconchip", style: "color:" + t.color, text: t.name + " " + t.score.toFixed(1) }),
    clock);
  const segs = el("div", { class: "wsegs", "aria-hidden": "true" });
  for (let i = 0; i < 4; i++) segs.append(el("i", { class: i === state.wallScene ? "on" : "" }));
  w.append(wtop, wallScenes()[state.wallScene](), segs);
  if (!WALL_ONLY) w.append(el("button", { class: "wexit", onclick: closeWall }, "ESC // EXIT WALL"));
}
function wallTick(){
  state.wallLeft--;
  if (state.wallLeft <= 0){ state.wallScene = (state.wallScene + 1) % 4; state.wallLeft = 15; renderWall(); }
  const b = $q("#wall .wtop .big"); if (b) b.textContent = (function(d){ return pad(d.getHours()) + ":" + pad(d.getMinutes()); })(new Date());
}
function openWall(){ state.wallScene = 0; state.wallLeft = 15;
  document.body.classList.add("wall");
  if (WALL_ONLY) document.body.classList.add("wallonly");
  renderWall();
  clearInterval(state.wallTimer); state.wallTimer = setInterval(wallTick, 1000); }
function closeWall(){ if (WALL_ONLY) return; document.body.classList.remove("wall"); clearInterval(state.wallTimer); state.wallTimer = null; }

/* ---------------- export ---------------- */
function exportJSON(){
  if (!WP) return;
  const blob = new Blob([JSON.stringify({ node: NODE, build: BUILD, exported: new Date().toISOString(),
    items: items.filter((i) => !i.priv) }, null, 2)], { type: "application/json" });
  const a = el("a", { href: URL.createObjectURL(blob), download: "watchpost-export.json" });
  document.body.append(a); a.click(); a.remove(); URL.revokeObjectURL(a.href);
}

/* ---------------- nav + boot ---------------- */
/* ---------------- verify ---------------- */
function verifyChangeRow(row){
  return el("div", { class: "exp-change " + exposureLevelCls(row.level) },
    el("span", { class: "exp-change-level", text: row.level.toUpperCase() }),
    el("span", { class: "exp-change-type", text: row.type.toUpperCase() }),
    el("span", { class: "exp-change-target", text: row.target }),
    el("span", { class: "exp-change-detail", text: row.detail }));
}
function verifyFindingRow(row){
  return el("div", { class: "exp-finding " + exposureLevelCls(row.level) },
    el("span", { class: "exp-change-level", text: row.level.toUpperCase() }),
    el("span", { class: "exp-change-target", text: row.target }),
    el("span", { class: "exp-change-detail", text: row.detail }));
}
function verifyResultRow(result){
  const ports = result.ports.map((row) => row.port + ":" + row.state).join(", ") || "no ports";
  const tls = result.tls.status !== "none" && result.tls.status !== "unknown"
    ? "tls " + result.tls.status + (result.tls.issuer ? " (" + result.tls.issuer + ")" : "")
    : "tls " + result.tls.status;
  const http = result.http.map((row) => row.url + ": " +
    (row.error ? row.error : "HTTP " + row.status)).join(", ") || "no http";
  return el("div", { class: "exp-change info" },
    el("span", { class: "exp-change-target", text: result.target_id }),
    el("span", { class: "exp-change-detail", text: result.host + " | " + ports }),
    el("span", { class: "exp-change-detail", text: tls }),
    el("span", { class: "exp-change-detail", text: http }));
}
function viewVerify(v){
  const s = verifySummary;
  v.append(el("div", { class: "kpis" },
    exposureKpi("TARGETS", String(verify.targets.count), "",
      verify.targets.ids.length ? verify.targets.ids.join(", ") : "declared verify targets"),
    exposureKpi("PORTS OPEN", String(s.ports_open), s.ports_open ? "warn" : "",
      "closed " + s.ports_closed + ", errors " + s.ports_error +
      ", unreachable " + s.targets_unreachable),
    exposureKpi("CERTS", String(s.certs_ok + s.certs_expiring + s.certs_expired),
      s.certs_expired ? "crit" : (s.certs_expiring ? "warn" : ""),
      "ok " + s.certs_ok + ", expiring " + s.certs_expiring + ", expired " +
      s.certs_expired + ", errors " + s.certs_error),
    exposureKpi("CHANGES", String(s.changes), s.changes ? "warn" : "",
      "findings " + s.findings + ", http ok " + s.http_ok + ", errors " + s.http_error)));
  if (!verify.configured && !verify.run_id){
    v.append(el("div", { class: "panel" },
      el("div", { class: "plabel" }, "LOCAL VERIFY", el("span", { class: "r", text: "NO DATA" })),
      el("div", { class: "empty" },
        el("div", { class: "empty-title", text: "NO VERIFY CONFIG" }),
        el("div", { class: "empty-sub", text: "Create feeds/verify.json (python3 tools/verify.py template), then run python3 tools/verify.py collect. Watchpost probes only declared targets and never scans." }))));
    return;
  }
  v.append(el("div", { class: "panel exposure-guard", role: "note" },
    el("span", { class: "guard-badge", text: "DECLARED TARGETS ONLY" }),
    el("span", { class: "guard-caveat",
      text: verify.caveat || "Local probes of declared targets. No scanning, no risk score." })));
  v.append(el("div", { class: "panel" },
    el("div", { class: "plabel" }, "LATEST RUN",
      el("span", { class: "r", text: verify.run_id ?
        verify.run_id + " // " + verify.run_at : "NO RUN STORED" })),
    el("div", { class: "pad" },
      verify.previous_run_id
        ? el("div", { class: "hint", text: "COMPARED WITH " + verify.previous_run_id })
        : el("div", { class: "hint", text: "BASELINE RUN // NO PREVIOUS RUN TO COMPARE" }),
      el("div", { class: "exp-target-row" },
        el("span", { class: "exp-target-lbl", text: "TARGETS" }),
        verify.targets.ids.length ? verify.targets.ids.map((val) => el("span", { class: "tag", text: val }))
          : el("span", { class: "exp-none", text: "NONE" })))));
  v.append(el("div", { class: "panel" },
    el("div", { class: "plabel" }, "RESULTS",
      el("span", { class: "r", text: verify.results.length + " TARGETS" })),
    el("div", { class: "pad exp-list" }, ...(verify.results.length ? verify.results.map(verifyResultRow)
      : [el("div", { class: "exp-none", text: "NO RESULTS" })]))));
  v.append(el("div", { class: "panel" },
    el("div", { class: "plabel" }, "CHANGES",
      el("span", { class: "r", text: verify.changes.length + " VS PREVIOUS RUN" })),
    el("div", { class: "pad exp-list" }, ...(verify.changes.length ? verify.changes.map(verifyChangeRow)
      : [el("div", { class: "exp-none", text: "NO CHANGES VS PREVIOUS RUN" })]))));
  v.append(el("div", { class: "panel" },
    el("div", { class: "plabel" }, "FINDINGS",
      el("span", { class: "r", text: verify.findings.length + " OPEN" })),
    el("div", { class: "pad exp-list" }, ...(verify.findings.length ? verify.findings.map(verifyFindingRow)
      : [el("div", { class: "exp-none", text: "NO FINDINGS" })]))));
}

/* ---------------- enrich ---------------- */
function enrichLevelCls(level){
  return level === "critical" ? "crit" : (level === "warning" ? "warn" : "info");
}
function enrichEpssCls(score){
  return score >= 0.9 ? "crit" : (score >= 0.5 ? "warn" : "info");
}
function enrichCveRow(entry){
  const epss = entry.epss;
  const top = entry.exploits.entries[0];
  return el("div", { class: "exp-change " + enrichLevelCls(epss && epss.score >= 0.9 ? "critical" : "info") },
    el("span", { class: "exp-change-target", text: entry.cve }),
    el("span", { class: "exp-change-detail " + enrichEpssCls(epss ? epss.score : 0),
      text: epss ? "EPSS " + epss.score.toFixed(4) + " (p" +
        (epss.percentile * 100).toFixed(1) + ")" +
        (entry.epss_stale ? " STALE" : "") : "EPSS \u2014" }),
    el("span", { class: "exp-change-type",
      text: entry.exploits.count ? entry.exploits.count + " EXPLOIT" +
        (entry.exploits.count === 1 ? "" : "S") + (entry.exploits.verified_count ? " (" +
        entry.exploits.verified_count + " VERIFIED)" : "") : "NO EXPLOIT INDEXED" }),
    top ? el("span", { class: "exp-change-detail", text: top.description +
      (top.verified ? "" : " [unverified]") }) : null);
}
function providerStatusChip(name, item){
  return el("span", { class: "tag", title: item.note + " (key in " + item.key_env + ")",
    text: name.toUpperCase() + ": " + (item.configured ? "KEY SET" : "NO KEY") });
}
function providerRow(row){
  const facts = row.facts;
  const factText = [];
  if (facts.org) factText.push("org " + facts.org);
  if (Array.isArray(facts.hostnames) && facts.hostnames.length) factText.push("hostnames " + facts.hostnames.join(", "));
  if (Array.isArray(facts.ports) && facts.ports.length) factText.push("ports " + facts.ports.join(", "));
  if (Array.isArray(facts.vuln_cves) && facts.vuln_cves.length) factText.push("vulns " + facts.vuln_cves.join(", "));
  if (typeof facts.noise === "boolean") factText.push("noise " + (facts.noise ? "yes" : "no") +
    (facts.classification ? " (" + facts.classification + ")" : ""));
  if (typeof facts.breached_aliases === "number") factText.push("breached aliases " + facts.breached_aliases +
    (Array.isArray(facts.breaches) && facts.breaches.length ? ": " + facts.breaches.join(", ") : ""));
  if (facts.observed === false) factText.push("not observed");
  return el("div", { class: "exp-change " + (row.status === "ok" ? "info" : "warning") },
    el("span", { class: "exp-change-target", text: row.subject }),
    el("span", { class: "exp-change-type", text: row.provider.toUpperCase() + ": " + row.status.toUpperCase() }),
    el("span", { class: "exp-change-detail", text: row.detail || factText.join(" | ") || "\u2014" }),
    el("span", { class: "exp-change-header", text: row.fetched_at + (row.stale ? " STALE" : "") }));
}
function viewEnrich(v){
  const s = enrichSummary;
  v.append(el("div", { class: "kpis" },
    exposureKpi("CVES", String(s.cves), "", "CVEs in inventory and events"),
    exposureKpi("TRACKED", String(s.tracked), "", "CVEs with cached enrichment"),
    exposureKpi("WITH EPSS", String(s.with_epss), s.with_epss ? "warn" : "",
      "stale: " + s.stale_epss),
    exposureKpi("WITH EXPLOITS", String(s.with_exploits), s.with_exploits ? "warn" : "",
      enrich.index_stale ? "exploit index stale" : "exploit index current"),
    exposureKpi("PROVIDERS", s.providers_configured + "/" + s.providers_total,
      s.providers_configured ? "" : "warn", "API keys configured in the environment")));
  v.append(el("div", { class: "panel exposure-guard", role: "note" },
    el("span", { class: "guard-badge", text: "CACHED PUBLIC DATA" }),
    el("span", { class: "guard-caveat", text: enrich.caveat || "EPSS is a probability model, not a risk score." })));
  v.append(el("div", { class: "panel" },
    el("div", { class: "plabel" }, "CVE EXPLOITABILITY",
      el("span", { class: "r", text: enrich.entries.length + " ENTRIES" +
        (enrich.truncated ? " (TRUNCATED)" : "") })),
    el("div", { class: "pad exp-list" }, ...(enrich.entries.length ? enrich.entries.map(enrichCveRow)
      : [el("div", { class: "exp-none", text: "NO CVE ENRICHMENT YET // RUN python3 tools/enrich.py run" })]))));
  const providerNames = Object.keys(providers.providers).sort();
  v.append(el("div", { class: "panel" },
    el("div", { class: "plabel" }, "API PROVIDERS",
      el("span", { class: "r", text: providersSummary.ok + " OK / " + providersSummary.records + " RECORDS" })),
    el("div", { class: "pad" },
      el("div", { class: "exp-target-row" },
        el("span", { class: "exp-target-lbl", text: "KEYS" }),
        providerNames.length ? providerNames.map((name) => providerStatusChip(name, providers.providers[name]))
          : el("span", { class: "exp-none", text: "NONE" })),
      el("div", { class: "hint", text: "Keys are read from the environment at run time and never stored." }))));
  v.append(el("div", { class: "panel" },
    el("div", { class: "plabel" }, "PROVIDER RESULTS",
      el("span", { class: "r", text: providers.results.length + " CACHED LOOKUPS" })),
    el("div", { class: "pad exp-list" }, ...(providers.results.length ? providers.results.map(providerRow)
      : [el("div", { class: "exp-none", text: "NO PROVIDER LOOKUPS YET // RUN python3 tools/enrich.py providers --all-subjects" })]))));
}

/* ---------------- PIR and I&W ---------------- */
function normPirStatus(v){
  const s = strOr(v, "").trim().toUpperCase();
  return s === "YES" || s === "NO" || s === "UNKNOWN" ? s : "UNKNOWN";
}
function normPirClass(v){
  const s = strOr(v, "").trim().toUpperCase();
  return ["OBSERVED", "CORRELATED", "INFERRED", "SIMULATED"].includes(s) ? s : "INFERRED";
}
function normPirGrade(raw){
  const g = isObj(raw) ? raw : {};
  const rel = strOr(g.reliability, "").trim().toUpperCase();
  const cred = strOr(g.credibility, "").trim();
  const relOk = ["A", "B", "C", "D", "E", "F"].includes(rel);
  const credOk = ["1", "2", "3", "4", "5", "6"].includes(cred);
  const label = strOr(g.label, "").trim() || ((relOk && credOk) ? rel + cred : "F6");
  return {
    label: label.slice(0, 16),
    reliability: relOk ? rel : "F",
    credibility: credOk ? cred : "6",
    graded: g.graded === true,
    note: strOr(g.note, ""),
  };
}
function normPirEvidence(raw){
  if (!isObj(raw)) return null;
  const type = strOr(raw.type, ""), id = strOr(raw.id, "");
  const detail = strOr(raw.detail, "");
  if (!type && !id && !detail) return null;
  return {
    type, id,
    source: strOr(raw.source, ""),
    collector: strOr(raw.collector, ""),
    grade: normPirGrade(raw.grade),
    ts: strOr(raw.ts, ""),
    detail,
    target: strOr(raw.target, ""),
  };
}
function normPirGap(raw){
  if (!isObj(raw)) return null;
  const source = strOr(raw.source, ""), reason = strOr(raw.reason, "");
  const detail = strOr(raw.detail, "");
  if (!source && !reason && !detail) return null;
  return {
    source,
    collector: strOr(raw.collector, ""),
    state: strOr(raw.state, ""),
    reason,
    last_seen: strOr(raw.last_seen, ""),
    age_min: nullableInt(raw.age_min),
    threshold_min: nullableInt(raw.threshold_min),
    detail,
  };
}
function normPirIndicator(raw){
  if (!isObj(raw)) return null;
  const id = strOr(raw.id, "");
  if (!id) return null;
  return {
    id,
    title: strOr(raw.title, ""),
    kind: strOr(raw.kind, ""),
    domain: strOr(raw.domain, ""),
    status: normPirStatus(raw.status),
    classification: normPirClass(raw.classification),
    grade: normPirGrade(raw.grade),
    detail: strOr(raw.detail, ""),
    requires: strList(raw.requires),
    evidence: (Array.isArray(raw.evidence) ? raw.evidence : []).map(normPirEvidence).filter(Boolean),
    evidence_at: strOr(raw.evidence_at, ""),
    collection_gaps: (Array.isArray(raw.collection_gaps) ? raw.collection_gaps : []).map(normPirGap).filter(Boolean),
  };
}
function normPirSir(raw){
  if (!isObj(raw)) return null;
  const id = strOr(raw.id, "");
  if (!id) return null;
  return {
    id,
    title: strOr(raw.title, ""),
    question: strOr(raw.question, ""),
    status: normPirStatus(raw.status),
    classification: normPirClass(raw.classification),
    grade: normPirGrade(raw.grade),
    indicators: (Array.isArray(raw.indicators) ? raw.indicators : []).map(normPirIndicator).filter(Boolean),
  };
}
function normPir(raw){
  if (!isObj(raw)) return null;
  const id = strOr(raw.id, "");
  if (!id) return null;
  return {
    id,
    priority: clampInt(raw.priority, 1, 99, 99),
    title: strOr(raw.title, ""),
    question: strOr(raw.question, ""),
    status: normPirStatus(raw.status),
    classification: normPirClass(raw.classification),
    checked_at: strOr(raw.checked_at, ""),
    grade: normPirGrade(raw.grade),
    evidence_line: strOr(raw.evidence_line, ""),
    supporting: strList(raw.supporting),
    evidence: (Array.isArray(raw.evidence) ? raw.evidence : []).map(normPirEvidence).filter(Boolean),
    collection_gaps: (Array.isArray(raw.collection_gaps) ? raw.collection_gaps : []).map(normPirGap).filter(Boolean),
    elevated: raw.elevated === true,
    elevation_ids: strList(raw.elevation_ids),
    sirs: (Array.isArray(raw.sirs) ? raw.sirs : []).map(normPirSir).filter(Boolean),
  };
}
function normPirElevation(raw){
  if (!isObj(raw)) return null;
  const id = strOr(raw.id, "");
  if (!id) return null;
  const basis = (Array.isArray(raw.basis) ? raw.basis : []).map((row) => {
    if (!isObj(row)) return null;
    const indicatorId = strOr(row.indicator_id, "");
    if (!indicatorId) return null;
    return {
      indicator_id: indicatorId,
      pir_id: strOr(row.pir_id, ""),
      domain: strOr(row.domain, ""),
      evidence_at: strOr(row.evidence_at, ""),
      grade: normPirGrade(row.grade),
      evidence: (Array.isArray(row.evidence) ? row.evidence : []).map(normPirEvidence).filter(Boolean),
    };
  }).filter(Boolean);
  return {
    id,
    classification: normPirClass(raw.classification),
    window_min: clampInt(raw.window_min, 0, 100000, 0),
    domains: strList(raw.domains),
    indicator_ids: strList(raw.indicator_ids),
    pir_ids: strList(raw.pir_ids),
    first_at: strOr(raw.first_at, ""),
    last_at: strOr(raw.last_at, ""),
    basis,
    detail: strOr(raw.detail, ""),
  };
}
function normPirAlert(raw){
  if (!isObj(raw)) return null;
  const source = strOr(raw.source, "");
  if (!source) return null;
  return {
    kind: strOr(raw.kind, "").trim().toUpperCase() || "SENSOR_SILENT",
    status: normPirStatus(raw.status),
    classification: normPirClass(raw.classification),
    source_type: strOr(raw.source_type, ""),
    source,
    collector: strOr(raw.collector, ""),
    domain: strOr(raw.domain, ""),
    state: strOr(raw.state, "").trim().toLowerCase() || "unknown",
    last_seen: strOr(raw.last_seen, ""),
    age_min: nullableInt(raw.age_min),
    threshold_min: nullableInt(raw.threshold_min),
    detail: strOr(raw.detail, ""),
    grade: normPirGrade(raw.grade),
  };
}
function normPirDisSide(raw){
  if (!isObj(raw)) return null;
  const source = strOr(raw.source, ""), collector = strOr(raw.collector, "");
  const claim = strOr(raw.claim, "");
  if (!source && !collector && !claim) return null;
  let evidence = [];
  if (Array.isArray(raw.evidence)) evidence = raw.evidence.map(normPirEvidence).filter(Boolean);
  else if (isObj(raw.evidence)){ const ev = normPirEvidence(raw.evidence); if (ev) evidence = [ev]; }
  return {
    source, collector, claim,
    observed: strOr(raw.observed, ""),
    ts: strOr(raw.ts, ""),
    grade: normPirGrade(raw.grade),
    evidence,
  };
}
function normPirDisagreement(raw){
  if (!isObj(raw)) return null;
  const id = strOr(raw.id, "");
  if (!id) return null;
  return {
    id,
    type: strOr(raw.type, "").trim().toUpperCase() || "DISAGREEMENT",
    classification: normPirClass(raw.classification),
    subject: strOr(raw.subject, ""),
    aspect: strOr(raw.aspect, ""),
    summary: strOr(raw.summary, ""),
    sides: (Array.isArray(raw.sides) ? raw.sides : []).map(normPirDisSide).filter(Boolean),
    note: strOr(raw.note, ""),
  };
}
function normPirSummary(raw, pirs, elevations, alerts, disagreements){
  const s = isObj(raw) ? raw : {};
  let indicators = 0, indYes = 0, indNo = 0, indUnknown = 0;
  for (const p of pirs) for (const sir of p.sirs) for (const ind of sir.indicators){
    indicators++;
    if (ind.status === "YES") indYes++;
    else if (ind.status === "NO") indNo++;
    else indUnknown++;
  }
  return {
    pirs: intOr(s.pirs, pirs.length),
    yes: intOr(s.yes, pirs.filter((p) => p.status === "YES").length),
    no: intOr(s.no, pirs.filter((p) => p.status === "NO").length),
    unknown: intOr(s.unknown, pirs.filter((p) => p.status === "UNKNOWN").length),
    indicators: intOr(s.indicators, indicators),
    indicators_yes: intOr(s.indicators_yes, indYes),
    indicators_no: intOr(s.indicators_no, indNo),
    indicators_unknown: intOr(s.indicators_unknown, indUnknown),
    elevations: intOr(s.elevations, elevations.length),
    alerts: intOr(s.alerts, alerts.length),
    disagreements: intOr(s.disagreements, disagreements.length),
  };
}
function normPirReport(raw){
  const r = isObj(raw) ? raw : {};
  const pirs = (Array.isArray(r.pirs) ? r.pirs : []).map(normPir).filter(Boolean)
    .sort((a, b) => (a.priority - b.priority) || a.id.localeCompare(b.id));
  const elevations = (Array.isArray(r.elevations) ? r.elevations : []).map(normPirElevation).filter(Boolean)
    .sort((a, b) => a.first_at.localeCompare(b.first_at) || a.id.localeCompare(b.id));
  const alerts = (Array.isArray(r.alerts) ? r.alerts : []).map(normPirAlert).filter(Boolean);
  const disagreements = (Array.isArray(r.disagreements) ? r.disagreements : []).map(normPirDisagreement).filter(Boolean)
    .sort((a, b) => a.aspect.localeCompare(b.aspect) || a.subject.localeCompare(b.subject) || a.id.localeCompare(b.id));
  const summary = normPirSummary(r.summary, pirs, elevations, alerts, disagreements);
  const flag = r.present;
  const present = isObj(raw) && flag !== false && (flag === true || pirs.length > 0 || summary.pirs > 0);
  return {
    present,
    api: strOr(r.api, "watchpost-pir/1"),
    checked_at: strOr(r.checked_at, ""),
    board_generated_at: strOr(r.board_generated_at, ""),
    summary,
    pirs, elevations, alerts, disagreements,
    caveat: strOr(r.caveat, ""),
  };
}
const pirRaw = (WP && isObj(WP.pir)) ? WP.pir : null;
const pirReport = normPirReport(pirRaw);
function pirClassBadge(cls){
  const label = normPirClass(cls);
  return el("span", { class: "pir-class " + label.toLowerCase(), text: label });
}
function pirStatusBadge(status){
  const s = normPirStatus(status);
  return el("span", { class: "pir-status " + s.toLowerCase(), text: s });
}
function pirGradeChip(grade, prefix){
  const g = grade || normPirGrade(null);
  return el("span", { class: "pir-grade" + (g.graded ? " graded" : " ungraded"),
    title: "Admiralty grade " + g.label + (g.note ? " / " + g.note : ""),
    text: (prefix || "GRADE ") + g.label + (g.graded ? "" : " UNGRADED") });
}
function pirEvidenceRef(ev){
  const meta = [];
  if (ev.type) meta.push(ev.type.toUpperCase());
  if (ev.id) meta.push(ev.id);
  if (ev.target) meta.push("TARGET " + ev.target);
  if (ev.source) meta.push("SRC " + ev.source);
  if (ev.collector) meta.push("COLL " + ev.collector);
  if (ev.ts) meta.push(ev.ts);
  return el("div", { class: "pir-ev-ref" },
    el("span", { class: "pir-grade", text: ev.grade.label }),
    el("span", { class: "pir-ev-meta", text: meta.join(" / ") || "REFERENCE" }),
    ev.detail ? el("span", { class: "pir-ev-detail", text: ev.detail }) : null);
}
function pirGapRow(gap){
  const timing = [];
  if (gap.last_seen) timing.push("LAST SEEN " + gap.last_seen);
  if (gap.age_min !== null) timing.push("AGE " + gap.age_min + "M");
  if (gap.threshold_min !== null) timing.push("THRESHOLD " + gap.threshold_min + "M");
  return el("div", { class: "pir-gap" },
    el("span", { class: "pir-gap-state", text: (gap.state || gap.reason || "GAP").toUpperCase() }),
    el("span", { class: "pir-gap-source", text: (gap.source || "UNKNOWN") + " / " + (gap.collector || "UNKNOWN") }),
    gap.reason ? el("span", { class: "pir-gap-reason", text: gap.reason }) : null,
    timing.length ? el("span", { class: "pir-gap-timing", text: timing.join(" / ") }) : null,
    gap.detail ? el("span", { class: "pir-gap-detail", text: gap.detail }) : null);
}
function pirIndicatorRow(ind){
  const meta = [ind.domain || "UNKNOWN DOMAIN"];
  if (ind.kind) meta.push(ind.kind);
  return el("div", { class: "pir-ind" },
    el("div", { class: "pir-ind-head" },
      el("span", { class: "pir-ind-id", text: ind.id }),
      el("span", { class: "pir-ind-title", text: ind.title || ind.kind || "INDICATOR" }),
      pirStatusBadge(ind.status),
      pirGradeChip(ind.grade),
      el("span", { class: "pir-ind-meta", text: meta.join(" / ") })),
    ind.detail ? el("div", { class: "pir-ind-detail", text: ind.detail }) : null,
    el("div", { class: "pir-ind-meta2" },
      el("span", { text: "EVIDENCE " + ind.evidence.length }),
      ind.requires.length ? el("span", { text: "REQUIRES " + ind.requires.join(", ") }) : null,
      ind.evidence_at ? el("span", { text: "EVIDENCE AT " + ind.evidence_at }) : null,
      ind.collection_gaps.length ? el("span", { class: "pir-gap-count", text: "COLLECTION GAPS " + ind.collection_gaps.length }) : null),
    ...(ind.evidence.length ? ind.evidence.map(pirEvidenceRef) : []),
    ...(ind.collection_gaps.length ? ind.collection_gaps.map(pirGapRow) : []));
}
function pirSirBlock(sir){
  return el("div", { class: "pir-sir" },
    el("div", { class: "pir-sir-head" },
      el("span", { class: "pir-sir-id", text: sir.id }),
      el("span", { class: "pir-sir-title", text: sir.title || "SIR" }),
      pirStatusBadge(sir.status),
      pirGradeChip(sir.grade),
      pirClassBadge(sir.classification),
      el("span", { class: "pir-sir-count", text: sir.indicators.length + " IND" })),
    sir.question ? el("div", { class: "pir-sir-question", text: sir.question }) : null,
    ...(sir.indicators.length ? sir.indicators.map(pirIndicatorRow)
      : [el("div", { class: "pir-none", text: "NO INDICATORS DEFINED" })]));
}
function pirCard(p){
  const gapEls = p.collection_gaps.length ? p.collection_gaps.map(pirGapRow)
    : [el("div", { class: "pir-none", text: "NO COLLECTION GAPS" })];
  const evEls = p.evidence.length ? p.evidence.map(pirEvidenceRef)
    : [el("div", { class: "pir-none", text: "NO EVIDENCE REFS" })];
  return el("div", { class: "pir-card pir-" + p.status.toLowerCase() + (p.elevated ? " elevated" : "") },
    el("div", { class: "pir-head" },
      pirStatusBadge(p.status),
      el("span", { class: "pir-priority", text: "PRIORITY " + p.priority }),
      el("span", { class: "pir-id", text: p.id }),
      pirClassBadge(p.classification),
      p.elevated ? el("span", { class: "pir-elevated", text: "ELEVATED" }) : null,
      pirGradeChip(p.grade)),
    el("div", { class: "pir-title", text: p.title || p.id }),
    p.question ? el("div", { class: "pir-question", text: p.question }) : null,
    p.evidence_line ? el("div", { class: "pir-evidence-line", text: p.evidence_line }) : null,
    el("div", { class: "pir-meta" },
      p.checked_at ? el("span", { text: "CHECKED " + p.checked_at }) : null,
      el("span", { text: "SUPPORTING " + p.supporting.length }),
      p.elevated && p.elevation_ids.length ? el("span", { class: "pir-elev-ids",
        text: "ELEVATIONS " + p.elevation_ids.join(", ") }) : null),
    p.supporting.length ? el("div", { class: "pir-support" },
      el("span", { class: "pir-lbl", text: "SUPPORTING INDICATORS" }),
      ...p.supporting.map((id) => el("span", { class: "pir-support-tag", text: id }))) : null,
    el("div", { class: "pir-section" },
      el("div", { class: "pir-lbl", text: "COLLECTION GAPS (" + p.collection_gaps.length + ")" }),
      el("div", { class: "pir-gaps" }, ...gapEls)),
    el("div", { class: "pir-section" },
      el("div", { class: "pir-lbl", text: "EVIDENCE (" + p.evidence.length + ")" }),
      el("div", { class: "pir-ev-list" }, ...evEls)),
    el("div", { class: "pir-section" },
      el("div", { class: "pir-lbl", text: "SIRS AND INDICATORS (" + p.sirs.length + ")" }),
      el("div", { class: "pir-sirs" }, ...(p.sirs.length ? p.sirs.map(pirSirBlock)
        : [el("div", { class: "pir-none", text: "NO SIRS OR INDICATORS DEFINED" })]))));
}
function pirAlertRow(a){
  const ageText = a.age_min === null ? "AGE UNKNOWN" : "AGE " + a.age_min + "M" +
    (a.threshold_min !== null ? " / THRESHOLD " + a.threshold_min + "M" : "");
  return el("div", { class: "pir-alert-row" },
    el("div", { class: "pir-alert-head" },
      el("span", { class: "pir-alert-kind", text: a.kind }),
      pirStatusBadge(a.status),
      el("span", { class: "pir-alert-source", text: (a.source_type || "source").toUpperCase() + " " + a.source }),
      pirGradeChip(a.grade),
      el("span", { class: "pir-alert-state", text: a.state.toUpperCase() })),
    el("div", { class: "pir-alert-meta" },
      el("span", { text: "COLLECTOR " + (a.collector || "UNKNOWN") }),
      a.domain ? el("span", { text: "DOMAIN " + a.domain }) : null,
      el("span", { text: "LAST SEEN " + (a.last_seen || "NEVER") }),
      el("span", { text: ageText })),
    a.detail ? el("div", { class: "pir-alert-detail", text: a.detail }) : null);
}
function pirElevationCard(e){
  return el("div", { class: "pir-elevation" },
    el("div", { class: "pir-elv-head" },
      el("span", { class: "pir-elv-id", text: e.id }),
      pirClassBadge(e.classification),
      el("span", { class: "pir-elv-domains", text: e.domains.join(" + ") || "NO DOMAINS" }),
      el("span", { class: "pir-elv-window", text: "WINDOW " + e.window_min + "M" })),
    e.detail ? el("div", { class: "pir-elv-detail", text: e.detail }) : null,
    el("div", { class: "pir-elv-meta" },
      el("span", { text: "FIRST " + (e.first_at || "UNKNOWN") }),
      el("span", { text: "LAST " + (e.last_at || "UNKNOWN") }),
      el("span", { text: "PIRS " + (e.pir_ids.join(", ") || "NONE") })),
    el("div", { class: "pir-elv-basis-lbl", text: "BASIS" }),
    ...(e.basis.length ? e.basis.map((b) => el("div", { class: "pir-elv-basis" },
      el("span", { class: "pir-elv-ind", text: b.indicator_id }),
      el("span", { class: "pir-elv-pir", text: b.pir_id }),
      el("span", { class: "pir-elv-domain", text: b.domain }),
      pirGradeChip(b.grade),
      el("span", { text: "EVIDENCE " + b.evidence.length }),
      b.evidence_at ? el("span", { text: b.evidence_at }) : null,
      ...b.evidence.map(pirEvidenceRef))) : [el("div", { class: "pir-none", text: "NO BASIS ROWS" })]));
}
function pirDisagreementCard(d){
  const sideEls = d.sides.length ? d.sides.map((s) => el("div", { class: "pir-side" },
    el("div", { class: "pir-side-head" },
      el("span", { class: "pir-side-source", text: s.source || "UNKNOWN" }),
      el("span", { class: "pir-side-collector", text: s.collector || "UNKNOWN" }),
      el("span", { class: "pir-side-claim", text: s.claim || "NO CLAIM" }),
      pirGradeChip(s.grade),
      s.ts ? el("span", { class: "pir-side-ts", text: s.ts }) : null),
    s.observed ? el("div", { class: "pir-side-observed", text: s.observed }) : null,
    ...s.evidence.map(pirEvidenceRef))) : [el("div", { class: "pir-none", text: "NO SIDES RECORDED" })];
  return el("div", { class: "pir-disagreement" },
    el("div", { class: "pir-dis-head" },
      el("span", { class: "pir-dis-id", text: d.id }),
      el("span", { class: "pir-dis-type", text: d.type }),
      pirClassBadge(d.classification),
      el("span", { class: "pir-dis-subject", text: d.subject }),
      el("span", { class: "pir-dis-aspect", text: d.aspect })),
    d.summary ? el("div", { class: "pir-dis-summary", text: d.summary }) : null,
    el("div", { class: "pir-sides-lbl", text: "BOTH SIDES SHOWN / NO AVERAGE OR RESOLUTION" }),
    ...sideEls,
    d.note ? el("div", { class: "pir-dis-note", text: d.note }) : null);
}
function pirGuardBanner(){
  const caveat = pirReport.caveat ||
    "Deterministic rule evaluation of stored Watchpost data. No accuracy or probability claim.";
  return el("div", { class: "pir-guard", role: "note" },
    el("span", { class: "pir-badge", text: "DETERMINISTIC INFERENCE" }),
    el("span", { class: "pir-guard-item", text: "NO PROBABILITY OR ACCURACY CLAIM" }),
    el("span", { class: "pir-caveat", text: caveat }));
}
function viewPir(v){
  if (!pirReport.present){
    v.append(el("div", { class: "panel pir-panel" },
      el("div", { class: "plabel" }, "PIR AND I&W", el("span", { class: "r", text: "NO PIR CONFIG" })),
      el("div", { class: "empty" },
        el("div", { class: "empty-title", text: "NO PIR CONFIG" }),
        el("div", { class: "empty-sub",
          text: "Add feeds/pirs.json, then run python3 tools/pir.py validate and rebuild board.json with board.py. PIRs are deterministic inference over stored data, with no probability or accuracy claim." }))));
    return;
  }
  v.append(pirGuardBanner());
  const s = pirReport.summary;
  const kpi = (k, val, cls, sub) => el("div", { class: "kpi pir-kpi" },
    el("div", { class: "k", text: k }),
    el("div", { class: "v " + (cls || ""), text: val }),
    el("div", { class: "s", text: sub }));
  v.append(el("div", { class: "kpis pir-kpis" },
    kpi("PIRS", String(s.pirs), "", "configured PIRs"),
    kpi("YES", String(s.yes), s.yes ? "crit" : "", "PIRs with a tripped indicator"),
    kpi("NO", String(s.no), "", "PIRs clear on fresh sources"),
    kpi("UNKNOWN", String(s.unknown), s.unknown ? "warn" : "", "PIRs blocked by collection gaps"),
    kpi("INDICATORS", String(s.indicators), "", "across all SIRs"),
    kpi("IND YES", String(s.indicators_yes), s.indicators_yes ? "warn" : "", "tripped indicators"),
    kpi("IND NO", String(s.indicators_no), "", "clear indicators"),
    kpi("IND UNKNOWN", String(s.indicators_unknown), s.indicators_unknown ? "warn" : "", "indicators with gaps"),
    kpi("ALERTS", String(s.alerts), s.alerts ? "crit" : "", "SENSOR_SILENT alerts"),
    kpi("ELEVATIONS", String(s.elevations), s.elevations ? "warn" : "", "cross-domain elevations"),
    kpi("DISAGREEMENTS", String(s.disagreements), s.disagreements ? "warn" : "", "conflicting claims")));
  v.append(el("div", { class: "panel pir-list-panel" },
    el("div", { class: "plabel" }, "PIRS",
      el("span", { class: "r", text: pirReport.pirs.length + " PIRS / PRIORITY ORDER" })),
    pirReport.pirs.length ? el("div", { class: "pad pir-cards" }, ...pirReport.pirs.map(pirCard))
      : el("div", { class: "empty" },
          el("div", { class: "empty-title", text: "NO PIRS CONFIGURED" }),
          el("div", { class: "empty-sub", text: "Add PIRs to feeds/pirs.json and run python3 tools/pir.py validate." }))));
  v.append(el("div", { class: "panel pir-alerts-panel" },
    el("div", { class: "plabel" }, "SENSOR_SILENT ALERTS",
      el("span", { class: "r", text: pirReport.alerts.length + " ALERTS" })),
    pirReport.alerts.length ? el("div", { class: "pad pir-alerts" }, ...pirReport.alerts.map(pirAlertRow))
      : el("div", { class: "empty", text: "NO SENSOR_SILENT ALERTS" })));
  v.append(el("div", { class: "panel pir-elev-panel" },
    el("div", { class: "plabel" }, "CROSS-DOMAIN ELEVATIONS",
      el("span", { class: "r", text: pirReport.elevations.length + " ELEVATIONS" })),
    pirReport.elevations.length ? el("div", { class: "pad pir-elevations" }, ...pirReport.elevations.map(pirElevationCard))
      : el("div", { class: "empty", text: "NO CROSS-DOMAIN ELEVATIONS" })));
  v.append(el("div", { class: "panel pir-dis-panel" },
    el("div", { class: "plabel" }, "DISAGREEMENTS",
      el("span", { class: "r", text: pirReport.disagreements.length + " DISAGREEMENTS" })),
    pirReport.disagreements.length ? el("div", { class: "pad pir-disagreements" }, ...pirReport.disagreements.map(pirDisagreementCard))
      : el("div", { class: "empty", text: "NO DISAGREEMENTS" })));
}

/* ---------------- Footprint ---------------- */
const FP_DECL_KEYS = ["emails", "phones", "handles", "domains", "identifiers", "accounts", "devices", "locations", "nameservers"];
function normFpDeclCounts(raw){
  const src = isObj(raw) ? raw : {};
  const out = {};
  for (const key of FP_DECL_KEYS) out[key] = intOr(src[key], 0);
  return out;
}
function normFpNumMap(raw, limit){
  const out = {};
  if (!isObj(raw)) return out;
  const keys = Object.keys(raw).sort().slice(0, limit || 32);
  for (const key of keys){
    if (typeof raw[key] === "number" && isFinite(raw[key])) out[String(key)] = intOr(raw[key], 0);
  }
  return out;
}
function normFootprintPrincipal(raw){
  if (!isObj(raw)) return null;
  const id = strOr(raw.id, "");
  if (!id) return null;
  return {
    id,
    kind: strOr(raw.kind, ""),
    role: strOr(raw.role, ""),
    name: strOr(raw.name, ""),
    compartments: strList(raw.compartments),
    consent: strOr(raw.consent, ""),
    consent_source: strOr(raw.consent_source, ""),
    declared_at: strOr(raw.declared_at, ""),
    source: strOr(raw.source, ""),
    declaration_counts: normFpDeclCounts(raw.declaration_counts),
  };
}
function normFootprintBridge(raw){
  if (!isObj(raw)) return null;
  const id = strOr(raw.id, ""), nodeId = strOr(raw.node_id, "");
  if (!id && !nodeId) return null;
  return {
    id: id || nodeId,
    node_id: nodeId,
    node_kind: strOr(raw.node_kind, ""),
    subtype: strOr(raw.subtype, ""),
    value: strOr(raw.value, ""),
    compartments: strList(raw.compartments),
    principals: strList(raw.principals),
    label: strOr(raw.label, "").trim().toUpperCase() || "CORRELATED",
    basis: strOr(raw.basis, ""),
    evidence_count: countOr(raw.evidence, 0),
  };
}
function normFootprintObservation(raw){
  if (!isObj(raw)) return null;
  const id = strOr(raw.id, "");
  if (!id) return null;
  const label = strOr(raw.label, "").trim().toUpperCase();
  return {
    id,
    lens: strOr(raw.lens, ""),
    rule: strOr(raw.rule, ""),
    label: label || "INFERRED",
    title: strOr(raw.title, ""),
    summary: strOr(raw.summary, ""),
    basis: strOr(raw.basis, ""),
    evidence: strList(raw.evidence),
  };
}
function normFootprintLens(raw){
  if (!isObj(raw)) return null;
  const id = strOr(raw.id, "");
  if (!id) return null;
  const observations = (Array.isArray(raw.observations) ? raw.observations : [])
    .map(normFootprintObservation).filter(Boolean);
  return {
    id,
    name: strOr(raw.name, ""),
    description: strOr(raw.description, ""),
    scope: strOr(raw.scope, ""),
    authority: strOr(raw.authority, ""),
    limits: strOr(raw.limits, ""),
    observation_count: countOr(raw.observation_count, observations.length),
    observations,
  };
}
function normFootprintSummary(raw, principals, bridges, lenses){
  const s = isObj(raw) ? raw : {};
  let fallbackObs = 0;
  const lensByIdFallback = {};
  for (const lens of lenses){
    fallbackObs += lens.observation_count;
    lensByIdFallback[lens.id] = lens.observation_count;
  }
  const bridgeBySubtype = normFpNumMap(s.bridge_by_subtype, 32);
  if (!Object.keys(bridgeBySubtype).length){
    for (const b of bridges) bridgeBySubtype[b.subtype] = (bridgeBySubtype[b.subtype] || 0) + 1;
  }
  const lensById = normFpNumMap(s.lens_by_id, 32);
  if (!Object.keys(lensById).length) Object.assign(lensById, lensByIdFallback);
  return {
    principals: intOr(s.principals, principals.length),
    compartments: intOr(s.compartments, 0),
    nodes: intOr(s.nodes, 0),
    edges: intOr(s.edges, 0),
    findings: intOr(s.findings, 0),
    bridges: intOr(s.bridges, bridges.length),
    bridge_by_subtype: bridgeBySubtype,
    mobile_contacts: intOr(s.mobile_contacts, 0),
    mobile_catalog_matches: intOr(s.mobile_catalog_matches, 0),
    mobile_background_repeats: intOr(s.mobile_background_repeats, 0),
    purchase_rows: intOr(s.purchase_rows, 0),
    purchase_observations: intOr(s.purchase_observations, 0),
    purchase_travel_windows: intOr(s.purchase_travel_windows, 0),
    purchase_cadences: intOr(s.purchase_cadences, 0),
    purchase_security_stack: intOr(s.purchase_security_stack, 0),
    lens_observations: intOr(s.lens_observations, fallbackObs),
    lens_by_id: lensById,
    nodes_by_kind: normFpNumMap(s.nodes_by_kind, 32),
  };
}
function normFootprintShareable(raw){
  const src = isObj(raw) ? raw : {};
  const countsSrc = isObj(src.counts) ? src.counts : {};
  const counts = {};
  for (const key of Object.keys(countsSrc).sort().slice(0, 32)){
    if (typeof countsSrc[key] === "number" && isFinite(countsSrc[key])) counts[key] = intOr(countsSrc[key], 0);
  }
  return {
    api: strOr(src.api, ""),
    generated_at: strOr(src.generated_at, ""),
    counts,
    caveat: strOr(src.caveat, ""),
  };
}
function normFootprintReport(raw){
  const r = isObj(raw) ? raw : {};
  const principals = (Array.isArray(r.principals) ? r.principals : []).map(normFootprintPrincipal).filter(Boolean);
  const bridges = (Array.isArray(r.bridges) ? r.bridges : []).map(normFootprintBridge).filter(Boolean)
    .sort((a, b) => a.subtype.localeCompare(b.subtype) || a.node_id.localeCompare(b.node_id) || a.id.localeCompare(b.id));
  const lenses = (Array.isArray(r.lenses) ? r.lenses : []).map(normFootprintLens).filter(Boolean);
  const present = isObj(raw) && r.present !== false && principals.length > 0;
  return {
    present,
    api: strOr(r.api, "watchpost-footprint/1"),
    generated_at: strOr(r.generated_at, ""),
    caveat: strOr(r.caveat, ""),
    summary: normFootprintSummary(r.summary, principals, bridges, lenses),
    shareable: normFootprintShareable(r.shareable),
    principals, bridges, lenses,
  };
}
const footprintRaw = (WP && isObj(WP.footprint)) ? WP.footprint : null;
const footprintReport = normFootprintReport(footprintRaw);
function fpMapText(map){
  const keys = Object.keys(map || {}).sort();
  if (!keys.length) return "NONE";
  return keys.map((k) => k + " " + map[k]).join(" / ");
}
function fpDeclText(counts){
  const parts = [];
  for (const key of FP_DECL_KEYS) if (counts[key]) parts.push(key + " " + counts[key]);
  return parts.length ? parts.join(" / ") : "NONE";
}
function fpKpi(k, val, cls, sub){
  return el("div", { class: "kpi fp-kpi" },
    el("div", { class: "k", text: k }),
    el("div", { class: "v " + (cls || ""), text: val }),
    el("div", { class: "s", text: sub }));
}
function fpBridgeRow(b){
  return el("tr", { class: "fp-bridge-row" },
    el("td", {}, el("span", { class: "fp-bridge-label", text: b.label })),
    el("td", {}, el("span", { class: "fp-bridge-subtype", text: b.subtype || "-" })),
    el("td", { class: "fp-bridge-value", text: b.value || "-" }),
    el("td", { text: b.compartments.join(", ") || "-" }),
    el("td", { text: b.principals.join(", ") || "-" }),
    el("td", { class: "fp-bridge-basis", text: b.basis || "-" }),
    el("td", { text: String(b.evidence_count) }));
}
function fpPrincipalRow(p){
  const consent = p.consent ? p.consent + (p.consent_source ? " / " + p.consent_source : "") :
    (p.consent_source || "-");
  const source = p.source ? p.source + (p.declared_at ? " / " + p.declared_at : "") :
    (p.declared_at || "-");
  return el("tr", { class: "fp-principal-row" },
    el("td", {}, el("span", { class: "fp-principal-id", text: p.id })),
    el("td", { text: p.kind || "-" }),
    el("td", { text: p.role || "-" }),
    el("td", { text: p.name || "-" }),
    el("td", { text: p.compartments.join(", ") || "-" }),
    el("td", { text: consent }),
    el("td", { text: source }),
    el("td", { class: "fp-principal-counts", text: fpDeclText(p.declaration_counts) }));
}
function fpObservationRow(obs){
  return el("div", { class: "fp-obs" },
    el("div", { class: "fp-obs-head" },
      el("span", { class: "fp-obs-label " + obs.label.toLowerCase(), text: obs.label }),
      el("span", { class: "fp-obs-rule", text: obs.rule }),
      el("span", { class: "fp-obs-id", text: obs.id }),
      el("span", { class: "fp-obs-title", text: obs.title })),
    obs.summary ? el("div", { class: "fp-obs-summary", text: obs.summary }) : null,
    obs.basis ? el("div", { class: "fp-obs-basis", text: "BASIS " + obs.basis }) : null,
    el("div", { class: "fp-obs-evidence",
      text: "EVIDENCE " + obs.evidence.length + " / " + (obs.evidence.join(", ") || "NONE") }));
}
function fpLensCard(lens){
  return el("div", { class: "fp-lens" },
    el("div", { class: "fp-lens-head" },
      el("span", { class: "fp-lens-name", text: lens.name || lens.id }),
      el("span", { class: "fp-lens-id", text: lens.id }),
      el("span", { class: "fp-lens-count", text: lens.observation_count + " OBS" })),
    lens.description ? el("div", { class: "fp-lens-desc", text: lens.description }) : null,
    el("div", { class: "fp-lens-meta" },
      el("div", { class: "fp-lens-meta-row" },
        el("span", { class: "fp-meta-lbl", text: "SCOPE" }),
        el("span", { class: "fp-meta-val", text: lens.scope || "-" })),
      el("div", { class: "fp-lens-meta-row" },
        el("span", { class: "fp-meta-lbl", text: "AUTHORITY" }),
        el("span", { class: "fp-meta-val", text: lens.authority || "-" })),
      el("div", { class: "fp-lens-meta-row" },
        el("span", { class: "fp-meta-lbl", text: "LIMITS" }),
        el("span", { class: "fp-meta-val", text: lens.limits || "-" }))),
    el("div", { class: "fp-obs-list" }, ...(lens.observations.length ? lens.observations.map(fpObservationRow)
      : [el("div", { class: "fp-obs-empty", text: "NO OBSERVATIONS FOR THIS LENS" })])));
}
function viewFootprint(v){
  if (!footprintReport.present){
    v.append(el("div", { class: "panel fp-panel" },
      el("div", { class: "plabel" }, "DIGITAL FOOTPRINT", el("span", { class: "r", text: "NO FOOTPRINT PRINCIPALS" })),
      el("div", { class: "empty" },
        el("div", { class: "empty-title", text: "NO FOOTPRINT PRINCIPALS" }),
        el("div", { class: "empty-sub",
          text: "Declare consented principals in feeds/principals.csv, then run python3 tools/footprint.py validate and rebuild board.json with board.py. Footprint uses local files only and never searches public records." }))));
    return;
  }
  const fp = footprintReport;
  const s = fp.summary;
  v.append(el("div", { class: "fp-guard", role: "note" },
    el("span", { class: "fp-badge", text: "CONSENTED PRINCIPALS ONLY" }),
    el("span", { class: "fp-badge", text: "LOCAL FILES ONLY" }),
    el("span", { class: "fp-caveat",
      text: fp.caveat || "Local declared and imported records only. Labels are deterministic classifications, not probabilities or accuracy claims." })));
  v.append(el("div", { class: "kpis fp-kpis" },
    fpKpi("PRINCIPALS", String(s.principals), "", "consented principals"),
    fpKpi("COMPARTMENTS", String(s.compartments), "", "declared compartments"),
    fpKpi("NODES", String(s.nodes), "", "graph nodes"),
    fpKpi("EDGES", String(s.edges), "", "graph edges"),
    fpKpi("FINDINGS", String(s.findings), "", "graph findings"),
    fpKpi("BRIDGES", String(s.bridges), s.bridges ? "warn" : "", fpMapText(s.bridge_by_subtype)),
    fpKpi("LENS OBS", String(s.lens_observations), s.lens_observations ? "warn" : "", fpMapText(s.lens_by_id)),
    fpKpi("MOBILE CONTACTS", String(s.mobile_contacts), "",
      "catalog matches " + s.mobile_catalog_matches + " / background repeats " + s.mobile_background_repeats),
    fpKpi("PURCHASE ROWS", String(s.purchase_rows), "",
      "observations " + s.purchase_observations + " / travel windows " + s.purchase_travel_windows +
      " / cadences " + s.purchase_cadences + " / security stack " + s.purchase_security_stack)));
  v.append(el("div", { class: "panel fp-bridges-panel" },
    el("div", { class: "plabel" }, "COMPARTMENT BRIDGES",
      el("span", { class: "r", text: fp.bridges.length + " BRIDGES / CORRELATED" })),
    el("div", { class: "pad fp-hint", text: "RAW GRAPH VALUES ARE NOT RENDERED. BRIDGE ROWS SHOW DETECTED BRIDGES ONLY." }),
    fp.bridges.length ? el("div", { class: "fp-wrap" },
      el("table", { class: "fp-table fp-bridge-table" },
        el("thead", {}, el("tr", {}, ...["LABEL", "SUBTYPE", "VALUE", "COMPARTMENTS", "PRINCIPALS", "BASIS", "EVIDENCE"]
          .map((h) => el("th", {}, h)))),
        el("tbody", {}, ...fp.bridges.map(fpBridgeRow))))
      : el("div", { class: "empty" },
          el("div", { class: "empty-title", text: "NO BRIDGES DETECTED" }),
          el("div", { class: "empty-sub", text: "No shared declared value spans two or more compartments." }))));
  v.append(el("div", { class: "panel fp-principals-panel" },
    el("div", { class: "plabel" }, "CONSENTED PRINCIPALS",
      el("span", { class: "r", text: fp.principals.length + " PRINCIPALS / METADATA ONLY" })),
    el("div", { class: "pad fp-hint", text: "DECLARED VALUES ARE OMITTED. ONLY PRINCIPAL METADATA AND DECLARATION COUNTS ARE SHOWN." }),
    el("div", { class: "fp-wrap" },
      el("table", { class: "fp-table fp-principal-table" },
        el("thead", {}, el("tr", {}, ...["ID", "KIND", "ROLE", "NAME", "COMPARTMENTS", "CONSENT", "SOURCE", "DECLARED COUNTS"]
          .map((h) => el("th", {}, h)))),
        el("tbody", {}, ...fp.principals.map(fpPrincipalRow))))));
  const shareKeys = Object.keys(fp.shareable.counts).sort();
  v.append(el("div", { class: "panel fp-share-panel" },
    el("div", { class: "plabel" }, "SHAREABLE SUMMARY",
      el("span", { class: "r", text: shareKeys.length + " COUNTS" })),
    shareKeys.length ? el("div", { class: "fp-wrap" },
      el("table", { class: "fp-table fp-share-table" },
        el("thead", {}, el("tr", {}, el("th", {}, "FIELD"), el("th", {}, "COUNT"))),
        el("tbody", {}, ...shareKeys.map((key) => el("tr", {},
          el("td", {}, el("span", { class: "fp-share-key", text: key })),
          el("td", { class: "fp-share-count", text: String(fp.shareable.counts[key]) }))))))
      : el("div", { class: "empty", text: "NO SHAREABLE COUNTS" }),
    fp.shareable.caveat ? el("div", { class: "pad fp-share-caveat", text: fp.shareable.caveat }) : null));
  v.append(el("div", { class: "panel fp-lenses-panel" },
    el("div", { class: "plabel" }, "ADVERSARY LENSES",
      el("span", { class: "r", text: fp.lenses.length + " LENSES / " + fp.summary.lens_observations + " OBSERVATIONS" })),
    fp.lenses.length ? el("div", { class: "pad fp-lenses" }, ...fp.lenses.map(fpLensCard))
      : el("div", { class: "empty" },
          el("div", { class: "empty-title", text: "NO LENSES CONFIGURED" }),
          el("div", { class: "empty-sub", text: "Run python3 tools/footprint.py report --root . to evaluate the footprint lenses." }))));
}

/* ---------------- Geospatial and CoT ---------------- */
const COT_COMMANDS = [
  "python3 tools/cot.py export --root . --out data/cot.xml",
  "python3 tools/cot.py import --input data/cot.xml --source cot",
  "python3 tools/cot.py export --root . --kind assets --out assets.xml",
];
function normCotAsset(raw){
  if (!isObj(raw)) return null;
  const uid = strOr(raw.uid, "");
  if (!uid) return null;
  return {
    uid,
    asset_id: strOr(raw.asset_id, ""),
    name: strOr(raw.name, ""),
    kind: strOr(raw.kind, ""),
    criticality: clampInt(raw.criticality, 0, 5, 0),
    location: strOr(raw.location, ""),
    lat: nullableNum(raw.lat),
    lon: nullableNum(raw.lon),
  };
}
function normCotItem(raw){
  if (!isObj(raw)) return null;
  const uid = strOr(raw.uid, "");
  if (!uid) return null;
  const cls = strOr(raw.classification, "").trim().toUpperCase();
  const allowed = ["OBSERVED", "CORRELATED", "INFERRED", "SIMULATED"];
  return {
    uid,
    id: strOr(raw.id, ""),
    src: strOr(raw.src, ""),
    dom: strOr(raw.dom, ""),
    cat: strOr(raw.cat, ""),
    title: strOr(raw.title, ""),
    time: strOr(raw.time, ""),
    lat: nullableNum(raw.lat),
    lon: nullableNum(raw.lon),
    classification: allowed.includes(cls) ? cls : "OBSERVED",
  };
}
function normCotReport(raw){
  const r = isObj(raw) ? raw : {};
  const assets = (Array.isArray(r.assets) ? r.assets : []).map(normCotAsset).filter(Boolean);
  const publicItems = (Array.isArray(r.public_items) ? r.public_items : []).map(normCotItem).filter(Boolean);
  const flag = r.present;
  const present = isObj(raw) && flag !== false && (flag === true || r.api === "watchpost-cot/1" ||
    assets.length > 0 || publicItems.length > 0 ||
    intOr(r.exportable_items, 0) > 0 || intOr(r.exportable_assets, 0) > 0);
  return {
    present,
    api: strOr(r.api, "watchpost-cot/1"),
    generated_at: strOr(r.generated_at, ""),
    exportable_items: intOr(r.exportable_items, publicItems.length),
    exportable_assets: intOr(r.exportable_assets, assets.length),
    private_items_skipped: intOr(r.private_items_skipped, 0),
    items_without_coords: intOr(r.items_without_coords, 0),
    assets_without_location: intOr(r.assets_without_location, 0),
    imported_records: intOr(r.imported_records, 0),
    source_configured: r.source_configured === true,
    source_id: strOr(r.source_id, "").trim() || "cot",
    assets,
    public_items: publicItems,
    caveat: strOr(r.caveat, ""),
  };
}
const cotRaw = (WP && isObj(WP.cot)) ? WP.cot : null;
const cotReport = normCotReport(cotRaw);
function cotKpi(k, val, cls, sub){
  return el("div", { class: "kpi cot-kpi" },
    el("div", { class: "k", text: k }),
    el("div", { class: "v " + (cls || ""), text: val }),
    el("div", { class: "s", text: sub }));
}
function cotCoords(lat, lon){
  if (lat === null || lon === null) return "NO COORDS";
  return lat.toFixed(5) + ", " + lon.toFixed(5);
}
function cotCommandsPanel(){
  return el("div", { class: "panel cot-cmd-panel" },
    el("div", { class: "plabel" }, "LOCAL COT COMMANDS",
      el("span", { class: "r", text: "TEXT ONLY / NO LINKS" })),
    el("div", { class: "pad cot-cmds" },
      ...COT_COMMANDS.map((cmd) => el("div", { class: "cot-cmd" },
        el("code", { class: "cot-cmd-text", text: cmd }))),
      el("div", { class: "cot-privacy",
        text: "Exported CoT files are sensitive. Private items are never exported." }),
      el("div", { class: "cot-scope",
        text: "THIS SLICE HAS NO MAP OVERLAY, NO PMTILES BASEMAP, NO TAK SERVER AND NO MESH TRANSPORT." })));
}
function viewCot(v){
  const cot = cotReport;
  if (!cotReport.present){
    v.append(el("div", { class: "panel cot-panel" },
      el("div", { class: "plabel" }, "GEOSPATIAL AND COT", el("span", { class: "r", text: "NO DATA" })),
      el("div", { class: "empty" },
        el("div", { class: "empty-title", text: "NO COT SLICE" }),
        el("div", { class: "empty-sub",
          text: "This board payload has no geospatial CoT slice. Rebuild board.json with board.py, then use the local export command shown below." }))));
    v.append(cotCommandsPanel());
    return;
  }
  v.append(el("div", { class: "cot-guard", role: "note" },
    el("span", { class: "cot-badge", text: "SENSITIVE EXPORT" }),
    el("span", { class: "cot-warning",
      text: "Exported CoT files are sensitive. Private items are never exported." }),
    el("span", { class: "cot-caveat",
      text: cot.caveat || "Local CoT export and import only. No map overlay, PMTiles basemap, TAK server or mesh transport." })));
  v.append(el("div", { class: "kpis cot-kpis" },
    cotKpi("EXPORTABLE ITEMS", String(cot.exportable_items), "", "public items with coordinates"),
    cotKpi("EXPORTABLE ASSETS", String(cot.exportable_assets), "", "public assets with location"),
    cotKpi("PRIVATE SKIPPED", String(cot.private_items_skipped), cot.private_items_skipped ? "warn" : "", "never exported"),
    cotKpi("ITEMS NO COORDS", String(cot.items_without_coords), cot.items_without_coords ? "warn" : "", "omitted from item export"),
    cotKpi("ASSETS NO LOCATION", String(cot.assets_without_location), cot.assets_without_location ? "warn" : "", "omitted from asset export"),
    cotKpi("IMPORTED RECORDS", String(cot.imported_records), "", "source " + cot.source_id),
    cotKpi("FEED " + cot.source_id.toUpperCase(), cot.source_configured ? "CONFIGURED" : "NOT CONFIGURED",
      cot.source_configured ? "ok" : "warn", "CoT import feed")));
  v.append(cotCommandsPanel());
  v.append(el("div", { class: "panel cot-cmd-panel" },
    el("div", { class: "plabel" }, "FEED STATUS", el("span", { class: "r", text: cot.api })),
    el("div", { class: "pad cot-cmds" },
      el("div", { class: "cot-feed" },
        el("span", { class: "cot-feed-item", text: "IMPORTED RECORDS " + cot.imported_records }),
        el("span", { class: "cot-feed-item",
          text: "FEED " + cot.source_id.toUpperCase() + " " + (cot.source_configured ? "CONFIGURED" : "NOT CONFIGURED") }),
        cot.generated_at ? el("span", { class: "cot-feed-item", text: "GENERATED " + cot.generated_at }) : null))));
  const assetTb = el("tbody");
  if (!cot.assets.length){
    assetTb.append(el("tr", {}, el("td", { colspan: 8 },
      el("span", { class: "cot-none", text: "NO EXPORTABLE ASSETS" }))));
  } else {
    for (const a of cot.assets){
      assetTb.append(el("tr", { class: "cot-asset-row" },
        el("td", { class: "cot-uid", text: a.uid }),
        el("td", { text: a.asset_id || "-" }),
        el("td", { text: a.name || "-" }),
        el("td", { text: a.kind || "-" }),
        el("td", { text: String(a.criticality) }),
        el("td", { text: a.location || "-" }),
        el("td", { text: a.lat === null ? "NONE" : a.lat.toFixed(5) }),
        el("td", { text: a.lon === null ? "NONE" : a.lon.toFixed(5) })));
    }
  }
  v.append(el("div", { class: "panel cot-assets-panel" },
    el("div", { class: "plabel" }, "EXPORTABLE ASSETS",
      el("span", { class: "r", text: cot.assets.length + " ASSETS" })),
    el("div", { class: "cot-wrap" },
      el("table", { class: "cot-table cot-asset-table" },
        el("thead", {}, el("tr", {}, ...["UID", "ASSET ID", "NAME", "KIND", "CRIT", "LOCATION", "LAT", "LON"]
          .map((h) => el("th", {}, h)))),
        assetTb))));
  const itemTb = el("tbody");
  if (!cot.public_items.length){
    itemTb.append(el("tr", {}, el("td", { colspan: 6 },
      el("span", { class: "cot-none", text: "NO PUBLIC ITEMS WITH COORDS" }))));
  } else {
    for (const it of cot.public_items){
      itemTb.append(el("tr", { class: "cot-item-row" },
        el("td", { class: "cot-time", text: it.time || "-" }),
        el("td", { class: "cot-uid", text: it.uid }),
        el("td", { text: it.src || "-" }),
        el("td", {}, el("div", { class: "cot-title", text: it.title || it.id || "-" }),
          it.id && it.id !== it.title ? el("div", { class: "cot-item-id", text: it.id }) : null),
        el("td", { class: "cot-coords", text: cotCoords(it.lat, it.lon) }),
        el("td", {}, el("span", { class: "cot-label " + it.classification.toLowerCase(), text: it.classification }))));
    }
  }
  v.append(el("div", { class: "panel cot-items-panel" },
    el("div", { class: "plabel" }, "PUBLIC ITEMS",
      el("span", { class: "r", text: cot.public_items.length + " ITEMS / COORDS REQUIRED" })),
    el("div", { class: "cot-wrap" },
      el("table", { class: "cot-table cot-item-table" },
        el("thead", {}, el("tr", {}, ...["TIME", "UID", "SRC", "TITLE", "COORDS", "LABEL"]
          .map((h) => el("th", {}, h)))),
        itemTb))));
}

const VIEWS = [
  ["ops", "OPS DECK", "M3 12h4l3-8 4 16 3-8h4"],
  ["map", "SITUATION", "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20M2 12h20M12 2c3 3 3 17 0 20M12 2c-3 3-3 17 0 20"],
  ["timeline", "CHRONOLOGY", "M4 6h16M4 12h10M4 18h16"],
  ["trends", "TRENDS", "M3 17l5-6 4 3 6-8M18 6h3v3"],
  ["actors", "ACTORS", "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8M4 21a8 8 0 0 1 16 0"],
  ["feeds", "FEEDS", "M4 11a9 9 0 0 1 9 9M4 4a16 16 0 0 1 16 16M4.5 19.5h.01"],
  ["status", "STATUS", "M12 3a9 9 0 1 0 .01 0M12 8v4l3 2"],
  ["archive", "ARCHIVE", "M3 7h18M5 7v13h14V7M9 11h6"],
  ["assets", "ASSETS", "M4 7l8-4 8 4v10l-8 4-8-4zM4 7l8 4 8-4M12 11v10"],
  ["hits", "HITS", "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10M12 11a1 1 0 1 0 0 2 1 1 0 0 0 0-2"],
  ["opsec", "OPSEC", "M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7zM12 8v5M12 16h.01"],
  ["verify", "VERIFY", "M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7zM8.5 12l2.5 2.5 4.5-4.5"],
  ["enrich", "ENRICH", "M4 19V5M4 19h16M8 15l3-4 3 2 4-6"],
  ["consequence", "CONSEQUENCE", "M3 10h4v4H3zM9 12l7-7h4M9 12l7 7h4M16 5a2 2 0 1 0 4 0 2 2 0 1 0-4 0M16 19a2 2 0 1 0 4 0 2 2 0 1 0-4 0"],
  ["memory", "MEMORY", "M12 3a4 4 0 0 0-4 4v1a3 3 0 0 0 0 6v1a4 4 0 0 0 8 0v-1a3 3 0 0 0 0-6V7a4 4 0 0 0-4-4M8 8h8M8 12h8M8 16h8"],
  ["backtest", "BACKTEST", "M3 12a9 9 0 1 0 3-6.7M3 4v5h5M12 7v5l3 2"],
  ["engagement", "ENGAGEMENTS", "M9 3h6v3H9zM7 5h10v16H7zM9.5 11h5M9.5 15h3"],
  ["federation", "FEDERATION", "M12 3v6M12 15v6M3 12h6M15 12h6M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6"],
  ["pir", "PIR / I&W", "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M12 7v10M7 12h10"],
  ["footprint", "FOOTPRINT", "M12 12a3 3 0 1 0 0-6 3 3 0 0 0 0 6M6 20c0-3 2.5-5 6-5s6 2 6 5M4 4h4M4 4v4"],
  ["cot", "GEOSPATIAL", "M12 21s7-6 7-11a7 7 0 1 0-14 0c0 5 7 11 7 11M12 10a2 2 0 1 0 0 4 2 2 0 0 0 0-4"],
];
function buildNav(){
  const n = $q("#nav"); n.textContent = "";
  const downCount = serviceStats().down;
  VIEWS.forEach(([id, label, d], i) => {
    let badge = null;
    if (id === "status" && downCount) badge = el("span", { class: "badge crit", text: downCount + " DOWN" });
    if (id === "feeds" && staleFeeds().length) badge = el("span", { class: "badge warn", text: staleFeeds().length + " STALE" });
    if (id === "assets" && correlations.length) badge = el("span", { class: "badge warn", text: correlations.length + " CORR" });
    if (id === "hits"){
      if (hitSummary.kev) badge = el("span", { class: "badge crit", text: hitSummary.kev + " KEV" });
      else if (hitsSorted.length) badge = el("span", { class: "badge warn", text: hitsSorted.length + " HITS" });
    }
    if (id === "opsec"){
      // summary.findings already includes cert_expired/cert_expiring/cert_error
      // findings, so adding certs_expired here would double-count.
      const expFind = exposureSummary.findings;
      if (expFind) badge = el("span", { class: "badge crit", text: expFind + " FIND" });
      else if (exposureSummary.certs_expiring) badge = el("span", { class: "badge warn", text: exposureSummary.certs_expiring + " WARN" });
    }
    if (id === "verify" && verifySummary.changes) badge = el("span", { class: "badge warn", text: verifySummary.changes + " CHG" });
    if (id === "enrich" && enrichSummary.with_exploits) badge = el("span", { class: "badge warn", text: enrichSummary.with_exploits + " XPL" });
    if (id === "consequence" && incidentSummary.count){
      const critInc = incidents.some((i) => i.critical_impacted > 0);
      badge = el("span", { class: "badge " + (critInc ? "crit" : "warn"), text: incidentSummary.count + " INC" });
    } else if (id === "consequence" && attackPaths.length) badge = el("span", { class: "badge warn", text: attackPaths.length + " PATH" });
    if (id === "memory"){
      const corrCount = memoryCorrections.length || memorySummary.corrections;
      if (memorySummary.mismatched) badge = el("span", { class: "badge warn", text: memorySummary.mismatched + " MISMATCH" });
      else if (corrCount) badge = el("span", { class: "badge warn", text: corrCount + " CORR" });
    }
    if (id === "backtest"){
      if (backtestSummary.mismatched) badge = el("span", { class: "badge warn", text: backtestSummary.mismatched + " MISMATCH" });
      else if (backtestSummary.skipped_lookahead) badge = el("span", { class: "badge warn", text: backtestSummary.skipped_lookahead + " SKIP" });
      else if (backtestComparisons.length) badge = el("span", { class: "badge warn", text: backtestComparisons.length + " CMP" });
    }
    if (id === "engagement" && engagementSummary.missed) badge = el("span", { class: "badge crit", text: engagementSummary.missed + " MISSED" });
    if (id === "pir" && pirReport.present){
      if (pirReport.summary.alerts) badge = el("span", { class: "badge crit", text: pirReport.summary.alerts + " ALERT" });
      else if (pirReport.summary.elevations) badge = el("span", { class: "badge warn", text: pirReport.summary.elevations + " ELV" });
      else if (pirReport.summary.disagreements) badge = el("span", { class: "badge warn", text: pirReport.summary.disagreements + " DIS" });
    }
    if (id === "footprint" && footprintReport.present){
      if (footprintReport.summary.bridges) badge = el("span", { class: "badge warn", text: footprintReport.summary.bridges + " BR" });
      else if (footprintReport.summary.lens_observations) badge = el("span", { class: "badge warn", text: footprintReport.summary.lens_observations + " OBS" });
    }
    const b = el("button", { "data-v": id, title: label }, el("span", { class: "num" }, pad(i + 1)), svgI(d),
      el("span", { class: "lbl", text: label }), badge);
    b.addEventListener("click", () => { location.hash = "#/" + id; route(); });
    n.append(b);
  });
  const wb = el("button", { "data-v": "wall", title: "Wall mode" }, el("span", { class: "num" }, "W"),
    svgI("M4 5h16v11H4zM9 20h6M12 16v4"), el("span", { class: "lbl", text: "WALL" }));
  wb.addEventListener("click", () => { location.hash = "#/wall"; route(); });
  n.append(wb);
  const rf = $q("#railfoot"); rf.textContent = "";
  rf.append(el("span", { class: staleFeeds().length ? "dn" : "up", text: "COLLECTOR " + (staleFeeds().length ? "WARN" : "ONLINE") }),
    el("span", { text: "BUILD #" + BUILD }),
    el("span", { text: "NODE " + NODE }));
}
function buildTop(){
  const r = $q("#readout"); r.textContent = "";
  const ring = el("svg", { id: "buildring", viewBox: "0 0 24 24" },
    el("circle", { class: "bg", cx: 12, cy: 12, r: 9.5 }),
    el("circle", { class: "fg", id: "ringfg", cx: 12, cy: 12, r: 9.5, transform: "rotate(-90 12 12)",
      "stroke-dasharray": (2 * Math.PI * 9.5).toFixed(2), "stroke-dashoffset": 0 }));
  r.append(
    el("div", { class: "rd" }, el("span", { class: "led", id: "rd-led" }), el("b", { text: "NEXT BUILD" }), el("b", { id: "rd-next", text: "15:00" })),
    ring,
    el("div", { class: "rd" }, el("b", { text: String(items.length) }), "ITEMS"),
    el("div", { class: "rd" }, el("b", { text: "14:51" })),
    el("b", { id: "rd-clock", text: "--:--:--", title: "click to toggle relative age", onclick(){ state.rel = !state.rel; render(); } }),
    el("button", { class: "chip", id: "themebtn", title: "cycle theme", onclick: cycleTheme, text: "THEME" }),
    el("span", { class: "demochip", text: WP ? "LIVE" : "NO DATA" }));
  const top = $q("#topbar");
  const crumbs = el("div", { id: "crumbs" }, "// ", el("b", { id: "crumb-view", text: "OPS DECK" }));
  const search = el("div", { id: "search" }, svgI("M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14M21 21l-5-5"),
    el("input", { id: "q", type: "text", placeholder: "FILTER ITEMS", "aria-label": "Filter items" }));
  search.querySelector("input").addEventListener("input", (e) => { state.q = e.target.value.trim(); render(); });
  const locchip = el("button", { id: "locchip", title: "cycle monitored location",
    onclick(){ state.locIdx = (state.locIdx + 1) % (locations.length + 1); render(); } });
  top.append(crumbs, search, tconChip(), locchip, r);
  updateLocChip();
}
function updateLocChip(){
  const c = $q("#locchip"); if (!c) return;
  c.textContent = "";
  c.append(document.createTextNode("LOC "), el("b", { text: loc() ? loc().id : "ALL" }));
}
const CRUMB = { ops: "OPS DECK", map: "SITUATION MAP", timeline: "CHRONOLOGY", trends: "TRENDS", actors: "ACTORS",
  feeds: "FEED REGISTRY", status: "STATUS", archive: "ARCHIVE", assets: "ASSET GRAPH",
  hits: "ASSET HITS", opsec: "OPSEC EXPOSURE", verify: "LOCAL VERIFY",
  enrich: "CVE ENRICHMENT",
  consequence: "CONSEQUENCE", memory: "OPERATIONAL MEMORY", backtest: "BACKTEST",
  engagement: "ENGAGEMENT JOURNAL",
  federation: "FEDERATION INBOX",
  pir: "PIR AND I&W", footprint: "DIGITAL FOOTPRINT", cot: "GEOSPATIAL AND COT",
  wall: "WALL" };
function route(){
  const id = (location.hash.replace(/^#\//, "") || "ops").split("?")[0];
  if (id === "wall"){ openWall(); location.hash = "#/wall"; document.querySelectorAll("#nav button").forEach((b) => b.classList.toggle("on", b.dataset.v === "wall")); return; }
  if (document.body.classList.contains("wall")) closeWall();
  const known = VIEWS.some((x) => x[0] === id);
  state.view = known ? id : "ops";
  document.querySelectorAll("#nav button").forEach((b) => b.classList.toggle("on", b.dataset.v === state.view));
  $q("#crumb-view").textContent = CRUMB[state.view];
  $q("#search").style.visibility = ["timeline", "archive", "map"].includes(state.view) ? "visible" : "hidden";
  render();
}
function render(){
  const v = $q("#view"); v.textContent = "";
  if (!WP){
    v.append(el("div", { class: "panel" },
      el("div", { class: "plabel" }, "NO PAYLOAD"),
      el("div", { class: "empty", text: "NO DATA // PAYLOAD MISSING" }),
      el("div", { class: "empty", text: "Generate this page with board.py so it carries board or wall data." })));
    v.classList.remove("in"); void v.offsetWidth; v.classList.add("in");
    return;
  }
  ({ ops: viewOps, map: viewMap, timeline: viewTimeline, trends: viewTrends, actors: viewActors,
    feeds: viewFeeds, status: viewStatus, archive: viewArchive, assets: viewAssets,
    hits: viewHits,
    opsec: viewOpsec, verify: viewVerify, enrich: viewEnrich,
    consequence: viewConsequence, memory: viewMemory, backtest: viewBacktest,
    engagement: viewEngagement,
    federation: viewFederation,
    pir: viewPir, footprint: viewFootprint, cot: viewCot }[state.view] || viewOps)(v);
  v.classList.remove("in"); void v.offsetWidth; v.classList.add("in");
  updateLocChip();
}
function tickClock(){
  const c = $q("#rd-clock"); if (!c) return;
  const d = new Date();
  c.textContent = pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds());
  state.buildLeft--;
  if (state.buildLeft <= 0){ state.buildLeft = 900; const l = $q("#rd-led"); if (l){ l.classList.add("warn"); setTimeout(() => l.classList.remove("warn"), 1500); } }
  const mm = Math.floor(state.buildLeft / 60), ss = state.buildLeft % 60;
  const nx = $q("#rd-next"); if (nx) nx.textContent = mm + ":" + pad(ss);
  const rf = $q("#ringfg"); if (rf) rf.setAttribute("stroke-dashoffset", String((2 * Math.PI * 9.5) * (1 - state.buildLeft / 900)));
}
document.addEventListener("keydown", (e) => {
  if (WALL_ONLY) return;
  if (e.key === "Escape"){ const b = $q("#boot"); if (b && !b.classList.contains("gone")){ killBoot(); return; }
    if (document.body.classList.contains("wall")) closeWall(); return; }
  if (e.target.tagName === "INPUT" || e.target.tagName === "SELECT") return;
  if (e.key === "/"){ e.preventDefault(); const q = $q("#q"); if (q) q.focus(); return; }
  if (e.key.toLowerCase() === "w"){ location.hash = "#/wall"; route(); return; }
  const i = parseInt(e.key, 10);
  if (i >= 1 && i <= VIEWS.length){ location.hash = "#/" + VIEWS[i - 1][0]; route(); }
});

/* ---------------- boot ---------------- */
const BOOT_LINES = ["watchpost // post-01", "link ....... local", "collectors . 6 ok", "payload ..... board.json", "render ...... ok"];
function killBoot(){ const b = $q("#boot"); if (!b) return; b.classList.add("gone"); setTimeout(() => b.remove(), 600); }
function runBoot(){
  const b = $q("#boot"); if (!b) return;
  b.addEventListener("click", killBoot);
  const cur = el("span", { class: "cur" });
  let i = 0;
  const step = setInterval(() => {
    if (i >= BOOT_LINES.length){ clearInterval(step); setTimeout(killBoot, 450); return; }
    i++;
    b.textContent = "";
    for (const k of BOOT_LINES.slice(0, i)){
      const s = el("span", { text: k.slice(0, k.length - 2) });
      s.append(el("span", { class: "ok", text: k.slice(-2) }));
      b.append(s);
    }
    b.append(cur);
  }, 260);
}
function initTheme(){
  const urlTheme = (location.search.match(/theme=(\w+)/) || [])[1];
  let saved = null;
  try { saved = localStorage.getItem("wp-theme"); } catch (e) {}
  applyTheme(THEMES.includes(urlTheme) ? urlTheme : (THEMES.includes(saved) ? saved : "deck"));
}
if (WALL_ONLY){
  initTheme();
  const boot = $q("#boot"); if (boot) boot.remove();
  document.body.classList.add("wall", "wallonly");
  if (WP) openWall();
  else {
    render();
    const w = $q("#wall"); w.textContent = "";
    w.append(el("div", { class: "scene" }, el("div", { class: "empty", text: "NO DATA // PAYLOAD MISSING" })));
  }
} else {
  buildNav(); buildTop(); route();
  initTheme();
  if (matchMedia("(prefers-reduced-motion: reduce)").matches || /noboot/.test(location.search)) killBoot();
  else runBoot();
  setInterval(tickClock, 1000); tickClock();
}
