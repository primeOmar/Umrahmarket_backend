// In-memory stand-in for the supabase-js query builder, covering just the
// surface the PesaPal / accounting code uses. No network, no real database.
//
// Supported: from(t).select/insert/update/upsert/delete, eq/neq/in/gte/lte/not(col,'is',null),
// order, range, limit, single, maybeSingle, and rpc(). Embedded joins
// `package:packages(...)` / `package:package_id(...)` / `package:packages!inner(...)`
// and the nested `agent:profiles!...(...)` are resolved from the in-memory
// tables. Unique constraints are enforced per table (Postgres code 23505).

let idSeq = 0;
const nextId = () => `00000000-0000-4000-8000-${String(++idSeq).padStart(12, '0')}`;
const clone = (v) => (v === undefined ? v : structuredClone(v));

export function createFakeSupabase() {
  const tables = {};
  // Column defaults as in the live schema (read-only check, 2026-12-07).
  const COLUMN_DEFAULTS = { payments: { disbursed: false, receipt_generated: false, currency: 'KES' } };
  const UNIQUE_DEFAULTS = { bookings: ['payment_id'], payout_requests: ['idempotency_key'], payment_financials: ['payment_id'] };
  const unique = structuredClone(UNIQUE_DEFAULTS);
  const rpcHandlers = {};
  const insertErrors = {};   // table → error object returned by every insert (fault injection)
  const selectErrors = {};   // table → error object returned by every select (e.g. table not migrated yet)
  const log = [];

  const table = (name) => (tables[name] ??= []);

  function hydrate(row, cols) {
    const out = clone(row);
    if (/package:(packages|package_id)/.test(cols || '')) {
      const pkg = table('packages').find((p) => p.id === row.package_id) || null;
      out.package = pkg ? clone(pkg) : null;
      if (out.package && /agent:profiles/.test(cols)) {
        out.package.agent = clone(table('profiles').find((p) => p.id === out.package.created_by) || null);
      }
    }
    return out;
  }

  function readPath(row, col) {
    if (col.includes('->>')) {           // JSON text field, e.g. metadata->>reference
      const [c, k] = col.split('->>');
      const v = row[c]?.[k];
      return v == null ? v : String(v);
    }
    if (!col.includes('.')) return row[col];
    const [rel, field] = col.split('.');
    const key = rel === 'packages' ? 'package' : rel;
    return row[key]?.[field];
  }

  function matches(row, filters) {
    return filters.every(({ op, col, val }) => {
      const v = readPath(row, col);
      switch (op) {
        case 'eq':  return v === val;
        case 'neq': return v !== val;
        case 'in':  return val.includes(v);
        case 'gte': return v != null && v >= val;
        case 'lte': return v != null && v <= val;
        case 'lt':  return v != null && v < val;
        case 'ilike': return new RegExp(`^${String(val).replace(/\\([%_\\])/g, '$1').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, 'i').test(String(v ?? '')); // exact, any case
        case 'isnull': return v === null || v === undefined;
        case 'notnull': return v !== null && v !== undefined;
        default: throw new Error(`fakeSupabase: unsupported filter ${op}`);
      }
    });
  }

  class Query {
    constructor(name) {
      this.name = name;
      this.op = 'select';
      this.cols = '*';
      this.filters = [];
      this.returning = false;
    }
    select(cols = '*', opts = {}) {
      if (opts?.count) this.countOpts = opts;
      if (this.op === 'select') this.cols = cols; else { this.returning = true; this.cols = cols; }
      return this;
    }
    insert(payload) { this.op = 'insert'; this.payload = payload; return this; }
    update(payload) { this.op = 'update'; this.payload = payload; return this; }
    upsert(payload, opts = {}) { this.op = 'upsert'; this.payload = payload; this.upsertOpts = opts; return this; }
    delete() { this.op = 'delete'; return this; }
    // PostgREST or() strings are not evaluated here (no row is filtered out);
    // tests that depend on or() semantics must seed rows accordingly.
    or(expr) { this.orFilters = [...(this.orFilters || []), expr]; return this; }
    eq(col, val)  { this.filters.push({ op: 'eq', col, val }); return this; }
    ilike(col, val) { this.filters.push({ op: 'ilike', col, val }); return this; }
    neq(col, val) { this.filters.push({ op: 'neq', col, val }); return this; }
    in(col, val)  { this.filters.push({ op: 'in', col, val }); return this; }
    gte(col, val) { this.filters.push({ op: 'gte', col, val }); return this; }
    lte(col, val) { this.filters.push({ op: 'lte', col, val }); return this; }
    lt(col, val)  { this.filters.push({ op: 'lt', col, val }); return this; }
    is(col, val) {
      if (val === null) { this.filters.push({ op: 'isnull', col }); return this; }
      throw new Error(`fakeSupabase: unsupported is(${col}, ${val})`);
    }
    not(col, op, val) {
      if (op === 'is' && val === null) { this.filters.push({ op: 'notnull', col }); return this; }
      throw new Error(`fakeSupabase: unsupported not(${col}, ${op})`);
    }
    order(col, { ascending = true } = {}) { this.orderBy = { col, ascending }; return this; }
    range(a, b) { this.rangeArgs = [a, b]; return this; }
    limit(n) { this.limitN = n; return this; }
    single() { this.mode = 'single'; return this; }
    maybeSingle() { this.mode = 'maybe'; return this; }
    then(resolve, reject) {
      try { resolve(this.execute()); } catch (e) { reject(e); }
    }

    shape(rows) {
      if (this.mode === 'single') {
        if (rows.length !== 1) return { data: null, error: { code: 'PGRST116', message: `expected 1 row, got ${rows.length}` } };
        return { data: rows[0], error: null };
      }
      if (this.mode === 'maybe') {
        if (rows.length > 1) return { data: null, error: { code: 'PGRST116', message: 'multiple rows returned' } };
        return { data: rows[0] ?? null, error: null };
      }
      return { data: rows, error: null };
    }

    execute() {
      log.push({ table: this.name, op: this.op, filters: this.filters, payload: clone(this.payload) });
      const rows = table(this.name);

      if (this.op === 'select') {
        if (selectErrors[this.name]) return { data: null, error: selectErrors[this.name] };
        let out = rows.map((r) => hydrate(r, this.cols));
        if (/!inner/.test(this.cols)) out = out.filter((r) => r.package);
        out = out.filter((r) => matches(r, this.filters));
        if (this.orderBy) {
          const { col, ascending } = this.orderBy;
          out.sort((a, b) => (a[col] === b[col] ? 0 : (a[col] > b[col] ? 1 : -1) * (ascending ? 1 : -1)));
        }
        if (this.rangeArgs) out = out.slice(this.rangeArgs[0], this.rangeArgs[1] + 1);
        if (this.limitN != null) out = out.slice(0, this.limitN);
        // select(cols, { count: 'exact', head: true }) → count only.
        if (this.countOpts) return { data: this.countOpts.head ? null : out, error: null, count: out.length };
        return this.shape(out);
      }

      if (this.op === 'insert' || this.op === 'upsert') {
        if (insertErrors[this.name]) return { data: null, error: insertErrors[this.name] };
        const list = Array.isArray(this.payload) ? this.payload : [this.payload];
        const inserted = [];
        for (const raw of list) {
          const row = { id: nextId(), created_at: new Date().toISOString(), ...clone(COLUMN_DEFAULTS[this.name] || {}), ...clone(raw) };
          const dupCol = (unique[this.name] || []).find(
            (c) => row[c] != null && rows.some((r) => r[c] === row[c]),
          );
          if (dupCol) {
            if (this.op === 'upsert' && this.upsertOpts?.ignoreDuplicates) continue;
            return { data: null, error: { code: '23505', message: `duplicate key value violates unique constraint (${this.name}.${dupCol})` } };
          }
          rows.push(row);
          inserted.push(row);
        }
        if (!this.returning) return { data: null, error: null };
        return this.shape(inserted.map((r) => hydrate(r, this.cols)));
      }

      if (this.op === 'update') {
        const hit = rows.filter((r) => matches(r, this.filters));
        for (const r of hit) Object.assign(r, clone(this.payload));
        if (!this.returning) return { data: null, error: null, count: hit.length };
        return this.shape(hit.map((r) => hydrate(r, this.cols)));
      }

      if (this.op === 'delete') {
        const hit = rows.filter((r) => matches(r, this.filters));
        for (const r of hit) rows.splice(rows.indexOf(r), 1);
        if (!this.returning) return { data: null, error: null, count: hit.length };
        return this.shape(hit.map((r) => hydrate(r, this.cols)));
      }

      throw new Error(`fakeSupabase: unsupported op ${this.op}`);
    }
  }

  return {
    tables,
    unique,
    insertErrors,
    selectErrors,
    log,
    table,
    reset() {
      for (const k of Object.keys(tables)) delete tables[k];
      for (const k of Object.keys(rpcHandlers)) delete rpcHandlers[k];
      for (const k of Object.keys(insertErrors)) delete insertErrors[k];
      for (const k of Object.keys(selectErrors)) delete selectErrors[k];
      for (const k of Object.keys(unique)) delete unique[k];
      Object.assign(unique, structuredClone(UNIQUE_DEFAULTS));
      log.length = 0;
    },
    onRpc(name, fn) { rpcHandlers[name] = fn; },
    client: {
      from: (name) => new Query(name),
      rpc: async (name, args) => {
        log.push({ rpc: name, args: clone(args) });
        const fn = rpcHandlers[name];
        if (!fn) return { data: null, error: { message: `no fake rpc ${name}` } };
        return fn(args);
      },
    },
  };
}
