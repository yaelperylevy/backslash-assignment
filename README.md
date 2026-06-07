# Graph Query API

A typed, extensible REST API for querying directed service-dependency graphs. Built to answer security-focused questions: which paths start from a public entry point, which terminate at a data sink, and which pass through a vulnerable node?

---

## Table of Contents

- [Problem Statement](#problem-statement)
- [Architecture](#architecture)
- [Getting Started](#getting-started)
- [API Reference](#api-reference)
- [Design Decisions](#design-decisions)
- [Testing Strategy](#testing-strategy)
- [Extending the API](#extending-the-api)

---

## Problem Statement

Given a JSON graph of microservices and cloud infrastructure, answer:

1. **Exposure** — which routes originate from a publicly reachable service?
2. **Data flow** — which routes terminate at a database or SQL sink?
3. **Risk** — which routes pass through a service with a known vulnerability?
4. **Attack paths** — which routes satisfy all three conditions simultaneously?

---

## Architecture

```
src/
├── app.ts                  # Express app factory (graph injected — testable)
├── index.ts                # Entry point: loads JSON, starts server
├── graph.ts                # Graph class: adjacency list + DFS traversal
├── types.ts                # Shared TypeScript interfaces
└── routes/
    ├── nodesRouter.ts      # Node lookup with composable filter map
    └── routesRouter.ts     # Path queries via nested sub-routers
```

**Data flow:**

```
JSON file ──► Graph (in-memory adjacency list)
                │
                ├── nodesRouter  ──► /api/nodes
                └── routesRouter ──► /api/routes
```

The `Graph` class is the only stateful object. Both routers receive it via constructor injection, which keeps the HTTP layer thin and makes the graph logic independently testable.

---

## Getting Started

**Prerequisites:** Node.js 18+

```bash
npm install

# development (watch mode)
npm run dev

# production build
npm run build && npm start

# tests
npm test
```

The server starts on `http://localhost:3000` by default. Override with `PORT=8080 npm start`.

---

## API Reference

### Nodes

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/nodes` | List all nodes. Supports query filters (see below). |
| `GET` | `/api/nodes/:name` | Single node with its direct neighbours. |
| `GET` | `/api/health` | Liveness check — returns node count. |

**Node filters** — combinable as AND:

| Param | Example | Description |
|-------|---------|-------------|
| `kind` | `?kind=service` | Filter by node kind (`service`, `rds`, `sql`, `sqs`, …) |
| `publicExposed` | `?publicExposed=true` | Filter by public exposure flag |
| `language` | `?language=java` | Filter by implementation language |

```bash
# All publicly exposed Java services
GET /api/nodes?kind=service&publicExposed=true&language=java
```

### Routes (graph traversal)

All route endpoints return `{ count: number, paths: PathInfo[] }`.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/routes/from/public` | All terminal paths originating at a `publicExposed: true` node |
| `GET` | `/api/routes/to/sink` | All paths that terminate at an `rds` or `sql` node |
| `GET` | `/api/routes/with/vulnerability` | All paths passing through at least one vulnerable node |
| `GET` | `/api/routes/attack/paths` | Intersection: public entry → vulnerable node(s) → sink |

**PathInfo shape:**

```typescript
{
  path: string[];           // ordered node names
  length: number;           // path.length
  startsFromPublic: boolean;
  endsAtSink: boolean;
  vulnerabilities: Array<{
    node: string;
    details: Vulnerability[];
  }>;
}
```

---

## Design Decisions

### 1. DFS with visited-set cycle detection

The traversal collects all terminal paths from a given start node. A `Set<string>` of visited names is threaded through each DFS branch and backtracked on return, making the algorithm both cycle-safe and correct for DAGs without needing a pre-pass.

```
A → B → C(sink)
      → D
```
Produces two paths: `[A, B, C]` and `[A, B, D]`.

### 2. Composable node filter map

Adding a new query filter to `GET /api/nodes` is a single-line change:

```typescript
// nodesRouter.ts
const QUERY_FILTERS: Record<string, NodeFilter> = {
  kind:          (v) => (n) => n.kind === v,
  publicExposed: (v) => (n) => !!n.publicExposed === (v === 'true'),
  language:      (v) => (n) => n.language === v,
  // add here ↓
  hasVulnerabilities: (v) => (n) => (v === 'true') === ((n.vulnerabilities?.length ?? 0) > 0),
};
```

The loop in the handler picks up any registered param automatically; no `if/else` chain to update.

### 3. Nested sub-routers for extensible route paths

Each query dimension (`from`, `to`, `with`, `attack`) is its own Express `Router`, mounted at that prefix. Adding `/api/routes/from/private` is one line inside `fromRouter` with no structural changes:

```typescript
fromRouter.get('/public',  handler);
fromRouter.get('/private', handler); // ← new variant, zero friction
```

### 4. App factory for testability

`createApp(graph)` returns an Express app without calling `.listen()`. Tests inject a minimal in-memory graph and hit the HTTP layer with `supertest` — no ports opened, no file I/O:

```typescript
const app = createApp(new Graph(fixture));
await request(app).get('/api/routes/attack/paths');
```

---

## Testing Strategy

Tests are split across three files, each at a different level:

| File | Level | What it checks |
|------|-------|----------------|
| `graph.test.ts` | Unit | Graph class methods in isolation — DFS correctness, cycle safety, `PathInfo` fields, diamond graphs |
| `nodesRouter.test.ts` | HTTP integration | Filter composition, 404 handling, response shape |
| `routesRouter.test.ts` | HTTP integration | All four route endpoints, attack-path correctness, safe-graph edge case |

```bash
npm test          # run all
npm run test:watch  # watch mode during development
```

---

## Extending the API

### Add a new node filter

```typescript
// src/routes/nodesRouter.ts
severity: (v) => (n) =>
  (n.vulnerabilities ?? []).some(vuln => vuln.severity === v),
```

Usage: `GET /api/nodes?severity=high`

### Add a new route query

Example — paths from a specific node by name:

```typescript
// src/graph.ts
routesFromNode(name: string): PathInfo[] {
  const result: PathInfo[] = [];
  this.dfs(name, [name], new Set([name]), p => result.push(this.enrich(p)));
  return result;
}
```

```typescript
// src/routes/routesRouter.ts  (inside fromRouter)
fromRouter.get('/node/:name', (req, res) => {
  const paths = graph.routesFromNode(req.params.name);
  res.json({ count: paths.length, paths });
});
```

Usage: `GET /api/routes/from/node/auth-service`

### Add shortest-path between two nodes

The DFS currently collects all paths. A BFS variant would find the shortest:

```typescript
shortestPath(from: string, to: string): PathInfo | null {
  const queue: string[][] = [[from]];
  const visited = new Set([from]);
  while (queue.length) {
    const path = queue.shift()!;
    const current = path.at(-1)!;
    if (current === to) return this.enrich(path);
    for (const next of (this.adj.get(current) ?? [])) {
      if (!visited.has(next)) {
        visited.add(next);
        queue.push([...path, next]);
      }
    }
  }
  return null;
}
```

Usage: `GET /api/routes/shortest?from=frontend&to=db`

### Add severity filtering to route queries

Pass a `minSeverity` query param and filter `PathInfo.vulnerabilities` client-side, or add a graph method that only matches paths where a vulnerability meets the threshold:

```typescript
routesWithSeverity(minSeverity: 'low' | 'medium' | 'high'): PathInfo[]
```

### Hot-reload the graph

Watch the JSON file with `fs.watch` and rebuild the `Graph` instance on change — no server restart needed:

```typescript
fs.watch(DATA_PATH, () => {
  graph = new Graph(JSON.parse(fs.readFileSync(DATA_PATH, 'utf-8')));
});
```
