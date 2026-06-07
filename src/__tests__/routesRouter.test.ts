import { describe, expect, test } from '@jest/globals';
import request from 'supertest';
import { createApp } from '../app';
import { Graph } from '../graph';
import { GraphData, PathInfo } from '../types';

// ─── fixture ──────────────────────────────────────────────────────────────
//
//  frontend(public) ──► auth(vuln) ──► db(rds)
//  gateway(public)  ──► queue(sqs)
//  internal         ──► db(rds)

const data: GraphData = {
  nodes: [
    { name: 'frontend', kind: 'service', publicExposed: true },
    { name: 'gateway',  kind: 'service', publicExposed: true },
    { name: 'auth',     kind: 'service', publicExposed: false,
      vulnerabilities: [{ file: 'Auth.java', severity: 'high', message: 'SQLi', metadata: { cwe: 'CWE-89' } }] },
    { name: 'internal', kind: 'service', publicExposed: false },
    { name: 'db',       kind: 'rds' },
    { name: 'queue',    kind: 'sql' },
  ],
  edges: [
    { from: 'frontend', to: ['auth'] },
    { from: 'auth',     to: ['db'] },
    { from: 'gateway',  to: ['queue'] },
    { from: 'internal', to: ['db'] },
  ],
};

const app = createApp(new Graph(data));

// ─── shared shape assertion ────────────────────────────────────────────────

function assertPathShape(body: { count: number; paths: PathInfo[] }) {
  expect(typeof body.count).toBe('number');
  expect(Array.isArray(body.paths)).toBe(true);
  expect(body.count).toBe(body.paths.length);
  for (const p of body.paths) {
    expect(Array.isArray(p.path)).toBe(true);
    expect(typeof p.length).toBe('number');
    expect(typeof p.startsFromPublic).toBe('boolean');
    expect(typeof p.endsAtSink).toBe('boolean');
    expect(Array.isArray(p.vulnerabilities)).toBe(true);
  }
}

// ─── GET /api/routes/from/public ─────────────────────────────────────────

describe('GET /api/routes/from/public', () => {
  test('returns 200 with correct response shape', async () => {
    const res = await request(app).get('/api/routes/from/public');
    expect(res.status).toBe(200);
    assertPathShape(res.body);
  });

  test('every path starts from a public node', async () => {
    const { body } = await request(app).get('/api/routes/from/public');
    expect(body.paths.every((p: PathInfo) => p.startsFromPublic)).toBe(true);
  });

  test('includes expected paths from frontier nodes', async () => {
    const { body } = await request(app).get('/api/routes/from/public');
    const pathStrings: string[] = body.paths.map((p: PathInfo) => p.path.join('→'));
    expect(pathStrings).toContain('frontend→auth→db');
    expect(pathStrings).toContain('gateway→queue');
  });
});

// ─── GET /api/routes/to/sink ──────────────────────────────────────────────

describe('GET /api/routes/to/sink', () => {
  test('returns 200 with correct response shape', async () => {
    const res = await request(app).get('/api/routes/to/sink');
    expect(res.status).toBe(200);
    assertPathShape(res.body);
  });

  test('every path ends at a sink', async () => {
    const { body } = await request(app).get('/api/routes/to/sink');
    expect(body.paths.every((p: PathInfo) => p.endsAtSink)).toBe(true);
  });

  test('finds both rds and sqs sinks', async () => {
    const { body } = await request(app).get('/api/routes/to/sink');
    const terminals: string[] = body.paths.map((p: PathInfo) => p.path.at(-1));
    expect(terminals).toContain('db');
    expect(terminals).toContain('queue');
  });

  test('path length field matches actual path array length', async () => {
    const { body } = await request(app).get('/api/routes/to/sink');
    body.paths.forEach((p: PathInfo) => {
      expect(p.length).toBe(p.path.length);
    });
  });
});

// ─── GET /api/routes/with/vulnerability ──────────────────────────────────

describe('GET /api/routes/with/vulnerability', () => {
  test('returns 200 with correct response shape', async () => {
    const res = await request(app).get('/api/routes/with/vulnerability');
    expect(res.status).toBe(200);
    assertPathShape(res.body);
  });

  test('every path carries at least one vulnerability entry', async () => {
    const { body } = await request(app).get('/api/routes/with/vulnerability');
    expect(body.paths.every((p: PathInfo) => p.vulnerabilities.length > 0)).toBe(true);
  });

  test('vulnerability entry contains node name and details array', async () => {
    const { body } = await request(app).get('/api/routes/with/vulnerability');
    const hit = body.paths[0].vulnerabilities[0];
    expect(typeof hit.node).toBe('string');
    expect(Array.isArray(hit.details)).toBe(true);
    expect(hit.details[0]).toMatchObject({ severity: 'high', message: 'SQLi' });
  });
});

// ─── GET /api/routes/attack/paths ────────────────────────────────────────

describe('GET /api/routes/attack/paths', () => {
  test('returns 200 with correct response shape', async () => {
    const res = await request(app).get('/api/routes/attack/paths');
    expect(res.status).toBe(200);
    assertPathShape(res.body);
  });

  test('returns the complete public → vuln → sink chain', async () => {
    const { body } = await request(app).get('/api/routes/attack/paths');
    expect(body.count).toBe(1);
    expect(body.paths[0].path).toEqual(['frontend', 'auth', 'db']);
    expect(body.paths[0].startsFromPublic).toBe(true);
    expect(body.paths[0].endsAtSink).toBe(true);
    expect(body.paths[0].vulnerabilities[0].node).toBe('auth');
  });

  test('gateway→queue path is absent (no vulnerability on that chain)', async () => {
    const { body } = await request(app).get('/api/routes/attack/paths');
    const hasGateway = body.paths.some((p: PathInfo) => p.path[0] === 'gateway');
    expect(hasGateway).toBe(false);
  });
});

// ─── graph with no attack paths returns empty ─────────────────────────────

describe('attack/paths on a safe graph', () => {
  const safeData: GraphData = {
    nodes: [
      { name: 'pub', kind: 'service', publicExposed: true },
      { name: 'db',  kind: 'rds' },
    ],
    edges: [{ from: 'pub', to: ['db'] }],
  };
  const safeApp = createApp(new Graph(safeData));

  test('returns count 0 and empty paths array', async () => {
    const { body } = await request(safeApp).get('/api/routes/attack/paths');
    expect(body.count).toBe(0);
    expect(body.paths).toHaveLength(0);
  });
});
