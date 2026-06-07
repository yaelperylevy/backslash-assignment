import { describe, expect, test } from '@jest/globals';
import request from 'supertest';
import { createApp } from '../app';
import { Graph } from '../graph';
import { GraphData } from '../types';

// ─── fixture ──────────────────────────────────────────────────────────────

const data: GraphData = {
  nodes: [
    { name: 'frontend',   kind: 'service', language: 'typescript', publicExposed: true },
    { name: 'auth',       kind: 'service', language: 'java',       publicExposed: false,
      vulnerabilities: [{ file: 'Auth.java', severity: 'high', message: 'SQLi', metadata: { cwe: 'CWE-89' } }] },
    { name: 'db',         kind: 'rds',     metadata: { cloud: 'AWS' } },
    { name: 'queue',      kind: 'sqs',     metadata: { cloud: 'AWS' } },
  ],
  edges: [
    { from: 'frontend', to: ['auth'] },
    { from: 'auth',     to: ['db'] },
  ],
};

const app = createApp(new Graph(data));

// ─── GET /api/nodes ────────────────────────────────────────────────────────

describe('GET /api/nodes', () => {
  test('returns all nodes with count', async () => {
    const res = await request(app).get('/api/nodes');
    expect(res.status).toBe(200);
    expect(res.body.count).toBe(4);
    expect(res.body.nodes).toHaveLength(4);
  });

  test('filters by kind=service', async () => {
    const res = await request(app).get('/api/nodes?kind=service');
    expect(res.status).toBe(200);
    expect(res.body.nodes.every((n: { kind: string }) => n.kind === 'service')).toBe(true);
    expect(res.body.count).toBe(2);
  });

  test('filters by kind=rds returns only rds nodes', async () => {
    const res = await request(app).get('/api/nodes?kind=rds');
    expect(res.body.nodes.map((n: { name: string }) => n.name)).toEqual(['db']);
  });

  test('filters by publicExposed=true', async () => {
    const res = await request(app).get('/api/nodes?publicExposed=true');
    expect(res.body.nodes.every((n: { publicExposed: boolean }) => n.publicExposed === true)).toBe(true);
    expect(res.body.count).toBe(1);
  });

  test('filters by publicExposed=false', async () => {
    const res = await request(app).get('/api/nodes?publicExposed=false');
    expect(res.body.nodes.every((n: { publicExposed?: boolean }) => !n.publicExposed)).toBe(true);
  });

  test('filters by language=java', async () => {
    const res = await request(app).get('/api/nodes?language=java');
    expect(res.body.nodes.map((n: { name: string }) => n.name)).toEqual(['auth']);
  });

  test('composes multiple filters as AND (kind + publicExposed)', async () => {
    const res = await request(app).get('/api/nodes?kind=service&publicExposed=true');
    expect(res.body.count).toBe(1);
    expect(res.body.nodes[0].name).toBe('frontend');
  });

  test('unrecognised query param is silently ignored', async () => {
    const res = await request(app).get('/api/nodes?unknown=value');
    expect(res.status).toBe(200);
    expect(res.body.count).toBe(4);
  });

  test('returns empty nodes array when no node matches the filter', async () => {
    const res = await request(app).get('/api/nodes?kind=lambda');
    expect(res.status).toBe(200);
    expect(res.body.count).toBe(0);
    expect(res.body.nodes).toHaveLength(0);
  });
});

// ─── GET /api/nodes/:name ──────────────────────────────────────────────────

describe('GET /api/nodes/:name', () => {
  test('returns the node and its neighbours', async () => {
    const res = await request(app).get('/api/nodes/frontend');
    expect(res.status).toBe(200);
    expect(res.body.node.name).toBe('frontend');
    expect(res.body.neighbors.map((n: { name: string }) => n.name)).toContain('auth');
  });

  test('neighbour list is empty for a leaf node', async () => {
    const res = await request(app).get('/api/nodes/db');
    expect(res.status).toBe(200);
    expect(res.body.neighbors).toHaveLength(0);
  });

  test('returns 404 for an unknown node name', async () => {
    const res = await request(app).get('/api/nodes/nonexistent');
    expect(res.status).toBe(404);
    expect(res.body.error).toMatch(/nonexistent/);
  });
});

// ─── GET /api/health ──────────────────────────────────────────────────────

describe('GET /api/health', () => {
  test('returns status ok and correct node count', async () => {
    const res = await request(app).get('/api/health');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ status: 'ok', nodeCount: 4 });
  });
});
