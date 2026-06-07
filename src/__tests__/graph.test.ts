import { describe, expect, test } from '@jest/globals';
import { Graph } from '../graph';
import { GraphData, Vulnerability } from '../types';

// ─── shared fixture helpers ────────────────────────────────────────────────

const vuln: Vulnerability[] = [
  {
    file: 'src/Service.java',
    severity: 'high',
    message: 'SQL injection via string concat',
    metadata: { cwe: 'CWE-89' },
  },
];

function paths(g: Graph, method: 'routesFromPublic' | 'routesToSink' | 'routesWithVulnerability' | 'attackPaths') {
  return g[method]().map(p => p.path.join('→'));
}

// ─── node lookup ──────────────────────────────────────────────────────────

describe('getNode / getAllNodes / getNeighbors', () => {
  const data: GraphData = {
    nodes: [
      { name: 'A', kind: 'service', publicExposed: true },
      { name: 'B', kind: 'service', vulnerabilities: vuln },
      { name: 'C', kind: 'rds' },
    ],
    edges: [{ from: 'A', to: ['B', 'C'] }],
  };
  const graph = new Graph(data);

  test('getAllNodes returns every node', () => {
    expect(graph.getAllNodes()).toHaveLength(3);
    expect(graph.getAllNodes().map(n => n.name)).toEqual(
      expect.arrayContaining(['A', 'B', 'C'])
    );
  });

  test('getNode returns the correct node', () => {
    expect(graph.getNode('B')).toMatchObject({ name: 'B', kind: 'service' });
  });

  test('getNode returns undefined for an unknown name', () => {
    expect(graph.getNode('X')).toBeUndefined();
  });

  test('getNeighbors returns direct successors as Node objects', () => {
    const names = graph.getNeighbors('A').map(n => n.name);
    expect(names).toEqual(['B', 'C']);
  });

  test('getNeighbors returns empty array for a leaf node', () => {
    expect(graph.getNeighbors('C')).toHaveLength(0);
  });

  test('getNeighbors silently skips edges pointing to undefined nodes', () => {
    const sparse: GraphData = {
      nodes: [{ name: 'A', kind: 'service' }],
      edges: [{ from: 'A', to: ['ghost'] }],
    };
    expect(new Graph(sparse).getNeighbors('A')).toHaveLength(0);
  });
});

// ─── routesFromPublic ─────────────────────────────────────────────────────

describe('routesFromPublic', () => {
  //  A(public) ──► B(vuln) ──► C(rds)
  //                        ──► D
  //  E(public, no outgoing edges)
  const data: GraphData = {
    nodes: [
      { name: 'A', kind: 'service', publicExposed: true },
      { name: 'B', kind: 'service', vulnerabilities: vuln },
      { name: 'C', kind: 'rds' },
      { name: 'D', kind: 'service' },
      { name: 'E', kind: 'service', publicExposed: true },
    ],
    edges: [
      { from: 'A', to: ['B'] },
      { from: 'B', to: ['C', 'D'] },
    ],
  };
  const graph = new Graph(data);
  const result = graph.routesFromPublic();

  test('every returned path starts from a public node', () => {
    expect(result.length).toBeGreaterThan(0);
    expect(result.every(p => p.startsFromPublic)).toBe(true);
  });

  test('finds all terminal paths reachable from a public entry', () => {
    expect(paths(graph, 'routesFromPublic')).toEqual(
      expect.arrayContaining(['A→B→C', 'A→B→D'])
    );
  });

  test('a public node with no outgoing edges produces no paths', () => {
    expect(result.filter(p => p.path[0] === 'E')).toHaveLength(0);
  });

  test('correctly sets endsAtSink on each path', () => {
    const toC = result.find(p => p.path.at(-1) === 'C');
    const toD = result.find(p => p.path.at(-1) === 'D');
    expect(toC?.endsAtSink).toBe(true);
    expect(toD?.endsAtSink).toBe(false);
  });

  test('carries vulnerability metadata from intermediate nodes', () => {
    const withB = result.filter(p => p.path.includes('B'));
    expect(withB.length).toBeGreaterThan(0);
    withB.forEach(p => {
      expect(p.vulnerabilities).toHaveLength(1);
      expect(p.vulnerabilities[0].node).toBe('B');
      expect(p.vulnerabilities[0].details[0].severity).toBe('high');
    });
  });

  test('paths without vulnerable nodes have empty vulnerabilities array', () => {
    const clean: GraphData = {
      nodes: [
        { name: 'P', kind: 'service', publicExposed: true },
        { name: 'Q', kind: 'service' },
      ],
      edges: [{ from: 'P', to: ['Q'] }],
    };
    const p = new Graph(clean).routesFromPublic();
    expect(p[0].vulnerabilities).toHaveLength(0);
  });
});

// ─── routesToSink ─────────────────────────────────────────────────────────

describe('routesToSink', () => {
  //  A(public) ──► B(vuln) ──► C(rds)
  //  D ──────────────────────► C(rds)
  //  B also accepts string-style `to` in edge below
  const data: GraphData = {
    nodes: [
      { name: 'A', kind: 'service', publicExposed: true },
      { name: 'B', kind: 'service', vulnerabilities: vuln },
      { name: 'C', kind: 'rds' },
      { name: 'D', kind: 'service' },
    ],
    edges: [
      { from: 'A', to: 'B' },       // string `to`, not array
      { from: 'B', to: ['C'] },
      { from: 'D', to: ['C'] },
    ],
  };
  const graph = new Graph(data);
  const result = graph.routesToSink();

  test('every returned path terminates at a sink', () => {
    expect(result.length).toBeGreaterThan(0);
    expect(result.every(p => p.endsAtSink)).toBe(true);
  });

  test('finds a direct one-hop path to the sink', () => {
    expect(paths(graph, 'routesToSink')).toContain('D→C');
  });

  test('finds a multi-hop path through a vulnerable node to the sink', () => {
    expect(paths(graph, 'routesToSink')).toContain('A→B→C');
  });

  test('handles a string `to` value (not an array) in edge definition', () => {
    expect(paths(graph, 'routesToSink')).toContain('B→C');
  });

  test('does not include the sink itself as a path start', () => {
    expect(result.every(p => p.path[0] !== 'C')).toBe(true);
  });

  test('excludes paths that do not reach any sink', () => {
    const noSink: GraphData = {
      nodes: [
        { name: 'X', kind: 'service' },
        { name: 'Y', kind: 'service' },
      ],
      edges: [{ from: 'X', to: ['Y'] }],
    };
    expect(new Graph(noSink).routesToSink()).toHaveLength(0);
  });

  test('recognises both rds and sql as sink kinds', () => {
    const multi: GraphData = {
      nodes: [
        { name: 'S', kind: 'service' },
        { name: 'R', kind: 'rds' },
        { name: 'Q', kind: 'sql' },
      ],
      edges: [{ from: 'S', to: ['R', 'Q'] }],
    };
    const result2 = new Graph(multi).routesToSink();
    expect(result2).toHaveLength(2);
    expect(result2.every(p => p.endsAtSink)).toBe(true);
  });
});

// ─── routesWithVulnerability ──────────────────────────────────────────────

describe('routesWithVulnerability', () => {
  //  A(public) ──► B(vuln) ──► C(rds)
  //  D ──────────────────────► E        (no vuln on this branch)
  const cleanData: GraphData = {
    nodes: [
      { name: 'A', kind: 'service', publicExposed: true },
      { name: 'B', kind: 'service', vulnerabilities: vuln },
      { name: 'C', kind: 'rds' },
      { name: 'D', kind: 'service' },
      { name: 'E', kind: 'service' },
    ],
    edges: [
      { from: 'A', to: ['B'] },
      { from: 'B', to: ['C'] },
      { from: 'D', to: ['E'] },
    ],
  };
  const graph = new Graph(cleanData);
  const result = graph.routesWithVulnerability();

  test('every returned path contains at least one vulnerability', () => {
    expect(result.length).toBeGreaterThan(0);
    expect(result.every(p => p.vulnerabilities.length > 0)).toBe(true);
  });

  test('excludes paths with no vulnerabilities', () => {
    expect(result.find(p => p.path.join('→') === 'D→E')).toBeUndefined();
  });

  test('includes the path starting at the vulnerable node itself', () => {
    expect(paths(graph, 'routesWithVulnerability')).toContain('B→C');
  });

  test('includes paths where the vulnerable node is mid-path', () => {
    expect(paths(graph, 'routesWithVulnerability')).toContain('A→B→C');
  });

  test('vulnerability detail is fully populated', () => {
    const hit = result[0].vulnerabilities[0];
    expect(hit.node).toBe('B');
    expect(hit.details[0]).toMatchObject({
      severity: 'high',
      message: 'SQL injection via string concat',
      metadata: { cwe: 'CWE-89' },
    });
  });

  test('multiple vulnerabilities on a single path are all reported', () => {
    const multiVuln: GraphData = {
      nodes: [
        { name: 'V1', kind: 'service', vulnerabilities: vuln },
        { name: 'V2', kind: 'service', vulnerabilities: vuln },
      ],
      edges: [{ from: 'V1', to: ['V2'] }],
    };
    const p = new Graph(multiVuln).routesWithVulnerability();
    expect(p[0].vulnerabilities).toHaveLength(2);
    expect(p[0].vulnerabilities.map(v => v.node)).toEqual(['V1', 'V2']);
  });
});

// ─── attackPaths ──────────────────────────────────────────────────────────

describe('attackPaths', () => {
  describe('complete attack chain: public → vuln → sink', () => {
    //  A(public) ──► B(vuln) ──► C(rds)
    const data: GraphData = {
      nodes: [
        { name: 'A', kind: 'service', publicExposed: true },
        { name: 'B', kind: 'service', vulnerabilities: vuln },
        { name: 'C', kind: 'rds' },
      ],
      edges: [
        { from: 'A', to: ['B'] },
        { from: 'B', to: ['C'] },
      ],
    };
    const graph = new Graph(data);
    const result = graph.attackPaths();

    test('returns the full attack path', () => {
      expect(result).toHaveLength(1);
      expect(result[0].path).toEqual(['A', 'B', 'C']);
    });

    test('path metadata flags all three conditions', () => {
      expect(result[0].startsFromPublic).toBe(true);
      expect(result[0].endsAtSink).toBe(true);
      expect(result[0].vulnerabilities).toHaveLength(1);
      expect(result[0].vulnerabilities[0].node).toBe('B');
    });
  });

  describe('public path reaches sink but no vulnerability', () => {
    //  A(public) ──► C(rds)
    const data: GraphData = {
      nodes: [
        { name: 'A', kind: 'service', publicExposed: true },
        { name: 'C', kind: 'rds' },
      ],
      edges: [{ from: 'A', to: ['C'] }],
    };

    test('returns empty — sink is reachable but no vuln node on path', () => {
      expect(new Graph(data).attackPaths()).toHaveLength(0);
    });
  });

  describe('public path reaches vuln but not a sink', () => {
    //  A(public) ──► B(vuln) ──► D(service)
    const data: GraphData = {
      nodes: [
        { name: 'A', kind: 'service', publicExposed: true },
        { name: 'B', kind: 'service', vulnerabilities: vuln },
        { name: 'D', kind: 'service' },
      ],
      edges: [
        { from: 'A', to: ['B'] },
        { from: 'B', to: ['D'] },
      ],
    };

    test('returns empty — vuln exists but path never reaches a sink', () => {
      expect(new Graph(data).attackPaths()).toHaveLength(0);
    });
  });

  describe('vuln node and sink exist but public entry cannot reach them', () => {
    //  A(public) ──► D     B(vuln) ──► C(rds)   (disconnected)
    const data: GraphData = {
      nodes: [
        { name: 'A', kind: 'service', publicExposed: true },
        { name: 'B', kind: 'service', vulnerabilities: vuln },
        { name: 'C', kind: 'rds' },
        { name: 'D', kind: 'service' },
      ],
      edges: [
        { from: 'A', to: ['D'] },
        { from: 'B', to: ['C'] },
      ],
    };

    test('returns empty — vuln-to-sink path is not reachable from public entry', () => {
      expect(new Graph(data).attackPaths()).toHaveLength(0);
    });
  });

  describe('multiple attack paths', () => {
    //  A(public) ──► B(vuln) ──► C(rds)
    //                        ──► D(sql)
    const data: GraphData = {
      nodes: [
        { name: 'A', kind: 'service', publicExposed: true },
        { name: 'B', kind: 'service', vulnerabilities: vuln },
        { name: 'C', kind: 'rds' },
        { name: 'D', kind: 'sql' },
      ],
      edges: [
        { from: 'A', to: ['B'] },
        { from: 'B', to: ['C', 'D'] },
      ],
    };

    test('finds all paths from the same vuln node to different sinks', () => {
      const result = new Graph(data).attackPaths();
      expect(result).toHaveLength(2);
      const pathStrings = result.map(p => p.path.join('→'));
      expect(pathStrings).toContain('A→B→C');
      expect(pathStrings).toContain('A→B→D');
    });
  });
});

// ─── cycle safety ─────────────────────────────────────────────────────────

describe('cycle safety', () => {
  //  A(public) ──► B ──► C ──► A  (cycle)
  const data: GraphData = {
    nodes: [
      { name: 'A', kind: 'service', publicExposed: true },
      { name: 'B', kind: 'service' },
      { name: 'C', kind: 'service' },
    ],
    edges: [
      { from: 'A', to: ['B'] },
      { from: 'B', to: ['C'] },
      { from: 'C', to: ['A'] },
    ],
  };
  const graph = new Graph(data);

  test.each([
    ['routesFromPublic'],
    ['routesToSink'],
    ['routesWithVulnerability'],
    ['attackPaths'],
  ] as const)('%s does not throw or loop infinitely on a cyclic graph', (method) => {
    expect(() => graph[method]()).not.toThrow();
  });
});

// ─── PathInfo.length field ────────────────────────────────────────────────

describe('PathInfo.length', () => {
  const data: GraphData = {
    nodes: [
      { name: 'A', kind: 'service', publicExposed: true },
      { name: 'B', kind: 'service' },
      { name: 'C', kind: 'rds' },
    ],
    edges: [{ from: 'A', to: ['B'] }, { from: 'B', to: ['C'] }],
  };
  const graph = new Graph(data);

  test.each([
    ['routesFromPublic'],
    ['routesToSink'],
  ] as const)('%s: length field always equals path array length', (method) => {
    graph[method]().forEach(p => expect(p.length).toBe(p.path.length));
  });
});

// ─── diamond graph (shared intermediate node) ─────────────────────────────

describe('diamond graph', () => {
  //  A(public) ──► B ──► D(rds)
  //            ──► C ──► D(rds)   (two routes converge on the same sink)
  const data: GraphData = {
    nodes: [
      { name: 'A', kind: 'service', publicExposed: true },
      { name: 'B', kind: 'service' },
      { name: 'C', kind: 'service' },
      { name: 'D', kind: 'rds' },
    ],
    edges: [
      { from: 'A', to: ['B', 'C'] },
      { from: 'B', to: ['D'] },
      { from: 'C', to: ['D'] },
    ],
  };
  const graph = new Graph(data);

  test('routesFromPublic finds both branches independently', () => {
    const result = paths(graph, 'routesFromPublic');
    expect(result).toContain('A→B→D');
    expect(result).toContain('A→C→D');
  });

  test('routesToSink finds all paths that reach the shared sink', () => {
    const result = paths(graph, 'routesToSink');
    expect(result).toContain('A→B→D');
    expect(result).toContain('A→C→D');
    expect(result).toContain('B→D');
    expect(result).toContain('C→D');
  });

  test('DFS does not visit D twice from A in the same traversal', () => {
    // Each returned path must be a simple path (no repeated nodes)
    graph.routesFromPublic().forEach(p => {
      expect(new Set(p.path).size).toBe(p.path.length);
    });
  });
});

// ─── empty graph ──────────────────────────────────────────────────────────

describe('empty graph', () => {
  const graph = new Graph({ nodes: [], edges: [] });

  test('getAllNodes returns empty array', () => {
    expect(graph.getAllNodes()).toHaveLength(0);
  });

  test.each([
    ['routesFromPublic'],
    ['routesToSink'],
    ['routesWithVulnerability'],
    ['attackPaths'],
  ] as const)('%s returns empty array', (method) => {
    expect(graph[method]()).toHaveLength(0);
  });
});
