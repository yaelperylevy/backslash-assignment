import { GraphData, Node, PathInfo } from './types';

const SINK_KINDS = new Set(['rds', 'sql']);

export class Graph {
  private readonly nodes: Map<string, Node>;
  private readonly adj: Map<string, string[]>;

  constructor(data: GraphData) {
    this.nodes = new Map(data.nodes.map(n => [n.name, n]));
    this.adj = new Map(data.nodes.map(n => [n.name, []]));

    for (const { from, to } of data.edges) {
      const targets = Array.isArray(to) ? to : [to];
      this.adj.set(from, [...(this.adj.get(from) ?? []), ...targets]);
      // Register targets that may not appear as nodes (e.g. assurance-service)
      for (const t of targets) {
        if (!this.adj.has(t)) this.adj.set(t, []);
      }
    }
  }

  getAllNodes(): Node[] {
    return [...this.nodes.values()];
  }

  getNode(name: string): Node | undefined {
    return this.nodes.get(name);
  }

  getNeighbors(name: string): Node[] {
    return (this.adj.get(name) ?? [])
      .map(n => this.nodes.get(n))
      .filter((n): n is Node => n !== undefined);
  }

  private isSink(name: string): boolean {
    const n = this.nodes.get(name);
    return !!n && SINK_KINDS.has(n.kind);
  }

  private isPublic(name: string): boolean {
    return this.nodes.get(name)?.publicExposed === true;
  }

  private hasVuln(name: string): boolean {
    return (this.nodes.get(name)?.vulnerabilities?.length ?? 0) > 0;
  }

  private enrich(path: string[]): PathInfo {
    return {
      path,
      length: path.length,
      startsFromPublic: this.isPublic(path[0]),
      endsAtSink: this.isSink(path.at(-1)!),
      vulnerabilities: path
        .filter(n => this.hasVuln(n))
        .map(n => ({ node: n, details: this.nodes.get(n)!.vulnerabilities! })),
    };
  }

  // DFS collecting all terminal paths (cycle-safe via visited set)
  private dfs(
    node: string,
    path: string[],
    visited: Set<string>,
    collect: (p: string[]) => void
  ): void {
    const next = (this.adj.get(node) ?? []).filter(n => !visited.has(n));
    if (next.length === 0) {
      if (path.length > 1) collect([...path]);
      return;
    }
    for (const n of next) {
      path.push(n);
      visited.add(n);
      this.dfs(n, path, visited, collect);
      path.pop();
      visited.delete(n);
    }
  }

  /** All terminal paths originating from publicly exposed nodes. */
  routesFromPublic(): PathInfo[] {
    const result: PathInfo[] = [];
    for (const [name] of this.nodes) {
      if (!this.isPublic(name)) continue;
      this.dfs(name, [name], new Set([name]), p => result.push(this.enrich(p)));
    }
    return result;
  }

  /** All paths that terminate at an RDS/SQL sink. */
  routesToSink(): PathInfo[] {
    const result: PathInfo[] = [];
    for (const [name] of this.nodes) {
      if (this.isSink(name)) continue;
      this.dfs(name, [name], new Set([name]), p => {
        if (this.isSink(p.at(-1)!)) result.push(this.enrich(p));
      });
    }
    return result;
  }

  /** All terminal paths that pass through at least one vulnerable node. */
  routesWithVulnerability(): PathInfo[] {
    const result: PathInfo[] = [];
    for (const [name] of this.nodes) {
      this.dfs(name, [name], new Set([name]), p => {
        if (p.some(n => this.hasVuln(n))) result.push(this.enrich(p));
      });
    }
    return result;
  }

  /** High-risk paths: public entry → vulnerable node(s) → sink. */
  attackPaths(): PathInfo[] {
    const result: PathInfo[] = [];
    for (const [name] of this.nodes) {
      if (!this.isPublic(name)) continue;
      this.dfs(name, [name], new Set([name]), p => {
        if (this.isSink(p.at(-1)!) && p.some(n => this.hasVuln(n))) {
          result.push(this.enrich(p));
        }
      });
    }
    return result;
  }
}
