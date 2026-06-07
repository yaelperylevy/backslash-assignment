export interface Vulnerability {
  file: string;
  severity: string;
  message: string;
  metadata: Record<string, string>;
}

export interface Node {
  name: string;
  kind: string;
  language?: string;
  path?: string;
  publicExposed?: boolean;
  vulnerabilities?: Vulnerability[];
  metadata?: Record<string, unknown>;
}

export interface RawEdge {
  from: string;
  to: string | string[];
}

export interface GraphData {
  nodes: Node[];
  edges: RawEdge[];
}

export interface VulnHit {
  node: string;
  details: Vulnerability[];
}

export interface PathInfo {
  path: string[];
  length: number;
  startsFromPublic: boolean;
  endsAtSink: boolean;
  vulnerabilities: VulnHit[];
}
