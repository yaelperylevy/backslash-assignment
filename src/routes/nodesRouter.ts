import { Router, Request, Response } from 'express';
import { Graph } from '../graph';
import { Node } from '../types';

type NodeFilter = (value: string) => (node: Node) => boolean;

const QUERY_FILTERS: Record<string, NodeFilter> = {
  kind:          (value) => (node) => node.kind === value,
  publicExposed: (value) => (node) => !!node.publicExposed === (value === 'true'),
  language:      (value) => (node) => node.language === value,
};

export function createNodesRouter(graph: Graph): Router {
  const router = Router();

  // GET /api/nodes?kind=service&publicExposed=true&language=java
  router.get('/', (req: Request, res: Response) => {
    let nodes = graph.getAllNodes();

    for (const [param, buildFilter] of Object.entries(QUERY_FILTERS)) {
      const value = req.query[param];
      if (typeof value === 'string') {
        nodes = nodes.filter(buildFilter(value));
      }
    }

    res.json({ count: nodes.length, nodes });
  });

  // GET /api/nodes/:name
  router.get('/:name', (req: Request, res: Response) => {
    const node = graph.getNode(req.params.name);
    if (!node) {
      res.status(404).json({ error: `Node '${req.params.name}' not found` });
      return;
    }
    res.json({ node, neighbors: graph.getNeighbors(req.params.name) });
  });

  return router;
}
