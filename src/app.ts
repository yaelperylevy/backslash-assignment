import express from 'express';
import { Graph } from './graph';
import { createNodesRouter } from './routes/nodesRouter';
import { createRoutesRouter } from './routes/routesRouter';

export function createApp(graph: Graph) {
  const app = express();
  app.use(express.json());

  app.use('/api/nodes', createNodesRouter(graph));
  app.use('/api/routes', createRoutesRouter(graph));

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', nodeCount: graph.getAllNodes().length });
  });

  return app;
}
