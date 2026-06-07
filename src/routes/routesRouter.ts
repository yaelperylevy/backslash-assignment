import { Router, Request, Response } from 'express';
import { Graph } from '../graph';

export function createRoutesRouter(graph: Graph): Router {
  const router = Router();

  // /api/routes/from/*
  const fromRouter = Router();
  fromRouter.get('/public', (_req: Request, res: Response) => {
    const paths = graph.routesFromPublic();
    res.json({ count: paths.length, paths });
  });

  // /api/routes/to/*
  const toRouter = Router();
  toRouter.get('/sink', (_req: Request, res: Response) => {
    const paths = graph.routesToSink();
    res.json({ count: paths.length, paths });
  });

  // /api/routes/with/*
  const withRouter = Router();
  withRouter.get('/vulnerability', (_req: Request, res: Response) => {
    const paths = graph.routesWithVulnerability();
    res.json({ count: paths.length, paths });
  });

  // /api/routes/attack/*
  const attackRouter = Router();
  attackRouter.get('/paths', (_req: Request, res: Response) => {
    const paths = graph.attackPaths();
    res.json({ count: paths.length, paths });
  });

  router.use('/from', fromRouter);
  router.use('/to', toRouter);
  router.use('/with', withRouter);
  router.use('/attack', attackRouter);

  return router;
}
