import path from 'path';
import fs from 'fs';
import { Graph } from './graph';
import { GraphData } from './types';
import { createApp } from './app';

const DATA_PATH = path.join(__dirname, '..', 'train-ticket-be (1).json');
const PORT = process.env.PORT ?? 3000;

const graph = new Graph(JSON.parse(fs.readFileSync(DATA_PATH, 'utf-8')) as GraphData);
const app = createApp(graph);

app.listen(PORT, () => {
  console.log(`Graph API listening on http://localhost:${PORT}`);
  console.log(`  Nodes loaded: ${graph.getAllNodes().length}`);
});
