import type { ImageMetadata } from 'astro';
import graphViewerPreview from '../assets/tools/graph-viewer.jpg';

export interface Tool {
  /** URL segment: /tools/<slug>/ */
  slug: string;
  name: string;
  tagline: string;
  description: string;
  /** Where the tool itself is hosted. It is embedded on the tool's page. */
  appUrl: string;
  repo?: string;
  preview?: ImageMetadata;
  tags: string[];
  features: string[];
}

export const TOOLS: Tool[] = [
  {
    slug: 'graph-viewer',
    name: 'rGraphViewer',
    tagline: 'A WebGL viewer for DOT graphs',
    description:
      'Explore, search and trace DOT graphs such as control-flow graphs, with clean right-angle edge routing. Graphs are parsed and laid out entirely in your browser; opening a local file does not upload it.',
    appUrl: 'https://ryan-weil.github.io/rGraphViewer/',
    repo: 'https://github.com/ryan-weil/rGraphViewer',
    preview: graphViewerPreview,
    tags: ['DOT', 'WebGL', 'Control flow'],
    features: [
      'Open, drop or paste DOT / GV files',
      'Search nodes by label, ID or address',
      'Follow incoming and outgoing edges',
      'Export a standalone SVG',
    ],
  },
];
