import { closeSync, openSync, readSync } from 'node:fs';
import path from 'node:path';

/** Reads width/height from a PNG or GIF header. Other formats return undefined. */
function readDimensions(file) {
  let fd;
  try {
    fd = openSync(file, 'r');
    const header = Buffer.alloc(24);
    readSync(fd, header, 0, 24, 0);
    if (header.toString('latin1', 1, 4) === 'PNG') {
      return { width: header.readUInt32BE(16), height: header.readUInt32BE(20) };
    }
    if (header.toString('latin1', 0, 3) === 'GIF') {
      return { width: header.readUInt16LE(6), height: header.readUInt16LE(8) };
    }
  } catch {
    // Missing or unreadable image: leave the tag as written.
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
  return undefined;
}

/**
 * Markdown images that point at `public/` (paths starting with `/`) are not
 * processed by Astro. This gives them lazy loading and intrinsic dimensions so
 * long writeups load quickly and do not jump around while images arrive.
 */
export function publicImageAttrs(publicDir = 'public') {
  return {
    name: 'public-image-attrs',
    element: {
      filter: ['img'],
      visit(node, ctx) {
        const src = node.properties?.src;
        if (typeof src !== 'string' || !src.startsWith('/')) return;
        ctx.setProperty(node, 'loading', 'lazy');
        ctx.setProperty(node, 'decoding', 'async');
        const size = readDimensions(path.join(publicDir, decodeURI(src)));
        if (size) {
          ctx.setProperty(node, 'width', size.width);
          ctx.setProperty(node, 'height', size.height);
        }
      },
    },
  };
}
