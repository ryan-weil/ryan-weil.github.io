import { defineCollection } from 'astro:content';
import { glob } from 'astro/loaders';
import { z } from 'astro/zod';

// Research writeups: one Markdown file per post in src/content/research/.
// The file name (without .md) becomes the URL: /research/<file-name>/
const research = defineCollection({
  loader: glob({ base: './src/content/research', pattern: '**/*.md' }),
  schema: ({ image }) =>
    z.object({
      title: z.string(),
      description: z.string(),
      pubDate: z.coerce.date(),
      updatedDate: z.coerce.date().optional(),
      tags: z.array(z.string()).default([]),
      // Optional picture for the post, as a path relative to the Markdown file,
      // e.g. ../../assets/research/my-post.png. Shown as a thumbnail beside the
      // post's entry in the research lists only, not in the article itself.
      image: image().optional(),
      // For research published elsewhere: the post is listed here and links
      // straight to `externalUrl` instead of getting its own page on this site.
      externalUrl: z.url().optional(),
      publisher: z.string().optional(),
      // Drafts show up in `npm run dev` but are left out of the published site.
      draft: z.boolean().default(false),
    }),
});

export const collections = { research };
