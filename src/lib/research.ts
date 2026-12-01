import { type CollectionEntry, getCollection } from 'astro:content';

export type ResearchPost = CollectionEntry<'research'>;

/** Published posts, newest first. Drafts are included only in dev. */
export async function getResearchPosts(): Promise<ResearchPost[]> {
  const posts = await getCollection('research', ({ data }) => import.meta.env.DEV || !data.draft);
  return posts.sort((a, b) => b.data.pubDate.valueOf() - a.data.pubDate.valueOf());
}

export function readingTime(markdown: string | undefined): string {
  const words = (markdown ?? '').split(/\s+/).filter(Boolean).length;
  return `${Math.max(1, Math.round(words / 220))} min read`;
}
