import { type CollectionEntry, getCollection } from 'astro:content';

export type ResearchPost = CollectionEntry<'research'>;

/** Published posts, newest first. Drafts are included only in dev. */
export async function getResearchPosts(): Promise<ResearchPost[]> {
  const posts = await getCollection('research', ({ data }) => import.meta.env.DEV || !data.draft);
  return posts.sort((a, b) => b.data.pubDate.valueOf() - a.data.pubDate.valueOf());
}

/** Where a post lives: its own page here, or the site it was published on. */
export function postUrl(post: ResearchPost): string {
  return post.data.externalUrl ?? `/research/${post.id}/`;
}

export function readingTime(markdown: string | undefined): string {
  const words = (markdown ?? '').split(/\s+/).filter(Boolean).length;
  return `${Math.max(1, Math.round(words / 220))} min read`;
}
