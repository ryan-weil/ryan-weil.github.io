import rss from '@astrojs/rss';
import type { APIContext } from 'astro';
import { getResearchPosts } from '../lib/research';
import { SITE } from '../site';

// Served at /feed.xml, the same address as the old site's feed, so existing
// subscribers keep getting new posts.
export async function GET(context: APIContext) {
  const posts = await getResearchPosts();
  return rss({
    title: SITE.title,
    description: SITE.description,
    site: context.site!,
    items: posts
      .filter((post) => !post.data.draft)
      .map((post) => ({
        title: post.data.title,
        description: post.data.description,
        pubDate: post.data.pubDate,
        categories: post.data.tags,
        link: `/research/${post.id}/`,
      })),
  });
}
