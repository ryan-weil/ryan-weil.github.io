# ryan-weil.github.io

My personal site: security research writeups and the tools I build. Built with
[Astro](https://astro.build) and deployed to GitHub Pages.

## Run locally

Requires Node.js 22.23 or newer.

```sh
npm install
npm run dev
```

Open **http://localhost:4321/**. Other commands:

| Command           | What it does                                      |
| ----------------- | ------------------------------------------------- |
| `npm run build`   | Builds the production site into `dist/`           |
| `npm run preview` | Serves the built site locally                     |
| `npm run check`   | Type-checks the Astro and TypeScript source       |

## Writing a research post

Add a Markdown file to `src/content/research/`. The file name becomes the URL,
so `my-post.md` is published at `/research/my-post/`.

```md
---
title: "Post title"
description: "One sentence shown in lists, link previews and the RSS feed."
pubDate: 2026-01-31T12:00:00Z
tags: [malware]
draft: true # optional: visible in `npm run dev`, left out of the published site
---

## Introduction

...
```

Put images in `public/images/<post>/` and reference them with an absolute path.
An italic line directly under an image becomes its caption:

```md
![Decompiled entry point](/images/my-post/entry.png)
_Figure 1_
```

### Giving a post a picture

Save the picture in `src/assets/research/` and point to it from the post's front
matter, relative to the Markdown file. It shows as a thumbnail on the left of the
post's entry in the research lists; it does not appear in the article itself.
Square pictures work best.

```md
image: ../../assets/research/my-post.png
```

### Research published elsewhere

To list a writeup that lives on another site, add a file with only front matter
and an `externalUrl`. It appears in the Research list and the RSS feed and links
straight to that address, without a page of its own here:

```md
---
title: "Post title"
description: "One sentence summary."
pubDate: 2025-08-14T12:00:00Z
tags: [malware]
externalUrl: "https://example.com/blog/post/"
publisher: "Example"
---
```

## Adding a tool

Tools are listed in `src/data/tools.ts`. Each entry gets a card on `/tools/` and
a page at `/tools/<slug>/` that embeds the tool from its `appUrl`. The graph
viewer lives in its own repository,
[rGraphViewer](https://github.com/ryan-weil/rGraphViewer), which deploys to
`/rGraphViewer/` on this same domain.

## Project layout

- `src/site.ts`: site title, bio, navigation and social links.
- `src/content/research/`: research posts.
- `src/data/tools.ts`: the tools list.
- `src/pages/`: one file per route (home, research, tools, RSS feed, 404).
- `src/layouts/`, `src/components/`, `src/styles/`: shared page shell and styling.
- `astro.config.mjs`: site config, including redirects from the old Jekyll URLs.
- `public/`: files served as-is (post images, favicons).

## Deployment

Pushing to `main` runs `.github/workflows/deploy.yml`, which builds the site and
publishes it to GitHub Pages.
