import type { APIRoute } from 'astro';

// PUBLIC_CONTENT_SITEMAP_URL optionally declares a second sitemap for content
// hosted outside this repository (guides, blog) on the same origin.
// /api/v1/checks is linked from the site. Crawlers may fetch it so they see
// its X-Robots-Tag: noindex; a Disallow alone lets the linked URL be indexed.
const contentSitemap = import.meta.env.PUBLIC_CONTENT_SITEMAP_URL;

export const GET: APIRoute = ({ site }) =>
  new Response(
    `User-agent: *\nAllow: /\nDisallow: /r/\nAllow: /api/v1/checks\nDisallow: /api/\n\nSitemap: ${new URL('/sitemap.xml', site).href}\n` +
      (contentSitemap ? `Sitemap: ${contentSitemap}\n` : ''),
    { headers: { 'Content-Type': 'text/plain; charset=utf-8' } },
  );
