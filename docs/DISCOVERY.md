# Public discovery and indexing

QAT publishes an XML sitemap at <https://yousofalali.github.io/qat/sitemap.xml>
for the browser playground, its supporting pages, and the translated site pages.
The browser playground includes canonical, Open Graph, Twitter-card, and
Schema.org metadata so search and link-preview crawlers can describe the
actual demo without implying QAT is a hosted agent service.

When GitHub Pages finishes a successful build, `.github/workflows/indexnow.yml`
submits the sitemap URLs to IndexNow using the public verification file at
`/qat/indexnow-key.txt`. This file is an IndexNow site-ownership proof, not an
account credential or a private API token. IndexNow is used by participating
search engines; Google does not accept IndexNow submissions.
An IndexNow 200/202 response confirms receipt or acceptance, not that a page
will be indexed or ranked.

To submit the sitemap to Google and inspect indexing status, a maintainer must
verify the URL-prefix property for `https://yousofalali.github.io/qat/` in
[Google Search Console](https://search.google.com/search-console), then submit
`https://yousofalali.github.io/qat/sitemap.xml`. That account verification
cannot be performed from this repository.

## Official MCP Registry

`server.json` describes QAT's local stdio MCP server and links to the manual
setup instructions; it does not claim a hosted endpoint or a published package.
The official registry is in preview and its namespace is authenticated.

`.github/workflows/publish-mcp-registry.yml` verifies the pinned publisher with
Sigstore, validates the manifest, then uses GitHub Actions OIDC rather than a
stored registry token. A published GitHub release triggers metadata publishing;
a maintainer can also run it manually from `main` for the existing release.
Only the metadata is published; QAT itself remains a local server. The first
publish is still subject to the Registry accepting the GitHub identity and
namespace.
