// Serves the Go vanity import meta tag on module subpaths (for example
// `go install bunkhouse.io/cmd/bunkhouse@latest`), which do not exist as
// static pages. Every other request falls through to Cloudflare's static
// assets handler.
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.searchParams.get("go-get") === "1") {
      return new Response(
        '<!doctype html><meta name="go-import" content="bunkhouse.io git https://github.com/bunkhouse-dev/bunkhouse">\n',
        { headers: { "content-type": "text/html; charset=utf-8" } }
      );
    }
    return env.ASSETS.fetch(request);
  },
};
