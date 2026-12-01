# Open Proxy

A tiny open-source web proxy. Enter a URL, the server fetches the page and shows it to you.
No dependencies, Node 18+ only. MIT licensed.

## Run it yourself
    PROXY_PASSWORD=your-password node server.js   # API on port 8000
    # serve public/ with any static server, and set API in public/index.html
    # to your server URL (replace "__PORT_8000__" with e.g. "http://localhost:8000")

## How it works
- `/page?url=...` fetches a page, strips scripts, and rewrites links, images and CSS to go through the proxy.
- `/raw?url=...` fetches images, stylesheets and fonts.
- Private, loopback and link-local addresses are blocked, redirects are followed safely, and responses are capped at 10 MB.

## Limits
Scripts are removed, so JavaScript-heavy sites (logins, video players) will not work.
If you host this publicly, add rate limiting and authentication to prevent abuse.

## Security
- The password is read from the `PROXY_PASSWORD` environment variable and is never stored in the code.
- Login is limited to 5 attempts per minute per client; all other requests are limited to ``RATE_LIMIT` page loads per minute (default 60) and `ASSET_RATE_LIMIT` images and styles per minute (default 1500).
- Login tokens are signed, expire after 12 hours, and reset when the server restarts.
- "Run scripts" is optional and best effort: fetch and XHR calls are routed through the proxy, but many complex sites still will not work.
