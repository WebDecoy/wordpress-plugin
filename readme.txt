=== WebDecoy – AI Crawler Analytics, Block AI Bots, Robots.txt & llms.txt ===
Contributors: webdecoy1
Donate link: https://webdecoy.com
Tags: ai crawlers, block ai bots, gptbot, bot detection, llms.txt
Requires at least: 6.1
Tested up to: 7.2
Stable tag: 2.22.1
Requires PHP: 7.4
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

See which bots visit your site, then trap and block the bad ones. Covers AI crawlers like GPTBot, spam bots and fake checkouts. Free, no account.

== Description ==

**See which bots visit your site. Trap and block the bad ones.**

WebDecoy adds a hidden link to your pages. People can't see it, so whatever follows it is a bot. WebDecoy records the visit and, once you turn on blocking, refuses that address.

Nothing is blocked on day one. The plugin starts in monitor mode and shows you what it would have blocked, so you can check before you switch it on.

Everything below works on your own server, free, with no account or API key.

= 1. Trap and block bad bots =

* **Hidden link trap**: on by default, with nothing to add to your theme or robots.txt
* **Bait addresses**: requests for files like /.env and /.git/config, which no real visitor asks for, are caught the same way
* **You choose the response**: block the address, show a challenge, return a 404, serve fake content or only log it
* **Blocks that expire**: one hour by default. Choose another length, or make them permanent
* **Real Googlebot keeps access to your pages**: search engines that publish DNS records are checked by address, not only by name, so a bot pretending to be Googlebot is still blocked
* **Works with page caching**: the hidden link is saved with your cached pages, and a visit to it still reaches WebDecoy. Blocking covers every request that reaches WordPress. Pages your cache serves by itself are answered before any plugin runs

= 2. See every AI crawler and bot =

* **Dashboard widget**: known bot visits in the last 24 hours, with AI crawlers and agents counted separately and the busiest bots by name
* **AI Traffic & Analytics page**: crawler timelines, bot-type breakdowns, ranked agents and AI-referral charts, with a 7- or 30-day UTC calendar view. Expand the details to see each bot, its operator and type (AI training crawler, AI search crawler, AI agent, AI assistant, search engine, SEO tool, scraper and more)
* **Real or fake**: Googlebot, Bingbot, Applebot, DuckDuckBot, Yandex, Baidu and the major social crawlers are checked with reverse and forward DNS. A visitor using one of those names from someone else's address is flagged as an impersonator. Other bots are labelled as identified by name only, so you know how far to trust it.
* **Named from a shared registry** of more than 490 crawlers, AI agents and bot tools, updated with each plugin release

= 3. See which AI assistants send you visitors =

When someone clicks a link to your site in ChatGPT, Perplexity, Claude, Gemini, Copilot, Meta AI, DeepSeek, Grok or another AI product, WebDecoy counts the visit.

* **By AI product**: which assistants send you the most visitors, on the dashboard (7 days) and the AI Traffic & Analytics page (30 days)
* **By landing page**: the pages AI assistants send people to, so you can see what content they recommend

Only a count per AI product and landing page per day is kept. Nothing about the visitor is stored.

= 4. Automatic robots.txt =

Choose whole categories of bots to keep out, such as AI training crawlers, SEO tools or commercial scrapers, and WebDecoy adds a rule for every known crawler in them to your robots.txt. One click covers the 32 AI training crawlers we know by name, including GPTBot, ClaudeBot, CCBot and Google-Extended.

* Works with the robots.txt WordPress already serves: your sitemap lines and other plugins' rules stay as they are
* The list is kept current with each plugin update, so newly named crawlers are added without editing anything
* See the exact rules in your settings, with a clear notice if a robots.txt file on your server would override them
* Off until you choose categories

robots.txt is a request: well-behaved crawlers follow it, and others ignore it. For those, turn on **Block AI crawlers** to refuse them outright, with search engines unaffected.

= 5. llms.txt generator =

Publish an llms.txt file, the short Markdown guide to a site that AI tools read (llmstxt.org), and see which AI crawlers come to read it.

* Lists your published pages and posts (and WooCommerce products, or any public content type you choose) with a one-line summary of each, in the format the llms.txt proposal describes
* Keeps itself current: the file updates when you publish, edit or remove content, with no regeneration button and no files written to your server
* Leaves out drafts, private and password-protected posts, and posts marked noindex in Yoast SEO, Rank Math or SEOPress
* Set the summary line and an optional introduction, and choose how many links each section holds
* Works with any permalink setting and needs no permalink refresh
* Steps aside if Yoast SEO, Rank Math, All in One SEO or Website LLMs.txt already provides llms.txt, or if an llms.txt file is already on your server, and tells you which
* Off until you turn it on under Settings > Good Bots

AI crawler fetches of llms.txt are counted on the AI Traffic page along with each crawler's other visits.

= 6. Stop spam, fake signups and checkout bots =

The same plugin protects your forms and WooCommerce checkout from automation: invisible honeypot fields and proof-of-work instead of CAPTCHAs, hidden traps that only bots touch, and card-testing protection at checkout. Monitor mode is on by default, so you can see what it would block before it blocks anything.

= Stop WooCommerce card testing and fake orders =

Card-testing bots run stolen card numbers through your checkout. You pay a gateway fee for every attempt, your decline rate climbs until the processor takes notice, and real orders drown in the noise. WebDecoy watches checkout the way a fraud analyst would:

* Velocity limits per address (configurable attempts per time window)
* Card-testing pattern detection: small amounts, rapid succession, repeated declines across more than one card
* A hidden decoy coupon code that only bots ever find and apply
* Works with both the classic checkout and WooCommerce Blocks
* Never blocks payment provider callbacks: Stripe, PayPal, WooPayments, Mollie and other gateway webhooks skip every check, so a paid order is always marked paid
* Checkout bot signals from the last 24 hours, right on your WordPress dashboard

Suspicious checkouts are refused and recorded, not silently allowed. And by default the whole plugin runs in monitor mode, so you can watch exactly what it would have done before you let it act.

= An invisible reCAPTCHA alternative =

Every form WebDecoy protects works without a visible challenge. Instead of asking humans to prove themselves, it asks the browser: an invisible SHA-256 proof-of-work challenge solves itself in the background in under a second for a real visitor, while bots and automation frameworks stall or fail. If you came here looking for a CAPTCHA alternative or an invisible reCAPTCHA replacement for comments, login, or registration, that is what this is: the same protection with none of the traffic-light puzzles, and nothing about your visitors sent to a third party.

= Block fake registrations and comment spam =

Registration spam and comment spam are the same disease: automation pointed at your forms. WebDecoy puts invisible honeypot fields on comment, login, and registration forms, scores each submission's behavior, and adds login brute force protection with rate limiting on top. Real visitors notice nothing; the fake accounts and spam comments stop arriving.

= Lock down XML-RPC, the REST API and whole countries =

Most attacks on a WordPress site never touch a page. They go straight to xmlrpc.php and the REST API, and they come from a handful of countries and hosting networks you have no customers in. WebDecoy closes those doors without breaking the things that need them:

* **XML-RPC**: leave it open, refuse system.multicall (one request that tries hundreds of passwords), or turn XML-RPC off. Jetpack can keep its connection when you allow it
* **REST API**: limit it to logged-in users, with a list of routes that stay public. WooCommerce checkout, embeds and common form plugins are on the list by default
* **Countries and networks**: pick a country, or enter a network (ASN), and block it permanently or until a date you choose. Country blocking is free on sites behind Cloudflare; networks, and countries on other sites, use WebDecoy Cloud
* **Payment callbacks are never blocked**: Stripe, PayPal, WooPayments, Mollie and other gateway webhooks skip every check, so a paid order is always marked paid
* **Early blocking** (opt-in): addresses on your block list are refused by a small must-use plugin before WordPress, your theme and other plugins load, so a flood from blocked addresses barely touches your server. In our tests a refused request took about 3 ms instead of 11 ms on a WooCommerce site
* Monitor mode applies here too: until you switch to blocking, these rules only count what they would have refused

= More local controls =

* User-agent and header checks, browser automation signals, and behavior analysis
* Rate limits, expiring IP or CIDR blocks, and an IP allowlist
* Early blocking (opt-in): blocked addresses are refused by a small must-use plugin before WordPress, themes and other plugins load, so server load stays flat during an attack. Never applies to wp-admin, logged-in users, allowlisted addresses or payment callbacks
* Firewall rules: requests hunting for .env files, Git metadata, cloud credentials, wp-config.php backups, database dumps or phpinfo pages, web shells, PHP in the uploads folder, path traversal, and SQL, script or command injection in the query string are refused before any plugin or theme code sees them, and the address is blocked. On by default for new installs; editors and administrators are never checked
* **Login lockouts**: after 5 failed logins in 15 minutes an address cannot log in for 10 minutes, then an hour, then a day if it keeps trying. Failures spread across one network (/24 or /64) lock out the network, but only when at least three different addresses failed, so one person cannot lock out an office. On by default for new installs
* **Repeat offenders**: an address blocked again within a week is blocked for longer, up to 30 days, and you can choose to block a whole network once three of its addresses are blocked within a day
* **Two-factor login**: users turn on authenticator-app codes (Google Authenticator, Microsoft Authenticator, 1Password, Authy and others) from their profile, with ten single-use backup codes. You can require it for administrators. The setup QR code is drawn on your own server, and the secret is stored encrypted
* **Security headers**: nosniff, Referrer-Policy and clickjacking protection (on by default for new installs), plus optional HSTS and a starter Content-Security-Policy that leaves scripts and styles alone. Post embeds keep working, and a header your server or another plugin already sends is left alone
* **Custom login address**: move the login page off wp-login.php to an address you choose. wp-login.php and wp-admin then show "page not found" to anyone not logged in, so password-guessing bots never find the form. Login links, logout, password reset emails and two-factor login all follow. Off by default
* **Live traffic**: watch the requests WebDecoy blocks, challenges or throttles as they happen (WebDecoy > Live Traffic), with address, country, network, page, browser, verdict and reason. Other visitors are never recorded, query strings are never stored, and only the last 500 requests from 7 days are kept
* XML-RPC and REST API lockdown, and country and network (ASN) blocking with optional end dates (see above)
* Request counts for blocks, throttles, challenges, and withheld enforcement
* Detection history, blocked IP management, and CSV export

= Local data and privacy =

Detection data stays in your WordPress database and is cleaned up after 30 days by default. Chart.js is bundled with the plugin. WebDecoy Cloud receives data only after you connect the site with an API key. See External Services for what the connection sends.

= Built for agencies: configure everything in code =

Agencies do not click through wp-admin on 80 client sites. WebDecoy is fully controllable from a deploy script:

`wp plugin install webdecoy --activate`
`wp webdecoy config set mode monitor`
`wp webdecoy allowlist add 203.0.113.7`
`wp webdecoy status`

The `wp webdecoy` command covers status, every safe setting (`config list`), the IP allowlist (whitelist your agency VPN across every client site in one loop), and log flushing.

Settings you never want a client to change live in wp-config.php:

* `WEBDECOY_DEFAULT_MODE` ('monitor' or 'block'): forces the mode and locks the admin toggle
* `WEBDECOY_HIDE_ADMIN_UI` (true): hides the WebDecoy menu, dashboard widget, and notices from the client's view
* `WEBDECOY_MAX_LOG_RETENTION` (days): keep client databases light
* `WEBDECOY_DISABLE` (true): emergency kill switch

And because **monitor mode is the default**, baking WebDecoy into your boilerplate cannot break a client site on day one: it detects, logs, and reports everything but blocks nothing until you decide otherwise.

= Premium Features (Optional WebDecoy Cloud) =

Connect an API key to unlock cloud-powered intelligence:

* **WAF Integrations**: arm your existing edge. From your WebDecoy dashboard, push confirmed attackers to Cloudflare or AWS WAF so they're blocked before a request ever reaches WordPress, plus webhooks for any other firewall
* **IP Reputation**: AbuseIPDB integration, threat scoring
* **VPN/Proxy Detection**: identify visitors hiding behind VPNs, proxies, and Tor
* **GeoIP Enrichment**: geographic data from MaxMind
* **Cloud Sync**: forward detections to a centralized dashboard
* **Cross-Site Intelligence**: aggregate threat data from all WebDecoy customers
* **Advanced Analytics**: cloud dashboard at app.webdecoy.com, with history kept according to your plan
* **Webhooks & Alerts**: automated response chains, plus a monthly email report of what was caught

[Explore Plans](https://webdecoy.com/pricing) | [Create a free account](https://app.webdecoy.com/register)

= Threat Scoring =

WebDecoy uses an intelligent scoring system (0-100):

* 0-19 MINIMAL: allow (likely human)
* 20-39 LOW: log only
* 40-59 MEDIUM: optional challenge
* 60-74 HIGH: challenge or block
* 75-100 CRITICAL: automatic block

The threshold is fully configurable to match your site's needs.

== Installation ==

1. Upload the `webdecoy` folder to the `/wp-content/plugins/` directory, or install directly from the WordPress plugin repository
2. Activate the plugin through the 'Plugins' menu in WordPress
3. **That's it!** Protection is active immediately with sensible defaults

= Optional: Connect to WebDecoy Cloud =

1. Go to **WebDecoy > Settings > WebDecoy Cloud** tab
2. Click **Connect to WebDecoy Cloud**. You approve the connection on app.webdecoy.com and are returned automatically; your API keys are provisioned for you
3. Prefer manual setup? Expand **Advanced: manual configuration** and enter an API key from your [WebDecoy dashboard](https://app.webdecoy.com)
4. Cloud features (threat intel, VPN detection, etc.) activate automatically

== Frequently Asked Questions ==

= Who builds WebDecoy? =

A team of security engineers who do bot detection full time, across more than WordPress. The detection engine in this plugin is the same one that runs in our Node.js SDK, our Cloudflare edge validator, and the WebDecoy cloud platform; the WordPress rules engine is kept byte-for-byte compatible with the Node implementation by a shared test suite. The plugin is free and fully functional because detection is the half of the problem we give away: the paid product is the network response built on top of it.

= Is WebDecoy an invisible reCAPTCHA alternative? =

For most sites, yes. WebDecoy protects comment, login, and registration forms with invisible honeypot fields, behavioral scoring, and a background proof-of-work challenge, so real visitors never solve a puzzle, pick out traffic lights, or click a checkbox. If a request looks suspicious, the challenge runs silently in the browser instead of interrupting the person. And unlike reCAPTCHA, nothing about your visitors is sent to a third party.

= Does it stop comment spam and fake user registrations? =

Yes. Comment, login, and registration forms get invisible honeypot fields and behavioral scoring out of the box, all on by default. The plugin starts in monitor mode, recording what it would have done; switch blocking on and spam that scores above your threshold is challenged or blocked before it reaches your moderation queue.

= Do I need Cloudflare or a WAF in front of my site? =

No. WebDecoy runs entirely inside WordPress, so it protects sites on any host with no DNS changes, no proxy, and no subscription. If you were weighing WAF options, it works as a WAF alternative at the application layer, and it sees things a network WAF cannot: which form was submitted, which coupon was applied, which hidden trap was touched. It also works fine behind Cloudflare or another proxy if you already have one. On paid plans the relationship inverts: WebDecoy can push confirmed attackers to your Cloudflare or AWS WAF so they are blocked at the edge before reaching WordPress at all.

= How is WebDecoy different from a firewall or malware scanner? =

Firewalls match requests against known-bad signatures, and scanners look for infections after the fact. WebDecoy adds a third approach: deception. It plants traps (hidden paths, invisible links, decoy files, a decoy coupon) that no legitimate visitor can touch, so when a trap fires there is no doubt. It works alongside your existing firewall or scanner, and on paid plans it can push confirmed attackers to Cloudflare or AWS WAF.

= Do I need an API key? =

**No.** WebDecoy works 100% locally without any API key or account. All detection, blocking, rate limiting, form protection, and WooCommerce protection works out of the box. The API key is only needed for optional cloud features like IP reputation and VPN detection.

= What does WebDecoy Cloud add? =

WebDecoy Cloud adds threat intelligence feeds (AbuseIPDB, VPNAPI, MaxMind), centralized monitoring across multiple sites, a monthly email report, webhook automation, and WAF integrations: from your dashboard, confirmed attackers can be pushed to Cloudflare or AWS WAF so they're blocked at the edge, before ever reaching your server. [Compare plans](https://webdecoy.com/pricing).

= Does WebDecoy slow down my site? =

No. WebDecoy adds less than 5ms of latency to requests. Server-side detection runs in milliseconds. The client-side scanner loads asynchronously with the `defer` attribute and doesn't block page rendering.

= Will it block legitimate visitors? =

WebDecoy is designed to minimize false positives. You can adjust the sensitivity and blocking threshold. Start with "Log only" mode to monitor before enabling blocking. Good bots (Googlebot, Bingbot, etc.) are automatically recognized.

= Does it work with caching plugins? =

Yes. WebDecoy works alongside popular caching plugins. The client-side scanner runs after page load, and server-side checks happen before caching.

= What about search engine bots? =

WebDecoy automatically recognizes and allows more than 130 legitimate bots including Googlebot, Bingbot, and other search engine crawlers. Good bot verification uses reverse DNS lookup. Your SEO won't be affected.

= Can I see which AI crawlers visit my site without an account? =

Yes. The WebDecoy widget on your WordPress dashboard shows known bot visits from the last 24 hours, with AI crawlers and agents counted separately, and the AI Traffic & Analytics page lists every known bot from the last 7 days. Search engine crawlers are checked with reverse DNS, so you can tell a real Googlebot from an impersonator. It is counted on your own server; no account is needed and nothing is sent anywhere.

= Can I see how many visitors ChatGPT and other AI assistants send me? =

Yes, with no account. WebDecoy counts page visits that arrive from a link in ChatGPT, Perplexity, Claude, Gemini, Copilot and other AI products, and shows them by AI product and landing page on your dashboard and AI Traffic & Analytics page. Only counts are kept, nothing about the visitor. Pages served from a page cache never reach WordPress, so the numbers are minimums.

= Does WebDecoy change my robots.txt? =

Only if you choose categories under Settings > Good Bots > Automatic robots.txt. WebDecoy then adds one clearly marked group of rules after what WordPress and other plugins already write. If your server has a physical robots.txt file, WordPress cannot add to it; the settings page tells you and shows the rules to copy into it.

= Does WebDecoy create llms.txt? =

Yes, if you turn it on under Settings > Good Bots > llms.txt. WordPress then answers /llms.txt with a Markdown list of your published pages and posts (you choose the content types), following the llms.txt proposal at llmstxt.org. It updates itself as you publish. WebDecoy never writes a file to your server: if an llms.txt file is already there, your web server keeps sending it, and the settings page shows the generated version to copy. If Yoast SEO, Rank Math, All in One SEO or Website LLMs.txt already provides llms.txt, WebDecoy leaves theirs in place.

= Can I block AI training crawlers like GPTBot and ClaudeBot? =

Yes, two ways. Automatic robots.txt (Settings > Good Bots) asks every known AI training crawler to stay away, and stays current as new ones are named. Block AI crawlers refuses AI training crawlers and AI agents (GPTBot, ClaudeBot, Bytespider, CCBot, and others) outright, including ones that ignore robots.txt, without affecting search engine crawlers. AI search crawlers such as PerplexityBot and OAI-SearchBot are treated like search engines and stay allowed. Enable this in Settings > Good Bots.

= Can I disable XML-RPC or lock down the REST API? =

Yes, under Settings > Tripwires > XML-RPC and REST API. Refusing system.multicall stops the brute-force trick that packs hundreds of password guesses into one request while leaving the rest of XML-RPC working; turning XML-RPC off refuses it entirely, with an option to keep Jetpack connected. The REST API can be limited to logged-in users, with a list of routes that stay public so WooCommerce checkout and contact forms keep working. New installs refuse system.multicall by default. Sites upgrading from an earlier version keep both open until you change them.

= Can I block visitors from a country or hosting network? =

Yes, under Settings > Rules > Block Countries and Networks. Pick a country or enter a network number (ASN, for example AS16509), and block it permanently or until a date. On sites behind Cloudflare, country blocking is free and uses the country Cloudflare attaches to each request, trusted only when the request really comes from Cloudflare. Network blocking, and country blocking on other sites, needs WebDecoy Cloud for the location data.

= Does WebDecoy have two-factor login? =
Yes. Each user can turn it on under Users > Profile: scan the QR code with an authenticator app, enter the code it shows, and save the ten backup codes. From then on a password alone is not enough to log in. Under Settings > Forms you can require it for administrators. Apps and scripts that log in with a password (XML-RPC) need an application password instead. If someone loses their phone and backup codes, an administrator can turn it off on that user's profile, or run `wp webdecoy two-factor disable <user>`.

= Does WebDecoy add security headers? =
Yes, under Settings > Blocking > Security Headers. Each header is a checkbox: X-Content-Type-Options, Referrer-Policy and X-Frame-Options are on by default for new installs. Strict-Transport-Security (sent only over HTTPS, for one year, without includeSubDomains or preload) and a starter Content-Security-Policy (blocks object and embed tags and base-address changes, upgrades insecure requests, does not restrict scripts or styles) are off until you turn them on. A header your server or another plugin already sends is never replaced, and embeds of your posts on other sites keep working.

= Can I hide wp-login.php? =
Yes. Under Settings > Forms, enter a login address such as team-entrance. Your login page becomes yoursite.com/team-entrance (yoursite.com/?team-entrance without pretty permalinks), and wp-login.php and wp-admin show "page not found" to anyone who is not logged in. Every login link WordPress makes follows, including logout, lost password and password reset emails. Common words like login and admin, and the address of an existing page, are refused. If you forget the address, deactivate WebDecoy or run `wp webdecoy config set login_slug ""`. Not available on multisite networks.

= Can I watch blocked requests live? =
Yes, under WebDecoy > Live Traffic. It lists the requests WebDecoy blocked, challenged or throttled, newest first and updating every few seconds, and in monitor mode the ones it would have blocked, each with the reason. Ordinary visitors are never recorded: a row is written only when WebDecoy acts on a request, from the same record that feeds its request counts. The page path is kept but never the query string, and only the last 500 requests from the past 7 days. Country appears when your site is set as behind Cloudflare or connected to WebDecoy Cloud; network names need WebDecoy Cloud. Turn it off under Settings > Blocking.

= Does WebDecoy limit login attempts? =
Yes. Turn on login lockouts under Settings > Forms (Login). After five failed logins in 15 minutes (you can choose 3 to 20) an address is locked out of logging in for 10 minutes, then an hour, then a day if it keeps trying; the lockouts reset after a quiet day. Attacks spread across many addresses in one network are locked out as a network once at least three different addresses have failed. A locked-out address cannot log in even with the right password, through the login page or XML-RPC. Allowlisted addresses are never locked out, monitor mode only records lockouts, and `wp webdecoy unlock <ip>` lifts one.

= Does WebDecoy include a firewall? =
Yes. Firewall Rules (Settings > Tripwires) refuse the requests attackers send when they hunt for leaked secrets or a vulnerable script: .env and Git files, cloud credentials, configuration backups, database dumps, phpinfo pages, web shells, path traversal, and SQL, script or command injection in the query string. The patterns come from probe traffic WebDecoy sensors see and match nothing a visitor or search engine asks for. Each group can be switched off, every refusal is listed on the Detections page, and in monitor mode matches are recorded without refusing anything.

= Can WebDecoy block bots before WordPress loads? =

Yes, with Early blocking under Settings > Blocking. WebDecoy installs a small must-use plugin that refuses addresses on your block list before WordPress, your theme and other plugins load. It never applies to wp-admin, logged-in users, allowlisted addresses, payment callbacks or search engine crawlers, refuses nothing in monitor mode, and reads a block list signed with your site's secret keys so an edited file is ignored. Turning it off or deactivating WebDecoy removes the file. Not yet available on multisite.

= Will it block Stripe, PayPal or other payment webhooks? =

No. Callbacks from WooCommerce payment gateways (Stripe, PayPal, WooPayments, Mollie and gateways that use the WooCommerce or Easy Digital Downloads callback URL) skip every WebDecoy check, including IP blocks and REST API lockdown, so an order is never left unpaid because a webhook was refused. Developers can add routes with the `webdecoy_payment_webhook_routes` filter.

= Does it work with WooCommerce? =

Yes. WebDecoy includes specialized carding protection for WooCommerce including checkout velocity limiting, card testing detection, and automatic fraud blocking. Compatible with both classic checkout and WooCommerce Blocks.

= Is my data secure? =

Without an API key, the plugin makes **zero external connections**: visitors' browsers never contact third-party servers, and neither does your server. Chart.js (admin charts) is bundled with the plugin. All detection data stays on your server, and detection logs are automatically cleaned up after 30 days. When you optionally connect WebDecoy Cloud, all communication is encrypted over HTTPS (see External Services below).

= How does the proof-of-work challenge work? =

When a suspicious visitor is detected and your block action is set to "Challenge", they see a checkbox widget. Clicking it starts a SHA-256 puzzle that solves in the background (typically under 1 second for humans). Bots and automation tools take much longer or fail entirely. No external CAPTCHA service is involved.

= What is the Reference ID on the block page? =

Each block gets a random Reference ID when it is made, saved with the block and shown on the block page (and on the short page early blocking shows). A visitor who writes to you can quote it. Enter it under WebDecoy > Blocked IPs > Find a Reference ID to see the address, when it was blocked, when the block ends and why. Blocks made before Reference IDs were added have none, so their block page shows none. Once a block expires and is cleaned up, its Reference ID no longer finds anything.

= How can someone blocked by mistake contact me? =

Under Settings > Blocking, turn on "Show a contact link on the block page" and enter an email address, then save. The block page then shows a Contact Support link to that address, with the visitor's Reference ID in the email subject. It is off by default, and with no valid address no link is shown; your WordPress admin email is never used. Everyone who is blocked can see the address, bots included, so use one set aside for this. The link is only on the custom block page; the short page Early Blocking shows has the Reference ID but no link. "Preview the block page" on the same tab shows the page as blocked visitors see it.

== External Services ==

This plugin can optionally connect to the following external services when you connect a WebDecoy Cloud account, either with the one-click Connect button or by entering an API key manually:

= WebDecoy Cloud: app.webdecoy.com, api.webdecoy.com and ingest.webdecoy.com =
This plugin only contacts WebDecoy Cloud after you explicitly start a connection on the WebDecoy Cloud settings tab. With no connection made and no API key configured, no data is ever sent to these services.

What is sent, and when:
* When you click "Connect to WebDecoy Cloud": your browser is redirected to app.webdecoy.com to approve the connection (carrying your site URL, site name, a one-time nonce, and your monthly-report preference). After you approve, the plugin exchanges a one-time token with api.webdecoy.com (sending the token, your site URL and the nonce) to receive the site's API keys. Cancelling sends nothing further.
* After connecting: the plugin fetches your plan entitlements from ingest.webdecoy.com (authenticated with your API key) twice daily.
* After connecting: once an hour the plugin sends ingest.webdecoy.com its own version, your WordPress and PHP versions, whether it is in monitor or blocking mode, and whether Block AI crawlers is on (authenticated with your API key), so your dashboard can show the site is connected and how it is set up. Nothing about visitors is sent.
* When a detection or rule violation occurs: the visitor's IP address, user agent, request path, threat score, detection flags, and the names of the request's headers with its Accept-Language and Accept-Encoding values are sent to ingest.webdecoy.com so the event appears in your cloud dashboard.
* When a visitor arrives from an AI product such as ChatGPT, Claude, Perplexity or Gemini: the plugin adds one to a count for that AI product and the landing page's path, and sends those counts to ingest.webdecoy.com every fifteen minutes so they appear on your AI Traffic page. Only the AI product's name, the path and the count are sent; nothing about the visitor. Turn it off with the `webdecoy_count_ai_referrals` filter.
* When you use an IP-reputation filter rule (e.g. ip.abuse_score, ip.tor): the visitor's IP address is sent to ingest.webdecoy.com to look up reputation/geo data.
* When validating your key or forwarding a WooCommerce checkout detection: your API key, organization ID and the detection data above are sent to api.webdecoy.com / ingest.webdecoy.com.

All requests are made server-side over HTTPS. This is an optional cloud service provided by WebDecoy.
Terms of Service: https://webdecoy.com/terms
Privacy Policy: https://webdecoy.com/privacy

**Without an API key or an FCaptcha site key, the plugin operates 100% locally, with no external connections on the front end or back end.** Chart.js (used for the admin analytics charts) is bundled with the plugin, not loaded from a CDN.

= FCaptcha: fcaptcha.webdecoy.com =
Used only if you add an FCaptcha site key and secret (Settings > Blocking > Challenge Fallback), and only for a visitor who fails the silent browser check on the challenge page. That visitor's browser loads the FCaptcha widget from fcaptcha.webdecoy.com (or your own FCaptcha server, if you set one) and solves it there; the widget measures how the visitor interacts with it to tell a person from a script. The plugin then sends the widget's one-time token, your FCaptcha secret and the visitor's IP address to the same server over HTTPS to check it. If the widget cannot load, the plugin asks that server's health endpoint whether it is up. Without a site key and secret nothing is sent and the challenge page uses its own checkbox.
Terms of Service: https://webdecoy.com/terms
Privacy Policy: https://webdecoy.com/privacy

= Bundled third-party libraries =
Chart.js v4.5.1 (MIT license) is included at admin/js/vendor/chart.umd.min.js for the admin analytics charts. It is the official distribution build; the human-readable source is available at https://github.com/chartjs/Chart.js/releases/tag/v4.5.1 . No other third-party libraries are bundled.

= Reference URLs in the good-bot database =
The bundled good-bot list (sdk/src/GoodBotList.php) stores a documentation URL for each known bot (e.g. developer.amazon.com/amazonbot, api.slack.com/robots) purely as reference metadata shown alongside detections. These URLs are never requested by the plugin. No connection of any kind is made to them.

== Screenshots ==

1. AI Traffic & Analytics: crawler timelines, bot mix and AI referrals in the branded dashboard (demo data)
2. Crawler details: named bots, categories and verified versus claimed identity evidence (demo data)
3. AI referral details: referring AI products and landing pages, separate from crawler activity (demo data)
4. Detections: inspect labeled setup-test findings and their evidence (demo data)
5. Protection settings: configure detection and monitor mode
6. Blocked IPs: manage addresses and expirations (documentation-only demo addresses)
7. WooCommerce settings: configure checkout protection
8. Dashboard widget: local crawler counts, AI referrals and detection activity (demo data)

== Changelog ==

= 2.22.1 =
* WebDecoy now recognizes 24 more bots and crawlers, including OctenSearchBot, HyperfeedBot, ConareBot and SubspaceBot. The registry now covers 544 agents.

= 2.22.0 =
* New: the Reference ID on the block page is now saved with the block. Look one up under WebDecoy > Blocked IPs to see the address, the reason and when the block ends. Early blocking's short page shows the same ID. Blocks made before this version have none
* New: an optional contact link on the block page (Settings > Blocking), so someone blocked by mistake can email you with their Reference ID in the subject. Off by default. Blocked bots can see the address too, so use one set aside for this; your admin email is never used
* New: preview the block page from Settings > Blocking

= 2.21.2 =
* Improved: names 18 more bots and crawlers (520 in total), including ContextDevBot, SitemappedBot, CartographerBot, MapTheNetBot and Archive Team's ArchiveBot.
* Improved: tripwire hits sent to WebDecoy Cloud include the request's header names, Accept-Language and Accept-Encoding, so repeat hits from the same visitor are grouped together. Sent only when the site is connected to WebDecoy Cloud

= 2.21.1 =
* Improved: names 7 more bots and crawlers (502 in total), including QueritBot and Querit-SearchBot (Querit), KyprosaBot, ForestEngine and ChattinglyBot.

= 2.21.0 =
* New: Live traffic (WebDecoy > Live Traffic). The requests WebDecoy blocks, challenges or throttles, and in monitor mode would have blocked, appear as they happen with address, country, network, page, browser, verdict and reason. Rows are written only for requests WebDecoy acted on, never for other visitors, without query strings, capped at 500 rows and 7 days. On by default; turn it off under Settings > Blocking
* New: Custom login address (Settings > Forms). The login page moves to an address you choose; wp-login.php and wp-admin show "page not found" to visitors who are not logged in. Login, logout, password reset emails and two-factor login follow; admin-ajax.php and password-protected posts keep working. Off by default, single sites only. `wp webdecoy config set login_slug ""` turns it off
* New: Security headers (Settings > Blocking): X-Content-Type-Options, Referrer-Policy and X-Frame-Options, plus optional HSTS (HTTPS only, one year) and a starter Content-Security-Policy that does not restrict scripts or styles. Headers already sent by the server or another plugin are left alone; post embeds keep working. The first three are on for new installs; upgrades keep all off until you turn them on
* New: Two-factor login. Users turn on authenticator-app codes from their profile and get ten single-use backup codes; a password alone no longer logs them in. Codes work once and allow for a phone clock that is 30 seconds off. Wrong codes count toward login lockouts. Application passwords keep working for apps. You can require it for administrators (Settings > Forms). `wp webdecoy two-factor status|disable <user>` for recovery
* New: Login lockouts. Five failed logins in 15 minutes lock an address out of logging in for 10 minutes, then an hour, then a day for an address that keeps trying. Failures from at least three addresses in one network (/24 or /64) lock out the network. Allowlisted addresses are never locked out; `wp webdecoy unlock <ip>` lifts a lockout. On for new installs, off for upgrades until you turn it on under Settings > Forms
* New: Repeat offenders are blocked for longer: an automatic block within a week of the last one lasts 6 times the block duration, then 24 times, up to 30 days. Blocks you add yourself keep their duration. On for new installs, off for upgrades
* New: Optional network blocking: when three addresses in one /24 or /64 are blocked within a day, the whole network is blocked. Off by default

= 2.20.0 =
* New: Firewall rules. Exploit and secret-probe requests (.env, .git, cloud credential files, wp-config.php backups, SQL dumps, phpinfo, web shells, PHP in uploads, path traversal, cloud metadata requests, and SQL, script or command injection in the query string) are refused and the address blocked. On for new installs, off for upgrades until you turn it on under Settings > Tripwires
* New: The challenge page checks the browser silently first, with nothing to click, and shows a visible check only when that fails, so stricter settings no longer leave real visitors at a dead end. The visible check is FCaptcha when you add a site key and secret, otherwise the built-in checkbox, which also takes over if FCaptcha cannot be reached. Tripwire challenges still always ask for the visible check
* Fixed: The challenge page's proof-of-work could never be solved: the browser computed the puzzle hash incorrectly, so the server rejected every answer and visitors shown the challenge could not get past it. Fixed, with a test that checks the page's hash against PHP's

= 2.19.0 =
* New: early blocking (opt-in, Settings > Blocking). A must-use plugin refuses addresses on your block list before WordPress, themes and other plugins load. It never applies to wp-admin, logged-in users, allowlisted addresses, payment callbacks or search engine crawlers, refuses nothing in monitor mode, and is removed when turned off or when WebDecoy is deactivated. Single sites only for now.
* Fixed: since 2.17.8 a blocked address could get past its block by sending the User-Agent of a crawler that cannot be verified by DNS, such as curl, Wget, or a monitoring or SEO tool. An IP block now lifts only for a crawler your settings allow whose address verifies by reverse and forward DNS, such as Googlebot or Bingbot. The browser scanner still never auto-blocks crawlers like Semrush Site Audit.

= 2.18.0 =
* New: XML-RPC and REST API lockdown. Refuse system.multicall (one request, hundreds of password guesses) or XML-RPC entirely, with an option to keep Jetpack connected, and limit the REST API to logged-in users with a list of routes that stay public, including WooCommerce checkout. New installs refuse system.multicall by default; upgrading sites keep both open until changed.
* New: country and network (ASN) blocking on the Rules tab, each entry permanent or with an end date. Free on sites behind Cloudflare, using the country Cloudflare attaches to requests that really come from Cloudflare; networks, and countries on other sites, use WebDecoy Cloud.
* New: payment provider callbacks (Stripe, PayPal, WooPayments, Mollie and other WooCommerce gateways) are never blocked, even from a blocked address or with the REST API locked down. Add routes with the `webdecoy_payment_webhook_routes` filter.
* All three follow monitor mode: until you switch to blocking, refusals are only counted.

= 2.17.10 =
* Improved: names 13 more bots and crawlers (495 in total), including NewsHuntBot, HaloBot (HaloScan), MirendilBot, DVbot (DoubleVerify), GrapescaleBot and TLDWPTechBot.
* Improved: on connected sites, the hourly check-in also reports whether the plugin is set to monitor or block and whether Block AI crawlers is on, so WebDecoy Cloud can show if the site refuses anything. Nothing about visitors is sent.

= 2.17.9 =
* Improved: names 13 more bots and crawlers (482 in total), including Leikibot (DoubleVerify), Peer39, Intelligence X, FreeSerpAIBot, AIWebIndex and GEOTrus.

= 2.17.8 =
* Fixed: with "Allow search engine bots" on, a verified search engine or SEO crawler that renders pages (such as Googlebot or Semrush Site Audit) is no longer blocked by the browser scanner, and an earlier automatic block on its address no longer returns 403 to it. Google must still verify by reverse DNS.
* New: the storefront scanner can relay bounded ordinary-input timing observations to WebDecoy Cloud without storing them in the local detection log or changing scores, blocking or challenges. Values, individual keys, field names, selectors and coordinates are never sent. Challenge, silent-clearance, checkout and scanner-free cache surfaces remain explicitly unsupported rather than reported as clear.

= 2.17.7 =
* Improved: names 15 more bots and crawlers (469 in total), including Quantcastbot, EzoicBot, the QUIC.cloud Bot, Akkoma link previews, BertinaBot and WellknownBot.

= 2.17.6 =
* New: connected sites can show observe-only human-to-AI and AI-to-human control changes in WebDecoy Cloud from bounded interaction summaries. Typed text, keys, selectors and coordinates are not sent. These observations never change blocking or the local WordPress detection log.

= 2.17.5 =
* New: a site connected to WebDecoy Cloud checks in once an hour, sending only the plugin, WordPress and PHP versions, so your WebDecoy dashboard can show the site is connected even when no bots have arrived.

= 2.17.4 =
* Improved: names 14 more bots and crawlers (454 in total), including AprycoBot, Vercatus, TLDWPBot and Stripe's MerchantSecurityScanner.

= 2.17.3 =
* Fixed: a site connected to WebDecoy Cloud stopped sending detections there after its settings were next saved, or within 12 hours of connecting. Cloud reporting now stays on and the connection is re-checked in the background.
* Fixed: the WebDecoy-Test/ check said a test detection was recorded even when it never reached WebDecoy Cloud, for the same reason.
* Changed: pages no longer carry a JavaScript verification token, and the plugin no longer reports each page view to WebDecoy Cloud for it. Cloud never received the reply it waited for, so the check could mark real visitors and search crawlers as scrapers.
* Improved: names 37 more bots and crawlers (440 in total), including Devin, BLEXBot, Siteimprove, ZoominfoBot, CriteoBot and the Library of Congress crawler.

= 2.17.2 =
* Improved: Names 126 more bots, crawlers and AI agents (403 in total), including Google-Agent, Claude-Agent, Grok-Agent, DeepSeekBot and Amazon's AgentCore browser. With automatic robots.txt or crawler page-cache bypass on, the new crawlers in your chosen categories are included.
* Fixed: People using the NAVER app, the Ecosia browser, or Instagram and Threads on Redmi Note 12 Pro phones are no longer counted as bots.
* Fixed: Rule violations sent again after a delivery retry are stored once.

= 2.17.1 =
* Fixed: the Cloud tab describes Slack and webhook alerts as available with an eligible plan instead of claiming they are already on, and links to each channel's configuration page.

= 2.17.0 =
* New: while your site is not connected to WebDecoy Cloud, administrators see one notice offering a free connection, with what WebDecoy counted on the site this week. Choose Connect free, Not now (hides it for 14 days) or Don't show again. Nothing leaves your site until you click Connect.
* Changed: uninstalling also removes the review and connect notice settings.

= 2.16.4 =
* Improved: Resolved WordPress Plugin Check errors and warnings in the directory build.

= 2.16.3 =
* Improved: Names 26 more bots and crawlers, including GeneralRetrievalBot, Andi, BitSight and LeakIX.

= 2.16.2 =
* Fixed: AI Traffic & Analytics fills the available WordPress admin pane with even gutters on desktop, tablet, and mobile.

= 2.16.1 =
* Fixed: browser bot reports on cached pages can recover when their WordPress nonce expires. The scanner settings explain when page caching bypasses PHP detection.

= 2.16.0 =
* New: llms.txt generator. Turn it on under Settings > Good Bots > llms.txt and WordPress answers /llms.txt with a list of your published pages and posts in the llms.txt format, kept current as you publish. Private, draft, password-protected and noindex content is left out. If another plugin or a file on your server already provides llms.txt, WebDecoy leaves it in place and tells you which. Off until you turn it on.
* Changed: the plugin is now listed as "WebDecoy – AI Crawler Analytics, Block AI Bots, Robots.txt & llms.txt".

= 2.15.2 =
* WebDecoy Cloud now receives the visitor’s request-header signals from server-side WordPress detections.
* Browser detections sent through WordPress now include bounded mouse, click, and scroll observations. Honeypot contents and URL query values are omitted.

= 2.15.1 =
* Changed: the plugin is now listed as "WebDecoy – AI Crawler Analytics, Block AI Bots & Robots.txt", with a clearer description. No changes to how it works.

= 2.15.0 =
* New: after you first activate WebDecoy, it opens the AI Traffic page. Until crawlers arrive, the page says what it counts and that crawlers usually show up within a few hours.
* New: if your site serves cached pages, the AI Traffic page says so. Cached page views never reach WordPress, so crawler visits to them were missing from your counts.
* New: an optional setting counts crawlers on cached pages with WP Super Cache, W3 Total Cache, LiteSpeed Cache or WP Rocket. Known crawlers skip the page cache so their visits are counted, while people still get cached pages. Off by default, because crawler requests then use your server.
* Fixed: the CRITICAL notice said a deception trap was tripped for any serious detection. It now says what happened, for example a visitor claiming to be Googlebot from an address that failed Google's check. The Detections page shows the same sentence.
* Security: the in-page bot check can no longer raise the CRITICAL notice. Its score comes from the visitor's browser, so any visitor could trigger one.

= 2.14.1 =
* Fixed: readable User Agent and other detection columns, with horizontal table scrolling on smaller screens.
* Fixed: detection summary cards and filters fit mobile screens.
* Changed: compact dashboard widget with WebDecoy branding, proportional crawler and AI-referral bars, and expandable protection details.
* Changed: replaced the Detections and dashboard-widget listing screenshots with reviewed, labeled demo captures.

= 2.14.0 =
* New: a branded AI Traffic & Analytics dashboard is now the WebDecoy landing page, with crawler timelines, bot-type breakdowns, ranked crawler charts and AI-referral trends.
* New: switch between 7-day and 30-day UTC calendar windows. Traffic cards, charts and detail tables use the same counter data and date range.
* Changed: detailed crawler/referral tables and protection analytics are expandable, with accessible daily counts, reduced motion and responsive mobile layouts.
* Changed: Settings is secondary in the menu. Existing settings, Cloud connection, detections and blocked-IP links continue to work.
* Changed: refreshed all eight WordPress.org screenshots, with analytics first and synthetic demo data clearly labeled.
* No changes to detection, blocking, request recording or database schema.

= 2.13.1 =
* Added: 10 more crawlers and tools are recognised (245 in total), including TalarionSearchBot, UnfragileBot, Aranet-SearchBot, CrolBot, SperidLabsResearchCrawler, AbliterantBot, TokenFoundryBot, TernCrawler and the ARTEX penetration-testing probe. With automatic robots.txt on, the new crawlers in your chosen categories are added to it.
* Fixed: block pages and challenge responses now tell page caches not to store them, and the clearance cookie is sent with SameSite=Lax.
* Changed: dashboard and Statistics figures can be up to a minute old. Protection decisions still use live counts.
* Changed: on WordPress VIP, calls to WebDecoy use VIP's request helpers, and changing automatic robots.txt categories clears VIP's cached robots.txt.
* Changed: WebDecoy writes to the PHP error log only when WP_DEBUG is on, and then only a short event code.
* Fixed: spacing of the AI assistant visits section in the dashboard widget.

= 2.13.0 =
* New: see which AI assistants send you visitors. Page visits from a link in ChatGPT, Perplexity, Claude, Gemini, Copilot and other AI products are counted by AI product and landing page, on the dashboard (7 days) and the Statistics page (30 days), with no account. Only counts are kept, nothing about the visitor.
* New: automatic robots.txt. Under Settings > Good Bots, choose categories of bots to keep out (AI training crawlers, SEO tools, scrapers and more) and WebDecoy adds a rule for every known crawler in them to the robots.txt WordPress serves. The list updates with each plugin release. Off until you choose categories.
* Changed: the plugin description now leads with AI crawler analytics, AI assistant visits and robots.txt.
* Fixed: uninstalling on multisite now also removes the crawler visit counters.

= 2.12.0 =
* Added: separate request counters on Dashboard and Statistics for WebDecoy blocks (HTTP 403), throttles (429), challenges and decisions withheld by monitor mode or safety checks. Repeated blocks count even when no new detection row is saved.
* Added: Today, 7-day and 30-day UTC calendar comparisons, with the tracking start time shown. Counts start after upgrade; historical requests are not reconstructed.
* Privacy: request counters keep only an hourly bucket, outcome and count for 30 UTC calendar days. Requests stopped by another firewall or served before WordPress are outside these counters.
* Fixed: counter storage failures do not alter the protection response or display database errors.

= 2.11.4 =
* Added: after a week on your site, WebDecoy asks once for a review on WordPress.org, naming how many bot visits it counted. Only administrators see it, only on the dashboard and WebDecoy pages, and only when bots were counted. Choose Leave a review, Maybe later or Don't ask again.

= 2.11.3 =
* Added: 14 more crawlers and bots are recognised (235 in total), including RiverBot, IsonSearchBot, Barkrowler, Stripebot, Brightbot, Cloudflare's crawl service, and security scanners from Palo Alto Networks, Recorded Future and VirusTotal.

= 2.11.2 =
* Added: 29 more crawlers and AI agents are recognised (221 in total), including Bravebot, Coc Coc, YisouSpider, KimiBot, Kimi-SearchBot, GrokBot, ElevenlabsCrawler, OAI-AdsBot, AdsBot-Google and Meta's ads crawler. Qwant and Ibou are now recognised by their current names (Qwantbot, ibou-search).

= 2.11.1 =
* Added: six more crawlers and AI agents are recognised (192 in total): PetalBot (Huawei's Petal Search), Meta-WebIndexer and ShapBot as search crawlers, ExaUser and Shap-User as AI assistants, and Manus-User as an AI agent. Exa's crawler now matches on its product token, so ExaUser is no longer counted as Exa's search crawler.

= 2.11.0 =
* New: the dashboard widget and Statistics page show the bots and AI crawlers seen on your site in the last 24 hours, split into verified, claimed and failed verification, with no account needed. Only counts are kept, never visitor addresses or user agents.
* New: the Detections page explains each decoy hit in one plain sentence.
* Changed: the plugin description now leads with card testing and fake WooCommerce orders, and no longer claims indefinite retention or that "Block AI crawlers" blocks AI search crawlers such as PerplexityBot.
* Fixed: the AI referrals table is now created on sites that upgraded past 2.10.0 instead of only on fresh activation.

= 2.10.6 =
* Fixed: classic WooCommerce checkout protection and attempt tracking now register after all plugins load. Previously, loading WebDecoy before WooCommerce silently skipped these hooks.

= 2.10.5 =
* Fixed: the warning that WebDecoy is not blocking because the site is behind an unconfigured proxy no longer appears on hosts that already pass the visitor's real address to WordPress, such as WordPress.com. On those sites blocking was being withheld for no reason.
* Fixed: the warning's "Configure trusted proxies" button, and the monitor-mode "Review and turn on blocking" button, led to a "not allowed to access this page" error. They now open the settings page.

= 2.10.4 =
* Security: good bots such as Googlebot are now verified against the visitor's real address. A visitor could previously choose the address that was checked by sending a forged forwarding header, and on sites behind Cloudflare, WooCommerce checkout checked Cloudflare's address instead of the visitor's.
* Added: the WebDecoy Cloud tab shows whether Slack and webhook alerts are on for your plan, and where to configure them.
* Changed: corrected descriptions of what WebDecoy Cloud does. The cross-site actor feed is advisory and does not block anything, and alerts are webhooks plus a monthly email report, not an email for every detection.

= 2.10.3 =
* Fixed: rule violations reported to WebDecoy Cloud could be sent twice when two page views finished at the same moment, and were discarded if WebDecoy was briefly unavailable. They are now sent once and kept until WebDecoy is back.
* Fixed: AI referral counts refused because WebDecoy was busy are now kept and sent later instead of being dropped.

= 2.10.2 =
* Fixed: when WebDecoy Cloud was slow or unreachable, pages a bot scored 40 or higher on could take up to 20 seconds to load while the plugin waited to report the detection. Detections are now sent after the page has been delivered, and the plugin pauses cloud calls for a minute when WebDecoy is unavailable. Blocking and the local log never wait on the cloud.

= 2.10.1 =
* Fixed: 2.10.0 stopped sites loading with a fatal error, "Class WebDecoy_AI_Referrals not found". Updating to 2.10.1 fixes it.

= 2.10.0 =
* Added: when connected to WebDecoy Cloud, the plugin counts visits that AI products such as ChatGPT, Claude, Perplexity and Gemini send to your site, so they appear on your AI Traffic page. Only the AI product's name, the landing page's path and a count are sent, every fifteen minutes; nothing about the visitor. Pages served from a full-page cache are not counted. Turn it off with the webdecoy_count_ai_referrals filter.

= 2.9.1 =
* Fixed: AI search crawlers and assistants that fetch a page for a person are no longer identified as AI training crawlers. Claude-User, Claude-SearchBot and MistralAI-User were matched as training crawlers, and PerplexityBot is now classified as the search crawler Perplexity documents it as. A cloud path rule that refuses AI training crawlers no longer refuses them.
* Changed: with Block AI crawlers on, PerplexityBot and Claude-SearchBot are now let through like other AI search crawlers (OAI-SearchBot already was). Assistants and agents fetching for a person, such as Claude-User and ChatGPT-User, are still refused.
* Added: Perplexity-User, MistralAI-User, Meta-ExternalFetcher and Claude-SearchBot are recognised (186 crawlers).

= 2.9.0 =
* Added: per-path crawler rules set in WebDecoy Cloud now apply in WordPress too. Connect your site, protect a path in the WebDecoy dashboard and refuse, say, AI training crawlers on it, and this plugin refuses them there as well, by the same rule the WebDecoy edge sensor uses. Watched paths and sites in Monitor count what would have been refused. Cloud rules can only refuse, never allow; Block AI crawlers and the custom allowlist keep working as before.
* Changed: known crawlers are identified from the same registry the WebDecoy dashboard uses (182 crawlers, was 54), so a crawler is named the same thing here and in your reports. With Block AI crawlers on, AI agents and assistants that browse for a person (ChatGPT-User, Claude-User and others) are refused along with training crawlers; add a specific one to the custom allowlist to let it through.

= 2.8.3 =
* Fixed: Block AI crawlers now refuses a recognised AI crawler outright instead of leaving the outcome to heuristic scoring. Before this, a well-behaved AI crawler sending ordinary headers could stay under the block threshold. If you use this setting, please update. The custom allowlist still wins, and monitor mode still only counts what it would have blocked.

= 2.8.2 =
* Internal: release builds are now identical from any machine, and the copyright holder is named as WebDecoy LLC. No functional changes.

= 2.8.1 =
* Changed: the notice after Connect to Cloud no longer claims cloud features are active before this site has reported. Its link opens the WebDecoy page that watches this site for its first report.
* Changed: tested up to WordPress 7.1. The 7.1 changes that broke other plugins (the always-iframed post editor, the post list table row-header move, jQuery UI 1.14.2) touch nothing this plugin does.
* Fixed: a PHP warning logged on every save of the settings page ("Undefined array key min_threat_level"). Harmless, but noisy in debug.log.
* Changed: tested up to WooCommerce 11.0, and the plugin now declares Cart & Checkout Blocks compatibility, so WooCommerce stops listing it as "uncertain".
* Fixed: the WooCommerce honeytoken coupon was silently off on sites that had never saved the WebDecoy settings page, even though the setting showed as on.
* Fixed: a PHP deprecation notice logged by the Detections and Statistics pages on PHP 8.1+ for detection rows with no flags.
* Fixed: saving the settings page before WooCommerce was installed no longer silently turns checkout protection and the honeytoken coupon off.

= 2.8.0 =
* Changed: the plugin's cloud calls now go to in.webdecoy.com, WebDecoy's DDoS-protected ingest address. Same service, sturdier front door. If your firewall allows outbound requests by hostname, allow in.webdecoy.com. Sites that set a custom API URL are unaffected.

= 2.7.1 =
* Removed: the canary trip email introduced in 2.7.0. The canary link sits on every public page, so busy sites would receive an email every hour, forever. Detections belong on the Detections page, not in your inbox. Everything else from 2.7.0 stays: the canary URL in settings, the trip-it-yourself prompt, and the Detections page recording every hit.

= 2.7.0 =
* Added: your canary is now visible and testable. The honeytoken's secret path is shown in Settings (Tripwires tab) with a 'Trip it now' link, on the Detections page when it is empty, and in the dashboard widget. Open it yourself and watch the detection arrive: the fastest proof the whole pipeline works.
* Added: an email to the site admin when the canary trips, whether it was a bot that found the hidden link or you testing the pipeline. At most one email per hour; on by default, toggle under Settings, Tripwires tab. Bait-path and fake-plugin tripwires stay email-silent (public scanners hit those constantly; nothing legitimate ever touches the canary).

= 2.6.0 =
* Added: a reserved test User-Agent that proves your install end to end. Run curl -A "WebDecoy-Test/1.0" https://your-site.example/ and the plugin records a detection and answers with a 403 JSON receipt, so the curl output itself shows the plugin acted. On sites connected to WebDecoy Cloud the event also appears in your dashboard within seconds, labeled as a test and excluded from stats and billing. The test never blocks your IP, never trips enforcement rules, and never sends alerts.

= 2.5.0 =
* Added: a wp webdecoy WP-CLI command for agency deploy scripts. wp webdecoy status reports mode, cloud connection, detection counts, active blocks, and retention. wp webdecoy config list/get/set covers every safe setting, including config set mode monitor|block. wp webdecoy allowlist add|remove|list manages the IP allowlist (whitelist your agency VPN across every client site in one loop). wp webdecoy logs flush clears the local detection log.
* Added: wp-config.php constants for code-locked configuration. WEBDECOY_DEFAULT_MODE ('monitor' or 'block') forces the mode, overrides the stored setting, and locks the admin toggle; a settings save while forced can no longer silently drift the stored mode. WEBDECOY_HIDE_ADMIN_UI hides the WebDecoy menu, dashboard widget, and admin notices for white-label installs (the plugin stays visible in the Plugins list on purpose). WEBDECOY_MAX_LOG_RETENTION overrides the 30-day detection retention (1 to 3650 days).
* Changed: an unrecognized WEBDECOY_DEFAULT_MODE value is ignored rather than guessed. Forcing 'block' on a typo would enforce on a site that asked to watch; forcing 'monitor' would disarm one that asked to enforce.

= 2.4.1 =
* Fixed: cloud features switch on immediately after one-click connect. The connection itself succeeded, but the premium status stayed off until a later background revalidation, so the JS verification token and cloud reporting were silently inactive at the exact moment you had just connected.
* Fixed: the dashboard widget's "Learn more" link landed on the Protection tab instead of the WebDecoy Cloud tab.
* Changed: the Statistics page upsell now opens the in-admin Cloud connect tab instead of leaving your site for the pricing page.

= 2.4.0 =
* Added: filter rules can read what the WebDecoy edge validator concluded about a request, using new edge.* fields: edge.class, edge.clearance, edge.present, and the shorthands edge.verified / edge.crawler / edge.script / edge.browser. edge.class is one of: verified (an identity Cloudflare attested, such as Googlebot, never degrade these), crawler (says it is a crawler, unproven), script (an HTTP client library, not a browser), or browser (nothing non-human fired). This was always matchable as req.header("x-wd-class"), but nothing said so; the Rules screen now documents the fields and what each value means. If the validator is not in front of a request, edge.present is false and every edge.* condition is false. That means "no information", not "human". Safe for blocking, throttling, logging and metering; the Rules screen also explains why you should not use it to serve different page content on a cacheable URL.

= 2.3.4 =
* Added: tripwires can Challenge (browser proof-of-work) or Log only, not just block or serve deception. Log is the safest way to watch a tripwire you have just armed. Challenge needs JavaScript and a click, so nothing automated completes it. On a tripwire, that is the point.
* Fixed: timestamps are stored in UTC and converted for display. They were written in site-local time and compared against UTC, so on any non-UTC site the Today / 7d / 30d filters covered the wrong span and the WooCommerce checkout window was the wrong width. Older rows are left alone rather than shifted, since shifting is wrong for any site that has changed timezone; the discrepancy ages out.

= 2.3.3 =
Follow-up to the 2.3.2 safety release. WooCommerce and reporting fixes.

* Fixed (WooCommerce): the 2.3.2 card-testing fix did not reach stores using Cash on Delivery, Bank Transfer or Cheque. Those gateways never mark an order paid, so every genuine order kept counting as a card-testing attempt. Now decided from the order's status, which every gateway reaches.
* Fixed (WooCommerce): a customer retrying a declined card could look like card testing on their own. The small-amount, decline-count and rapid-succession patterns now require more than one order or more than one card.
* Fixed (WooCommerce): payment results arriving from a gateway callback did not close the checkout attempt they belonged to, so attempts stayed open and kept counting.
* Fixed: the cross-site attacker list is actually read again. In 2.3.2 it was synced hourly and consulted by nothing.
* Fixed: two notices claimed an attacker was blocked network-wide, or would be on Pro. Neither has been true since 2.3.2 stopped that list from blocking. They now say the actor is recognised.
* Fixed: the monitor-mode summary no longer reports that nothing met the bar for enforcement while rate limiting is being withheld.

= 2.3.2 =
Safety release. Please update. This version deliberately makes the plugin do less by default.

* **Monitor mode is now the default.** WebDecoy detects, logs and reports everything and blocks nothing until you switch blocking on under Blocking → Monitor mode. Existing sites are moved to monitor mode by this update.
* Fixed: behind Cloudflare, a load balancer or most managed hosts, every visitor resolved to the proxy's address, so one hostile request could block real visitors for 24 hours. The plugin now detects that condition, refuses to block while it holds, and tells you in the admin.
* Fixed: automatic blocks can no longer target loopback, private ranges, a trusted proxy, or your own CDN front door, and can no longer write a range wider than /24 (IPv4) or /48 (IPv6).
* Fixed: block expiry was stored in UTC and compared against site-local time, so on sites at UTC+1 or further east a short block expired the instant it was written.
* Fixed: a honeypot hit blocked the address permanently instead of for the configured duration.
* Fixed (WooCommerce): three successful sub-$5 orders in an hour were classified as card testing. Completed orders no longer count toward card-testing patterns or the checkout velocity limit. Note: stores using only Cash on Delivery, Bank Transfer or Cheque are not covered by this fix yet, because those gateways never mark an order paid. Monitor mode means it cannot cost you an order in this version.
* Changed (WooCommerce): a suspicious checkout is refused and recorded; it no longer blocks the address across your whole site. Covers both the classic and the Blocks checkout.
* Fixed: monitor mode and the kill switch now apply everywhere the plugin can act: the checkout, the honeytoken coupon, the challenge page, login, comments and registration all previously kept refusing traffic while the admin said nothing was blocked.
* Fixed: the monitor-mode setting is stored rather than only defaulted, so the checkbox shows the real state and saving another setting no longer switches enforcement on by accident.
* Changed: default block duration is 1 hour, was 24.
* Changed: the cross-site actor feed is now advisory intelligence and no longer writes to your block list. Rows it previously wrote are removed on upgrade.
* Added: `define('WEBDECOY_DISABLE', true);` in wp-config.php as an emergency off switch.

= 2.3.1 =
* Fixed: Detections forwarded from your site are now identified by the visitor's own request signature. Previously they were identified by your server's outgoing connection, which is the same for every visitor, so every visitor a site reported was grouped into a single "actor" in the dashboard. Only request header NAMES plus Accept-Language and Accept-Encoding are sent; no header values leave your site.

= 2.3.0 =
* Added: One-click WebDecoy Cloud connect. Approve on app.webdecoy.com and your API keys are provisioned automatically; manual key entry moved under "Advanced: manual configuration"
* Added: Optional monthly security report opt-in when connecting
* Added: Plan entitlements sync after connecting (twice daily, fails open to the free tier)
* Fixed: Statistics page charts could grow endlessly tall once detection data existed (Chart.js containers now have a fixed height)

= 2.2.3 =
* Changed: All CSS and JavaScript is now loaded via the WordPress dependency APIs (wp_register_style/script, wp_add_inline_script, wp_print_styles/scripts). No more raw style/script tags
* Changed: The "Protected by WebDecoy" credit on the challenge page is now opt-in (Settings > Blocking) and off by default
* Changed: Updated bundled Chart.js to v4.5.1 (latest stable)
* Changed: Removed the load_plugin_textdomain() call (unneeded since WordPress 4.6 for directory-hosted plugins)

= 2.2.2 =
* Fixed: A PHP 7.4 fatal error in good-bot verification (use of a PHP 8 function)
* Fixed: Timezone-safe date handling throughout
* Changed: The bundled SDK now uses the WordPress HTTP API exclusively (removed the raw cURL fallback)
* Changed: Requires WordPress 6.1+; tested up to WordPress 7.0
* Internal: Full WordPress Plugin Check compliance (resolved 69 flagged items)

= 2.2.1 =
* Changed: Chart.js (admin Statistics charts) is now bundled with the plugin instead of loaded from a CDN. The plugin makes no external requests until you connect a WebDecoy Cloud account
* Changed: Clarified the External Services disclosure
* Internal: Refactored the self-hosted updater into its own module

= 2.2.0 =
* Added: Tripwires. Deterministic, zero-false-positive blocking of hidden honeypot paths (on by default)
* Added: Honeytoken. An auto-injected invisible decoy link armed as a tripwire (on by default)
* Added: Filter rules. Expression-based rules with an admin rule builder (ip.* / req.* fields)
* Added: IP enrichment (VPN/proxy/Tor, geo, ASN, abuse score) powering ip.* filter fields
* Added: wd_clearance enforcement loop. Silent cookie minting + tripwire forwarding for rotation-proof device lockouts
* Added: Stealth-browser (F1) detection. Catches automation that patches native browser functions
* Added: Deceptive tripwire responses. Fake .env/wp-config/SQL/phpinfo with per-site canary credentials; canary logins flagged as critical
* Added: WordPress-native traps. Fake vulnerable-plugin paths, optional XML-RPC trap, author-enumeration canary
* Added: WooCommerce honeytoken coupons. A hidden decoy coupon; applying it is a deterministic bot signal
* Added: IP allowlist (Settings → Blocking)
* Improved: Rate limiting runs as a rule. Proper 429 + Retry-After + X-RateLimit-* headers, sliding-window algorithm, per-IP/route/user keying
* Improved: Resilient violation reporting (DB spool + cron retry, no page latency)
* Changed: Consolidated onto a single detector path; removed legacy dead code

= 2.1.0 =
* Added: JS execution verification. Detects non-JS HTTP scrapers
* Added: Challenge token meta tag for premium page serve tracking

= 2.0.0 =
* **Major: All detection and protection now works locally. No API key required**
* Added: Invisible proof-of-work (PoW) challenge system
* Added: Behavioral scoring for form submissions
* Added: Statistics page with Chart.js detection trend charts
* Added: Enhanced detections page with date filters, CSV export, bulk actions
* Added: WebDecoy Cloud settings tab (optional premium features)
* Added: Cloud upsell sections throughout dashboard
* Improved: Settings page restructured. Protection tab is now default
* Improved: Dashboard widget with cloud intelligence upsell
* Changed: CDN update checker gated behind WEBDECOY_SELF_HOSTED constant
* Changed: Version bump to 2.0.0 signaling architecture change
* Fixed: PHP 7.4 str_ends_with polyfill (already present)

= 1.3.8 =
* Fixed: Removed no_plugins trigger (deprecated in modern browsers, caused false positives)

= 1.3.7 =
* Version bump

= 1.3.6 =
* Protection hooks only activate when API key is validated as active
* E2E test compatibility

= 1.3.5 =
* Security improvements and code hardening
* Updated WooCommerce compatibility to 9.4
* Performance optimizations for detection checks

= 1.3.0 =
* Major performance improvements
* Added bulk IP blocking/unblocking
* Enhanced good bot detection (60+ bots)
* Improved WooCommerce checkout protection

= 1.0.0 =
* Initial release

== Upgrade Notice ==

= 2.12.0 =
Separate blocked-request counters from saved detections. New counters start after upgrade; no historical backfill. Local analytics need no account.

= 2.10.6 =
Restores classic WooCommerce checkout protection when WebDecoy loads before WooCommerce. Recommended for WooCommerce stores.

= 2.10.5 =
Fixes a false "behind a proxy" warning that switched off blocking on many managed hosts, and the broken button in that warning.

= 2.10.4 =
Security fix: good bots are verified against the visitor's real address, not one a forged header supplies. Recommended upgrade.

= 2.0.0 =
Major update! All protection now works without an API key. Existing API keys continue working. Premium features auto-enable. Settings are preserved.

= 1.3.5 =
Security improvements and WooCommerce 9.4 compatibility. Recommended upgrade.

== Privacy Policy ==

WebDecoy collects the following data locally for bot detection purposes:

* IP addresses
* User agent strings
* HTTP headers
* Browser fingerprint signals
* Request patterns

Visits from known crawlers and bots are also counted per bot and per hour. Those counters hold only the bot's name, whether its address was verified, and a number: no IP address, page or anything else about the request.

This data is stored in your WordPress database and automatically cleaned up after 30 days. No data is sent externally unless you configure a WebDecoy Cloud API key.

For more information, see our [Privacy Policy](https://webdecoy.com/privacy).
