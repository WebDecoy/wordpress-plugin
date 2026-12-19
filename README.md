# WebDecoy Bot Detection

[![WordPress Version](https://img.shields.io/badge/WordPress-6.1%2B-blue.svg)](https://wordpress.org/)
[![PHP Version](https://img.shields.io/badge/PHP-7.4%2B-8892BF.svg)](https://php.net/)
[![License](https://img.shields.io/badge/License-GPLv2%2B-green.svg)](https://www.gnu.org/licenses/gpl-2.0.html)
[![CI](https://github.com/WebDecoy/wordpress-plugin/actions/workflows/ci.yml/badge.svg)](https://github.com/WebDecoy/wordpress-plugin/actions)

Detect bots, identify AI crawler traffic, and protect WordPress forms, logins, XML-RPC, the REST API and WooCommerce checkout. Local protection works without a WebDecoy account or API key. Start in monitor mode, inspect the evidence, and test your site before enabling enforcement.

**[Install WebDecoy from WordPress.org →](https://wordpress.org/plugins/webdecoy/)** · [WordPress setup walkthrough](https://webdecoy.com/wordpress/)

## See WooCommerce checkout protection in action

Three rapid synthetic failed orders. The fourth checkout attempt refused. Separate normal offline test orders accepted on both classic and Blocks checkout.

[![Animated excerpt of the controlled WooCommerce test: synthetic failed orders, checkout refusal, and a separate normal test order accepted.](docs/media/woocommerce-checkout.gif)](https://youtu.be/pYzsU-EGO_0)

[Watch the full 48-second demo](https://youtu.be/pYzsU-EGO_0) · [Test details and rollout guide](https://webdecoy.com/blog/woocommerce-bot-protection-checkout-carding-fake-orders/)

*Condensed, sped-up excerpts from an isolated lab: WebDecoy 2.10.6, WooCommerce 11.2.1, WordPress 7.1 and PHP 8.3. The failure gateway never contacts a payment processor; normal orders use an offline gateway. This demonstrates one synthetic failed-order pattern, not a production detection rate or live card-payment test. Use 2.10.6 or newer for the classic checkout load-order fix.*

## Features

- **Invisible checks** -- Browser and proof-of-work checks without image puzzles
- **Local protection** -- No WebDecoy account or API key required; review monitor mode and checkout settings before enforcing
- **Multi-layer detection** -- Server-side analysis, client-side fingerprinting, and proof-of-work challenges
- **Good bot verification** -- Reverse DNS verification for Googlebot, Bingbot, and other legitimate crawlers
- **MITRE ATT&CK path analysis** -- Detects admin probing and config file access attempts
- **Rate limiting** -- Automatic blocking with configurable thresholds
- **IP blocking** -- Individual and CIDR ranges, IPv4/IPv6, with optional expiration
- **WooCommerce integration** -- Checkout protection against carding attacks
- **XML-RPC and REST API lockdown** -- Refuse `system.multicall` or XML-RPC entirely; limit the REST API to logged-in users with an allowlist of public routes
- **Country and network blocking** -- Block countries or ASNs, permanently or until a date; free behind Cloudflare
- **Payment webhooks never blocked** -- Stripe, PayPal, WooPayments, Mollie and other gateway callbacks skip every check
- **Early blocking (opt-in)** -- A must-use plugin refuses blocked addresses before WordPress loads; never applies to wp-admin, logged-in users or allowlisted addresses
- **Firewall rules** -- Refuses .env/.git/credential probes, config backups, SQL dumps, phpinfo, web shells, path traversal and SQL/script/command injection in the query string
- **Login lockouts** -- Escalating lockouts after failed logins (10 min, 1 h, 1 day), per address and per network with a floor so one user can't lock out a shared office
- **Repeat offenders** -- Longer automatic blocks for addresses blocked again within a week; optional whole-network blocks
- **Two-factor login** -- Authenticator-app codes plus single-use backup codes, set up from the user's profile with a locally drawn QR code; optional requirement for administrators
- **Security headers** -- nosniff, Referrer-Policy, clickjacking protection, optional HSTS and a starter CSP; never overrides headers already set, embeds keep working
- **Custom login address** -- Moves wp-login.php to a chosen address; wp-login.php and wp-admin return 404 to logged-out visitors
- **Live traffic** -- Live feed of requests WebDecoy blocked, challenged, throttled or (in monitor mode) would have blocked, with country, network, verdict and reason; never other visitors
- **Silent challenge with a visible fallback** -- The challenge page clears real browsers with nothing to click and shows a checkbox, or FCaptcha when configured, only when that fails
- **Dashboard & statistics** -- Detection trends, threat breakdown, and recent activity

## Installation

### From WordPress.org

1. Go to **Plugins > Add New** in your WordPress admin
2. Search for "WebDecoy"
3. Click **Install Now**, then **Activate**

### Manual Installation

1. Download the plugin ZIP from the [WordPress.org listing](https://wordpress.org/plugins/webdecoy/)
2. Go to **Plugins > Add New > Upload Plugin**
3. Upload the ZIP file and click **Install Now**
4. Activate the plugin

Connect a WebDecoy account if you want the central dashboard. [Start free](https://app.webdecoy.com/login?intent=signup&utm_source=github&utm_medium=readme&utm_campaign=wordpress-plugin&utm_content=hermes_github). Local reports in your WordPress dashboard need no WebDecoy account or API key.

## Coverage on cached pages

A cache can answer the page request before WebDecoy's PHP detection or crawler
counter runs. Supported WordPress caches expose an opt-in for known AI and search
crawlers on **WebDecoy → AI Traffic**. Use a WebDecoy edge sensor when an upstream
cache serves requests before WordPress.

Cached pages can still report browser signals if the scanner script loads and
the site's same-origin `wp-admin/admin-ajax.php` accepts POST requests. If
WordPress rejects an expired scanner nonce, the scanner fetches a current one
and retries the report once. Keep this AJAX endpoint out of cache and purge
cached HTML after upgrading so it loads the updated scanner.

### Browser input observation coverage

The storefront scanner can send bounded ordinary-input timing summaries and
content-free control-handoff windows through the same signed-in WordPress AJAX
relay. It never sends input values, individual keys, field names, selectors,
coordinates, or page content. Observation-only reports do not enter the local
WordPress detection log and cannot change its score, block action, or challenge
decision. Connected sites can see server-validated observations in WebDecoy
Cloud; missing, excluded, malformed, and insufficient evidence remains unknown.

This coverage is limited to pages where `webdecoy-scanner.js` loads. The
single-click proof-of-work interstitial cannot supply sufficient ordinary-input
timing, and the separately bundled silent-clearance client has no WordPress
observation relay, so both surfaces are explicitly unsupported rather than
reported as clear. Checkout or cache layers that omit the scanner are likewise
not covered. Paste, autofill, composition/IME, touch/pen, password, payment,
one-time-code, and other sensitive or ambiguous input stays excluded or unknown.

## Development

### Prerequisites

- PHP 7.4+
- [Composer](https://getcomposer.org/)

### Setup

```bash
composer install
```

### Coding Standards

```bash
composer run phpcs
```

### Static Analysis

```bash
composer run phpstan
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for detailed contribution guidelines.

## License

This project is licensed under the GPL v2 or later. See [license.txt](license.txt) for details.
