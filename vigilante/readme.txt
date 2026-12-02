=== Vigilant - 100% Free Security Suite: Firewall, 2FA, Login, Headers, Scanner… ===
Contributors: fernandot, ayudawp
Tags: security, firewall, 2fa, malware, scanner
Requires at least: 6.2
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 3.1.1
License: GPL v2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

FREE WordPress Security: firewall, two factor authentication (2FA), security headers, login, malware and password protection, scanner, activity log

== Description ==

### Premium Security. Zero Cost.

Vigilant provides enterprise-level WordPress security features completely free. No premium version, no upsells, no hidden features behind paywalls.

Protect your site with a complete security suite: firewall, two-factor authentication, brute force protection, security headers, file integrity monitoring, closed plugin detection, malware detection, user management, security audit logging, under attack mode, verification of its own files and much more.

Once activated, Vigilant immediately applies firewall rules against common attacks (SQL injection, XSS, file inclusion), security headers, login attempt monitoring, XML-RPC blocking, WordPress version hiding and sensitive file protection (.htaccess, wp-config.php).

### One-Click Security Presets

Choose a preset and get protected instantly:

**Standard** - Balanced security suitable for most websites. Enables all modules with sensible defaults that won't interfere with normal site operation.

**Maximum Security** - Strictest settings for high-security sites. Tighter rate limits, stronger CSP rules, mandatory admin notifications. May require fine-tuning for some setups.

You can always customize individual settings after applying a preset.

== Under Attack Mode ==

Is your site under active attack? Activate Under Attack mode with one click and stop malicious traffic instantly:

* **JavaScript challenge** - Every visitor must pass an automatic browser verification before accessing your site. Real browsers solve it in seconds, bots get blocked completely
* **Aggressive rate limiting** - Requests limited to 30 per minute with 15-minute blocks for offenders
* **HTTP method restriction** - Only GET, POST and HEAD allowed; PUT, DELETE, PATCH and OPTIONS are blocked
* **Empty user agent blocking** - Requests without a user agent header are rejected
* **Full XML-RPC lockdown** during the attack
* **REST API restriction** - Only authenticated users can access the REST API
* **Auto-deactivation** - Mode turns off after 4 hours so you never forget it's on
* **Email notifications** when the mode activates and deactivates
* **HMAC-signed cookies** - Verified visitors get a signed cookie so they only see the challenge once

Under Attack mode works independently from your preset configuration. Your regular settings are preserved and restored when the mode deactivates.

== Two-Factor Authentication (2FA) ==

Add a second verification step to your WordPress login:

* **Authenticator app (TOTP)** - Google Authenticator, Authy, Microsoft Authenticator or any TOTP-compatible app
* **Email codes** - One-time 6-digit verification codes sent via email
* QR code setup directly in user profiles
* 10 backup codes for emergency access if you lose your device
* Configurable grace period for users to set up their authenticator app
* Trusted devices - optionally let users skip 2FA on recognized devices for 30 days
* Role-based enforcement - require 2FA for administrators, editors or any role
* Exclude specific users from 2FA requirements
* Admin tool to reset TOTP for users who lost their authenticator
* Configurable code expiry, attempt limits and email sender name
* User notification emails when 2FA is enabled or the method changes

== Firewall Protection ==

Block malicious requests before they reach WordPress:

* SQL injection blocking
* XSS (Cross-Site Scripting) attack prevention
* File inclusion protection (LFI/RFI)
* Directory traversal blocking
* Bad query string filtering (catches generic suspicious patterns the specific blockers miss)
* Bad bot detection and blocking
* Block requests with empty user agent
* Rate limiting against DDoS and brute force, with optional progressive lockouts
* IP whitelist and blacklist management (IPv4 and IPv6, with CIDR ranges and wildcards)
* User-Agent whitelist and blacklist with partial matching
* Visitor IP detection: from the connection by default, which cannot be spoofed, or from a proxy header behind Cloudflare, a reverse proxy or a load balancer, with a notice when a proxy is detected but not set up
* HTTP method restriction
* Server-level file protection via .htaccess: block direct access to wp-config.php, .htaccess, wp-includes/ and sensitive files (.log, .sql, .bak, .ini, debug.log, readme.html, etc.)
* Block PHP execution in /uploads (one of the most common post-exploit vectors)
* Block web access to the folders where WordPress unpacks updates
* Disable directory browsing

== Login Security ==

Stop unauthorized access attempts:

* Limit login attempts with configurable thresholds
* Progressive lockouts - longer blocks for repeat offenders
* Custom login URL - hide wp-login.php from bots
* Login URL change notifications to all admin-area users
* Hide login error messages - don't reveal valid usernames
* XML-RPC control: leave it on, block only the pingback methods (recommended, it closes the amplification vector while the mobile app and Jetpack keep working), or disable it completely
* Application passwords control
* Email notification when an IP is blocked for exceeding login attempts
* Admin login notifications via email
* IP whitelist for trusted locations

== User Security ==

Comprehensive user account protection:

* Block insecure usernames (admin, test, root, etc.) on new registrations
* Warn about existing users with insecure usernames so you can rename or remove them
* Block author scanning - intercept `?author=N` URLs so WordPress doesn't redirect them to `/author/USERNAME/` and leak the login slug
* Force strong passwords with minimum length
* Password expiration with configurable intervals
* Password history - prevent reusing old passwords
* Force password reset - by specific users, by role, or all users (post-hack recovery)
* Session limits - control concurrent logins per user
* Session management - view and revoke active sessions
* Email verification for new registrations
* Registration approval workflow - manually approve new users
* Admin account monitoring - alerts for new admins, email changes, password changes, privilege escalation
* Display name protection - prevent exposing login username publicly

== Security Headers ==

Achieve Grade A security ratings:

* Content Security Policy (CSP) with a WordPress-compatible default policy and Report-Only mode for safe testing before enforcing
* HSTS (HTTP Strict Transport Security) with includeSubdomains and preload options
* X-Frame-Options - prevent clickjacking
* X-Content-Type-Options - prevent MIME sniffing
* Referrer Policy control
* Permissions Policy (camera, microphone, geolocation, payment, USB)
* Cross-Origin policies (COEP, COOP, CORP)
* HTTPS enforcer with automatic mixed content fix
* Server fingerprint hiding - the `Server:` header is neutralized and `X-Powered-By` and other fingerprinting headers are stripped from responses

== File Integrity Monitoring ==

Detect unauthorized changes to your files and compromised plugins:

* WordPress core against official checksums, plus files added to wp-admin and wp-includes
* Plugins against WordPress.org checksums, themes against their WordPress.org package
* Whatever has no official copy (other plugins and themes, must-use plugins, drop-ins, the rest of wp-content) searched for hidden code
* Critical config files (wp-config.php, .htaccess, the secrets.php drop-in) monitored against baseline, detecting code injection even in files with no official checksum
* Closed and removed plugins detection: a daily check against WordPress.org flags any installed plugin that was closed or silently removed, with per-plugin Ignore
* Line-level diff view of changes, with per-file approval workflow
* Extra file detection in plugins and themes (files not in original distribution)
* Uploads scanning for PHP, double extensions and .htaccess files
* What each finding usually is and what to do about it
* Root directory scanning for non-core PHP files (common attack vector)
* String concatenation obfuscation detection
* Configurable notification levels and an ignore list to dismiss known files
* Excluded paths and file extensions
* Scheduled automatic scans (daily, weekly)
* HTML formatted email alerts with severity sections, including a dedicated section for closed plugins

== Self-Protection ==

A tampered security plugin is worse than none, because it keeps reporting that everything is fine. Vigilant verifies its own files against the checksums WordPress.org publishes, a SHA-256 manifest shipped with the plugin and a fingerprint of that manifest stored in the database:

* At the start of every integrity scan, right after every update, and when the version on disk changes outside the WordPress updater
* Modified, missing and added files, symbolic links and a replaced or deleted manifest are reported, by email with the default settings
* Its own scheduled tasks are watched and scheduled again if something removes them
* Its own block in File Integrity and a check in Security Check, with what each finding means and how to fix it, and no way to switch it off
* One click repair that reinstalls Vigilant from WordPress.org, keeping your settings, tables and log

It detects tampering, not vulnerabilities in Vigilant itself. SECURITY.md explains what it covers, what it does not, and how to verify your installation from outside the server.

== Security Audit ==

Track everything happening on your site:

* Successful and failed login attempts
* Two-factor authentication events
* User account changes (creation, deletion, role changes)
* Content modifications (posts, pages)
* Plugin and theme activations/deactivations
* Security events and blocked threats
* Secrets API changes, by name, never by value
* HTTP request method tracking and filtering (GET, POST, PUT, DELETE)
* Enhanced log detail popup with grouped sections and quick actions
* One-click add IP or User-Agent to firewall whitelist/blacklist from log entries
* Direct IP lookup links to AbuseIPDB
* Configurable retention period, CSV export, and filtering by event type, severity, request method or date

**Audit Alerts** - get an email when the audit log points to something worth your attention, off by default and configured under Security Audit:

* Immediate alerts the moment a serious event is logged, by minimum severity (a new administrator, a closed plugin or a privilege escalation are all logged as Critical)
* Threshold alerts when a category of events spikes within 30 minutes, or 1, 6 or 24 hours, counting only warning and critical events so routine activity never trips them
* A single anti-repeat cooldown keeps a storm of events down to one notice instead of flooding your inbox
* Active alerts surface in Settings & Tools, the Dashboard, the configuration level and the Security Check
* "Send test email" button to confirm delivery

== Security Check ==

On-demand security audit built into the Dashboard. No external services, no accounts, no API keys - everything runs on your server:

* More than 50 checks across 6 categories: SSL/TLS, HTTP Headers, WP Exposure, Access & Auth, Sensitive Files and Internal Checks
* Single 0-100 score with A-E grade, plus per-category breakdown and explanatory details for every check
* 17 exclusive internal checks impossible from the outside: PHP end-of-life status, PHP security fixes, pending updates, inactive plugins, closed or removed plugins, Vigilant self-protection, file permissions, default salts detection, `wp_` table prefix, `admin` username, administrators without 2FA enrolled, module status, recent audit errors, last File Integrity scan result and whether audit alerts are configured
* DNS-only reputation lookup against Spamhaus ZEN, Barracuda BRBL and SpamCop SCBL (informational - listings are flagged but don't deduct from the score)
* Two-phase scan: fast local checks appear in under a second, remote checks stream in as they complete
* Weekly automatic scan with opt-in email alert if the score drops by 10+ points or a new critical check starts failing
* 30-scan history with sparkline trend and delta chip
* "Go to setting" fix link on every failing check, jumping straight to the exact Vigilant field that resolves it
* Smart header diagnostics that report "configured but not being served" when a cache/CDN overrides your headers

== WordPress Hardening ==

Layered protection at the WordPress level - admin, content, head, feeds and database:

* Lock down the admin: disable the built-in plugin and theme file editor, block installations and updates from the admin area, and force HTTPS for the admin area. Compatible with any hosting layout, respecting values already in place and never overriding them
* Disable WordPress's internal page-view cron when you already have a real server-side cron job configured
* Dashboard warning when debug mode is left enabled in production, so error output never leaks to visitors
* Hide your WordPress version everywhere it can leak: from the HTML head, from RSS and Atom feeds, and optionally from every script and style URL on the front-end (stripping only the WordPress version itself, leaving plugin and theme cache busting intact)
* Automatic daily removal of readme.html, license.txt and licencia.txt from the WordPress root, which otherwise expose your version
* HTML head cleanup - remove the RSD link, Windows Live Writer manifest, shortlink header and REST API discovery link
* Database hardening - check for the default `wp_` table prefix and one-click rename tool with full backup before the change
* Comment security - honeypot field against spam bots, force moderation on every new comment, close comments on old posts, disable pingbacks and trackbacks
* Feed management - completely disable RSS and Atom feeds, or only disable them when the site has no published content

== REST API Security ==

Control API access to your site:

* Three access modes: public (default WordPress behavior), authenticated only (closes the API to anonymous visitors), or selective (custom allow/block lists)
* Block user enumeration via `/wp-json/wp/v2/users`
* Protect any list of sensitive endpoints from anonymous access
* Per-plugin compatibility toggles so authenticated mode doesn't break the front-end: WooCommerce, Contact Form 7, Gravity Forms, WPForms, Elementor, Jetpack. oEmbed and Site Health endpoints stay accessible by default

== Security Tools ==

Utilities included:

* **Database Backup** - Download a full or partial database backup as ZIP with table selection
* **Database Prefix Change** - Change the default wp_ prefix to a random secure prefix
* **Export/Import Settings** - Transfer your configuration between sites
* **Configuration Backup** - Download wp-config.php, .htaccess and robots.txt as a ZIP
* **Reset to Defaults** - Start fresh with one click

== Safe by Design ==

Vigilant validates .htaccess and wp-config.php before writing to them, and keeps no copy of them, because they hold your database password: download a backup from Settings & Tools first.

Deactivating removes its blocks from both files and brings back the lines it had commented out. Switch Under Attack mode off before deactivating.

Vigilant checks its own files too, and tells you how to check them yourself: every release ships a MANIFEST.sha256 that sha256sum can verify, and WordPress.org publishes the same checksums for comparison.

== Why Vigilant? ==

Most WordPress security plugins reserve their best features for paid plans. Vigilant gives you everything upfront - no premium tier, no feature locks, no upsells. Firewall, 2FA with authenticator app, security headers, file integrity scanner, security audit, on-demand Security Check with weekly regression alerts, and more. All free, all maintained, all following WordPress coding standards.

We maintain a detailed feature comparison between Vigilant and other popular security plugins (Wordfence, Solid Security, AIOS, Sucuri, SG Security). See what each offers in its free version and where Vigilant fills the gaps.

&rarr; [View the full comparison](https://vigilante.works/comparison.html)

== Installation ==

1. Upload the plugin files to `/wp-content/plugins/vigilante/` or install directly from the WordPress plugin repository
2. Activate the plugin through the 'Plugins' menu in WordPress
3. Go to 'Vigilant' in the admin menu
4. Apply a security preset or customize individual module settings

**Requirements:**

* WordPress 6.2 or higher
* PHP 7.4 or higher
* Apache or LiteSpeed server (for .htaccess features)
* SSL certificate recommended for HSTS

== Frequently Asked Questions ==

= Will this plugin slow down my site? =

No. Vigilant is optimized for performance. The firewall uses efficient pattern matching, database queries are cached with transients, and .htaccess rules execute at server level before PHP even loads.

= What happens when I activate the plugin? =

Vigilant applies its default settings: all modules on, with balanced values for most sites. On Apache and LiteSpeed that writes two blocks to .htaccess, and it writes one block of constants to wp-config.php.

If wp-config.php already defines DISALLOW_FILE_EDIT, DISALLOW_FILE_MODS, FORCE_SSL_ADMIN, FORCE_SSL_LOGIN, DISABLE_WP_CRON, WP_DEBUG, WP_DEBUG_LOG, WP_DEBUG_DISPLAY or SCRIPT_DEBUG, Vigilant comments that line out, marks it and sets the value from its own settings in WP Hardening. If you rely on one of them, check that tab after activating. Your lines come back when you deactivate.

Vigilant keeps no copy of those two files. If you want one, make it before activating.

= What happens when I deactivate the plugin? =

Vigilant removes its Protection and Security Headers blocks from .htaccess, removes its constants from wp-config.php, brings back the lines it had commented out there and clears its scheduled tasks.

Two things to know:

* Switch Under Attack mode off first. Its .htaccess block is removed when the mode ends, not on deactivation.
* If you delete the plugin folder by FTP instead of deactivating, nothing is reverted: remove the blocks between the Vigilante markers by hand.

= How does two-factor authentication work? =

Vigilant supports two 2FA methods. With the **authenticator app** (TOTP), you scan a QR code in your profile to link an app like Google Authenticator or Authy, then enter a 6-digit code from the app on every login. With **email codes**, you receive a one-time code via email after entering your password. If enabled by the site administrator, you can mark your device as trusted to skip 2FA for 30 days.

= What if I lose my phone or authenticator app? =

When you set up TOTP, Vigilant generates 10 backup codes. You can use any of them as a one-time replacement for the authenticator code. If you run out of backup codes, an administrator can reset your TOTP from the plugin settings.

= What if I don't receive the 2FA email code? =

Check your spam folder first. You can click "Resend code" on the verification form. Codes expire after 10 minutes by default. If issues persist, an administrator can temporarily disable 2FA from the plugin settings.

= Can I switch between email and authenticator app? =

Yes. Go to Login Security > Two-Factor Authentication and change the verification method. If notifications are enabled, affected users will receive an email explaining the new method and how to set it up.

= Which user roles require 2FA? =

By default, 2FA is enforced for administrators and editors. You can customize which roles require 2FA in the Login Security settings, and exclude specific users individually.

= How do I recover if I'm locked out? =

Access your site via FTP/SFTP and either rename the plugin folder to disable it temporarily, or delete the `vigilante_login_attempts` table rows for your IP address in the database.

= Will the firewall block legitimate users? =

The firewall is configured to allow normal WordPress operations, including the block editor, REST API, and popular page builders. If you experience issues, you can whitelist specific IPs or adjust rate limiting thresholds.

Block Bad Bots also stops SEO crawlers (Ahrefs, Semrush, Majestic, Screaming Frog) and command line clients (curl, wget, python-requests). To let one of them through, add its name to User-Agents not treated as bots, in the same tab.

= Why is a blocked request missing from the Security Audit? =

Requests are blocked in two places:

* Rules in .htaccess (bad bots, bad query strings, unusual HTTP methods, protected files) answer 403 before WordPress loads, so nothing is logged.
* The PHP firewall logs what it blocks. "Bad bot blocked" shows the entry of the list that matched; the full User-Agent is in its own column.

A page served by a page cache or a CDN reaches neither. Read the log as a floor, not as a count of every attack.

= How does Vigilant work on a multisite network? =

The whole network has one configuration, set in Network Admin › Vigilant. Each site keeps its own:

* IP and User-Agent lists, and the login IP whitelist.
* Login address, and whether its users are told when it changes.
* Alert recipients, CSP report address and the addresses its activity log leaves out.

Network sites, in the network admin, lists every site with its Security Check, the blocked addresses of the whole network, File Integrity and the scheduled tasks. On a network of subdirectories, while the main site hides its login, the subsites that share its domain sign in there too.

The first network admin screen after updating copies the settings of the main site to the network, and a report says which sites had different ones.

= Can I use this with other security plugins? =

While Vigilant works standalone, running multiple security plugins can cause conflicts. We recommend testing in a staging environment first if you need to combine security solutions.

= Does this work with caching plugins? =

Yes. Vigilant is compatible with popular caching plugins. The firewall runs before cache layers, and .htaccess rules don't interfere with caching mechanisms.

= Does this work with WooCommerce? =

Yes. Vigilant includes compatibility settings for WooCommerce. The REST API security module automatically allows WooCommerce endpoints, and the firewall won't block payment gateway connections.

= How do I test my security headers? =

Use the built-in header testing tool in the Security Headers tab, or visit securityheaders.com with your site URL to get a security grade.

= What is Security Check? =

Security Check is an on-demand audit built into the Dashboard. It runs more than 50 checks across 6 categories (SSL/TLS, HTTP headers, WordPress exposure, access and authentication, sensitive files, and internal checks) and returns a 0–100 score with an A–E grade. Unlike external online scanners, it runs entirely on your server and has access to 17 exclusive internal checks: PHP end-of-life status, PHP security fixes, pending updates, closed/removed plugins, Vigilant self-protection, file permissions, default salts detection, administrators without 2FA enrolled, and more.

= Does Security Check send my data to an external service? =

No. All checks run on your server. The only external traffic is three DNS lookups against public blacklists (Spamhaus, Barracuda, SpamCop) for the reputation category: standard DNS queries with no authentication, no API keys, and nothing sent beyond your site's IP address.

= What does the Security Check score measure? =

It adds the points of every check that passes, out of the checks it could run.

* Some checks test the live site: HTTPS, the headers the browser receives, files that should not be reachable.
* Others read a Vigilant setting, such as the custom login URL, the login attempt limit or two-factor. They count while the module that applies the setting is switched on, and tell you whether it is on, not whether a CDN or your host changes the result.
* A check that could not be run, because the site did not answer in time for example, is left out of the score and counted as not measured.

The letter follows one scale: A is 100, B from 85, C from 70, D from 50 and E below. The Dashboard also shows Vigilant configuration, a bar with no letter: it only counts what is switched on, so the two figures can differ.

= How often should I run Security Check? =

Run it manually after any significant change (plugin update, server migration, new user role configuration). For ongoing monitoring, enable the weekly automatic scan from the widget. You'll only receive an email if the score drops by 10 points or more, or if a new critical check starts failing — so no spam from routine scans.

= What is password expiration? =

You can require users to change their passwords after a set number of days (30, 60, 90, etc.). Users are warned before it expires. Once it does, they are taken to their profile to set a new one before they can do anything else. Password history prevents reusing recent passwords.

= What is registration approval? =

When enabled, new user registrations require manual approval by an administrator before the account becomes active. Pending users cannot log in until approved. You can configure auto-rejection after a set number of days.

= What does email verification do? =

New users must verify their email address by clicking a link before their account becomes active. This prevents fake registrations and ensures valid contact information.

= How do session limits work? =

You can limit how many concurrent sessions each user can have. When the limit is reached, either the new login is blocked or the oldest session is terminated, depending on your configuration.

= Can I export the security audit log? =

Yes. The security audit log can be exported to CSV format for external analysis or compliance reporting. You can also filter logs by event type, user, or date range before exporting.

= Which events are sent by email? =

Every event is logged as Info, Warning or Critical. By email you get:

* Security Audit alerts: Critical events by default, such as a closed plugin. Choose "Warning and Critical" to get more.
* Admin monitoring, in Users: a new administrator, a change of role to administrator and changes to an administrator's email or password. Each has its own checkbox.
* File Integrity: the findings of each scan, according to the level you chose.
* Self-protection: always, when Vigilant's own files change.

= What files does the integrity scanner check? =

It checks:

* WordPress core, against the checksums WordPress.org publishes, plus any file added to wp-admin or wp-includes.
* Plugins from WordPress.org, against their checksums.
* Themes from WordPress.org, against the package WordPress.org publishes for the installed version. It is downloaded once per version.
* In both, files that changed, files that are missing and PHP files that are not in the published copy.
* Plugins and themes from anywhere else, must-use plugins and drop-ins (advanced-cache.php, object-cache.php and the like). There is no official copy of them, so they are searched for obfuscated code.
* The uploads directory, for PHP and other scripts, double extensions, .htaccess files and PHP configuration files.
* The other folders of wp-content (languages, upgrade and the like), for hidden code in their PHP files, unless they are in Excluded Paths. A translation file has to hold text and nothing else.
* The site root, wp-content and the plugins folder, for loose files that do not belong there, backups left within reach and a .user.ini or php.ini that loads another file.
* wp-config.php and .htaccess, for any change since you last approved them.

The results name what could not be compared. For those, a clean result means no hidden code was found, not that every file is the original one. A PHP file too large to be searched (over 8 MB) is listed as not searched.

= What do the file integrity findings mean? =

* Modified: the file does not match the copy on WordPress.org. Usually an update that did not finish or a manual edit. Reinstalling the plugin, theme or WordPress fixes it.
* Suspicious: code where none is expected (PHP in uploads or in the site root) or obfuscated code. Real infections land here, and so do the cache or template files some plugins generate.
* Extra: a file that WordPress, the plugin or the theme does not ship. Often legitimate. A copy of wp-config.php or a database dump in the site root should be moved out.
* Critical config: wp-config.php or .htaccess changed since you last approved them.
* Closed or removed: WordPress.org closed the plugin. Replace it.

= I got an email saying wp-config.php or .htaccess changed. Was I hacked? =

Usually not. Cache, security and redirection plugins rewrite their own blocks in those files, often on every update, and Vigilant reports every change it did not make itself.

Open File Integrity, press Review changes and read the lines. If they belong to a plugin you use, press Approve: that records the current content as the reference and does not touch the file. Lines you cannot explain need a closer look, above all the ones that load a file (auto_prepend_file, include) or send requests to a PHP file.

You get that email once per change, not after every scan. The change stays listed in File Integrity until you approve it.

= The scan keeps reporting files that are fine. What can I do? =

* Ignore hides one file.
* For a folder where a plugin keeps generating PHP (compiled templates, caches), add the folder to Excluded Paths, for example wp-content/uploads/cache.
* If the scan says it ran out of time in a folder of wp-content, such as a very large cache, add that folder to Excluded Paths too.
* A .htaccess inside uploads that only denies access protects that folder, and is not reported. WooCommerce writes several.

= What does Vigilant write to .htaccess and wp-config.php? =

On Apache and LiteSpeed, two blocks in .htaccess, between the lines `# BEGIN Vigilante Protection` and `# END Vigilante Protection`, and `# BEGIN Vigilante Security Headers` and `# END Vigilante Security Headers`. While Under Attack mode is on there is a third one, `# BEGIN Vigilante Under Attack`.

In wp-config.php, one block between `/* BEGIN Vigilante Security Constants */` and `/* END Vigilante Security Constants */`, and the prefix `// [VIGILANTE_ORIGINAL]` on any line of yours that defined one of the same constants.

Vigilant writes these blocks when you save its settings and after it updates, not in between. If another plugin or a person removes one, save that tab again to write it back.

= I updated from a version that stored wp-config.php in the database. Is there anything else to do? =

Previous versions kept a copy of wp-config.php in an option, with the database password and the eight authentication keys and salts. Updating removes the copy, but cannot undo an exposure that already happened. If your database, or a backup of it, may have been read by somebody else while that copy was stored:

* Replace the eight keys and salts in wp-config.php with fresh ones from the WordPress.org secret-key service. Everybody is signed out, you included, which is the point. If File Integrity watches a wp-content/secrets.php, approve it once more afterwards.
* Have a backup code at hand first if you use an authenticator app with Vigilant: new keys stop the app codes from working. A backup code still lets you in, and you can set the app up again from your profile.
* Do not replace WP_SECRETS_KEY with them, if your wp-config.php has it: it is not one of the eight, and a new one makes every secret kept with the WordPress Secrets API unreadable. If it was already in wp-config.php while that copy was stored, treat the secrets as exposed: create new credentials at each service, then change WP_SECRETS_KEY and delete the Secrets API root key before you enter them again.
* Change the database password if your host lets you.

= Does a scan always check the whole site? =

Not on a very large one. A scan runs for 60 seconds at most and starts from the beginning each time. With many plugins, a large uploads folder or a large cache, it may not reach every plugin and theme, and it is the same part that is left out on every scan.

* File Integrity says when the last scan was partial, and names the plugins, the themes and the areas it did not reach. The scan email says it too.
* Security Check does not count a partial scan as a clean one.
* If the server stops the scan before it ends, or WordPress does not run its scheduled tasks, nothing is stored. File Integrity and Security Check then say that no scan has finished since the date shown.
* To check what was left out, File Integrity lists the folders the scan did check: add them to Excluded Paths, run a scan by hand, and take them out again.
* While the whole folder of a plugin or of a theme, or the uploads folder, is in Excluded Paths, File Integrity and Security Check keep saying so: no scan looks inside it.
* Adding large folders that do not need checking to Excluded Paths leaves more time for the rest.

= How often does the file integrity scan run? =

You can configure automatic scans to run daily or weekly. You can also run manual scans at any time. Email notifications support three levels: every finding, serious findings only (suspicious and extra files, changes in wp-config.php or .htaccess and closed plugins), or disabled. The email goes out when a scan finds something new, so a finding you were already told about is not repeated.

= How do I know Vigilant itself has not been tampered with? =

Vigilant verifies its own files against the checksums WordPress.org publishes for your version, the MANIFEST.sha256 file shipped with the plugin and a fingerprint of that manifest stored in your database. The result appears in File Integrity, with the results of the last scan, and in Security Check. To check from outside WordPress, run `wp plugin verify-checksums vigilante`, or `php bin/verify-manifest.php` inside the plugin folder, which also reports added files and accepts line endings rewritten by the host. SECURITY.md lists every option.

= What is the MANIFEST.sha256 file? =

A list of the SHA-256 checksum of every file in the plugin, in the standard format of the sha256sum tool, generated as the last step of each release. It is what lets Vigilant, and you, notice a changed file even when WordPress.org cannot be reached. readme.txt and changelog.txt are not in it, because WordPress.org allows updating them without a new version.

= Vigilant says that its scheduled tasks were missing. What should I do? =

Usually nothing. Vigilant has already scheduled them again, and the notice is not about changed files.

* WordPress itself drops a scheduled task when it cannot save its next run, for example if the database does not answer at that moment.
* A cleanup or optimization plugin can remove scheduled events: exclude the ones whose name starts with vigilante_.
* The notice goes away by itself after a week with no task missing.
* If it turns critical, the same task was missing three times in one week or four in a month: something is removing it. Look for the plugin or the hosting job that does it, and if you find neither, review recently installed plugins and the administrator accounts.

= Does self-protection detect vulnerabilities in Vigilant? =

No. It detects that Vigilant's files were changed, deleted or added to, not bugs in its code. Vulnerabilities are fixed in new releases, so keep Vigilant updated, and report any you find as SECURITY.md explains.

= What is the difference between Standard and Maximum presets? =

Standard applies balanced settings suitable for most sites. Maximum applies stricter rules: lower rate limits, tighter CSP policies, required admin notifications, session limits, and more aggressive hardening. Maximum may require adjustments for sites with complex functionality.

= Where are backups stored? =

Nowhere on the server. The configuration backup (wp-config.php, .htaccess and robots.txt) is a ZIP built on the fly and sent to your browser, and Vigilant keeps no copy of those files, because they hold your database password and other secrets. A database backup you download is generated as a temporary ZIP with an unguessable name and removed right after the download.

= What is Under Attack mode? =

Under Attack mode is an emergency feature you can activate when your site is experiencing an active attack. It adds a JavaScript challenge that real browsers solve automatically in a few seconds, while bots and automated scripts are blocked completely. It also applies aggressive rate limiting, blocks restricted HTTP methods, and restricts API access.

= Will Under Attack mode affect my logged-in users? =

No. Logged-in users, admin pages, cron jobs, AJAX requests, and the login page are all excluded from the JavaScript challenge. Only unauthenticated frontend visitors see the verification page.

= What if I forget to turn off Under Attack mode? =

It automatically deactivates after 4 hours. You will also receive an email notification when it activates and deactivates.

= Does Under Attack mode change my regular security settings? =

No. It operates independently from your preset configuration (Standard or Maximum). Your regular settings are untouched and continue working normally after Under Attack mode deactivates.

= How does the database backup work? =

Go to Vigilant > Tools > Database Backup. Select which tables to include (or leave all selected), then click Download. The backup is generated as a temporary ZIP with an unguessable name, streamed to your browser and deleted from the server immediately after the download.

= What does changing the database prefix do? =

WordPress uses wp_ as default table prefix. Changing it to a random prefix adds a layer of protection against SQL injection attacks that target default table names. Go to Vigilant > WP Hardening > Database Hardening. Always create a backup before changing the prefix.

= How do I exclude management services like ManageWP from the firewall? =

Go to Vigilant > Firewall > User-Agent Lists and add the service name (e.g., ManageWP, MainWP, UptimeRobot) to User-Agents not treated as bots. Partial matching is used, so "ManageWP" matches any User-Agent that contains it. This only exempts it from the bad bots rules: any client can send any User-Agent, so every other firewall rule still applies.

If you also use a custom login URL, add the management dashboard's IP address to the firewall IP Whitelist as well. Some operations (for example pushing a plugin update from MainWP) reach wp-admin without a WordPress session and with a generic WordPress user agent rather than the service name, so the User-Agent rule alone would not match them. A whitelisted IP is allowed past the hidden login/wp-admin protection (it still has to authenticate).

= Can I send security notifications to someone other than the site admin? =

Yes. Go to Vigilant > Settings & Tools > Notification settings. You can add additional email recipients (one per line) and optionally uncheck the WordPress admin email. This is useful for maintenance professionals managing multiple sites who need to receive all security alerts.

= Can I customize notification recipients programmatically? =

Yes. Use the `vigilante_notification_recipients` filter. It receives and returns an array of email addresses used for all administrative notifications:

`add_filter( 'vigilante_notification_recipients', function( $recipients ) {
    $recipients[] = 'security-team@example.com';
    return $recipients;
} );`

= A form is blocked with "Hex encoding detected". How do I let one field through? =

Tokens, hashes and wallet addresses almost always pass: the rule only blocks a `0x...` value that decodes to plain text, and random bytes very rarely do. If a field of one of your forms is still blocked, add the field by name with the `vigilante_firewall_excluded_fields` filter, in a plugin or in your theme's functions.php:

`add_filter( 'vigilante_firewall_excluded_fields', function( $fields ) {
    $fields[] = 'my_field';
    return $fields;
} );`

* The firewall then stops looking at that field, because only its SQL injection rules read form fields.
* Add only fields of forms you know. Anyone can send a field with that name.

== Screenshots ==

1. Security Dashboard - Security score, module controls, and preset selection
2. Two-Factor Authentication - Second verification step during login
3. Login Security - Brute force protection, 2FA, lockouts, and custom login URL
4. User Security - Complete user protection tools and settings
5. Password Expiration - Force periodic password changes with history
6. Registration Approval and Session Limits - Control new users and concurrent logins
7. File Integrity - Scanner settings and verification results
8. Security Audit - Filterable event viewer with export option
9. Database Backup - Download full or partial database backups with table selection
10. Security Check - On-demand audit widget with score, per-category breakdown, and fix links

== Changelog ==

= 3.1.1 =
Faster file scans, lighter maintenance on large networks, and the PHP security release of November 2026 in Security Check. Fixes scan results that were not stored.

* New: File Integrity reports the PHP files that updates leave in their folders, when two scans in a row find them.
* New: Security Check includes the PHP security release of November 2026 and PHP 8.6, and lists every critical release that is missing.
* New: on a network, the activity log shows the 404 page copies and weekly Security Checks that had to be skipped.
* Improved: plugin checksums from WordPress.org are kept for 4 to 7 days, and requested again before a change is reported.
* Improved: scheduled scans can reuse the status of plugins on WordPress.org for up to 12 hours.
* Improved: scan results are no longer loaded on every page.
* Improved: ignored files are checked within a time limit, smallest first. Those not checked are shown as Still ignored.
* Improved: on a network, weekly Security Checks run one at a time.
* Improved: on a network, the 404 page copies are renewed in batches and no longer start the tasks of each subsite. Subsites with no visits depend on their own cron again.
* Improved: rate limiting writes less to the database.
* Fix: on a network, the main site maintenance, or several Security Checks at once, could leave every site waiting.
* Fix: an invalid answer from WordPress.org could show an open plugin as removed. A check cut short lost the status of the plugins it had not reached, and whether they were ignored.
* Fix: some characters in a file name, such as emojis in old databases, kept the scan results from being stored, but the scan date still changed.
* Fix: File Integrity and self-protection could overlook files with certain names.
* Fix: checking a very large ignored file could stop the scan.
* Fix: the notice that your password is about to expire came back on the next screen. Closing it now hides it until the next day, except on the last day.

= 3.1.0 =
One configuration for the whole network on multisite, set in Network Admin, with each site keeping its own lists and login address. The first network admin screen after updating migrates the settings. Single sites work as before.

* New: on a multisite network, Vigilant has one configuration for the whole network, set in Network Admin › Vigilant, and every site follows it. Each site keeps its own IP and User-Agent lists, login IP whitelist, login address and whether its users are told when it changes, alert recipients, the CSP report address and the addresses left out of its activity log. On each site the network settings are shown read-only and labelled, and they are changed from the network admin only, also by a network administrator working on the main site. On the main site, its CSP report address, its login address, its login IP whitelist and its alert recipients act on every site, so changing them takes a network administrator. Single sites work as before. Props to @calzbert for the _Vigilante Network Sync_ design that informed this feature.
* New: the first screen a network administrator opens on the main site after updating, or wp vigilante network-config migrate, gives the network the configuration of the main site, in batches and without touching the subsites. A report then names the sites whose settings were different or stricter, without their values, and links each setting to where it is changed; each network administrator can dismiss it, and Settings & Tools keeps a link to it. Redirect HTTP to HTTPS and Fix mixed content stay on if any site had them, and none of the four HTTPS settings acts on a site that is not already on HTTPS. Subsites that never saved their settings blocked XML-RPC entirely; they now follow the main site, which blocks pingbacks only. A site that changes its settings while the migration runs is read again before the switch. Going back to 3.0.14 keeps working: each subsite still has its own settings, and the main site has the network ones, and what the main site changes meanwhile becomes the network configuration again on the way back, server rules included.
* New: Network sites, a screen of the network admin, also in the menu of the main site, with the self-protection status of the installation, the configuration level of the network, the module switches, the weekly Security Check, presets and Under Attack, the sites of the network with a search, their Security Check and their own settings, the blocked addresses of the whole network, File Integrity and the scheduled tasks.
* New: two-factor authentication becomes one policy for the network once a network administrator confirms it, from the migration report or with wp vigilante network-config confirm-two-factor; an account is then asked for a second factor when it has an enforced role on any site. Until somebody confirms it, accounts are asked as before, when any site they belong to asks, so nothing is weakened without a decision.
* New: on a network of subdirectories, while the main site hides its login screen, the login screen of every subsite that shares its domain answers visitors who are not signed in with the 404 page of that subsite, and everyone signs in on the main site. Password reset and the other screens of wp-login.php keep working, and subsites with their own domain and networks of subdomains keep their login screens. Login Security in the network admin says whether they are closed and why not, and the constant VIGILANTE_SUBSITE_LOGIN_OPEN set to true in wp-config.php opens them all. Other plugins can ask Vigilante_Login_Security::subsite_login_closed() and answer the same way with Vigilante_Login_Security::send_login_not_found(). The login address of the main site and its Login Security switch decide this, so changing them takes a network administrator, also before the network is migrated.
* New: a network setting hides Vigilant from site administrators: no menu, no notices and no requests, except setting up their own authenticator app.
* Improved: on a network, failed logins and lockouts count for the whole network, so an address locked out on one site is locked out on all of them, where before it had five attempts on each site. Only the login IP whitelist of the main site exempts an address from that count, and changing it takes a network administrator. The rate limit counts visitors who are not signed in for the whole network too, while signed-in users still count on each site. Unblocking an address takes a network administrator.
* Improved: on a migrated network, File Integrity scans once for the whole installation, from the main site, instead of every site scanning the same files and sending the same email. A site administrator sees, ignores and clears what is in the uploads of that site.
* Improved: on a migrated network, the main site runs the scheduled tasks of every site in batches (activity log retention, expired two-factor codes and trusted devices, the copy of the 404 page of a hidden login) and schedules the weekly Security Check on every site, spread over the week; until now only the main site ran it when Vigilant was active on the whole network. Self-protection is checked once, by the main site, and every site shows the result.
* Improved: on a migrated network, the password policy, password expiration, session limits and the warnings about administrators look at the roles of an account on every site, and a network administrator counts as an administrator. Registration approval stays with each site.
* Improved: on a migrated network, Under Attack mode is switched on and off for the whole network, from Network sites, and its emails say so.
* Improved: a new site of the network gets the tables of Vigilant when it is created, when Vigilant is active on the whole network.
* Improved: the settings can no longer be saved through options.php. They are changed from the screens of Vigilant, which check what each user may change.
* Improved: the confirmation of the button that adds your IP to the whitelist is shorter. On a network it says what the whitelist of that site skips: on a subsite, the PHP checks of that site but not the server rules, which follow the list of the main site. Reported by @calzbert.
* Improved: Settings & Tools shows its tools in rows of the same height, with the two backups together.
* Improved: the settings search finds the module switches, the presets and Under Attack on the Dashboard, Trusted proxy IPs, Don't repeat alerts and Accounts without the app. Each result is named like its row, with the other names as keywords.
* Fix: on a network of more than 200 sites, the two-factor check of a network administrator did not look at the sites after the first 200.
* Fix: on a network, an account that must use the authenticator app and had not set it up lost its sessions on the update to 3.0.14 once for every site that asks for the app, as each site was opened for the first time. Now it happens once for the whole network. Reported by @calzbert.
* Fix: on a network where Vigilant is not active on every site, a new password set on a site without Vigilant did not start the day of wrong two-factor codes again.
* Fix: with a hidden login URL, wp-login.php still showed the login form when the action in the address was written in capitals or with a space, such as ?action=LOGOUT, because Vigilant read the action in lowercase and WordPress reads it as it comes. Reported by @calzbert.
* Fix: the browser tab of the admin page of any other plugin whose address starts with vigilante was titled Vigilant › Dashboard.
* Fix: on a network that lets visitors register sites, wp-signup.php showed visitors who are not signed in a log in link with the hidden login address.
* Fix: a successful login cleared the failed attempts of that address against every account, so anyone with an account of their own, such as a shop customer, could log in every few attempts against another account and never be locked out. Now it clears only the failed attempts against the account that logged in, typed with its user name or its email address, never a lockout that is still running, and the leftovers of a lockout that has already ended.
* Fix: failed logins typed with an email address longer than 60 characters were not counted, so they never led to a lockout. Now they count, and a successful login does not clear them: they expire on their own.

For older changelog entries, please check the [changelog.txt](https://plugins.svn.wordpress.org/vigilante/trunk/changelog.txt) file

== Upgrade Notice ==

= 3.1.1 =
Faster file scans, lighter maintenance on large networks, and the PHP security release of November 2026 in Security Check. Fixes scan results that were not stored.

== Support ==

Need private support or custom development?

Do you need one-on-one help, priority troubleshooting, or a custom feature, integration, or tweak built specifically for your site? I offer private support and custom development. Just [contact me](mailto:vigilante@ayudawp.com) and tell me what you need.

Need help or have suggestions?

* [Official website](https://servicios.ayudawp.com/)
* [WordPress support forum](https://wordpress.org/support/plugin/vigilante/)
* [YouTube channel](https://www.youtube.com/AyudaWordPressES)
* [Documentation and tutorials](https://ayudawp.com/)

Love the plugin? Please leave us a 5-star review and help spread the word!

== About AyudaWP ==

We are specialists in WordPress security, SEO, AI and performance optimization plugins. We create tools that solve real problems for WordPress site owners while maintaining the highest coding standards and accessibility requirements.
