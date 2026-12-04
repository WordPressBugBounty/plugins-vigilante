<?php
/**
 * Settings Class
 *
 * Centralized settings management with default values
 *
 * @package Vigilante
 */

// Prevent direct access
if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Class Vigilante_Settings
 *
 * Handles all plugin settings with defaults, getters and setters
 */
class Vigilante_Settings {

    /**
     * Option name in database
     */
    const OPTION_NAME = 'vigilante_options';

    /**
     * The configuration of a whole network, as a network option of the main network
     *
     * One per installation, not one per network: wp-config.php and the root
     * .htaccess belong to the installation (see owns_shared_files()), so a
     * secondary network reads this one and does not change it. It holds every
     * setting except the per-site ones (get_site_keys()), which each site keeps
     * in its own vigilante_options. It only exists once the migration from the
     * per-site configuration has finished, and its existence is what
     * network_config_active() answers: until then every site keeps running on
     * its own vigilante_options, exactly as in 3.0.x.
     *
     * @since 3.1.0
     */
    const NETWORK_OPTION = 'vigilante_network_options';

    /**
     * Small state of the network configuration, read together with it
     *
     * Holds the fingerprint of the copy kept on the main site (see store()),
     * when the migration finished, and whether the network two factor policy
     * has been confirmed. It is primed in the same query as NETWORK_OPTION, so
     * reading it costs nothing more.
     *
     * @since 3.1.0
     */
    const NETWORK_STATE = 'vigilante_network_state';

    /**
     * What the last call to store() did, for the caller to tell the person
     *
     * @since 3.1.0
     * @var array
     */
    private static $last_store = array(
        'refused' => array(),
        'network' => false,
        'site'    => false,
    );

    /**
     * Cached options
     *
     * @var array|null
     */
    private $options = null;

    /**
     * Default options structure
     *
     * @var array
     */
    private $defaults;

    /**
     * Constructor
     */
    public function __construct() {
        $this->defaults = $this->get_default_options();
    }

    /**
     * Get all default options
     *
     * @return array Complete default options array
     */
    public function get_default_options() {
        $defaults = array(
            // Module toggles - 8 modules that match tabs
            'modules' => array(
                'firewall'         => true,
                'security_headers' => true,
                'login_security'   => true,
                'rest_api_security'=> true,
                'user_security'    => true,
                'wp_hardening'     => true,
                'file_integrity'   => true,
                'activity_log'     => true,
            ),

            // Firewall settings (includes htaccess, rate limiting, file protection)
            'firewall' => array(
                // Request filtering (PHP-based)
                'block_bad_query_strings'   => true,
                'block_sql_injection'       => true,
                'block_xss_attacks'         => true,
                'block_file_inclusion'      => true,
                'block_directory_traversal' => true,
                
                // Bot protection
                'block_bad_bots'            => true,
                'block_empty_user_agent'    => false,

                // Rate limiting
                'rate_limiting'             => array(
                    'enabled'             => true,
                    'requests_per_minute' => 120,
                    'block_duration'      => 300,
                    'progressive'         => false,
                    'max_block_duration'  => 86400,
                ),
                
                // IP management
                'ip_whitelist'              => array(),
                'ip_blacklist'              => array(),

                // Proxy / CDN: forwarded header to trust for the visitor IP.
                // Empty = trust only REMOTE_ADDR (the real connection, unspoofable).
                'trusted_proxy_header'      => '',

                // Proxy / CDN: IPs or CIDR ranges the forwarded header is accepted
                // from. Empty = accept it only from your own network, and, for
                // CF-Connecting-IP, Cloudflare's own ranges. Since 2.11.9, so a
                // header cannot be forged by a visitor reaching the origin directly.
                'trusted_proxies'           => array(),

                // User-Agent management
                'ua_whitelist'              => array(),
                'ua_blacklist'              => array(),
                
                // File protection (htaccess-based)
                'disable_directory_browsing' => true,
                'protect_wp_config'          => true,
                'protect_wp_includes'        => true,
                'protect_uploads_php'        => true,
                // Since 3.0.13: wp-content/upgrade and upgrade-temp-backup, where
                // WordPress unpacks updates (Vigilante_Htaccess_Protection).
                'protect_upgrade_folders'    => true,
                'protect_sensitive_files'    => true,
                // There was a protect_wp_cron here until 3.0.6. It denied every
                // HTTP request to wp-cron.php, including the cron job of a server
                // that calls its address, and scheduled tasks stopped. It was
                // retired in 3.0.7 and its rule is no longer written; a value
                // still stored is not read by anything.
                'block_php_in_plugins'       => false,
                'block_php_in_themes'        => false,
                'limit_http_methods'         => true,
                // All methods needed for WordPress core, Gutenberg, REST API, and page builders
                'allowed_http_methods'       => array( 'GET', 'POST', 'HEAD', 'OPTIONS', 'PUT', 'PATCH', 'DELETE' ),
            ),

            // Security Headers settings (includes HTTPS enforcer)
            'security_headers' => array(
                'enabled'                 => true,
                
                // Basic headers
                'x_frame_options'         => 'SAMEORIGIN',
                'x_content_type_options'  => true,
                'referrer_policy'         => 'strict-origin-when-cross-origin',
                
                // HSTS
                'hsts'                    => array(
                    'enabled'            => false,
                    'max_age'            => 31536000,
                    'include_subdomains' => false,
                    'preload'            => false,
                ),
                
                // Permissions Policy
                'permissions_policy'      => array(
                    'enabled'      => true,
                    'geolocation'  => '()',
                    'microphone'   => '()',
                    'camera'       => '()',
                    'payment'      => '(self)',
                    'usb'          => '()',
                ),
                
                // CSP - WordPress/Gutenberg compatible defaults
                // Note: blob: is required in frame-src and worker-src for the block editor,
                // and in connect-src for the client-side media processing WordPress 7.1
                // introduced: @wordpress/vips puts its WebAssembly binary in a blob: URL and
                // fetches it, and fetch() is governed by connect-src, where 'self' does not
                // cover blob:. Without it the editor cannot process images before upload.
                'csp'                     => array(
                    'enabled'     => true,
                    'report_only' => false,
                    'report_uri'  => '',
                    'directives'  => array(
                        'default-src'              => "'self'",
                        'script-src'               => "'self' 'unsafe-inline' 'unsafe-eval' https:",
                        'style-src'                => "'self' 'unsafe-inline' https:",
                        'img-src'                  => "'self' data: https: blob:",
                        'font-src'                 => "'self' data: https:",
                        'connect-src'              => "'self' https: wss: blob:",
                        'media-src'                => "'self' https: blob:",
                        'frame-src'                => "'self' https: blob:",
                        'frame-ancestors'          => "'self'",
                        'base-uri'                 => "'self'",
                        'form-action'              => "'self' https:",
                        'object-src'               => "'none'",
                        'worker-src'               => "'self' blob:",
                        'upgrade-insecure-requests'=> true,
                    ),
                ),
                
                // Cross-origin policies
                'cross_origin_policies'   => array(
                    'embedder_policy'  => 'unsafe-none',
                    'opener_policy'    => 'same-origin-allow-popups',
                    'resource_policy'  => 'cross-origin',
                ),
                
                // HTTPS Enforcer (moved from separate module)
                //
                // force_https rewrites siteurl/home to https on activation, so it
                // ships off: a site without working HTTPS would end up pointing at
                // an address that does not answer. It is an opt-in decision per
                // site, made from the Security Headers tab. Sites whose URLs a
                // previous version already rewrote keep them; nothing reverts them.
                'force_https'               => false,
                // Off by default for the same reason as force_https above: the
                // plugin does not decide that a site is on HTTPS. It only
                // redirects when the site's own home URL already says https, so
                // shipping it on was harmless in practice, but it is still a
                // decision that belongs to the site owner, not to us. Sites that
                // already have it on keep it.
                'redirect_http_to_https'    => false,
                // Rewrites http:// URLs of this same site to https://, and only
                // on a site already served over HTTPS, so it cannot reach a third
                // party and cannot make a resource fail. It still ships off: a
                // setting whose own description says it rewrites http to https
                // does not belong in the factory configuration of a plugin that
                // deliberately does not decide whether a site is on HTTPS. Every
                // https-related setting here is the owner's call, and this one is
                // one click away for anyone who has just migrated and wants their
                // old content rewritten.
                'fix_mixed_content'         => false,
                // The Content-Security-Policy directive that tells the browser to
                // upgrade every http:// request, including the ones pointing at
                // other people's servers. If any of those has no HTTPS the
                // resource simply stops loading, so this is the one piece of
                // mixed content handling that can break a page, and it is off by
                // default like everything else here that forces HTTPS. It used to
                // ride along with fix_mixed_content with no way to separate them.
                'upgrade_insecure_requests' => false,

                // Server Protection (moved from firewall in v2.0.0)
                'hide_server_signature'         => true,
                'remove_fingerprinting_headers' => true,
            ),

            // Login Security settings
            'login_security' => array(
                'enabled'                     => true,
                'max_attempts'                => 5,
                'lockout_duration'            => 1800,
                'lockout_increment'           => true,
                'max_lockout_duration'        => 86400,
                'hide_login_errors'           => true,
                // XML-RPC se movio a wp_hardening en la 2.9.7; lo resuelve
                // Vigilante_Comment_Security::resolve_xmlrpc_mode(), que
                // sustituye a las dos casillas anteriores (disable_xmlrpc y
                // disable_xmlrpc_pingback), que podian estar activas a la vez y
                // contradecirse. A proposito NO se declara aqui ningun default: si se
                // declarara, el merge con los defaults lo rellenaria siempre y taparia el
                // respaldo que lee el ajuste antiguo de los sitios que aun no han vuelto a
                // guardar la pestana. Sin nada guardado, el resolutor devuelve 'full', que
                // es lo que hacia el default anterior.
                'disable_application_passwords' => false,
                'notify_on_lockout'           => false,
                'notify_on_admin_login'       => false,
                'ip_whitelist'                => array(),
                'custom_login_url'            => '',
                'notify_on_login_url_change'  => true,
                // Two-Factor Authentication
                'two_factor'                  => array(
                    'enabled'              => false,
                    'method'               => 'email',
                    'enforced_roles'       => array( 'administrator', 'editor' ),
                    'excluded_users'       => array(),
                    'remember_device_days' => 30,
                    'allow_remember_device' => false,
                    'code_expiry_minutes'  => 10,
                    'max_attempts'         => 3,
                    'email_from_name'      => '',
                    'notify_on_enable'     => true,
                    'grace_period_days'    => 3,
                ),
            ),

            // REST API Security settings
            'rest_api_security' => array(
                'enabled'                => true,
                'mode'                   => 'selective',
                'block_user_enumeration' => true,
                'disable_jsonp'          => true,
                // Empty by default: /wp/v2/users used to live here, but that
                // duplicated the dedicated "Block user enumeration" toggle.
                // Now there is one knob = one behaviour. If you want to
                // protect additional endpoints in selective mode, add them
                // explicitly via this setting (or via a filter).
                'protected_endpoints'    => array(),
                'allowed_public_endpoints' => array(
                    '/wp/v2/posts',
                    '/wp/v2/pages',
                    '/wp/v2/categories',
                    '/wp/v2/tags',
                    '/oembed/',
                ),
                // Routes of these plugins that visitors without a session reach
                // in authenticated_only mode (and that skip protected_endpoints
                // in selective mode): Vigilante_Rest_Api_Security::is_plugin_compatibility_endpoint().
                // Every key is here, on or off, because the REST API tab prints
                // one box per key and the save reads a key the form does not
                // carry as unticked (3.2.0: until then the tab printed none, and
                // Gravity Forms, WPForms and Jetpack could not be switched on).
                // 'ayudawp' (3.2.0) is on like the other three because the
                // routes it lets through are each limited by its own plugin;
                // a site already in authenticated_only gets it on update,
                // since the stored settings are merged over these. 'aawp'
                // (3.2.0) is off: anyone can call its route, and each call can
                // make requests to geolocation services (Fernando, 3 Dec 2026).
                'plugin_compatibility'   => array(
                    'woocommerce'         => true,
                    'contact_form_7'      => true,
                    'gravity_forms'       => false,
                    'wpforms'             => false,
                    'elementor'           => true,
                    'jetpack'             => false,
                    'ayudawp'             => true,
                    'aawp'                => false,
                ),
            ),

            // User Security settings
            'user_security' => array(
                'enabled'                 => true,
                'block_insecure_usernames'=> true,
                'insecure_usernames'      => array(
                    'admin', 'administrator', 'user', 'test', 'guest',
                    'info', 'root', 'adm', 'sysadmin', 'support',
                    'webmaster', 'master', 'owner', 'manager', 'demo',
                ),
                'block_author_scanning'   => true,
                'force_strong_passwords'  => true,
                'min_password_length'     => 12,

                // Granular password policy. Applies only while
                // force_strong_passwords is on. The defaults follow current
                // guidance (NIST SP 800-63B): what makes a password weak is being
                // guessable, not lacking a symbol, and composition rules push
                // people towards predictable substitutions and towards writing
                // the password down. So out of the box only the two rules that
                // block genuinely guessable passwords are on, and the four
                // character-class requirements ship off for anyone to turn on.
                // Existing sites keep whatever they have stored.
                // affected_roles empty = all roles.
                'password_policy'         => array(
                    'require_uppercase' => false,
                    'require_lowercase' => false,
                    'require_number'    => false,
                    'require_special'   => false,
                    'block_common'      => true,
                    'block_username'    => true,
                    'affected_roles'    => array(),
                ),

                'prevent_display_name_login_match' => true,
                
                // Admin monitoring
                // The two alerts that report someone gaining power ship on: a
                // new administrator and a role being raised are the signature of
                // an account takeover, and they are rare enough not to be noise.
                // The other two are ordinary admin housekeeping and stay opt-in.
                'admin_monitoring'        => array(
                    'alert_new_admin'              => true,
                    'alert_admin_email_change'     => false,
                    'alert_permission_elevation'   => true,
                    'alert_admin_password_change'  => false,
                ),
                
                // Force password reset (no options, uses native WordPress flow)

                // Registration approval
                'registration_approval'   => array(
                    'enabled'           => false,
                    'notify_admin'      => false,
                    'auto_reject_days'  => 0,
                    'affected_roles'    => array( 'subscriber' ),
                ),

                // Session management
                'session_management'      => array(
                    'enabled'           => true,
                    'show_in_profile'   => true,
                ),

                // Session limits
                'session_limits'          => array(
                    'enabled'           => true,
                    'max_sessions'      => 3,
                    'behavior'          => 'close_oldest',
                    'exclude_admins'    => false,
                ),

                // Password expiration ships OFF. Forced rotation is no longer
                // recommended (NIST SP 800-63B advises against it) and it is by
                // far the biggest source of support here: people locked out mid
                // task, cron reminders that never arrive, roles nobody meant to
                // include. The feature stays for anyone who has to comply with a
                // policy that still demands it, and the Configuration Score keeps
                // pointing at it, which is what that score is for.
                'password_expiration'     => array(
                    'enabled'           => false,
                    'expire_days'       => 90,
                    'warning_days'      => 14,
                    'affected_roles'    => array( 'administrator', 'editor' ),
                    'excluded_users'    => array(),
                    'password_history'  => 3,
                    'send_reminder'     => false,
                ),

                // Email verification
                'email_verification'      => array(
                    'enabled'               => false,
                    'token_expiry_hours'    => 24,
                    'allow_resend'          => true,
                    'auto_delete_days'      => 7,
                ),
            ),

            // WordPress Hardening (combines wp-config, comments, feeds, head cleaner)
            'wp_hardening' => array(
                'enabled'               => true,
                
                // wp-config security
                'disallow_file_edit'    => true,
                'disallow_file_mods'    => false,
                // Off by default. This one writes FORCE_SSL_ADMIN into
                // wp-config.php, and it used to do so on activation with no
                // check that the site answers over HTTPS at all, which locks the
                // owner out of their own admin. Forcing HTTPS is an opt-in
                // decision per site, consistent with force_https and with HSTS,
                // both of which already ship off.
                'force_ssl_admin'       => false,
                'wp_debug'              => true,
                // Off by default: only safe when the server runs a real cron job
                // for wp-cron.php, by its address or with PHP. Otherwise nothing
                // starts the scheduled tasks.
                'disable_wp_cron'       => false,
                
                // Comment security
                'disable_pingbacks'       => true,
                'disable_trackbacks'      => true,
                'require_comment_moderation' => true,
                'close_old_comments'      => false,
                'close_comments_after_days' => 30,
                'honeypot_comments'       => true,
                
                // Head cleaner
                'remove_wp_generator'      => true,
                'remove_wp_version_assets' => false,
                'remove_rsd_link'          => true,
                'remove_wlw_manifest'      => true,
                'remove_shortlink'         => true,
                'remove_rest_api_link'     => false,
                
                // Feed manager
                'disable_feeds'          => false,
                'disable_if_no_content'  => true,
                'remove_feed_version'    => true,
            ),

            // File Integrity settings
            'file_integrity' => array(
                'enabled'                 => true,
                'scan_core'               => true,
                'scan_plugins'            => true,
                'scan_themes'             => true,
                'scan_uploads'            => true,
                'scan_critical_config'    => true,
                'check_closed_plugins'    => true,
                'auto_scan'               => true,
                'scan_frequency'          => 'daily',
                'notify_level'            => 'suspicious_only',
                'instant_alert'           => false,
                // Empty for a new installation. It used to start with
                // wp-content/cache, from when nothing in the scan looked in
                // that folder anyway; the scan now searches it for hidden
                // code. A site that has the entry saved keeps it: what is in
                // this list is the site's own, and an update does not edit it.
                'excluded_paths'          => array(),
                'excluded_extensions'     => array(
                    // Translations (regenerated per-locale, never in checksums).
                    '.po', '.mo', '.pot',
                    // Binary images (cosmetic, not executable; often rewritten by image-optimizer plugins).
                    '.jpg', '.jpeg', '.png', '.gif', '.ico', '.webp', '.avif',
                    // Stylesheets: frequently rewritten by themes and optimizer
                    // plugins, a common source of post-update false positives.
                    // Strict-mode users can remove it (CSS injection is still a
                    // vector, defended primarily by CSP in the headers module).
                    '.css',
                ),
            ),

            // Activity Log settings
            'activity_log' => array(
                'retention_days'       => 30,
                'max_entries'          => 10000,
                'log_logins'           => true,
                'log_failed_logins'    => true,
                'log_user_changes'     => true,
                'log_post_changes'     => true,
                'log_plugin_changes'   => true,
                'log_theme_changes'    => true,
                'log_option_changes'   => false,
                'log_file_changes'     => true,
                'log_comments'         => true,
                'log_media'            => true,
                'excluded_users'       => array(),
                'excluded_ips'         => array(),
                'tracked_options'      => array(),
            ),

            // Backup settings
            'backup' => array(
                'keep_backups'           => 5,
            ),

            // Notification settings (centralized recipients for all admin emails)
            'email' => array(
                'send_to_admin_email'      => true,
                'additional_recipients'    => array(),
                'send_deactivation_email'  => true,
            ),

            // Advanced settings
            'advanced' => array(
                'remove_readme'          => true,
                'remove_license'         => true,
            ),

            // Security Analyzer (v2.1.0) — on-demand + weekly Security Check
            'security_analyzer' => array(
                'weekly_scan_enabled' => true,
                'email_on_regression' => false,
            ),

            // Audit Alerts (v2.8.0) — alerting layer on top of Security Audit.
            // The engine subscribes to logged events and only runs when the
            // Security Audit (activity_log) module is enabled. Opt-in: both
            // legs start OFF so it never duplicates the per-module emails that
            // already exist (User Security admin monitoring, Plugin Status...).
            'audit_alerts' => array(
                // Shared anti-repeat cooldown (minutes). After an alert, do not
                // send another about the same thing (same event type for
                // immediate, same category for threshold) until this passes.
                // Prevents a flood during a sustained attack.
                'cooldown_minutes' => 60,
                // #38 Immediate alerts: selected event types email right away.
                'immediate' => array(
                    'enabled'      => false,
                    // Alert on any logged event at or above this severity. A new
                    // admin, a closed plugin or a privilege escalation are all
                    // logged as "critical", so "critical" already covers them.
                    'min_severity' => 'critical', // 'critical' | 'warning'
                ),
                // #10 Threshold alerts: N events of a category within a window.
                'threshold' => array(
                    'enabled'    => false,
                    'window'     => '1h', // 30m | 1h | 6h | 24h
                    // Per-category trigger counts (warning/critical events only);
                    // 0 disables that category. Covers every event type that can
                    // log a warning or critical. Keep in sync with
                    // Vigilante_Audit_Alerts::category_labels().
                    'categories' => array(
                        'firewall' => 50,
                        'login'    => 20,
                        'user'     => 5,
                        'plugin'   => 0,
                        'file'     => 0,
                        'security' => 0,
                        'system'   => 0,
                        'settings' => 0,
                        'theme'    => 0,
                        'content'  => 0,
                        'comment'  => 0,
                        'media'    => 0,
                    ),
                ),
            ),
        );

        // The network admin of a migrated network (3.1.0): #11, hide Vigilant
        // from the administrators of the sites. On a network only, so a single
        // site reads and writes exactly what 3.0.14 did (poc/red-310-capa.sh).
        if ( is_multisite() ) {
            $defaults['network_admin'] = array(
                'hide_from_site_admins' => false,
            );
        }

        return $defaults;
    }

    /**
     * Get all options (merged with defaults)
     *
     * @return array All options
     */
    public function get_all_options() {
        if ( null === $this->options ) {
            // On a single site, and on a network not migrated yet, this is
            // get_option( self::OPTION_NAME, array() ), as it always was.
            $saved = self::get_stored( array() );
            $this->options = $this->array_merge_deep( $this->get_default_options(), $saved );
        }
        return $this->options;
    }

    /**
     * A stored configuration merged with the defaults, as the plugin reads it
     *
     * @since 3.1.0
     *
     * @param mixed $raw Configuration as stored.
     * @return array
     */
    public static function effective( $raw ) {
        $instance = new self();

        return $instance->array_merge_deep( $instance->get_default_options(), is_array( $raw ) ? $raw : array() );
    }

    /**
     * Deep merge arrays
     *
     * Associative arrays are merged key by key, because that is what lets a
     * saved option keep working when a release adds a setting. Lists are
     * replaced whole, and that part is not cosmetic: merging a list key by key
     * means index by index, so a stored list shorter than the default came back
     * with the default's tail glued to it. Saving "administrator" alone into
     * enforced_roles (default administrator, editor) was read back as
     * administrator, editor, and unchecking every role was read back as the two
     * defaults, so three role pickers could not be narrowed at all. It is the
     * same bug merge_preset() was given its own merge for in 2.9.8; the fix
     * never reached this one or the one in the admin save.
     *
     * An empty saved list therefore means empty, not "fall back to the default".
     * That is the honest reading of what was saved, and the save path is what
     * makes sure a list only becomes empty when somebody emptied it: a list the
     * form did not carry is left alone rather than blanked.
     *
     * Which of the two happens is decided by the DEFAULT, never by what was
     * saved. Deciding by what was saved looks equivalent and is not: an empty
     * array is a list by any definition, so a section stored as array() would
     * have replaced a whole group of settings instead of merging into it, and
     * every key of that group would have come back missing. Found by the third
     * cross review of this release, measured on rest_api_security (7 keys to 0)
     * and on registration_approval (4 to 0, including its enabled flag).
     *
     * @since 3.0.1 Lists replace instead of merging index by index.
     *
     * @param array $defaults Default values.
     * @param array $saved    Saved values.
     * @return array Merged array.
     */
    private function array_merge_deep( $defaults, $saved ) {
        $result = $defaults;

        foreach ( $saved as $key => $value ) {
            if ( is_array( $value ) && isset( $result[ $key ] ) && is_array( $result[ $key ] ) && ! self::is_list( $result[ $key ] ) ) {
                $result[ $key ] = $this->array_merge_deep( $result[ $key ], $value );
            } else {
                $result[ $key ] = $value;
            }
        }

        return $result;
    }

    /**
     * Get a specific section
     *
     * @param string $section Section name.
     * @return array Section options.
     */
    public function get_section( $section ) {
        $options = $this->get_all_options();
        return isset( $options[ $section ] ) ? $options[ $section ] : array();
    }

    /**
     * Get a specific option
     *
     * @param string $section Section name.
     * @param string $key     Option key.
     * @param mixed  $default Default value.
     * @return mixed Option value.
     */
    public function get_option( $section, $key, $default = null ) {
        $options = $this->get_all_options();
        
        if ( isset( $options[ $section ][ $key ] ) ) {
            return $options[ $section ][ $key ];
        }
        
        return $default;
    }

    /**
     * Check if a module is enabled
     *
     * @param string $module Module name.
     * @return bool Whether module is enabled.
     */
    public function is_module_enabled( $module ) {
        $options = $this->get_all_options();
        return ! empty( $options['modules'][ $module ] );
    }

    /**
     * Whether the Protection block belongs in .htaccess
     *
     * The block carries the rules of the Firewall module and the two server
     * identity settings of the Headers tab, so it is wanted while any of the
     * three is on. Until 3.0.6 five places answered this on their own and did
     * not agree: the refresh after an update, saving a tab and the whitelist
     * button asked all three, while importing, applying a preset or restoring
     * the defaults, and the activation, asked only for the firewall, and so
     * removed or left out a block the identity settings asked for (B76). They
     * all ask here now.
     *
     * It reads the settings merged with their defaults, which is what the
     * screen shows and what Vigilante_Htaccess_Protection writes from.
     *
     * @since 3.0.7
     *
     * @param Vigilante_Settings $settings Settings to answer for.
     * @return bool
     */
    public static function needs_protection_block( $settings ) {
        $headers = $settings->get_section( 'security_headers' );

        return $settings->is_module_enabled( 'firewall' )
            || ! empty( $headers['hide_server_signature'] )
            || ! empty( $headers['remove_fingerprinting_headers'] );
    }

    /**
     * Save options
     *
     * @param array $options Options to save.
     * @return bool Success status.
     */
    public function save_options( $options ) {
        $this->options = null;
        return self::store( $options );
    }

    /**
     * Update a section
     *
     * @param string $section Section name.
     * @param array  $data    Section data.
     * @return bool Success status.
     */
    public function update_section( $section, $data ) {
        $options = self::get_stored( array() );
        $options[ $section ] = $data;
        $this->options = null;
        return self::store( $options );
    }

    /**
     * Update multiple sections at once
     *
     * @param array $sections Associative array of section => data.
     * @return bool Success status.
     */
    public function update_options( $sections ) {
        $options = self::get_stored( array() );

        foreach ( $sections as $section => $data ) {
            $options[ $section ] = $data;
        }

        $this->options = null;
        return self::store( $options );
    }

    /**
     * Clear the options cache
     */
    public function clear_cache() {
        $this->options = null;
        self::flush_stored_cache();
    }

    /**
     * Drop the cached copies of the stored configuration
     *
     * @since 3.1.0
     */
    public static function flush_stored_cache() {
        wp_cache_delete( self::OPTION_NAME, 'options' );

        if ( is_multisite() ) {
            $network_id = (int) get_main_network_id();
            wp_cache_delete( $network_id . ':' . self::NETWORK_OPTION, 'site-options' );
            wp_cache_delete( $network_id . ':' . self::NETWORK_STATE, 'site-options' );
        }
    }

    /*
     * ------------------------------------------------------------------
     * The one reader and the one writer of the configuration (3.1.0)
     * ------------------------------------------------------------------
     *
     * Every read of vigilante_options goes through get_stored(), and every
     * write through store(). On a single site, and on a network that has not
     * been migrated yet, they are get_option() and update_option() of
     * vigilante_options, with the same arguments and the same results, so
     * nothing changes there. On a migrated network they compose the network
     * configuration with the per-site keys of the current site, and split a
     * write back into the two, each with its own gate.
     *
     * The only other way in is get_site_raw() / put_site_raw(), this site's
     * own copy as stored. Only the migrations written before 3.1.0 use them:
     * they repair what an old version stored on this very site, and on a
     * subsite of a migrated network that copy is what going back to 3.0.x
     * reads, so it is repaired where it is. Anything new goes through store().
     */

    /**
     * The per-site settings: what each site of a network keeps for itself
     *
     * Everything else is one configuration for the whole network. The shape is
     * the one of get_user_data_keys(): section => keys. A dot inside a key
     * names a key one level down (csp.report_uri is report_uri inside csp).
     *
     * Read from outside the plugin, like get_user_data_keys(): Vigilante
     * Network Sync can ask this to know what a migrated network still keeps
     * per site. Adding a key here moves it out of the network configuration,
     * and needs a migration; renaming or removing the method changes what that
     * plugin believes.
     *
     * On a single site there is nothing to separate and this list decides
     * nothing.
     *
     * notify_on_login_url_change goes with custom_login_url: whether a site
     * mails its users the new address is decided where that address is. As a
     * network setting its box was only printed next to the address, read-only
     * on every site and absent from the network admin, so nobody could change
     * it, a site never sent the mail on changing its address, and every save
     * of Login Security in the network admin switched it off (seen in the
     * browser before the 3.1.0 release).
     *
     * @since 3.1.0
     *
     * @return array<string,string[]>
     */
    public static function get_site_keys() {
        return array(
            'firewall'         => array( 'ip_whitelist', 'ip_blacklist', 'ua_whitelist', 'ua_blacklist' ),
            'login_security'   => array( 'ip_whitelist', 'custom_login_url', 'notify_on_login_url_change' ),
            'activity_log'     => array( 'excluded_ips' ),
            'email'            => array( 'additional_recipients' ),
            'security_headers' => array( 'csp.report_uri' ),
        );
    }

    /**
     * get_site_keys() as paths into the options tree
     *
     * @since 3.1.0
     *
     * @return string[][]
     */
    private static function site_key_paths() {
        $paths = array();

        foreach ( self::get_site_keys() as $section => $keys ) {
            foreach ( $keys as $key ) {
                $paths[] = array_merge( array( $section ), explode( '.', $key ) );
            }
        }

        return $paths;
    }

    /**
     * Whether a dotted path (section.key or section.key.sub) is a per-site setting
     *
     * @since 3.1.0
     *
     * @param string $path Dotted path.
     * @return bool
     */
    public static function is_site_key( $path ) {
        foreach ( self::site_key_paths() as $site_path ) {
            $site = implode( '.', $site_path );

            if ( $path === $site || 0 === strpos( (string) $path, $site . '.' ) ) {
                return true;
            }
        }

        return false;
    }

    /**
     * The value at a path of a tree, telling an absent key from a null one
     *
     * @since 3.1.0
     *
     * @param mixed    $tree  Tree.
     * @param string[] $path  Path.
     * @param bool     $found Set to whether the path exists.
     * @return mixed
     */
    private static function path_get( $tree, $path, &$found ) {
        $found = false;

        foreach ( $path as $key ) {
            if ( ! is_array( $tree ) || ! array_key_exists( $key, $tree ) ) {
                return null;
            }
            $tree = $tree[ $key ];
        }

        $found = true;
        return $tree;
    }

    /**
     * Set the value at a path, creating the arrays on the way
     *
     * @since 3.1.0
     *
     * @param array    $tree  Tree, by reference.
     * @param string[] $path  Path.
     * @param mixed    $value Value.
     */
    private static function path_set( &$tree, $path, $value ) {
        $key = array_shift( $path );

        if ( ! is_array( $tree ) ) {
            $tree = array();
        }

        if ( ! $path ) {
            $tree[ $key ] = $value;
            return;
        }

        if ( ! isset( $tree[ $key ] ) || ! is_array( $tree[ $key ] ) ) {
            $tree[ $key ] = array();
        }

        self::path_set( $tree[ $key ], $path, $value );
    }

    /**
     * Remove the value at a path, if it is there
     *
     * @since 3.1.0
     *
     * @param array    $tree Tree, by reference.
     * @param string[] $path Path.
     */
    private static function path_unset( &$tree, $path ) {
        $key = array_shift( $path );

        if ( ! is_array( $tree ) || ! array_key_exists( $key, $tree ) ) {
            return;
        }

        if ( ! $path ) {
            unset( $tree[ $key ] );
            return;
        }

        self::path_unset( $tree[ $key ], $path );
    }

    /**
     * A configuration without its per-site settings
     *
     * @since 3.1.0
     *
     * @param mixed $options Configuration.
     * @return array
     */
    public static function strip_site_keys( $options ) {
        $options = is_array( $options ) ? $options : array();

        foreach ( self::site_key_paths() as $path ) {
            self::path_unset( $options, $path );
        }

        return $options;
    }

    /**
     * The network configuration with the per-site settings of one site on top
     *
     * A per-site setting the site never stored is left out, so it takes its
     * default, never the value of another site.
     *
     * @since 3.1.0
     *
     * @param mixed $network Network configuration.
     * @param mixed $site    The site's own vigilante_options.
     * @return array
     */
    private static function compose( $network, $site ) {
        $options = self::strip_site_keys( $network );

        foreach ( self::site_key_paths() as $path ) {
            $found = false;
            $value = self::path_get( $site, $path, $found );

            if ( $found ) {
                self::path_set( $options, $path, $value );
            }
        }

        return $options;
    }

    /**
     * A site's own vigilante_options with its network settings replaced
     *
     * What the main site keeps as its copy of the network configuration: the
     * network settings given, and the per-site ones the site has stored.
     *
     * @since 3.1.0
     *
     * @param mixed $network Network configuration.
     * @param mixed $site    The site's own vigilante_options.
     * @return array
     */
    public static function with_site_keys( $network, $site ) {
        return self::compose( $network, $site );
    }

    /**
     * Read the network configuration and its state in one query
     *
     * Every request on a network asks whether there is a network
     * configuration, the ones that find none too, so the two network options
     * are fetched together. Without a persistent object cache that is one
     * query per request; wp_prime_network_option_caches() is WordPress 6.6, and
     * before it each one is a query of its own.
     *
     * @since 3.1.0
     */
    private static function prime_network() {
        static $primed = false;

        if ( $primed || ! is_multisite() ) {
            return;
        }

        $primed = true;

        if ( function_exists( 'wp_prime_network_option_caches' ) ) {
            // The ignore list of File Integrity is read on every request where
            // the module is on, and on a migrated network it is the network's
            // (3.1.0, #78): in the same query.
            // So is the state of Under Attack, read by every request (3.4).
            wp_prime_network_option_caches( (int) get_main_network_id(), array( self::NETWORK_OPTION, self::NETWORK_STATE, 'vigilante_ignored_files', 'vigilante_under_attack_mode' ) );
        }
    }

    /**
     * Whether the work that is the whole installation's runs once, from the main site (#78, PLAN 4.2 and 4.3)
     *
     * True on a migrated network with Vigilant active on the main site: there
     * the main site scans the files for every site, keeps the results and the
     * ignore list for the network, and runs the scheduled tasks, its daily
     * maintenance doing what each site needs. False on a single site and on a
     * network that has not been migrated, where every site does its own, as in
     * 3.0.x: the change happens with the rest of the network configuration, and
     * going back to 3.0.x gives each site what it had.
     *
     * @since 3.1.0
     *
     * @return bool
     */
    public static function network_tasks() {
        if ( ! is_multisite() || ! self::network_config_active() ) {
            return false;
        }

        // vigilante.php loads it with the plugin, but this class is also loaded
        // on its own, without it: by vigilante_verify_after_upgrade() with the
        // self-protection class, and by the harnesses that load a few classes
        // (3.1.0, phase 5: a fatal error on a migrated network).
        if ( ! class_exists( 'Vigilante_Network_Config' ) && defined( 'VIGILANTE_INCLUDES_DIR' ) && is_readable( VIGILANTE_INCLUDES_DIR . 'class-network-config.php' ) ) {
            require_once VIGILANTE_INCLUDES_DIR . 'class-network-config.php';
        }

        return class_exists( 'Vigilante_Network_Config' ) && Vigilante_Network_Config::active_on_main_site();
    }

    /**
     * Read an option of the work the main site does for the whole network (#78)
     *
     * The network's option on a network that works as one (network_tasks()),
     * this site's own everywhere else, as always.
     *
     * @since 3.1.0
     *
     * @param string $name    Option name.
     * @param mixed  $default Value when there is none.
     * @return mixed
     */
    public static function task_option_get( $name, $default = false ) {
        return self::network_tasks() ? get_network_option( (int) get_main_network_id(), $name, $default ) : get_option( $name, $default );
    }

    /**
     * Write an option of the work the main site does for the whole network
     *
     * @since 3.1.0
     *
     * @param string    $name     Option name.
     * @param mixed     $value    Value.
     * @param bool|null $autoload Autoload of the site option, as update_option() takes it.
     * @return bool
     */
    public static function task_option_update( $name, $value, $autoload = null ) {
        if ( self::network_tasks() ) {
            return update_network_option( (int) get_main_network_id(), $name, $value );
        }

        return null === $autoload ? update_option( $name, $value ) : update_option( $name, $value, $autoload );
    }

    /**
     * Delete an option of the work the main site does for the whole network
     *
     * @since 3.1.0
     *
     * @param string $name Option name.
     * @return bool
     */
    public static function task_option_delete( $name ) {
        return self::network_tasks() ? delete_network_option( (int) get_main_network_id(), $name ) : delete_option( $name );
    }

    /**
     * The network configuration as stored, or false when there is none
     *
     * @since 3.1.0
     *
     * @return array|false
     */
    public static function get_network_raw() {
        if ( ! is_multisite() ) {
            return false;
        }

        self::prime_network();
        $value = get_network_option( (int) get_main_network_id(), self::NETWORK_OPTION, false );

        return is_array( $value ) ? $value : false;
    }

    /**
     * Whether this network runs on one network configuration
     *
     * True from the moment Vigilant reads the network option, and never
     * before: while it is false every site runs on its own vigilante_options,
     * as in 3.0.x, so between the update and the end of the migration, and
     * during a migration that has not finished, it is false. Vigilante Network
     * Sync asks this to stop writing the network settings into the subsites.
     *
     * @since 3.1.0
     *
     * @return bool
     */
    public static function network_config_active() {
        return is_multisite() && false !== self::get_network_raw();
    }

    /**
     * The state of the network configuration (see NETWORK_STATE)
     *
     * @since 3.1.0
     *
     * @return array
     */
    public static function get_network_state() {
        if ( ! is_multisite() ) {
            return array();
        }

        self::prime_network();
        $state = get_network_option( (int) get_main_network_id(), self::NETWORK_STATE, array() );

        return is_array( $state ) ? $state : array();
    }

    /**
     * Change some keys of the network state
     *
     * @since 3.1.0
     *
     * @param array $changes Keys to set.
     * @return bool
     */
    public static function update_network_state( $changes ) {
        if ( ! is_multisite() ) {
            return false;
        }

        $state = array_merge( self::get_network_state(), (array) $changes );

        return update_network_option( (int) get_main_network_id(), self::NETWORK_STATE, $state );
    }

    /**
     * Whether the network two factor policy is the one in force
     *
     * After the migration the network configuration holds the two factor
     * policy of the main site, but until a network administrator confirms it,
     * what each site asked for keeps applying, as in 3.0.x: switching from the
     * union of every site to one policy can ask less of some accounts, and that
     * is not done in silence (PLAN 3.2). The migration confirms it by itself
     * when every site asked exactly what the main site asks.
     *
     * @since 3.1.0
     *
     * @return bool
     */
    public static function network_two_factor_confirmed() {
        if ( ! self::network_config_active() ) {
            return false;
        }

        $state = self::get_network_state();

        return isset( $state['two_factor'] ) && 'network' === $state['two_factor'];
    }

    /**
     * The configuration as stored, before the defaults
     *
     * The one reader. On a single site, and on a network not migrated yet, it
     * is get_option( 'vigilante_options', $default ). On a migrated network it
     * is the network configuration with this site's per-site settings on top,
     * in the same shape, so every caller that used to read the option reads
     * this instead and keeps working.
     *
     * @since 3.1.0
     *
     * @param mixed $default What to return when nothing is stored (single site or before the migration).
     * @return mixed
     */
    public static function get_stored( $default = array() ) {
        if ( ! self::network_config_active() ) {
            return get_option( self::OPTION_NAME, $default );
        }

        $site = get_option( self::OPTION_NAME, array() );

        return self::compose( self::get_network_raw(), is_array( $site ) ? $site : array() );
    }

    /**
     * This site's own vigilante_options, as stored, whatever the network does
     *
     * See the note above get_site_keys(): for the migrations written before
     * 3.1.0, and for what only that copy can answer (whether this site ever
     * stored anything).
     *
     * @since 3.1.0
     *
     * @param mixed $default What to return when nothing is stored.
     * @return mixed
     */
    public static function get_site_raw( $default = array() ) {
        return get_option( self::OPTION_NAME, $default );
    }

    /**
     * Write this site's own vigilante_options as given
     *
     * Only for the migrations written before 3.1.0 (see the note above
     * get_site_keys()). On a migrated network it does not reach the network
     * configuration.
     *
     * @since 3.1.0
     *
     * @param mixed $options Configuration to store.
     * @return bool
     */
    public static function put_site_raw( $options ) {
        return update_option( self::OPTION_NAME, $options );
    }

    /**
     * Another site's own vigilante_options, as stored
     *
     * @since 3.1.0
     *
     * @param int   $blog_id Site ID.
     * @param mixed $default What to return when nothing is stored.
     * @return mixed
     */
    public static function get_blog_raw( $blog_id, $default = array() ) {
        return get_blog_option( (int) $blog_id, self::OPTION_NAME, $default );
    }

    /**
     * The configuration that governs the installation, as stored
     *
     * The main site's on a network not migrated yet, the network one after;
     * on a single site, the site's own. For readers on another site that need
     * what the main site decides (the shared files, the two factor policy).
     *
     * @since 3.1.0
     *
     * @return array
     */
    public static function get_main_stored() {
        if ( ! is_multisite() ) {
            $own = get_option( self::OPTION_NAME, array() );
            return is_array( $own ) ? $own : array();
        }

        if ( self::network_config_active() ) {
            return self::compose( self::get_network_raw(), self::get_blog_raw( get_main_site_id(), array() ) );
        }

        $main = self::get_blog_raw( get_main_site_id(), array() );

        return is_array( $main ) ? $main : array();
    }

    /**
     * What the last store() refused, wrote and did not write
     *
     * 'refused' lists, as dotted paths, the network settings the request tried
     * to change and could not (a subsite, or a user without network rights),
     * or the per-site ones without the right on this site.
     *
     * @since 3.1.0
     *
     * @return array { refused: string[], network: bool, site: bool }
     */
    public static function last_store_report() {
        return self::$last_store;
    }

    /**
     * The one writer of the configuration
     *
     * On a single site, and on a network not migrated yet, this is
     * update_option( 'vigilante_options', $options ) and returns what it
     * returns. On a migrated network it splits the configuration in two:
     *
     * - The network settings go to the network option, and only from the site
     *   that owns the shared files with a user who may write them
     *   (can_write_shared_files()), or as a write with no user behind it
     *   ('system', such as the end of Under Attack) from that same site. A
     *   network setting that arrives from anywhere else is not stored, and
     *   last_store_report() says which. Every network write is copied into the
     *   main site's vigilante_options too, so going back to 3.0.x leaves the
     *   main site, which governs the shared files there, with what was
     *   configured last.
     * - The per-site settings go to this site's vigilante_options, and need
     *   manage_options on this site (or 'system'). The site's copy of the
     *   network settings, which no longer governs anything here, is left as it
     *   was: it is what going back to 3.0.x reads on a subsite.
     *
     * What the caller passes is the whole configuration, as get_stored()
     * returned it with the caller's changes on top. Network settings are
     * compared with what is stored, merged with the defaults on both sides and
     * validated, so only a real change counts as one.
     *
     * @since 3.1.0
     *
     * A screen of a site (site_screen) never changes a network setting, not
     * even for a network administrator on the main site: on a migrated network
     * those are changed from the network admin only (decision 4 of the 3.1.0
     * plan), and the site screens show them read-only.
     *
     * @param mixed $options Whole configuration to store.
     * @param array $args    { system: bool, a write with no user behind it;
     *                         site_screen: bool, sent from a screen of a site }.
     * @return bool Whether anything was written.
     */
    public static function store( $options, $args = array() ) {
        $args             = wp_parse_args( $args, array( 'system' => false, 'site_screen' => false ) );
        self::$last_store = array(
            'refused' => array(),
            'network' => false,
            'site'    => false,
        );

        if ( ! self::network_config_active() ) {
            return update_option( self::OPTION_NAME, $options );
        }

        $options  = is_array( $options ) ? $options : array();
        $instance = new self();
        $network  = self::get_network_raw();
        $site_raw = get_option( self::OPTION_NAME, array() );
        $site_raw = is_array( $site_raw ) ? $site_raw : array();

        // Network part.
        $given   = self::normalize_network( $options );
        $current = self::effective( self::strip_site_keys( $network ) );
        $changed = self::changed_paths( $current, self::effective( $given ) );

        $new_network = null;
        if ( $changed ) {
            $may = self::owns_shared_files() && ( ! empty( $args['system'] ) || self::can_write_shared_files() );

            if ( ! empty( $args['site_screen'] ) && empty( $args['system'] ) ) {
                $may = false;
            }

            if ( $may ) {
                $new_network = $given;
            } else {
                self::$last_store['refused'] = $changed;
            }
        }

        // Per-site part: the given tree decides each per-site key, present or
        // absent, as replacing the whole option did before.
        $new_site = $site_raw;
        foreach ( self::site_key_paths() as $path ) {
            $found = false;
            $value = self::path_get( $options, $path, $found );

            if ( $found ) {
                self::path_set( $new_site, $path, $value );
            } else {
                self::path_unset( $new_site, $path );
            }
        }

        $site_changed = array();
        foreach ( self::site_key_paths() as $path ) {
            $found_old = false;
            $found_new = false;
            $old       = self::path_get( $site_raw, $path, $found_old );
            $new       = self::path_get( $new_site, $path, $found_new );

            if ( $found_old === $found_new && $old === $new ) {
                continue;
            }

            $dotted = implode( '.', $path );

            if ( empty( $args['system'] ) && ! self::may_write_site_key( $dotted ) ) {
                self::$last_store['refused'][] = $dotted;

                // Put back what was stored, present or absent.
                if ( $found_old ) {
                    self::path_set( $new_site, $path, $old );
                } else {
                    self::path_unset( $new_site, $path );
                }
                continue;
            }

            $site_changed[] = $dotted;
        }

        $wrote = false;

        if ( null !== $new_network ) {
            $wrote = update_network_option( (int) get_main_network_id(), self::NETWORK_OPTION, $new_network );

            self::$last_store['network'] = (bool) $wrote;

            // The main site's copy (owns_shared_files() holds, so this is the main site).
            $new_site = self::compose( $new_network, $new_site );
        }

        if ( null !== $new_network || $site_changed ) {
            $site_wrote                = update_option( self::OPTION_NAME, $new_site );
            self::$last_store['site'] = (bool) $site_wrote;
            $wrote                     = $wrote || $site_wrote;
        }

        // A write of the network makes the main site's copy the network again.
        // A write of only its own keys keeps the copy noted as in step only if
        // it was: a copy that 3.0.x changed while the plugin was downgraded is
        // still for check_main_copy() to read, and noting it here lost that
        // change (first blind round of 3.1.0, phase 5).
        if ( null !== $new_network || ( $site_changed && self::owns_shared_files() && self::main_copy_in_step( $site_raw ) ) ) {
            self::remember_main_copy();
        }

        return $wrote;
    }

    /**
     * Whether a form field of the admin holds a per-site setting
     *
     * Takes the field name as the forms print it (firewall[ip_whitelist],
     * user_security[password_policy][affected_roles][]) and answers whether it
     * is one of get_site_keys() or inside one. A name that is not a setting of
     * vigilante_options answers false.
     *
     * @since 3.1.0
     *
     * @param string $name Field name.
     * @return bool
     */
    public static function is_site_field( $name ) {
        $name = (string) $name;

        if ( '[]' === substr( $name, -2 ) ) {
            $name = substr( $name, 0, -2 );
        }

        if ( ! preg_match( '/^([a-z0-9_]+)((?:\[[a-z0-9_]+\])*)$/', $name, $m ) ) {
            return false;
        }

        $path = array( $m[1] );
        if ( '' !== $m[2] ) {
            $path = array_merge( $path, explode( '][', trim( $m[2], '[]' ) ) );
        }

        foreach ( self::site_key_paths() as $site ) {
            if ( array_slice( $path, 0, count( $site ) ) === $site ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether Vigilant is hidden from the current user (#11)
     *
     * On a migrated network the network administrator can hide Vigilant from
     * the administrators of the sites (R4 of the 3.1.0 sketches): they do not
     * see its menu, its pages answer as without permission and so do its AJAX
     * handlers, except the ones for the user's own authenticator app and the
     * one that closes the notice about their own password (3.1.1). Network
     * administrators keep seeing it on every site and manage the per-site
     * settings there.
     *
     * @since 3.1.0
     *
     * @return bool
     */
    public static function hidden_from_current_user() {
        if ( ! is_multisite() || ! self::network_config_active() || current_user_can( 'manage_network_options' ) ) {
            return false;
        }

        $network = self::get_network_raw();

        return ! empty( $network['network_admin']['hide_from_site_admins'] );
    }

    /**
     * The given configuration with the per-site settings of another one
     *
     * The network admin edits the network settings only: what each site keeps
     * for itself (get_site_keys()) is edited on that site (R3 of the 3.1.0
     * sketches). A save, a reset, a preset or an import sent from there could
     * otherwise clear the main site's lists, which store() writes to the main
     * site because that is where the request runs.
     *
     * @since 3.1.0
     *
     * @param array $options Configuration to store.
     * @param array $from    Configuration whose per-site settings win, present or absent.
     * @return array
     */
    public static function with_site_keys_of( $options, $from ) {
        $options = is_array( $options ) ? $options : array();
        $from    = is_array( $from ) ? $from : array();

        foreach ( self::site_key_paths() as $path ) {
            $found = false;
            $value = self::path_get( $from, $path, $found );

            if ( $found ) {
                self::path_set( $options, $path, $value );
            } else {
                self::path_unset( $options, $path );
            }
        }

        return $options;
    }

    /**
     * Whether the current request may change one per-site setting of this site
     *
     * manage_options on this site, except for the two whitelists of the site
     * that owns the shared files: they also build the .htaccess rules of every
     * site, so there they need the network rights they needed in 3.0.x
     * (get_main_site_file_settings(), 2.11.6; R3 of the 3.1.0 sketches).
     *
     * Two more per-site keys act on every site when they are the main site's,
     * and need network rights there too. The CSP report address goes into the
     * .htaccess of the whole network, so the browsers of every visitor of
     * every site send their violation reports to it; in 3.0.x the whole
     * headers section was locked for an administrator of the main site without
     * network rights. And the login address of the main site is where every
     * subsite that shares its domain signs in, and whether their own login
     * screen is closed (phase 4). Found by the first blind round of 3.1.0.
     *
     * @since 3.1.0
     *
     * @param string $path Dotted path of the per-site setting.
     * @return bool
     */
    public static function may_write_site_key( $path ) {
        // The main site's own keys that act on the whole network: the CSP
        // report address and the login address (first blind round of 3.1.0),
        // the login whitelist, which exempts from the network's login lockout,
        // and the alert recipients, who get the network's scan and
        // self-protection mail (second blind round).
        if ( self::owns_shared_files() && in_array( $path, array( 'security_headers.csp.report_uri', 'login_security.custom_login_url', 'login_security.ip_whitelist', 'email.additional_recipients' ), true ) ) {
            return self::can_write_shared_files();
        }

        if ( self::owns_shared_files() ) {
            foreach ( self::get_main_site_file_settings() as $section => $keys ) {
                if ( in_array( $path, array_map( function ( $key ) use ( $section ) {
                    return $section . '.' . $key;
                }, $keys ), true ) ) {
                    return self::can_write_shared_files();
                }
            }
        }

        if ( defined( 'WP_CLI' ) && WP_CLI && ! get_current_user_id() ) {
            return true;
        }

        return current_user_can( 'manage_options' );
    }

    /**
     * A configuration as the network option stores it
     *
     * Merged with the defaults first, so every section and module switch is
     * there (validate_options() turns a missing module switch into false), then
     * validated, then without the per-site settings.
     *
     * @since 3.1.0
     *
     * @param mixed $options Configuration.
     * @return array
     */
    public static function normalize_network( $options ) {
        $instance = new self();

        return self::strip_site_keys( $instance->validate_options( self::effective( self::strip_site_keys( $options ) ) ) );
    }

    /**
     * Leaf paths whose values differ between two configurations
     *
     * Associative arrays are walked, lists are compared whole, and a path
     * present on one side only counts as different.
     *
     * @since 3.1.0
     *
     * @param array  $a      One configuration.
     * @param array  $b      The other.
     * @param string $prefix Path so far.
     * @return string[] Dotted paths.
     */
    public static function changed_paths( $a, $b, $prefix = '' ) {
        $a       = is_array( $a ) ? $a : array();
        $b       = is_array( $b ) ? $b : array();
        $changed = array();

        foreach ( array_unique( array_merge( array_keys( $a ), array_keys( $b ) ) ) as $key ) {
            $path = '' === $prefix ? (string) $key : $prefix . '.' . $key;

            if ( ! array_key_exists( $key, $a ) || ! array_key_exists( $key, $b ) ) {
                $changed[] = $path;
                continue;
            }

            $x = $a[ $key ];
            $y = $b[ $key ];

            if ( is_array( $x ) && is_array( $y ) && ! ( self::is_list( $x ) && self::is_list( $y ) ) ) {
                $changed = array_merge( $changed, self::changed_paths( $x, $y, $path ) );
            } elseif ( $x !== $y ) {
                $changed[] = $path;
            }
        }

        return $changed;
    }

    /**
     * Fingerprint of the network settings in a stored configuration
     *
     * Merged with the defaults and with the keys of every associative array
     * sorted, so the same values always give the same fingerprint, whatever
     * order a writer left them in.
     *
     * @since 3.1.0
     *
     * @param mixed $raw Configuration as stored.
     * @return string
     */
    public static function fingerprint( $raw ) {
        $canonical = self::canonical( self::strip_site_keys( self::effective( $raw ) ) );

        return md5( wp_json_encode( $canonical ) );
    }

    /**
     * Sort the keys of every associative array, recursively
     *
     * @since 3.1.0
     *
     * @param mixed $value Value.
     * @return mixed
     */
    private static function canonical( $value ) {
        if ( ! is_array( $value ) ) {
            return $value;
        }

        foreach ( $value as $key => $item ) {
            $value[ $key ] = self::canonical( $item );
        }

        if ( ! self::is_list( $value ) ) {
            ksort( $value );
        }

        return $value;
    }

    /**
     * Whether the main site's copy, as it was read, is the one last noted
     *
     * With nothing noted yet there is nothing to lose, and it counts as in
     * step, as check_main_copy() does.
     *
     * @since 3.1.0
     *
     * @param mixed $site_raw The main site's vigilante_options before the write.
     * @return bool
     */
    private static function main_copy_in_step( $site_raw ) {
        $state = self::get_network_state();

        return empty( $state['mirror'] ) || $state['mirror'] === self::fingerprint( $site_raw );
    }

    /**
     * Note the fingerprint of the main site's copy of the network settings
     *
     * Read back from what was stored, because the sanitize callback of the
     * option may fill in what the write did not carry. A later difference
     * means something other than store() changed the main site's copy, such as
     * 3.0.x after going back to it, and Vigilante_Network_Config takes the main
     * site as the source again.
     *
     * @since 3.1.0
     */
    private static function remember_main_copy() {
        wp_cache_delete( self::OPTION_NAME, 'options' );
        self::update_network_state( array( 'mirror' => self::fingerprint( get_option( self::OPTION_NAME, array() ) ) ) );
    }

    /**
     * Whether this context is allowed to write the files a network shares
     *
     * wp-config.php and the root .htaccess are single files for the whole
     * network, while Vigilant's settings are per site. Without a gate, every
     * save, activation and deactivation from any site rewrites those files from
     * that site's own options, so the last one to save wins and silently undoes
     * the rest. Measured on a real network: the main site enables "disable file
     * editing", a subsite admin presses Save on their own screen without
     * touching it, and the constant disappears from wp-config.php while the main
     * site's screen keeps showing the box ticked.
     *
     * So on a network only the main site decides, and only a network
     * administrator. WP-CLI on the main site counts too: there is no user to ask
     * there, but the site is the right one, and a network admin running
     * `wp plugin activate --network` expects the files to be written.
     *
     * On a single site this is always true and nothing changes.
     *
     * @since 2.9.8
     *
     * @return bool
     */
    /**
     * Whether this site is the one that owns the files a network shares.
     *
     * Pure site identity, with no capability in it, and that is the point. A
     * refresh that Vigilant performs by itself, such as rewriting its own
     * .htaccess block after an update, decides nothing: the content comes from
     * this site's own options whoever happens to be visiting. What must not
     * happen is a *different* site writing the shared file, and that is exactly
     * what this answers.
     *
     * can_write_shared_files() below adds the capability on top, and is the
     * right question for anything a person initiates from a settings screen.
     *
     * @since 2.10.1
     * @return bool
     */
    public static function owns_shared_files() {
        // One wp-config.php and one root .htaccess per installation, even with
        // several networks in it: is_main_site() alone is true on the main site
        // of every network. Since 2.11.8, found by the audit of the network.
        return ! is_multisite() || ( is_main_site() && is_main_network() );
    }

    public static function can_write_shared_files() {
        if ( ! is_multisite() ) {
            return true;
        }

        // See owns_shared_files(): the main site of a secondary network, and
        // its network administrator, do not own the installation's files.
        if ( ! is_main_site() || ! is_main_network() ) {
            return false;
        }

        // WP-CLI with nobody logged in: there is no user to ask, and the site is
        // the right one, so a network admin running `wp plugin activate --network`
        // gets the files written. With a user set (wp --user=...) the capability
        // is checked like anywhere else, so the gate cannot be side-stepped by
        // running as a subsite administrator.
        if ( defined( 'WP_CLI' ) && WP_CLI && ! get_current_user_id() ) {
            return true;
        }

        return current_user_can( 'manage_network_options' );
    }

    /**
     * The one message shown wherever a shared-file setting is out of reach
     *
     * Deliberately a single string reused by every section, instead of one per
     * section: it says the same thing everywhere and there is no reason to make
     * translators write it four times.
     *
     * @since 2.9.8
     *
     * @return string
     */
    public static function get_shared_files_notice() {
        return __( 'These settings are written to wp-config.php and .htaccess, files the whole network shares. So that one site cannot overwrite another, they are managed from the main site of the network by a network administrator.', 'vigilante' );
    }

    /**
     * What a write that store() refused in part is told, on a migrated network
     *
     * The second half is the notice of the approved sketches (S1).
     *
     * @since 3.1.0
     *
     * @return string
     */
    public static function get_network_refused_notice() {
        return __( 'Some of these settings were not saved. Settings marked Network apply to every site and only a network administrator can change them.', 'vigilante' );
    }

    /**
     * Apply the tweaks a brand new installation gets on top of the raw defaults
     *
     * A few keys are deliberately missing from get_default_options() because
     * declaring them would break something else. XML-RPC is the one case today:
     * declaring wp_hardening.xmlrpc_mode would make the defaults merge fill it in
     * always and hide the fallback that reads the old pair of settings on sites
     * that have not re-saved the tab. With nothing stored the resolver answers
     * 'full', which blocks XML-RPC completely, and that is not what we want a new
     * site to get.
     *
     * Everything that seeds a clean configuration has to run this: the activation
     * hook, the per-section reset and the global reset to defaults. Otherwise the
     * defaults you get by pressing a button are not the defaults you get by
     * installing the plugin, which is exactly what happened until 2.9.8.
     *
     * @since 2.9.8
     *
     * @param array $options Options array to adjust.
     * @return array
     */
    public static function apply_install_tweaks( $options ) {
        if ( ! isset( $options['wp_hardening'] ) || ! is_array( $options['wp_hardening'] ) ) {
            $options['wp_hardening'] = array();
        }

        $options['wp_hardening']['xmlrpc_mode'] = 'pingback';

        return $options;
    }

    /**
     * Keys that hold what the site owner typed in, never wiped by a restore
     *
     * Putting the security posture back to its defaults is one thing; deleting
     * an IP whitelist, the secret login address, the two factor setup or the
     * addresses that receive the alerts is another, and nobody presses a button
     * called "restore defaults" expecting that. Both the Standard preset and the
     * two reset buttons leave these alone.
     *
     * Read from outside the plugin: the third-party network plugin Vigilante
     * Network Sync calls this from its 2.0.3 to decide what NOT to copy between
     * the sites of a network, so a key it does not know about is preserved per
     * site instead of overwritten. Adding keys here is safe and helps it;
     * renaming or removing the method, or changing the shape of what it returns,
     * silently changes what that plugin replicates across a whole network.
     *
     * @since 2.9.8
     *
     * @return array<string,string[]>
     */
    public static function get_user_data_keys() {
        return array(
            'firewall'       => array( 'ip_whitelist', 'ip_blacklist', 'ua_whitelist', 'ua_blacklist', 'trusted_proxy_header', 'trusted_proxies' ),
            'login_security' => array( 'ip_whitelist', 'custom_login_url', 'two_factor' ),
            'user_security'  => array( 'insecure_usernames' ),
            'file_integrity' => array( 'excluded_paths', 'excluded_extensions' ),
            'email'          => array( 'additional_recipients' ),
        );
    }

    /**
     * Settings whose only effect is written to a file the network shares
     *
     * true for a whole section, or the list of keys inside it. Used to keep a
     * subsite from resetting settings it does not control: the file is written
     * from the main site, so resetting the local copy would only make the two
     * disagree.
     *
     * Note this is not every setting that reaches .htaccess. Blocking bad bots
     * or empty user agents also runs in PHP, per site, so those stay editable on
     * a subsite: the PHP half protects that site and the .htaccess half is
     * refused, leaving the main site's rules standing. On the main site they
     * are locked too, see get_main_site_file_settings().
     *
     * The PHP blocks for plugins and themes have no field on the settings
     * screen, but an imported file carries them, and readme.html and
     * license.txt are removed from the root the whole network shares.
     *
     * @since 2.9.8
     *
     * @return array<string,true|string[]>
     */
    public static function get_shared_file_settings() {
        return array(
            'security_headers' => true,
            'wp_hardening'     => array( 'disallow_file_edit', 'disallow_file_mods', 'force_ssl_admin', 'force_ssl_login', 'wp_debug', 'disable_wp_cron' ),
            'firewall'         => array( 'disable_directory_browsing', 'protect_wp_config', 'protect_wp_includes', 'protect_uploads_php', 'protect_upgrade_folders', 'protect_sensitive_files', 'limit_http_methods', 'block_php_in_plugins', 'block_php_in_themes' ),
            'advanced'         => array( 'remove_readme', 'remove_license' ),
        );
    }

    /**
     * Settings the shared files are built from that also act on the site storing them
     *
     * get_shared_file_settings() lists what does nothing but end up in a shared
     * file. These do both: blocking bad bots and bad query strings, the visitor
     * IP detection and the two whitelists run in PHP for the site that stores
     * them, and on the main site of a network they are also what the .htaccess
     * rules of every site are generated from; the three writing module switches
     * (firewall, security_headers, wp_hardening) decide whether the .htaccess
     * blocks and the wp-config.php constants exist at all.
     *
     * Since 2.11.8 it also locks what decides whether the shared files are
     * WATCHED, not built: the File Integrity module and its scan_critical_config
     * switch. On the main site the critical-file scan is the network's canary
     * for a change to wp-config.php or the root .htaccess, which only a network
     * administrator can approve, so a main-site administrator without network
     * rights must not be able to silence it by turning either one off. Closing
     * the ignore list and the clear-results button in 2.11.8 left these two as
     * the remaining routes; found by the audit of the admin surface.
     *
     * Since 3.0.0 the self-check has no setting at all, so there is nothing to lock: Vigilant's own
     * files are shared by every site, and on the main site the self-check is
     * the one that reports a change to them for the whole network.
     *
     * On a subsite all of them only act on that site, so they stay editable
     * there (get_locked_file_settings() adds this set only when owns_shared_files()).
     *
     * Until 2.11.6 an administrator of the main site without network rights
     * could change any of them, and the file-only ones too: the write to the
     * file was refused at that moment, but the value stayed stored, and the
     * refresh after the next update, or the next save by a network
     * administrator, published it to the whole network.
     *
     * @since 2.11.6
     * @since 2.11.8 The file_integrity module and scan_critical_config.
     *
     * @return array<string,string[]>
     */
    /**
     * The two factor policy that governs this installation
     *
     * On a network the answer must not depend on which site the login happens to
     * arrive at, because the cookie WordPress issues does not: COOKIEHASH comes
     * from the network siteurl (wp-includes/default-constants.php) and
     * COOKIE_DOMAIN covers every host of the network
     * (wp-includes/ms-default-constants.php). Until 2.11.10 the settings, the
     * enforced roles and the TOTP table were all read per site, so somebody
     * holding the password of an administrator protected by 2FA on the main site
     * posted the login to a subsite where that account has no role, was never
     * asked for a code, and came out with a session valid across the network.
     * Measured on the Multisite install on 12 sep 2026 (user_requires_2fa true on
     * the main site, false on demo2 for the same account) and found by the
     * file-by-file review of 2.11.10.
     *
     * So the policy of the main site governs the whole network. On a single site
     * this is the site's own configuration and nothing changes.
     *
     * @since 2.11.10
     *
     * @return array The two_factor section that applies.
     */
    public static function two_factor_policy() {
        // The main site's on a network not migrated yet, the network one after.
        $options = self::get_main_stored();

        if ( ! is_array( $options ) ) {
            return array();
        }

        $login = isset( $options['login_security'] ) && is_array( $options['login_security'] )
            ? $options['login_security']
            : array();

        return ( isset( $login['two_factor'] ) && is_array( $login['two_factor'] ) ) ? $login['two_factor'] : array();
    }

    /**
     * Whether two factor is required for this account, anywhere in the network
     *
     * Union, and deliberately so. Reading the policy only from the main site,
     * which is what this release did at first, would have switched two factor off
     * for every network that has it configured per subsite, which until now was
     * the only way it could be configured at all: a silent downgrade of the very
     * protection being fixed. Found by the cross review of 2.11.10. So the
     * question is asked of every site the account belongs to, plus the main site,
     * each with its own enforced roles and exclusions, and one yes is enough.
     *
     * That also closes the bypass: the settings, the roles and the enrolment used
     * to be read from whichever site the login arrived at, while the cookie
     * WordPress issues is valid across the whole network (COOKIEHASH comes from
     * the network siteurl and COOKIE_DOMAIN covers every host of it), so an
     * account protected on one site could log in through another and come out
     * with a session valid everywhere.
     *
     * @since 2.11.10
     *
     * @param WP_User $user User being authenticated.
     * @return bool
     */
    public static function two_factor_required_for( $user ) {
        return array() !== self::two_factor_demands_for( $user );
    }

    /**
     * Which second factor methods this account is asked for, across the network
     *
     * Empty when nothing asks. On a network there can be more than one, because
     * each site keeps its own settings and the requirement is the union of them.
     *
     * @since 2.11.10
     *
     * @param WP_User $user User being authenticated.
     * @return string[] Methods asked for, without repeats.
     */
    public static function two_factor_methods_for( $user ) {
        $methods = array();

        foreach ( self::two_factor_demands_for( $user ) as $settings ) {
            $method = isset( $settings['method'] ) ? (string) $settings['method'] : 'email';

            // A method this version does not know is read as the default rather
            // than left to fall through. Registering nothing at all is how the
            // second factor of a whole network went quiet in silence: a saved
            // value of '' (which validate_section() lets through on an import,
            // since only the tab has an allowlist) matched neither class, so no
            // filter was registered anywhere while every screen still said two
            // factor was on. Found by the third cross review of 2.11.10.
            $methods[] = in_array( $method, array( 'email', 'totp' ), true ) ? $method : 'email';
        }

        return array_values( array_unique( $methods ) );
    }

    /**
     * Which of the two second factor classes handles this login
     *
     * The method cannot be read from one site's settings, and reading it from the
     * main site was the hole the third cross review of 2.11.10 found: with the
     * main site on totp and a subsite asking for a code by email, the class that
     * registered was TOTP, the account had no enrolment, and the "not set up yet"
     * branch let the login through. In 2.11.9 that same login was asked for its
     * emailed code. So the question is asked per account, not per site.
     *
     * The order is what keeps it closed at both ends:
     *
     * 1. An enrolment already made wins while some site asking for a second
     *    factor asks for an authenticator app. It is the strongest factor the
     *    account has and it is ready to use, wherever in the network it was set
     *    up.
     * 2. Otherwise, if any site asking for a second factor asks for email, email
     *    handles it. Email needs no enrolment, so it can never fall into the
     *    branch that lets a login through for lack of one.
     * 3. Everything else goes to email too, an account that must use an app and
     *    has not set one up included. Until 3.0.13 TOTP handled that account and
     *    its "not set up yet" branch let the login through with the password
     *    alone, during the grace period and after it, also over the REST API and
     *    from other login forms, and whoever had the password could then set up
     *    their own app and lock the owner out (B134). The emailed code is what
     *    the password alone does not give. Pushing the account to set up its app
     *    is a separate question, see two_factor_app_setup_due().
     *
     * The condition on the first step came in 2.11.11. Without it an enrolment
     * left from a time when the site asked for an app outranked the method the
     * site asks for now: a single site set to email asked those accounts for an
     * authenticator code, which 2.11.9 never did and which locks out whoever
     * removed the app after the switch. Dropping that enrolment opens nothing,
     * because the account then goes to email, which needs no enrolment.
     *
     * @since 2.11.10
     * @since 2.11.11 An enrolment only wins while an authenticator app is asked for.
     * @since 3.0.14  An account with no enrolment is always asked by email (B134).
     *
     * @param WP_User $user       User being authenticated.
     * @param bool    $enrolled   Whether the account has a TOTP enrolment anywhere.
     * @return string 'email', 'totp', or '' when nothing asks.
     */
    public static function two_factor_handler_for( $user, $enrolled ) {
        $methods = self::two_factor_methods_for( $user );

        if ( ! $methods ) {
            return '';
        }

        if ( $enrolled && in_array( 'totp', $methods, true ) ) {
            return 'totp';
        }

        return 'email';
    }

    /**
     * The second factor elected for each account in this request (B134)
     *
     * @since 3.0.14
     * @var string[]
     */
    private static $login_elections = array();

    /**
     * The election already made for this account in this request, or null
     *
     * See Vigilante_Two_Factor_Session::handles_second_factor().
     *
     * @since 3.0.14
     *
     * @param int $user_id User ID.
     * @return string|null
     */
    public static function remembered_login_handler( $user_id ) {
        return isset( self::$login_elections[ (int) $user_id ] ) ? self::$login_elections[ (int) $user_id ] : null;
    }

    /**
     * Keep the election made for this account for the rest of the request
     *
     * @since 3.0.14
     *
     * @param int    $user_id User ID.
     * @param string $handler 'email', 'totp' or ''.
     */
    public static function remember_login_handler( $user_id, $handler ) {
        self::$login_elections[ (int) $user_id ] = (string) $handler;
    }

    /**
     * Forget the elections of this request (for code that runs several logins in one process)
     *
     * @since 3.0.14
     */
    public static function forget_login_elections() {
        self::$login_elections = array();
    }

    /**
     * Whether this account has to set up an authenticator app
     *
     * True when every site that asks it for a second factor asks for an app:
     * the case the grace period, the notice, the redirect to the profile and
     * the setup section are for. Until 3.0.13 this was the same question as
     * who asks at login (two_factor_handler_for() without an enrolment), and
     * since 3.0.14 the login of such an account is asked by email until the app
     * is set up (B134), so the two are asked apart. A site that asks for email
     * keeps the account on email, as before.
     *
     * @since 3.0.14
     *
     * @param WP_User $user User to check.
     * @return bool
     */
    public static function two_factor_app_setup_due( $user ) {
        $methods = self::two_factor_methods_for( $user );

        return ! empty( $methods ) && ! in_array( 'email', $methods, true ) && in_array( 'totp', $methods, true );
    }

    /**
     * The two factor settings of every site that asks this account for one
     *
     * @since 2.11.10
     *
     * @param WP_User $user User being authenticated.
     * @return array[] The two_factor section of each site that asks.
     */
    private static function two_factor_demands_for( $user ) {
        if ( empty( $user->ID ) ) {
            return array();
        }

        if ( ! is_multisite() ) {
            $roles  = ( isset( $user->roles ) && is_array( $user->roles ) ) ? $user->roles : array();
            $policy = self::two_factor_policy();

            return self::two_factor_site_requires( $policy, $user, $roles ) ? array( $policy ) : array();
        }

        /*
         * A migrated network whose network two factor policy has been
         * confirmed: one policy, which reaches the account when it holds an
         * enforced role on any site of the network, a super administrator
         * counting as an administrator (PLAN 3.5). Until it is confirmed, the
         * union below keeps applying, read from what each site stored, as in
         * 3.0.x: after the migration a subsite's copy of its two factor
         * settings governs nothing else, but it still says what that site
         * asked for, and dropping it before a network administrator agrees
         * could ask less of some accounts in silence (PLAN 3.2).
         */
        if ( self::network_two_factor_confirmed() ) {
            $network = self::effective( self::get_network_raw() );

            if ( empty( $network['modules']['login_security'] ) || empty( $network['login_security']['two_factor'] ) || ! is_array( $network['login_security']['two_factor'] ) ) {
                return array();
            }

            $policy = $network['login_security']['two_factor'];

            return self::two_factor_site_requires( $policy, $user, self::network_roles_of( $user ) ) ? array( $policy ) : array();
        }

        $demands  = array();
        $sites    = self::sites_asking_two_factor();
        $blog_ids = array( (int) get_main_site_id() );

        /*
         * A super administrator is a member of almost no site (measured on the
         * Multisite install: of three sites, the network owner belongs to one),
         * yet can log in through any of them and the cookie is valid everywhere.
         * Asking only the sites they belong to left the account with the most
         * power in the network outside the policy, which is the bypass upside
         * down. So for them every site of the network is consulted. There are
         * few super administrators. It does not only run at login, though, which
         * this note claimed until 2.11.11: the dashboard hooks of the TOTP class
         * ask it on every admin screen of every site of a network, at least once
         * per hook.
         */
        if ( is_super_admin( $user->ID ) ) {
            // Every site that asks, with no cap: until 3.1.0 this was the first
            // 200 sites of get_sites(), so on a larger network the sites past
            // them did not reach the super administrators (measured with 203
            // sites in phase 1 of 3.1.0).
            $blog_ids = array_merge( $blog_ids, array_keys( $sites ) );
        }

        foreach ( get_blogs_of_user( $user->ID ) as $blog ) {
            if ( ! empty( $blog->userblog_id ) ) {
                $blog_ids[] = (int) $blog->userblog_id;
            }
        }

        foreach ( array_unique( $blog_ids ) as $blog_id ) {
            // What each site asks for, read once for the whole network
            // (sites_asking_two_factor()): one query per site on every hook
            // of every screen was what a super administrator paid until 3.1.0.
            // The site of this request is read as always, through get_option()
            // and its filters, which costs nothing: it is loaded already.
            if ( (int) get_current_blog_id() === (int) $blog_id ) {
                $options = self::get_blog_raw( $blog_id, array() );
            } else {
                $options = isset( $sites[ $blog_id ] ) ? array(
                    'modules'        => array( 'login_security' => true ),
                    'login_security' => array( 'two_factor' => $sites[ $blog_id ] ),
                ) : array();
            }

            if ( ! is_array( $options ) || empty( $options['login_security']['two_factor'] ) ) {
                continue;
            }

            /*
             * A site whose Login Security module is off asks for nothing, and
             * reading only the sub-setting made it ask anyway: a subsite that had
             * switched the whole module off, leaving an orphan two_factor.enabled
             * behind, imposed a second factor on every account of the network,
             * with no screen anywhere explaining why. It is the two-level toggle
             * trap of this plugin read upside down. Found by the third cross
             * review of 2.11.10.
             */
            if ( empty( $options['modules']['login_security'] ) ) {
                continue;
            }

            $elsewhere = new WP_User( $user->ID );
            $elsewhere->for_site( $blog_id );

            // A super administrator can hold no role row anywhere, and is judged
            // as an administrator so the strictest policy of the network reaches
            // the account with the most power in it.
            $roles = ( isset( $elsewhere->roles ) && is_array( $elsewhere->roles ) && $elsewhere->roles )
                ? $elsewhere->roles
                : ( is_super_admin( $user->ID ) ? array( 'administrator' ) : array() );

            if ( self::two_factor_site_requires( $options['login_security']['two_factor'], $user, $roles ) ) {
                $demands[] = $options['login_security']['two_factor'];
            }
        }

        return $demands;
    }

    /**
     * Network transient with the two factor settings of every site that asks for a second factor
     *
     * @since 3.1.0
     */
    const TWO_FACTOR_SITES = 'vigilante_2fa_site_policies';

    /**
     * The two factor settings of every site of the network that asks for a second factor
     *
     * For the union of two_factor_demands_for(), which applies until a
     * network administrator confirms the network policy, and on networks not
     * migrated. Read from each site's table without switching to it, kept for
     * the network, and forgotten whenever a site's settings change
     * (forget_two_factor_sites(), hooked in vigilante.php) or after twelve
     * hours. Only the sites whose Login Security module is on and that store
     * a two factor section, as the union reads them.
     *
     * @since 3.1.0
     *
     * @return array<int,array> Site ID => its two_factor settings.
     */
    private static function sites_asking_two_factor() {
        $cached = get_site_transient( self::TWO_FACTOR_SITES );

        if ( is_array( $cached ) && isset( $cached['sites'] ) && is_array( $cached['sites'] ) ) {
            return $cached['sites'];
        }

        global $wpdb;

        $mark  = self::two_factor_sites_mark();
        $sites = array();
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- every site of the installation, in order; read when the map is rebuilt.
        $ids = $wpdb->get_col( "SELECT blog_id FROM {$wpdb->blogs} ORDER BY blog_id ASC" );

        foreach ( (array) $ids as $id ) {
            $table    = $wpdb->get_blog_prefix( (int) $id ) . 'options';
            $suppress = $wpdb->suppress_errors( true );
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.NotPrepared -- one row of another site's options table, named with %i (WordPress 6.2+, the plugin's minimum), without switch_to_blog(), which would load every option of every site; read when the map is rebuilt.
            $raw = $wpdb->get_var( $wpdb->prepare( 'SELECT option_value FROM %i WHERE option_name = %s LIMIT 1', $table, self::OPTION_NAME ) );
            $wpdb->suppress_errors( $suppress );

            $options = null === $raw ? false : maybe_unserialize( $raw );

            if ( is_array( $options )
                && ! empty( $options['modules']['login_security'] )
                && ! empty( $options['login_security']['two_factor'] )
                && is_array( $options['login_security']['two_factor'] ) ) {
                $sites[ (int) $id ] = $options['login_security']['two_factor'];
            }
        }

        // Kept only if no site changed while it was read: otherwise this
        // request uses what it read, and the next one reads again.
        if ( self::two_factor_sites_mark() === $mark ) {
            set_site_transient( self::TWO_FACTOR_SITES, array( 'sites' => $sites ), 12 * HOUR_IN_SECONDS );
        }

        return $sites;
    }

    /**
     * Forget the map of the sites that ask for a second factor, after a site's settings changed
     *
     * @since 3.1.0
     */
    public static function forget_two_factor_sites() {
        if ( is_multisite() ) {
            delete_site_transient( self::TWO_FACTOR_SITES );
            // A request that is rebuilding the map at this moment read some
            // sites before this change: the mark tells it not to keep what it
            // read (second blind round of 3.1.0, phase 5).
            update_network_option( (int) get_main_network_id(), self::TWO_FACTOR_SITES . '_changed', (string) microtime( true ) );
        }
    }

    /**
     * The mark forget_two_factor_sites() leaves, read from the table
     *
     * @since 3.1.0
     *
     * @return string
     */
    private static function two_factor_sites_mark() {
        $network = (int) get_main_network_id();
        wp_cache_delete( $network . ':' . self::TWO_FACTOR_SITES . '_changed', 'site-options' );

        return (string) get_network_option( $network, self::TWO_FACTOR_SITES . '_changed', '' );
    }

    /**
     * Whether one site's two factor settings cover this account
     *
     * @since 2.11.10
     *
     * @param array    $settings The two_factor section of one site.
     * @param WP_User  $user     User being authenticated.
     * @param string[] $roles    Roles the account holds on that site.
     * @return bool
     */
    private static function two_factor_site_requires( $settings, $user, $roles ) {
        if ( ! is_array( $settings ) || empty( $settings['enabled'] ) ) {
            return false;
        }

        $excluded = isset( $settings['excluded_users'] ) ? array_map( 'absint', (array) $settings['excluded_users'] ) : array();

        if ( in_array( (int) $user->ID, $excluded, true ) ) {
            return false;
        }

        $enforced = isset( $settings['enforced_roles'] ) ? (array) $settings['enforced_roles'] : array( 'administrator', 'editor' );

        return (bool) array_intersect( (array) $roles, $enforced );
    }

    /**
     * The roles a policy of Vigilant reads for this account (PLAN 3.5)
     *
     * Password policy, password expiry, session limits and the alerts about
     * administrators ask by role, and roles belong to each site. On a single
     * site, and on a network not migrated yet, the roles on this site, as
     * always. On a migrated network the policy is the network's, and it
     * reaches the account when it holds an affected role on any site of the
     * network, a super administrator counting as an administrator: the same
     * rule as the second factor since 2.11.10 (approved on 19 Nov 2026).
     *
     * @since 3.1.0
     *
     * @param WP_User|int $user Account.
     * @return string[]
     */
    public static function policy_roles_of( $user ) {
        if ( ! ( $user instanceof WP_User ) ) {
            $user = get_userdata( absint( $user ) );
        }
        if ( ! $user ) {
            return array();
        }

        if ( ! is_multisite() || ! self::network_config_active() ) {
            return ( isset( $user->roles ) && is_array( $user->roles ) ) ? $user->roles : array();
        }

        return self::network_roles_of( $user );
    }

    /**
     * Whether a policy of Vigilant treats this account as an administrator (PLAN 3.5)
     *
     * On a single site, and on a network not migrated yet, user_can() on this
     * site, as always. On a migrated network, an administrator of any site of
     * the network, or a super administrator.
     *
     * @since 3.1.0
     *
     * @param WP_User|int $user Account.
     * @return bool
     */
    public static function is_policy_admin( $user ) {
        if ( ! is_multisite() || ! self::network_config_active() ) {
            return user_can( $user, 'administrator' );
        }

        return in_array( 'administrator', self::policy_roles_of( $user ), true );
    }

    /**
     * Every role the account holds on any site of the network
     *
     * A super administrator counts as an administrator, also on the sites
     * where it holds no role, the same as the union above.
     *
     * @since 3.1.0
     *
     * @param WP_User $user User.
     * @return string[]
     */
    public static function network_roles_of( $user ) {
        if ( empty( $user->ID ) ) {
            return array();
        }

        if ( ! is_multisite() ) {
            return ( isset( $user->roles ) && is_array( $user->roles ) ) ? $user->roles : array();
        }

        $roles = is_super_admin( $user->ID ) ? array( 'administrator' ) : array();

        foreach ( get_blogs_of_user( $user->ID ) as $blog ) {
            if ( empty( $blog->userblog_id ) ) {
                continue;
            }

            $elsewhere = new WP_User( $user->ID );
            $elsewhere->for_site( (int) $blog->userblog_id );

            if ( isset( $elsewhere->roles ) && is_array( $elsewhere->roles ) ) {
                $roles = array_merge( $roles, $elsewhere->roles );
            }
        }

        return array_values( array_unique( $roles ) );
    }

    /**
     * Settings that only a network administrator may change on the main site
     *
     * @return array<string,string[]>
     */
    public static function get_main_site_file_settings() {
        $settings = array(
            'modules'        => array( 'firewall', 'security_headers', 'wp_hardening', 'file_integrity' ),
            // trusted_proxies goes with trusted_proxy_header, and leaving it out
            // was a hole: the header decides which address the firewall of the
            // whole installation acts on, and this list decides which peers may
            // set that header. An administrator of the main site without network
            // rights who could edit only this half turned every visitor into a
            // trusted proxy. Found by the file-by-file review of 2.11.10.
            'firewall'       => array( 'block_bad_bots', 'block_bad_query_strings', 'trusted_proxy_header', 'trusted_proxies', 'ip_whitelist', 'ua_whitelist' ),
            'file_integrity' => array( 'scan_critical_config' ),
        );

        /*
         * Where the login screen of the subsites can be closed (a network of
         * subdirectories without VIGILANTE_SUBSITE_LOGIN_OPEN), the login
         * address of the main site and its Login Security switch decide
         * whether it is and where the whole network signs in
         * (Vigilante_Login_Security::main_login_slug()). The closing does not
         * wait for the migration, so on a network not migrated yet they need
         * network rights too (L4 of the 3.1.0 sketches, decided on 21 Nov
         * 2026). Where the subsites cannot be closed, before the migration,
         * both only act on the main site, as in 3.0.x. Once migrated, this
         * list decides nothing for them: the switch is a network setting, and
         * may_write_site_key() asks network rights for the address on every
         * network (first blind round), closed or not.
         */
        if ( class_exists( 'Vigilante_Login_Security' ) && '' === Vigilante_Login_Security::network_login_open_reason() ) {
            $settings['modules'][]        = 'login_security';
            $settings['login_security'][] = 'custom_login_url';
        }

        /*
         * The login IP whitelist of the main site exempts an address from the
         * failed login count, and on a network that count is the network's
         * from the update on, migrated or not (Vigilante_Database::
         * get_login_counter_table()), so before the migration too it takes
         * network rights there. It has no field on any screen: it only travels
         * in an import or a request made by hand (sixth blind round of 3.1.0;
         * may_write_site_key() asks the same once migrated).
         */
        if ( is_multisite() ) {
            $settings['login_security'][] = 'ip_whitelist';
        }

        return $settings;
    }

    /**
     * Shared file settings the current user may not change on this site
     *
     * Empty when the user can write the shared files. Otherwise the file-only
     * settings on every site, plus, on the main site, the ones it also builds
     * the shared files from.
     *
     * @since 2.11.6
     *
     * @return array<string,true|string[]>
     */
    public static function get_locked_file_settings() {
        // On a migrated network every setting but the per-site ones is the
        // network's, and store() is what refuses them to whoever may not write
        // them: these lists decide nothing there (PLAN 3.1).
        if ( self::can_write_shared_files() || self::network_config_active() ) {
            return array();
        }

        $locked = self::get_shared_file_settings();

        if ( self::owns_shared_files() ) {
            foreach ( self::get_main_site_file_settings() as $section => $keys ) {
                if ( ! isset( $locked[ $section ] ) ) {
                    $locked[ $section ] = $keys;
                } elseif ( is_array( $locked[ $section ] ) ) {
                    $locked[ $section ] = array_values( array_unique( array_merge( $locked[ $section ], $keys ) ) );
                }
            }
        }

        return $locked;
    }

    /**
     * Put back the stored value of every shared file setting the user may not change
     *
     * For every writer of the whole configuration: saving a tab, importing a
     * file, applying a preset, restoring the defaults. Hiding a field on the
     * screen decides nothing, because the request can carry the key anyway. A
     * key that was not stored is dropped, so its default keeps applying.
     *
     * @since 2.11.6
     *
     * @param array $options Configuration about to be stored.
     * @param array $stored  Configuration stored now, as read from the option.
     * @return array
     */
    public static function keep_locked_file_settings( $options, $stored ) {
        $options = is_array( $options ) ? $options : array();
        $stored  = is_array( $stored ) ? $stored : array();
        $locked  = self::get_locked_file_settings();

        if ( ! $locked ) {
            return $options;
        }

        /*
         * A key that was never stored takes its default, which is what it was
         * worth before. Until 2.11.8 it was dropped instead, and the sanitize
         * callback of the option filled it in again, but validate_options()
         * fills a missing module switch with false, not with its default.
         */
        $instance = new self();
        $defaults = $instance->get_default_options();

        foreach ( $locked as $section => $keys ) {
            if ( true === $keys ) {
                if ( array_key_exists( $section, $stored ) ) {
                    $options[ $section ] = $stored[ $section ];
                } elseif ( isset( $defaults[ $section ] ) ) {
                    $options[ $section ] = $defaults[ $section ];
                } else {
                    unset( $options[ $section ] );
                }
                continue;
            }

            $stored_section  = ( isset( $stored[ $section ] ) && is_array( $stored[ $section ] ) ) ? $stored[ $section ] : array();
            $default_section = ( isset( $defaults[ $section ] ) && is_array( $defaults[ $section ] ) ) ? $defaults[ $section ] : array();

            foreach ( $keys as $key ) {
                if ( array_key_exists( $key, $stored_section ) ) {
                    $value = $stored_section[ $key ];
                } elseif ( array_key_exists( $key, $default_section ) ) {
                    $value = $default_section[ $key ];
                } else {
                    if ( isset( $options[ $section ] ) && is_array( $options[ $section ] ) ) {
                        unset( $options[ $section ][ $key ] );
                    }
                    continue;
                }

                if ( ! isset( $options[ $section ] ) || ! is_array( $options[ $section ] ) ) {
                    $options[ $section ] = array();
                }
                $options[ $section ][ $key ] = $value;
            }
        }

        return $options;
    }

    /**
     * Take a lock kept as a row of the options table, or report that another request holds it
     *
     * add_option() cannot be a lock: it runs INSERT ... ON DUPLICATE KEY UPDATE
     * (wp-includes/option.php:1142 in WP 7.1), so two requests that both find
     * the option missing both "create" it and both believe they hold it. INSERT
     * IGNORE creates the row for exactly one of them, which is what core does in
     * WP_Upgrader::create_lock() (wp-admin/includes/class-wp-upgrader.php:1065).
     * A lock older than the timeout counts as abandoned, by a fatal error between
     * taking and releasing it, and only one request takes it over.
     *
     * @since 2.11.8
     *
     * @param string $name    Option name of the lock, in the current site's table.
     * @param int    $timeout Seconds after which a held lock counts as abandoned.
     * @return bool True if this request now holds the lock.
     */
    public static function acquire_option_lock( $name, $timeout ) {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- an atomic lock needs INSERT IGNORE, which the options API does not offer; same query as WP_Upgrader::create_lock().
        if ( $wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$wpdb->options} ( option_name, option_value, autoload ) VALUES ( %s, %s, 'no' )", $name, (string) time() ) ) ) {
            wp_cache_delete( $name, 'options' );
            return true;
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- the lock row as stored right now, not a cached copy.
        $held = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $name ) );

        if ( null === $held || ( time() - (int) $held ) < $timeout ) {
            return false;
        }

        // Abandoned: the delete only matches the value that was read, and only one
        // request wins the insert that follows.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- removes an abandoned lock row.
        $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value = %s", $name, $held ) );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- same atomic insert as above.
        return (bool) $wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$wpdb->options} ( option_name, option_value, autoload ) VALUES ( %s, %s, 'no' )", $name, (string) time() ) );
    }

    /**
     * Keep a lock taken with acquire_option_lock() from looking abandoned
     *
     * For a holder that works longer than the timeout, between its steps.
     *
     * @since 3.1.0
     *
     * @param string $name Option name of the lock.
     */
    public static function refresh_option_lock( $name ) {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- the lock row acquire_option_lock() inserted, dated again; never cached.
        $wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s", (string) time(), $name ) );
    }

    /**
     * Release a lock taken with acquire_option_lock()
     *
     * @since 2.11.8
     *
     * @param string $name Option name of the lock.
     */
    public static function release_option_lock( $name ) {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- removes the row acquire_option_lock() inserted.
        $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name = %s", $name ) );
        wp_cache_delete( $name, 'options' );
    }

    /**
     * Read a transient that the whole network shares (B146)
     *
     * On a single site it is the site's own transient, as always. On a network
     * it is a site transient, because what it holds protects accounts and a
     * login cookie that belong to the whole network: until 3.0.x an address
     * punished by the rate limit on one site went on being served by every
     * other one (reproduced on 19 Nov 2026, PLAN 4.4). Site transients are kept
     * per network, so on an installation with several networks each one has
     * its own.
     *
     * Without a persistent object cache, a site transient is two rows of
     * wp_sitemeta (its expiry and its value), each its own query; both are read
     * in one query first, so it costs what one site transient row would.
     *
     * @since 3.1.0
     *
     * @param string $key Transient name.
     * @return mixed
     */
    public static function shared_transient_get( $key ) {
        if ( ! is_multisite() ) {
            return get_transient( $key );
        }

        if ( function_exists( 'wp_prime_network_option_caches' ) && ! wp_using_ext_object_cache() ) {
            wp_prime_network_option_caches( get_current_network_id(), array( '_site_transient_timeout_' . $key, '_site_transient_' . $key ) );
        }

        return get_site_transient( $key );
    }

    /**
     * Write a transient that the whole network shares
     *
     * @since 3.1.0
     *
     * @param string $key        Transient name.
     * @param mixed  $value      Value.
     * @param int    $expiration Seconds.
     * @return bool
     */
    public static function shared_transient_set( $key, $value, $expiration ) {
        return is_multisite() ? set_site_transient( $key, $value, $expiration ) : set_transient( $key, $value, $expiration );
    }

    /**
     * Delete a transient that the whole network shares
     *
     * @since 3.1.0
     *
     * @param string $key Transient name.
     * @return bool
     */
    public static function shared_transient_delete( $key ) {
        return is_multisite() ? delete_site_transient( $key ) : delete_transient( $key );
    }

    /**
     * Read a runtime option that the whole network shares (the site's own on a single site)
     *
     * @since 3.1.0
     *
     * @param string $name    Option name.
     * @param mixed  $default Value when it does not exist.
     * @return mixed
     */
    public static function shared_option_get( $name, $default = false ) {
        return is_multisite() ? get_site_option( $name, $default ) : get_option( $name, $default );
    }

    /**
     * Write a runtime option that the whole network shares, never autoloaded on a single site
     *
     * @since 3.1.0
     *
     * @param string $name  Option name.
     * @param mixed  $value Value.
     * @return bool
     */
    public static function shared_option_update( $name, $value ) {
        return is_multisite() ? update_site_option( $name, $value ) : update_option( $name, $value, false );
    }

    /**
     * Put a configuration back to the defaults without deleting what the owner typed
     *
     * @since 2.9.8
     *
     * @param array $current Configuration being replaced.
     * @return array
     */
    public static function get_defaults_preserving_user_data( $current ) {
        $instance = new self();
        $defaults = self::apply_install_tweaks( $instance->get_default_options() );

        foreach ( self::get_user_data_keys() as $section => $keys ) {
            foreach ( $keys as $key ) {
                if ( isset( $current[ $section ] ) && array_key_exists( $key, (array) $current[ $section ] ) ) {
                    $defaults[ $section ][ $key ] = $current[ $section ][ $key ];
                }
            }
        }

        return $defaults;
    }

    /**
     * The values the Standard preset applies
     *
     * Standard is the configuration a new installation gets, with every module
     * on. It is built from the defaults rather than written out by hand, because
     * a hand-written copy drifts: until 2.9.8 Standard named a dozen fields and
     * left everything else alone, so applying it after Maximum kept Maximum's
     * password rules, its administrator alerts, its session limits and its
     * password expiry, and the preset that says it applies sensible defaults
     * applied almost none of them.
     *
     * The only thing it does not touch is what the site owner typed in: IP and
     * user agent lists, the custom login address, two factor configuration, the
     * integrity scan exclusions and the extra notification recipients. Putting
     * the security posture back to the defaults is one thing, throwing away
     * someone's whitelist is another, and "Reset to Defaults" is right there for
     * that.
     *
     * @since 2.9.8
     *
     * @return array
     */
    private function get_standard_preset_values() {
        $values = self::apply_install_tweaks( $this->get_default_options() );

        foreach ( array_keys( $values['modules'] ) as $module ) {
            $values['modules'][ $module ] = true;
        }

        foreach ( self::get_user_data_keys() as $section => $keys ) {
            foreach ( $keys as $key ) {
                unset( $values[ $section ][ $key ] );
            }
        }

        unset( $values['user_security']['password_expiration']['excluded_users'] );

        return $values;
    }

    /**
     * Merge a preset over a configuration
     *
     * Not array_replace_recursive(), which is wrong for this in two ways. A list
     * of roles in the preset is merged position by position instead of replacing
     * the stored one, so applying Standard over Maximum turned the two roles
     * Standard expires passwords for into Maximum's five with the first two
     * overwritten. And an empty list in the preset clears nothing at all,
     * because there is no element to replace with.
     *
     * So: associative arrays are merged key by key, and lists and scalars are
     * replaced outright.
     *
     * @since 2.9.8
     *
     * @param array $base    Current configuration.
     * @param array $overlay Preset values.
     * @return array
     */
    public static function merge_preset( $base, $overlay ) {
        foreach ( $overlay as $key => $value ) {
            if ( is_array( $value ) && isset( $base[ $key ] ) && is_array( $base[ $key ] ) && ! self::is_list( $value ) ) {
                $base[ $key ] = self::merge_preset( $base[ $key ], $value );
                continue;
            }

            $base[ $key ] = $value;
        }

        return $base;
    }

    /**
     * A stored list, or the shipped one when it arrives empty
     *
     * For the four lists that have NO field on any screen: the allowed HTTP
     * methods, the insecure usernames, the public REST endpoints and the roles
     * of registration approval. Nobody can empty those from the interface, so
     * an empty one is a leftover, and every version up to 3.0.0 produced them:
     * saving any tab wrote array() over every list of that section whose key the
     * form did not carry, which for these four was always. Reading the settings
     * hid it by merging the shipped values on top, and 3.0.1 stops doing that,
     * because a stored empty list is what makes unticking every role work.
     *
     * The migration in vigilante.php removes those keys once. This is the line
     * of defence for every other route, including Under Attack, which
     * photographs the raw option when it is switched on and puts it back whole
     * when it expires, after the migration has already marked itself done.
     *
     * It goes through every reader of those four lists, the ones that enforce
     * and the ones that only report, because a screen that says "no insecure
     * user" while the check is blocking them is its own kind of wrong. The
     * shipped value is read from get_default_options() rather than written out
     * again here: a second copy of a list drifts from the first.
     *
     * @since 3.0.1
     *
     * @param mixed    $value Stored value, as the caller already has it.
     * @param string[] $path  Path of the setting in the options array.
     * @return array
     */
    public static function list_or_shipped( $value, $path ) {
        if ( is_array( $value ) && array() !== $value ) {
            return $value;
        }

        $instance = new self();
        $shipped  = $instance->get_default_options();

        foreach ( (array) $path as $key ) {
            if ( ! is_array( $shipped ) || ! array_key_exists( $key, $shipped ) ) {
                return array();
            }
            $shipped = $shipped[ $key ];
        }

        return is_array( $shipped ) ? $shipped : array();
    }

    /**
     * Whether an array is a plain list (0..n-1 keys)
     *
     * array_is_list() is PHP 8.1 and this plugin supports 7.4.
     *
     * @since 2.9.8
     *
     * Public since 3.0.1 because the admin save path needs the same answer: the
     * two places that used to merge lists index by index have to agree on what
     * a list is, or they disagree on a different subset of the settings.
     *
     * @param array $value Array to inspect.
     * @return bool
     */
    public static function is_list( $value ) {
        if ( array() === $value ) {
            return true;
        }

        return array_keys( $value ) === range( 0, count( $value ) - 1 );
    }

    /**
     * Get presets with descriptions
     *
     * @return array Presets configuration.
     */
    public function get_presets() {
        return array(
            'standard' => array_merge(
                array(
                    'name'        => __( 'Standard', 'vigilante' ),
                    'description' => __( 'Balanced security suitable for most websites. Enables every module and puts every setting back to the value a new installation gets.', 'vigilante' ),
                ),
                $this->get_standard_preset_values()
            ),

            'maximum' => array(
                'name'        => __( 'Maximum Security', 'vigilante' ),
                'description' => __( 'Strictest settings for high-security sites. Its Content Security Policy is enforced, not only reported, and it is strict: check that the dashboard and the site still work after applying it.', 'vigilante' ),
                'modules' => array(
                    'firewall'         => true,
                    'security_headers' => true,
                    'login_security'   => true,
                    'rest_api_security'=> true,
                    'user_security'    => true,
                    'wp_hardening'     => true,
                    'file_integrity'   => true,
                    'activity_log'     => true,
                ),
                'firewall' => array(
                    'block_bad_query_strings'   => true,
                    'block_sql_injection'       => true,
                    'block_xss_attacks'         => true,
                    'block_file_inclusion'      => true,
                    'block_directory_traversal' => true,
                    'block_bad_bots'            => true,
                    'block_empty_user_agent'    => true,
                    'rate_limiting' => array(
                        'enabled'             => true,
                        'requests_per_minute' => 60,
                        'block_duration'      => 600,
                        'progressive'         => true,
                        'max_block_duration'  => 86400,
                    ),
                ),
                'security_headers' => array(
                    // SAMEORIGIN and not DENY since 3.0.12 (B124): DENY also stops
                    // the frames WordPress uses inside its own dashboard (plugin
                    // details, the progress of updates, the Customizer preview),
                    // while a clickjacking attack frames the site from another
                    // origin, which SAMEORIGIN blocks the same. It is what core
                    // sends in wp-admin. Sites that applied the preset before keep
                    // what they have: nothing stored is changed.
                    'x_frame_options' => 'SAMEORIGIN',
                    // HSTS is intentionally NOT enabled by Maximum: forcing HSTS on a site
                    // that doesn't have a healthy HTTPS setup (or temporarily falls back to
                    // HTTP) locks visitors out for the full max_age. Leaving HSTS off keeps
                    // it as an explicit opt-in decision per site.
                    'csp' => array(
                        'enabled'     => true,
                        'report_only' => false,
                        'directives'  => array(
                            'default-src'     => "'self'",
                            'script-src'      => "'self' 'unsafe-inline' 'unsafe-eval'",
                            'style-src'       => "'self' 'unsafe-inline'",
                            'img-src'         => "'self' data: https: blob:",
                            'font-src'        => "'self' data:",
                            'connect-src'     => "'self' https: blob:",
                            'frame-src'       => "'self' blob:",
                            'frame-ancestors' => "'self'",
                            'worker-src'      => "'self' blob:",
                            'object-src'      => "'none'",
                            'base-uri'        => "'self'",
                        ),
                    ),
                ),
                'rest_api_security' => array(
                    'mode' => 'authenticated_only',
                ),
                'login_security' => array(
                    'max_attempts'        => 3,
                    'lockout_duration'    => 3600,
                    'lockout_increment'   => true,
                    'notify_on_lockout'   => true,
                    'notify_on_admin_login' => true,
                ),
                'wp_hardening' => array(
                    'xmlrpc_mode'        => 'full',
                    'disallow_file_edit' => true,
                    'disallow_file_mods' => true,
                    // close_old_comments is intentionally NOT touched by Maximum:
                    // it would unilaterally close discussion on every old post,
                    // which is a content decision, not a security one.
                ),
                'user_security' => array(
                    'prevent_display_name_login_match' => true,
                    'min_password_length'              => 16,
                    'password_policy' => array(
                        'require_uppercase' => true,
                        'require_lowercase' => true,
                        'require_number'    => true,
                        'require_special'   => true,
                        'block_common'      => true,
                        'block_username'    => true,
                        'affected_roles'    => array(),
                    ),
                    'admin_monitoring' => array(
                        'alert_new_admin'              => true,
                        'alert_admin_email_change'     => true,
                        'alert_permission_elevation'   => true,
                        'alert_admin_password_change'  => true,
                    ),
                    'registration_approval' => array(
                        'enabled'           => true,
                        'notify_admin'      => true,
                        'auto_reject_days'  => 7,
                        'affected_roles'    => array( 'subscriber', 'contributor', 'author', 'editor' ),
                    ),
                    'session_limits' => array(
                        'enabled'           => true,
                        'max_sessions'      => 1,
                        'behavior'          => 'close_oldest',
                        'exclude_admins'    => false,
                    ),
                    'password_expiration' => array(
                        'enabled'           => true,
                        'expire_days'       => 30,
                        'warning_days'      => 7,
                        'affected_roles'    => array( 'administrator', 'editor', 'author', 'contributor', 'subscriber' ),
                        'password_history'  => 5,
                        'send_reminder'     => true,
                    ),
                    'email_verification' => array(
                        'enabled'               => true,
                        'token_expiry_hours'    => 24,
                        'allow_resend'          => true,
                        'auto_delete_days'      => 3,
                    ),
                ),
                'file_integrity' => array(
                    'scan_core'            => true,
                    'scan_plugins'         => true,
                    'scan_themes'          => true,
                    'scan_uploads'         => true,
                    'scan_critical_config' => true,
                    'auto_scan'            => true,
                    'scan_frequency'       => 'daily',
                    'notify_level'         => 'all',
                    'instant_alert'        => true,
                ),
                // A configuration called Maximum Security that never tells you
                // anything happened is half a product, so the audit alerts ship
                // on with it. The shared cooldown keeps a sustained attack from
                // turning into a flood. Under Attack mode builds on this preset,
                // so it inherits them for as long as it is on and gives them back
                // when it is switched off.
                'audit_alerts' => array(
                    'immediate' => array(
                        'enabled'      => true,
                        'min_severity' => 'critical',
                    ),
                    'threshold' => array(
                        'enabled' => true,
                    ),
                ),
                'activity_log' => array(
                    'log_logins'         => true,
                    'log_failed_logins'  => true,
                    'log_user_changes'   => true,
                    'log_post_changes'   => true,
                    'log_plugin_changes' => true,
                    'log_theme_changes'  => true,
                    'log_option_changes' => true,
                    'log_file_changes'   => true,
                    'log_comments'       => true,
                    'log_media'          => true,
                ),
            ),
        );
    }

    /**
     * Get module labels for display
     *
     * @return array Module labels.
     */
    public function get_module_labels() {
        return array(
            'firewall'         => __( 'Firewall', 'vigilante' ),
            'security_headers' => __( 'Security Headers', 'vigilante' ),
            'login_security'   => __( 'Login Security', 'vigilante' ),
            'rest_api_security'=> __( 'REST API Security', 'vigilante' ),
            'user_security'    => __( 'User Security', 'vigilante' ),
            'wp_hardening'     => __( 'WordPress Hardening', 'vigilante' ),
            'file_integrity'   => __( 'File Integrity', 'vigilante' ),
            'activity_log'     => __( 'Security Audit', 'vigilante' ),
        );
    }

    /**
     * Get module descriptions for display
     *
     * @return array Module descriptions.
     */
    public function get_module_descriptions() {
        return array(
            'firewall'         => __( 'Blocks malicious requests, SQL injection, XSS attacks, and bad bots. Includes rate limiting and file protection.', 'vigilante' ),
            'security_headers' => __( 'Adds HTTP security headers like CSP, HSTS, X-Frame-Options. Forces HTTPS and fixes mixed content.', 'vigilante' ),
            'login_security'   => __( 'Brute force protection, 2FA, login attempt limits, XML-RPC control, and notifications.', 'vigilante' ),
            'rest_api_security'=> __( 'Controls REST API access, blocks user enumeration, and protects sensitive endpoints.', 'vigilante' ),
            'user_security'    => __( 'Blocks insecure usernames, enforces strong passwords, and prevents author scanning.', 'vigilante' ),
            'wp_hardening'     => __( 'Hardens wp-config.php, manages comments, cleans header output, and controls feeds.', 'vigilante' ),
            'file_integrity'   => __( 'Scans WordPress core, plugins, and themes for unauthorized changes and suspicious code.', 'vigilante' ),
            'activity_log'     => __( 'Records user actions, logins, content changes, and security events for security auditing.', 'vigilante' ),
        );
    }

    /**
     * The settings that hold a list of file paths, by section
     *
     * A path is read by what it is. sanitize_text_field() deletes every %XX octet
     * and, when it finds one, collapses repeated spaces, so an exclusion written
     * for a folder called foto%20x was saved as fotox and excluded nothing: the
     * scan compares what is stored with the paths it finds, one by one (measured
     * on 1 oct 2026 against 3.0.1). Every other list in the options is a list of
     * addresses, names or extensions, where nothing meaningful is lost, and keeps
     * its reader.
     *
     * @since 3.0.2
     *
     * @return array<string,string[]>
     */
    public static function path_list_keys() {
        return array(
            'file_integrity' => array( 'excluded_paths' ),
        );
    }

    /**
     * One path as it was typed: invalid UTF-8 out, the ends trimmed, and nothing
     * else touched. Invalid UTF-8 has to go because the option would not be
     * written with it.
     *
     * A line that has tags (or a stray <) is dropped whole, not cut. A path has
     * none, and wp_strip_all_tags() would cut it at the < and leave a shorter path
     * than the one written, which excludes more than anyone asked: a folder
     * called a<b would exclude a. Until 3.0.1 the < was kept as an entity, which
     * matched nothing, and dropping the line has the same effect.
     *
     * A line with a line break inside is dropped too. The textarea is read line by
     * line, so only an element of a list can have one (an export edited by hand),
     * and the next save of the tab would show it as two lines and store two paths:
     * a, a line break and wp-content would end up excluding all of wp-content.
     * 3.0.1 turned the break into a space, which matched nothing, and dropping the
     * line has the same effect (fourth cross review, 1 oct 2026).
     *
     * @since 3.0.2
     *
     * @param mixed $line Entry.
     * @return string
     */
    public static function sanitize_path_line( $line ) {
        if ( ! is_scalar( $line ) ) {
            return '';
        }

        $line = trim( wp_check_invalid_utf8( (string) $line, true ) );

        if ( false !== strpbrk( $line, "\r\n" ) ) {
            return '';
        }

        return wp_strip_all_tags( $line ) === $line ? $line : '';
    }

    /**
     * The text of a textarea of paths, one per line, each line read as one path.
     *
     * Line by line, because a stray < in one line would take the lines after it
     * with it if the whole text went through wp_strip_all_tags().
     *
     * @since 3.0.2
     *
     * @param mixed $text Text.
     * @return string
     */
    public static function sanitize_path_text( $text ) {
        $lines = preg_split( '/\r\n|\r|\n/', (string) $text );

        return implode( "\n", array_map( array( __CLASS__, 'sanitize_path_line' ), (array) $lines ) );
    }

    /**
     * Take the lists of paths out of a settings tree before the generic sanitizer reads it
     *
     * Known limits (fourth cross review, 1 oct 2026), none reachable from the
     * settings screen and all on the side of watching more: process_section_data()
     * reads the entries of a list posted as an array (excluded_paths[]=) with
     * sanitize_text_field() and applies sanitize_key() to the keys, so a key
     * written with another spelling is not found here, and a form posted as an
     * array instead of a string goes through a generic sanitizer. In those three
     * the %XX are lost, as they were in 3.0.1.
     *
     * @since 3.0.2
     *
     * @param mixed $data Settings tree: section => key => value.
     * @return array Only the path lists that are present, in the same shape, each already read as paths.
     */
    public static function take_path_lists( $data ) {
        $taken = array();

        if ( ! is_array( $data ) ) {
            return $taken;
        }

        foreach ( self::path_list_keys() as $section => $keys ) {
            if ( ! isset( $data[ $section ] ) || ! is_array( $data[ $section ] ) ) {
                continue;
            }

            foreach ( $keys as $key ) {
                if ( ! isset( $data[ $section ][ $key ] ) ) {
                    continue;
                }

                $value = $data[ $section ][ $key ];

                if ( is_array( $value ) ) {
                    $taken[ $section ][ $key ] = array_map( array( __CLASS__, 'sanitize_path_line' ), array_values( array_filter( $value, 'is_scalar' ) ) );
                } elseif ( is_scalar( $value ) ) {
                    $taken[ $section ][ $key ] = self::sanitize_path_text( $value );
                }
            }
        }

        return $taken;
    }

    /**
     * Put back the lists of paths take_path_lists() took out, over what the generic sanitizer left
     *
     * @since 3.0.2
     *
     * @param mixed $data  Sanitized settings tree.
     * @param array $taken What take_path_lists() returned for the same tree.
     * @return mixed The tree, with the path lists as they were read.
     */
    public static function restore_path_lists( $data, $taken ) {
        if ( ! is_array( $data ) ) {
            return $data;
        }

        foreach ( $taken as $section => $values ) {
            if ( ! isset( $data[ $section ] ) || ! is_array( $data[ $section ] ) ) {
                continue;
            }

            foreach ( $values as $key => $value ) {
                $data[ $section ][ $key ] = $value;
            }
        }

        return $data;
    }

    /**
     * Whether a position in the options, as section.key, is a list of paths
     *
     * @since 3.0.2
     *
     * @param string $trail Section and key joined by a dot.
     * @return bool
     */
    private static function is_path_list( $trail ) {
        $parts = explode( '.', (string) $trail, 2 );
        $paths = self::path_list_keys();

        return 2 === count( $parts ) && isset( $paths[ $parts[0] ] ) && in_array( $parts[1], $paths[ $parts[0] ], true );
    }

    /**
     * Validate options before saving
     *
     * @param array $input Raw input to validate.
     * @return array Validated options.
     */
    public function validate_options( $input ) {
        $validated = array();
        $defaults  = $this->get_default_options();

        // Validate each section that exists in input
        foreach ( $input as $section => $data ) {
            if ( ! is_array( $data ) ) {
                continue;
            }
            
            if ( 'modules' === $section ) {
                // Validate modules (booleans)
                foreach ( $defaults['modules'] as $module => $default_value ) {
                    $validated['modules'][ $module ] = isset( $data[ $module ] ) 
                        ? (bool) $data[ $module ] 
                        : false;
                }
            } elseif ( isset( $defaults[ $section ] ) ) {
                // Validate other sections using generic validator
                $validated[ $section ] = $this->validate_section( $data, $defaults[ $section ], $section );

                // The few keys that live outside get_default_options() on
                // purpose (see apply_install_tweaks()) survive with their own
                // validation, or an import would silently lose them and the
                // XML-RPC resolver would fall back to blocking everything.
                foreach ( self::undeclared_keys( $section ) as $key => $type ) {
                    if ( ! array_key_exists( $key, $data ) ) {
                        continue;
                    }
                    if ( 'bool' === $type ) {
                        $validated[ $section ][ $key ] = (bool) $data[ $key ];
                    } elseif ( is_array( $type ) && in_array( $data[ $key ], $type, true ) ) {
                        $validated[ $section ][ $key ] = $data[ $key ];
                    }
                }
            }
        }

        /*
         * Firewall lists that would lock people or the site itself out (B123
         * for the User-Agent blacklist, the rest of B104 for the IP one). The
         * Firewall tab already filtered them, with its message, before saving;
         * this covers an import and any other admin write of the option.
         *
         * Only lines that were not stored before this write are dropped. This
         * is the sanitize callback of the option, so it runs on every write
         * made from the admin, the save of any other tab and an update
         * included: dropping a stored line here would change what the site
         * has saved without anybody deciding it. A stored line keeps applying
         * and is flagged on the Firewall tab and the Dashboard instead.
         */
        if ( isset( $validated['firewall'] ) && is_array( $validated['firewall'] ) ) {
            $stored_all      = self::get_site_raw( array() );
            $stored_firewall = ( is_array( $stored_all ) && isset( $stored_all['firewall'] ) && is_array( $stored_all['firewall'] ) ) ? $stored_all['firewall'] : array();
            $dropped         = array();

            if ( isset( $validated['firewall']['ua_blacklist'] ) && is_array( $validated['firewall']['ua_blacklist'] ) ) {
                if ( ! class_exists( 'Vigilante_UA_Utils' ) ) {
                    require_once __DIR__ . '/class-ua-utils.php';
                }
                $split = Vigilante_UA_Utils::filter_blacklist(
                    $validated['firewall']['ua_blacklist'],
                    isset( $stored_firewall['ua_blacklist'] ) ? (array) $stored_firewall['ua_blacklist'] : array(),
                    Vigilante_UA_Utils::current_user_agent()
                );
                $validated['firewall']['ua_blacklist'] = $split['kept'];
                if ( ! empty( $split['rejected'] ) ) {
                    $dropped['ua_blacklist'] = $split['rejected'];
                }
            }

            if ( ! empty( $validated['firewall']['ip_blacklist'] ) && is_array( $validated['firewall']['ip_blacklist'] ) && class_exists( 'Vigilante_IP_Utils' ) ) {
                $stored_ips = isset( $stored_firewall['ip_blacklist'] ) ? (array) $stored_firewall['ip_blacklist'] : array();
                $new_ips    = array_values( array_diff( $validated['firewall']['ip_blacklist'], $stored_ips ) );

                if ( ! empty( $new_ips ) ) {
                    $own_site = Vigilante_IP_Utils::entries_matching( $new_ips, Vigilante_IP_Utils::own_site_addresses() );
                    if ( ! empty( $own_site ) ) {
                        $validated['firewall']['ip_blacklist'] = array_values( array_diff( $validated['firewall']['ip_blacklist'], $own_site ) );
                        $dropped['ip_blacklist']               = array_values( $own_site );
                    }
                }
            }

            if ( ! empty( $dropped ) ) {
                /**
                 * Fires when a write of the settings leaves out lines of the firewall blacklists.
                 *
                 * The Firewall tab and the import filter the lists before
                 * writing and tell the person what they left out. This is for
                 * any other write of the option, such as a network sync,
                 * which had no way to know but to compare what it sent with
                 * what was stored (B130). Only new lines are left out here.
                 *
                 * Once per write. When the option does not exist yet,
                 * update_option() sanitizes the value and add_option()
                 * sanitizes it again, but by then the lines are gone.
                 *
                 * @since 3.0.12
                 *
                 * @param array $dropped {
                 *     Only the keys with lines.
                 *
                 *     @type array[]  $ua_blacklist User-Agent lines, each with `line`, `verdict` (own, site
                 *                                  or browser) and `labels` (the browsers it would block).
                 *     @type string[] $ip_blacklist Addresses or ranges of the site itself.
                 * }
                 */
                do_action( 'vigilante_firewall_lines_dropped', $dropped );
            }
        }

        // The screen asks for 7 days or more and the generic validator only
        // casts, so 0 got stored, from an import or a request that skipped
        // the field limits, and then every password with a date had expired
        // (B69, a). Vigilante_User_Security reads it with the same floor. No
        // ceiling: a longer period saved that way harms nobody, and cutting
        // it on the next save of any tab would expire passwords earlier than
        // the site set, without a word (first blind review of 3.0.9).
        if ( isset( $validated['user_security']['password_expiration']['expire_days'] ) ) {
            $validated['user_security']['password_expiration']['expire_days'] = max( 7, (int) $validated['user_security']['password_expiration']['expire_days'] );
        }

        /*
         * The lock on the settings the shared files are built from is NOT applied
         * here, and that is a decision, not an oversight. The second cross review
         * of 2.11.10 raised that register_setting( 'vigilante_options', ... )
         * declares this as its sanitize callback with no lock in it, so anything
         * reaching options.php with that option group would write the whole
         * option. The chain does not close: the plugin prints no settings_fields()
         * for that group anywhere, so the nonce it would need is not obtainable,
         * and the five places that do save (saving a tab, importing, a preset,
         * restoring the defaults, resetting a section) all apply
         * keep_locked_file_settings() themselves.
         *
         * Putting it here instead would be worse than the door it closes. A
         * register_setting() callback runs on EVERY update_option() of this
         * option, so it would also lock the writes with no user behind them: the
         * expiry of Under Attack restoring what it hardened, WP-CLI and cron.
         * Those are already covered by matriz-red-ajustes-compartidos.sh, which
         * is where such a change would show up as a row that stopped passing.
         */

        return apply_filters( 'vigilante_validate_options', $validated, $input );
    }

    /**
     * Keys deliberately absent from get_default_options(), with how to validate them
     *
     * Declaring them as defaults would break the fallback they exist for (see
     * apply_install_tweaks()), but the validator still has to know them, or a
     * settings import drops them (found in the 2.11.0 cross review).
     *
     * @since 2.11.0
     *
     * @param string $section Section name.
     * @return array key => 'bool' or list of allowed values.
     */
    private static function undeclared_keys( $section ) {
        $keys = array(
            'wp_hardening'   => array( 'xmlrpc_mode' => array( 'full', 'pingback', 'none' ) ),
            'login_security' => array(
                'disable_xmlrpc'          => 'bool',
                'disable_xmlrpc_pingback' => 'bool',
            ),
        );

        return isset( $keys[ $section ] ) ? $keys[ $section ] : array();
    }

    /**
     * Whether a default value describes a free list rather than a schema
     *
     * An empty array or sequential numeric keys (an IP whitelist, a list of
     * roles) is a list: every entry the user typed is kept. Anything else is a
     * schema: only its keys survive validation.
     *
     * @since 2.11.0
     *
     * @param array $defaults Default value of a setting.
     * @return bool
     */
    private function is_list_default( $defaults ) {
        if ( array() === $defaults ) {
            return true;
        }

        return array_keys( $defaults ) === range( 0, count( $defaults ) - 1 );
    }

    /**
     * Validate a section based on defaults
     *
     * Since 2.11.0 the result only holds keys the defaults know. The loop that
     * used to reincorporate unknown keys "sanitized" meant a settings import
     * could merge any key it liked into vigilante_options (S7 of the 28 Aug
     * 2026 audit). Lists are the exception, handled first: their entries are
     * data, not keys.
     *
     * @param array  $input    Input values.
     * @param array  $defaults Default values.
     * @param string $trail    Where this is in the options, as section.key, so a list of paths is read as paths.
     * @return array Validated values.
     */
    private function validate_section( $input, $defaults, $trail = '' ) {
        $validated = array();

        if ( $this->is_list_default( $defaults ) ) {
            if ( ! is_array( $input ) ) {
                return array();
            }

            $is_paths = self::is_path_list( $trail );
            $list     = array();
            foreach ( $input as $value ) {
                if ( is_scalar( $value ) ) {
                    $list[] = $is_paths ? self::sanitize_path_line( $value ) : sanitize_text_field( (string) $value );
                } elseif ( is_array( $value ) ) {
                    $list[] = map_deep( $value, 'sanitize_text_field' );
                }
            }

            return $list;
        }

        foreach ( $defaults as $key => $default_value ) {
            if ( ! isset( $input[ $key ] ) ) {
                $validated[ $key ] = $default_value;
                continue;
            }

            $value = $input[ $key ];

            if ( is_bool( $default_value ) ) {
                $validated[ $key ] = (bool) $value;
            } elseif ( is_int( $default_value ) ) {
                $validated[ $key ] = intval( $value );
            } elseif ( is_array( $default_value ) ) {
                if ( is_array( $value ) ) {
                    $validated[ $key ] = $this->validate_section( $value, $default_value, '' === $trail ? (string) $key : $trail . '.' . $key );
                } else {
                    $validated[ $key ] = $default_value;
                }
            } else {
                $validated[ $key ] = sanitize_text_field( $value );
            }
        }

        // Keys the defaults do not declare are dropped on purpose (S7).

        return $validated;
    }
}