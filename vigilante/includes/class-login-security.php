<?php
/**
 * Login Security Class
 *
 * Handles login protection, brute force prevention and lockouts
 *
 * @package Vigilante
 */

// Prevent direct access
if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Class Vigilante_Login_Security
 *
 * Manages login security features
 */
class Vigilante_Login_Security {

    /**
     * Option with the copy of the 404 page of the site (send_not_found())
     *
     * @since 3.0.9
     */
    const NOT_FOUND_OPTION = 'vigilante_hidden_404_copy';

    /**
     * Single event that takes that copy
     *
     * @since 3.0.9
     */
    const NOT_FOUND_EVENT = 'vigilante_capture_not_found';

    /**
     * Header with which the pass over a network asks a site for its 404 page
     * without starting the tasks that site has due
     *
     * @since 3.1.1
     */
    const NO_TASKS_HEADER = 'X-Vigilante-No-Tasks';

    /**
     * Largest copy kept, in bytes: a 404 page is not this big, and the copy is
     * read on every blocked request
     *
     * @since 3.0.9
     */
    const NOT_FOUND_MAX_BYTES = 300000;

    /**
     * Small option with when the copy was last asked for and taken, and for
     * which theme and address: what maybe_schedule_not_found_copy() reads
     * instead of the copy
     *
     * @since 3.0.9
     */
    const NOT_FOUND_STATE = 'vigilante_hidden_404_state';

    /**
     * Whether the last request for the copy was answered with a 429
     *
     * @since 3.1.1
     *
     * @var bool
     */
    private static $capture_limited = false;

    /**
     * Settings instance
     *
     * @var Vigilante_Settings
     */
    private $settings;

    /**
     * Database instance
     *
     * @var Vigilante_Database
     */
    private $database;

    /**
     * Activity log instance
     *
     * @var Vigilante_Activity_Log
     */
    private $activity_log;

    /**
     * Login security options
     *
     * @var array
     */
    private $options;

    /**
     * Custom login slug
     *
     * @var string
     */
    private $custom_login_slug = '';

    /**
     * Whether the current login error carries a Vigilant-specific code
     * that must bypass the generic-message mask in hide_login_errors().
     * Set by detect_specific_login_error() (hooked to wp_login_errors).
     *
     * @var bool
     */
    private $show_specific_login_error = false;

    /**
     * Whether we are rendering the login action specifically.
     *
     * The login_errors filter that hide_login_errors() masks is fired by
     * login_header() on every wp-login.php screen (login, register,
     * lostpassword, resetpass). Only the login action also fires
     * wp_login_errors, so detect_specific_login_error() runs solely there
     * and flips this flag. When it stays false the generic mask is skipped,
     * so registration / lost-password / reset-password keep their real
     * validation errors instead of "Invalid username or password".
     *
     * @var bool
     */
    private $in_login_context = false;

    /**
     * Constructor
     *
     * @param Vigilante_Settings     $settings     Settings instance.
     * @param Vigilante_Database     $database     Database instance.
     * @param Vigilante_Activity_Log $activity_log Activity log instance.
     */
    public function __construct( $settings, $database, $activity_log ) {
        $this->settings     = $settings;
        $this->database     = $database;
        $this->activity_log = $activity_log;
        $this->options      = $settings->get_section( 'login_security' );

        $this->init_hooks();
    }

    /**
     * Initialize hooks
     */
    private function init_hooks() {
        // Check lockout before authentication
        add_filter( 'authenticate', array( $this, 'check_lockout' ), 30, 3 );

        // Track login attempts
        add_action( 'wp_login_failed', array( $this, 'handle_failed_login' ), 10, 2 );
        add_action( 'wp_login', array( $this, 'handle_successful_login' ), 10, 2 );

        // Hide login errors
        if ( ! empty( $this->options['hide_login_errors'] ) ) {
            add_filter( 'wp_login_errors', array( $this, 'detect_specific_login_error' ), 10, 2 );
            add_filter( 'login_errors', array( $this, 'hide_login_errors' ) );
            add_filter( 'shake_error_codes', array( $this, 'remove_shake_errors' ) );
        }

        // Disable application passwords
        if ( ! empty( $this->options['disable_application_passwords'] ) ) {
            add_filter( 'wp_is_application_passwords_available', '__return_false' );
        }

        // Notify on admin login
        if ( ! empty( $this->options['notify_on_admin_login'] ) ) {
            add_action( 'wp_login', array( $this, 'notify_admin_login' ), 10, 2 );
        }

        // Add lockout info to login form
        add_action( 'login_form', array( $this, 'show_remaining_attempts' ) );

        // Custom login URL
        if ( ! empty( $this->options['custom_login_url'] ) ) {
            $this->init_custom_login();
        }
    }

    /**
     * Initialize custom login URL functionality
     * 
     * Uses request interception instead of rewrite rules for reliability
     */
    private function init_custom_login() {
        $custom_url = sanitize_title( $this->options['custom_login_url'] );
        
        if ( empty( $custom_url ) ) {
            return;
        }

        // Store custom URL for use in other methods
        $this->custom_login_slug = $custom_url;

        // Intercept requests early - this is the key hook
        add_action( 'wp_loaded', array( $this, 'wp_loaded_handler' ) );
        
        // Filter login URL
        add_filter( 'login_url', array( $this, 'filter_login_url' ), 10, 3 );
        add_filter( 'logout_url', array( $this, 'filter_logout_url' ), 10, 2 );
        add_filter( 'lostpassword_url', array( $this, 'filter_lostpassword_url' ), 10, 2 );
        add_filter( 'register_url', array( $this, 'filter_register_url' ) );

        // After requesting "lost password", core redirects to wp-login.php?checkemail=confirm
        // which is blocked by block_wp_login_access (no whitelisted action) and yields a 404.
        // Send the user to the custom login URL instead so the confirmation message renders.
        add_filter( 'lostpassword_redirect', array( $this, 'filter_lostpassword_redirect' ) );
        
        // Block direct wp-login.php access (always when custom URL is set)
        add_action( 'login_init', array( $this, 'block_wp_login_access' ), 1 );
        
        // Site URL filter for login form action
        add_filter( 'site_url', array( $this, 'filter_site_url' ), 10, 4 );
        
        // Redirect to home after logout instead of wp-login.php
        add_filter( 'logout_redirect', array( $this, 'filter_logout_redirect' ), 10, 3 );
        
        // Block wp-admin access for non-logged users - execute immediately
        $this->block_wp_admin_access();

        // Intercept redirects to wp-login.php from wp-admin and show 404 instead
        add_filter( 'wp_redirect', array( $this, 'intercept_admin_redirect' ), 1, 2 );

        // Block core's /login and /wp-login.php pretty-URL shortcuts.
        // Priority 1: must win over redirect_canonical() (10) and
        // wp_redirect_admin_locations() (1000), which would 302 the
        // shortcut to wp_login_url() — the hidden URL — leaking the slug.
        add_action( 'template_redirect', array( $this, 'block_login_shortcuts' ), 1 );

        // The copy of the 404 of the theme that every blocked path serves
        // (send_not_found()): taken by a scheduled event, renewed by the daily
        // maintenance, after a theme switch or an update, and when an
        // administrator opens the Dashboard or a page of Vigilant and it is
        // missing or old.
        add_action( self::NOT_FOUND_EVENT, array( __CLASS__, 'capture_not_found_copy' ) );
        add_action( 'switch_theme', array( __CLASS__, 'schedule_not_found_copy' ) );
        add_action( 'upgrader_process_complete', array( __CLASS__, 'schedule_not_found_copy' ) );
        add_action( 'load-index.php', array( __CLASS__, 'maybe_schedule_not_found_copy' ) );
        add_action( 'load-toplevel_page_vigilante', array( __CLASS__, 'maybe_schedule_not_found_copy' ) );
    }

    /**
     * Intercept redirects to wp-login.php from wp-admin
     * Shows 404 instead of redirecting to login
     *
     * @param string $location The redirect location.
     * @param int    $status   The redirect status code.
     * @return string
     */
    public function intercept_admin_redirect( $location, $status ) {

        // Only intercept if custom login URL is set
        if ( empty( $this->options['custom_login_url'] ) ) {
            return $location;
        }

        // Check if this is a redirect to the login screen. Besides literal
        // wp-login.php, auth_redirect() targets wp_login_url(), which the
        // login_url filter has already rewritten to the hidden slug — so a
        // redirect to the custom login URL must be caught too, or an
        // anonymous POST to /wp-admin would leak the slug in the Location
        // header (the login_url filter runs for every wp_login_url() call).
        if ( strpos( $location, 'wp-login.php' ) === false && ! $this->is_hidden_login_url( $location ) ) {
            return $location;
        }
        
        // Check if the redirect is coming from wp-admin area
        $request = Vigilante_IP_Utils::request_uri();
        
        
        // If accessing wp-admin and being redirected to login, show 404 instead
        if ( self::is_wp_admin_request() ) {
            // Don't intercept admin-ajax.php or admin-post.php
            if ( self::is_open_admin_endpoint() ) {
                return $location;
            }

            // Allow whitelisted IPs (e.g. remote managers like MainWP/ManageWP).
            if ( $this->is_ip_exempt_from_hiding() ) {
                return $location;
            }
            
            
            // Log the attempt
            if ( $this->activity_log ) {
                $this->activity_log->log(
                    'login',
                    'hidden_admin_access',
                    __( 'Attempt to access hidden wp-admin', 'vigilante' ),
                    array( 'request_uri' => $request ),
                    'warning'
                );
            }

            $this->serve_404();
        }

        return $location;
    }

    /**
     * Whether a URL points at the hidden custom login screen.
     *
     * Matches the exact URL, with or without trailing slash, and with a
     * query string. Prefix-matching the bare slug is deliberately avoided
     * so a slug like "acceso" does not match "accesorios".
     *
     * @since 2.9.3
     * @param string $url URL to test.
     * @return bool
     */
    private function is_hidden_login_url( $url ) {
        if ( empty( $this->custom_login_slug ) ) {
            return false;
        }

        /*
         * Under home_url() and, with WordPress in a folder of its own, under
         * site_url() too: filter_site_url() writes the slug into the login
         * addresses built from site_url() (the form action, the second factor
         * screens), and since 3.2.1 that address opens the screen as well, so a
         * redirect to it would hand the slug out just the same.
         */
        foreach ( array_unique( array( home_url( $this->custom_login_slug . '/' ), site_url( $this->custom_login_slug . '/' ) ) ) as $hidden ) {
            $bare = untrailingslashit( $hidden );

            if ( 0 === strpos( $url, $hidden ) || $url === $bare || 0 === strpos( $url, $bare . '?' ) ) {
                return true;
            }
        }

        return false;
    }

    /**
     * The request path as sent by the client, query string stripped.
     *
     * Unlike get_request_path(), the result is NOT made relative to
     * home_url(): the admin area can hang from a different path than the
     * site itself (WP_SITEURL vs WP_HOME), so wp-admin matching needs the
     * raw path.
     *
     * Raw also means the %XX octets are neither decoded nor deleted. This path
     * decides what is the admin area and what is an open endpoint, so it must
     * not be a string the client never sent: with sanitize_text_field() a
     * /wp-%41admin/page was read as /wp-admin/page, and /wp-admin/admin-ajax.php%20
     * as the open endpoint.
     *
     * @since 2.9.4
     * @return string
     */
    private static function get_request_uri_path() {
        $request = Vigilante_IP_Utils::request_uri();

        if ( '' === $request ) {
            return '';
        }

        if ( false !== strpos( $request, '?' ) ) {
            $request = strstr( $request, '?', true );
        }

        return untrailingslashit( $request );
    }

    /**
     * Whether the current request targets the real wp-admin area.
     *
     * Replaces a strpos() for "/wp-admin" over the whole REQUEST_URI. That
     * test also matched the query string, so /?redirect_to=/wp-admin/ turned
     * the home page into a 404 and an un-encoded redirect_to broke the hidden
     * login screen itself; it matched any front-end path merely starting with
     * those characters (/wp-admin-tips/); and it dragged scanner hits on
     * non-existent subdirectories (/blog/wp-admin/) into the blocking path,
     * where they were answered from 'init' instead of by WordPress' own 404.
     *
     * Two independent signals, ORed so neither is a single point of failure:
     * is_admin(), set by the wp-admin bootstrap and immune to filters, and a
     * path comparison against admin_url() for the rare setup that serves the
     * admin directory through the front controller. Prefix matching requires
     * a following slash, the same precaution is_hidden_login_url() takes.
     *
     * @since 2.9.4
     * @return bool
     */
    private static function is_wp_admin_request() {
        if ( is_admin() ) {
            return true;
        }

        $path = self::get_request_uri_path();

        if ( '' === $path ) {
            return false;
        }

        $admin_path = wp_parse_url( admin_url(), PHP_URL_PATH );

        if ( empty( $admin_path ) ) {
            return false;
        }

        $admin_path = untrailingslashit( $admin_path );

        return $path === $admin_path || 0 === strpos( $path, $admin_path . '/' );
    }

    /**
     * Whether the request targets an admin entry point that must stay open.
     *
     * admin-ajax.php and admin-post.php are used by logged-out visitors on
     * the front end (WooCommerce fragments, form handlers), so hiding
     * wp-admin must never touch them. Matched as the exact admin path plus
     * the file name: the old check ran over the whole REQUEST_URI, so
     * /wp-admin/edit.php?x=admin-ajax.php slipped past the block, and a bare
     * basename() would do the same for a PATH_INFO style request such as
     * /wp-admin/options-general.php/admin-ajax.php. Falls back to the file
     * name only when admin_url() gives nothing to compare against, so a
     * broken filter can never take AJAX down for logged-out visitors.
     *
     * @since 2.9.4
     * @return bool
     */
    private static function is_open_admin_endpoint() {
        $path = self::get_request_uri_path();

        if ( '' === $path ) {
            return false;
        }

        $endpoints  = array( 'admin-ajax.php', 'admin-post.php' );
        $admin_path = wp_parse_url( admin_url(), PHP_URL_PATH );

        if ( empty( $admin_path ) ) {
            return in_array( basename( $path ), $endpoints, true );
        }

        $admin_path = untrailingslashit( $admin_path );

        foreach ( $endpoints as $endpoint ) {
            if ( $path === $admin_path . '/' . $endpoint ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Block access to wp-admin for non-logged users
     * Shows 404 instead of redirecting to login
     */
    public function block_wp_admin_access() {
        // Only if custom login URL is set
        if ( empty( $this->options['custom_login_url'] ) ) {
            return;
        }

        // Get the request URI
        $request = Vigilante_IP_Utils::request_uri();
        
        
        // Check if accessing wp-admin
        if ( ! self::is_wp_admin_request() ) {
            return;
        }

        // Allow admin-ajax.php and admin-post.php
        if ( self::is_open_admin_endpoint() ) {
            return;
        }
        
        // Allow if user is logged in
        if ( is_user_logged_in() ) {
            return;
        }
        
        // Allow POST requests
        $request_method = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
        if ( 'POST' === $request_method ) {
            return;
        }

        // Allow whitelisted IPs (e.g. remote managers like MainWP/ManageWP).
        if ( $this->is_ip_exempt_from_hiding() ) {
            return;
        }
        
        
        // Log the attempt
        if ( $this->activity_log ) {
            $this->activity_log->log(
                'login',
                'hidden_admin_access',
                __( 'Attempt to access hidden wp-admin', 'vigilante' ),
                array( 'request_uri' => $request ),
                'warning'
            );
        }

        $this->serve_404();
    }

    /**
     * Handle requests on wp_loaded
     * This intercepts requests to our custom login URL
     */
    public function wp_loaded_handler() {
        global $pagenow;
        
        if ( $this->request_is_custom_login() ) {
            
            // Set flag that we're coming from custom login
            if ( ! defined( 'VIGILANTE_CUSTOM_LOGIN' ) ) {
                define( 'VIGILANTE_CUSTOM_LOGIN', true );
            }
            
            // Set pagenow to wp-login.php for compatibility
            $pagenow = 'wp-login.php';
            
            // Initialize global variables expected by wp-login.php (PHP 8.x strict)
            // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- Required by WordPress core wp-login.php
            global $user_login, $error;
            $user_login = '';
            $error      = '';
            
            // Load the login page
            require_once ABSPATH . 'wp-login.php';
            exit;
        }
    }

    /**
     * Whether this request is for the hidden login screen
     *
     * The slug under home_url(), where the login link points, or under
     * site_url(), where the form posts: filter_site_url() writes the slug into
     * site_url( 'wp-login.php', 'login_post' ) and into the second factor
     * screens (login_screen_url() of the trait), and with WordPress in a folder
     * of its own (siteurl /wp, home /) that is /wp/slug/. Until 3.2.1 only the
     * first counted, so on such a site the hidden screen opened and its form
     * answered 404: nobody could send a password (B161, measured in process on
     * 12 Dec 2026).
     *
     * @since 3.2.1
     *
     * @return bool
     */
    private function request_is_custom_login() {
        return $this->is_custom_login_request( $this->get_request_path() )
            || $this->is_custom_login_request( $this->get_request_path( site_url() ) );
    }

    /**
     * Block direct access to wp-login.php
     * Uses login_init hook which fires inside wp-login.php
     */
    public function block_wp_login_access() {
        
        // If we came from our custom login URL, allow access
        if ( defined( 'VIGILANTE_CUSTOM_LOGIN' ) && VIGILANTE_CUSTOM_LOGIN ) {
            return;
        }
        
        /*
         * Everything from here down reaches wp-login.php WITHOUT having gone
         * through the secret address, so nothing rendered from here may carry
         * it. The filters this class registers rewrite the form action and
         * every login link to the slug, and wp-login.php prints them on each
         * page it serves, so any request let through below handed the hidden
         * address to whoever asked for it.
         *
         * Measured on 12 sep 2026 with the slug configured: a plain anonymous
         * GET of ?action=lostpassword or ?action=retrievepassword returned it
         * three times, ?password=changed twice and ?checkemail=confirm once.
         * The exemptions those requests use (the allowed actions and the
         * informational query strings) have been there since hiding the login
         * existed, so the address was never actually hidden from anyone who
         * asked for a password reset page.
         *
         * The first attempt at this fix dropped the filters only for POST, and
         * only helped the POST with no action: the cross review of 2.11.10
         * found the four GETs and the POST to ?action=lostpassword, which still
         * leaked through lostpassword_redirect. The rule is now one rule, not a
         * list of shapes: came in by the slug, or the address is not emitted.
         *
         * A visitor with a session is the single exception, and on purpose:
         * they already have access, and logging out has to land on the hidden
         * address or core's redirect to ?loggedout=true would 404.
         */
        if ( ! is_user_logged_in() ) {
            $this->stop_emitting_custom_login_url();
        }

        /*
         * A POST is let through so a remote manager such as MainWP or ManageWP
         * can authenticate, which is what this exemption has always existed for.
         * Authentication is unaffected by the lines above, because a successful
         * login redirects to the destination and never renders this form.
         */
        $request_method = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
        if ( 'POST' === $request_method ) {
            return;
        }

        // Allow AJAX requests
        if ( defined( 'DOING_AJAX' ) && DOING_AJAX ) {
            return;
        }
        
        /*
         * The screens of wp-login.php that are not the login form. The action
         * is compared as it arrives, because that is how wp-login.php compares
         * it (:476 and :503 in 7.1.5), and it turns an action it does not know
         * into the login screen. Until 3.1.0 it was cleaned with sanitize_key()
         * first, so ?action=LOGOUT or ?action=log%20out passed as logout and
         * wp-login.php painted the login form where the hidden login promises a
         * 404 (without the hidden address: the form points to wp-login.php).
         * Albert Calzada found the same in his Network Sync, 20 Nov 2026. The
         * closed subsites compare it the same way (asks_for_login_form()).
         */
        $allowed_actions = array( 'postpass', 'logout', 'rp', 'resetpass', 'confirmaction', 'lostpassword', 'retrievepassword' );

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Compared as sent with the names above, as wp-login.php compares it; nothing is processed.
        if ( isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) && in_array( $_REQUEST['action'], $allowed_actions, true ) ) {
            return;
        }

        // Allow informational query strings that core appends without an action,
        // e.g. ?checkemail=confirm after a lost-password request and ?password=changed
        // after a successful reset. These render the corresponding success message
        // inside wp-login.php and would otherwise 404.
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        if ( isset( $_GET['checkemail'] ) || isset( $_GET['password'] ) ) {
            return;
        }

        /*
         * A visitor in the middle of a second factor verification. Every redirect
         * of that flow goes to wp_login_url(), and with the address filters
         * dropped that is the plain wp-login.php, so a wrong code, an expired
         * nonce or running out of attempts landed on a 404 with no way back: a
         * login started by POST straight at wp-login.php could be begun but never
         * finished. Found by the third cross review of 2.11.10, which measured
         * 2.11.9 returning the visitor to the login form and trunk returning 404.
         *
         * The proof asked for is the pending session itself, not the cookie:
         * a made-up token finds no transient and gets the 404 like anybody else,
         * and the real one is only issued after the right password. Same key as
         * the trait (trait-two-factor-session.php:91 and :201).
         */
        if ( isset( $_COOKIE['vigilante_2fa_token'] ) ) {
            $pending = get_transient( 'vigilante_2fa_pending_' . sanitize_text_field( wp_unslash( $_COOKIE['vigilante_2fa_token'] ) ) );

            if ( is_array( $pending ) && ! empty( $pending['user_id'] ) ) {
                return;
            }
        }
        
        // Check if user already logged in - redirect to admin
        if ( is_user_logged_in() ) {
            wp_safe_redirect( admin_url() );
            exit;
        }

        // Log the attempt
        if ( $this->activity_log ) {
            $request = Vigilante_IP_Utils::request_uri();
            $this->activity_log->log(
                'login',
                'hidden_login_access',
                __( 'Attempt to access hidden wp-login.php', 'vigilante' ),
                array( 'request_uri' => $request ),
                'warning'
            );
        }
        
        // Return 404
        $this->serve_404();
    }

    /**
     * Block WordPress' pretty-URL login shortcuts (/login, /login.php, /wp-login.php).
     *
     * Core's wp_redirect_admin_locations() (template_redirect, priority
     * 1000) turns a 404 on those paths into wp_redirect( wp_login_url() ).
     * With a custom login URL active wp_login_url() IS the hidden slug, so
     * that 302 would hand the secret to anyone typing /login, while /admin
     * correctly ends in a 404. Runs only when the request is already a 404:
     * if a real page named "login" exists, core does not redirect either
     * and this must not interfere.
     *
     * @since 2.9.3
     */
    public function block_login_shortcuts() {
        if ( ! is_404() ) {
            return;
        }

        $request = strtolower( $this->get_request_path() );

        // Every address wp_redirect_admin_locations() sends to wp_login_url()
        // (wp-includes/canonical.php:1059-1068 in 7.1.3). /login.php was not
        // on this list until 3.0.9 and got a 302 to the hidden slug (first
        // blind review of B107); site_url( 'login' ) differs from home with
        // WordPress in its own folder.
        if ( ! in_array( $request, $this->login_shortcuts(), true ) ) {
            return;
        }

        if ( $this->activity_log ) {
            $request_uri = Vigilante_IP_Utils::request_uri();
            $this->activity_log->log(
                'login',
                'hidden_login_access',
                __( 'Attempt to access hidden wp-login.php', 'vigilante' ),
                array( 'request_uri' => $request_uri ),
                'warning'
            );
        }

        $this->serve_404();
    }

    /**
     * The addresses that core sends to wp_login_url(), as get_request_path() reads them
     *
     * Every address wp_redirect_admin_locations() sends to wp_login_url()
     * (wp-includes/canonical.php:1059-1068 in 7.1.3). /login.php was not on
     * this list until 3.0.9 and got a 302 to the hidden slug (first blind
     * review of B107); site_url( 'login' ) differs from home with WordPress in
     * its own folder. Its base is taken off by whole segments, as
     * get_request_path() does with the request: with home in /b and WordPress
     * in /bb, /bb/login was read as b/login here and as bb/login there, and
     * core sent it to the hidden slug (blind round B of 3.2.1).
     *
     * @since 3.2.1
     *
     * @return string[]
     */
    private function login_shortcuts() {
        $shortcuts = array( 'login', 'login.php', 'wp-login.php' );
        $home_path = untrailingslashit( (string) wp_parse_url( home_url(), PHP_URL_PATH ) );
        $site_path = (string) wp_parse_url( site_url( 'login' ), PHP_URL_PATH );
        if ( '' !== $home_path && 0 === strpos( $site_path, $home_path . '/' ) ) {
            $site_path = substr( $site_path, strlen( $home_path ) );
        }
        $shortcuts[] = strtolower( trim( $site_path, '/' ) );

        return $shortcuts;
    }

    /**
     * Get the request path without query string
     *
     * As the client sent it, percent-encoding included: is_custom_login_request()
     * is the one that decodes, because it is the one that compares.
     *
     * The path of the base address is taken off only from the beginning, and
     * only as whole segments. Until 3.2.1 it was a str_replace() anywhere in
     * the path, so with home in /b the request /b/bb-login read as b-login and
     * a slug bb-login never matched. A path outside the base is still
     * compared whole, as before and as core routes it (WP::parse_request()):
     * a proxy that strips the prefix must not lock anybody out.
     *
     * @param string $base_url Address the path is relative to. Default home_url().
     * @return string
     */
    private function get_request_path( $base_url = '' ) {
        $request = Vigilante_IP_Utils::request_uri();

        // Remove query string
        if ( false !== strpos( $request, '?' ) ) {
            $request = strstr( $request, '?', true );
        }

        $base_path = untrailingslashit( (string) wp_parse_url( '' !== $base_url ? $base_url : home_url(), PHP_URL_PATH ) );

        if ( '' !== $base_path && ( $request === $base_path || 0 === strpos( $request, $base_path . '/' ) ) ) {
            $request = substr( $request, strlen( $base_path ) );
        }

        return trim( $request, '/' );
    }

    /**
     * Check if this is a request to our custom login URL
     *
     * Both sides are percent-decoded before they are compared. The slug is what
     * sanitize_title() stored, and in a non-Latin script that is lower-case
     * percent-encoded octets (%d0%b2%d1%85%d0%be%d0%b4 for the Cyrillic word
     * for "login"), while a browser sends the same address with upper-case hex
     * (%D0%B2...) and some tools with raw UTF-8: three spellings of one
     * address. The request used to lose its %XX to sanitize_text_field(), so
     * the comparison could never succeed: with such a slug the login page was
     * hidden and its own address answered 404 (measured on 1 oct 2026 against
     * 3.0.1), which locks an administrator out of a site they are signed out of.
     *
     * @param string $request The request path.
     * @return bool
     */
    private function is_custom_login_request( $request ) {
        return rawurldecode( $request ) === rawurldecode( $this->custom_login_slug );
    }

    /**
     * Filter the login URL
     *
     * @param string $login_url    The login URL.
     * @param string $redirect     The redirect URL.
     * @param bool   $force_reauth Whether to force reauth.
     * @return string
     */
    public function filter_login_url( $login_url, $redirect = '', $force_reauth = false ) {
        // Not for a visitor with no session on wp-signup.php, which prints a
        // log in link for anyone when the network lets people register: the
        // same reason as filter_register_url(). Since 3.1.0 that address is
        // the login of the whole network (third blind round of 3.1.0). Not
        // wp-activate.php: it prints its login links (wp-activate.php:155-198
        // in 7.1.5) only to whoever brings the activation key of the email,
        // the person who has just signed up.
        if ( ! is_user_logged_in() && $this->request_is_file( 'wp-signup.php' ) ) {
            return $login_url;
        }

        $login_url = home_url( $this->custom_login_slug . '/' );
        
        if ( ! empty( $redirect ) ) {
            $login_url = add_query_arg( 'redirect_to', rawurlencode( $redirect ), $login_url );
        }
        
        if ( $force_reauth ) {
            $login_url = add_query_arg( 'reauth', '1', $login_url );
        }
        
        return $login_url;
    }

    /**
     * Filter logout URL
     *
     * @param string $logout_url The logout URL.
     * @param string $redirect   The redirect URL.
     * @return string
     */
    public function filter_logout_url( $logout_url, $redirect = '' ) {
        $args = array( 'action' => 'logout' );
        
        if ( ! empty( $redirect ) ) {
            $args['redirect_to'] = rawurlencode( $redirect );
        }
        
        $logout_url = add_query_arg( $args, home_url( $this->custom_login_slug . '/' ) );
        $logout_url = wp_nonce_url( $logout_url, 'log-out' );
        
        return $logout_url;
    }

    /**
     * Filter lost password URL
     *
     * @param string $lostpassword_url The lost password URL.
     * @param string $redirect         The redirect URL.
     * @return string
     */
    public function filter_lostpassword_url( $lostpassword_url, $redirect = '' ) {
        $args = array( 'action' => 'lostpassword' );
        
        if ( ! empty( $redirect ) ) {
            $args['redirect_to'] = rawurlencode( $redirect );
        }
        
        return add_query_arg( $args, home_url( $this->custom_login_slug . '/' ) );
    }

    /**
     * Filter register URL
     *
     * @param string $register_url The register URL.
     * @return string
     */
    public function filter_register_url( $register_url ) {
        /*
         * Not from wp-signup.php. On a single site the core answers that file
         * with wp_redirect( wp_registration_url() ) and dies (wp-signup.php:39-41),
         * so this filter put the secret address in the Location header of a plain
         * anonymous request, outside wp-login.php and therefore out of reach of
         * block_wp_login_access(), which only runs on login_init. Measured by the
         * third cross review of 2.11.10; present since hiding the login existed.
         *
         * Left unfiltered, that redirect lands on wp-login.php?action=register,
         * which the blocker answers with the same 404 as any other direct visit,
         * which is what hiding the login is for. The registration link served on
         * the login page itself is rendered under the slug, where this filter goes
         * on doing its job.
         */
        if ( $this->request_is_signup() ) {
            return $register_url;
        }

        return add_query_arg( 'action', 'register', home_url( $this->custom_login_slug . '/' ) );
    }

    /**
     * Whether this request is being served by the given file of WordPress
     *
     * @since 3.1.0
     *
     * @param string $name File name, such as wp-signup.php.
     * @return bool
     */
    private function request_is_file( $name ) {
        foreach ( array( 'SCRIPT_NAME', 'PHP_SELF', 'SCRIPT_FILENAME' ) as $key ) {
            if ( ! empty( $_SERVER[ $key ] ) && basename( sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) ) ) === $name ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether this request is being served by wp-signup.php or wp-activate.php
     *
     * @since 2.11.10
     *
     * @return bool
     */
    private function request_is_signup() {
        foreach ( array( 'SCRIPT_NAME', 'PHP_SELF', 'SCRIPT_FILENAME' ) as $key ) {
            if ( empty( $_SERVER[ $key ] ) ) {
                continue;
            }

            $file = basename( sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) ) );

            if ( 'wp-signup.php' === $file || 'wp-activate.php' === $file ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Redirect after a successful lost-password request to the custom login URL
     *
     * Without this filter, core sends the user to wp-login.php?checkemail=confirm,
     * which 404s when the custom login URL is enabled (block_wp_login_access only
     * whitelists requests with a known action= parameter). Sending the user back
     * to the custom login URL with the same query string lets wp-login.php render
     * the "Check your email" confirmation correctly.
     *
     * @param string $redirect_to The default redirect URL.
     * @return string
     */
    public function filter_lostpassword_redirect( $redirect_to ) {
        return add_query_arg( 'checkemail', 'confirm', home_url( $this->custom_login_slug . '/' ) );
    }

    /**
     * Filter site_url to replace wp-login.php in login form action
     *
     * @param string      $url     The complete site URL.
     * @param string      $path    Path relative to the site URL.
     * @param string|null $scheme  Scheme to give the site URL context.
     * @param int|null    $blog_id Site ID, or null for the current site.
     * @return string
     */
    public function filter_site_url( $url, $path, $scheme, $blog_id ) {
        if ( 'login_post' === $scheme || 'login' === $scheme ) {
            if ( strpos( $path, 'wp-login.php' ) !== false ) {
                $url = str_replace( 'wp-login.php', $this->custom_login_slug . '/', $url );
            }
        }
        return $url;
    }

    /**
     * Filter logout redirect to go to home instead of wp-login.php
     *
     * @param string  $redirect_to           The redirect destination URL.
     * @param string  $requested_redirect_to The requested redirect destination URL.
     * @param WP_User $user                  The WP_User object for the logged out user.
     * @return string
     */
    public function filter_logout_redirect( $redirect_to, $requested_redirect_to, $user ) {
        // If no specific redirect requested, go to home page
        if ( empty( $requested_redirect_to ) || strpos( $redirect_to, 'wp-login.php' ) !== false ) {
            return home_url( '/' );
        }
        return $redirect_to;
    }

    /**
     * Serve the hidden-URL 404 through a single decision point
     *
     * Every blocking path ends here, so the answer never diverges by
     * accident. Since 3.0.9 that answer is the same on all of them: the copy
     * of the 404 page of the site, theme included (send_not_found()). Until
     * then wp-login.php and the shortcuts rendered the theme and wp-admin
     * served a plain page, so whoever compared the two knew there was
     * something at those addresses (decision of Fernando, 26 Oct 2026).
     *
     * @since 2.9.3
     */
    private function serve_404() {
        self::send_not_found();
    }

    /**
     * Ask the site for an address that does not exist and keep its answer
     *
     * What a visitor without a session gets for a missing page: the body, the
     * two headers WordPress itself sends with it (Content-Type and the Link to
     * the REST API) and X-UA-Compatible, which some themes add. It is only
     * kept when it is a 404 page in HTML and not the screen of a firewall, of
     * an anti-bot service or of Under Attack; when it is not, the copy there
     * was stays, and with none every blocked path serves the plain page.
     *
     * The address carries a random token, and send_not_found() puts the path
     * that was asked for in its place, for themes that print it. The token
     * does not name the plugin, so a theme that prints it in its own way
     * gives nothing away (first blind review of B107).
     *
     * Every attempt is written down in NOT_FOUND_STATE, so a capture that
     * keeps failing is not asked for again before an hour.
     *
     * @since 3.0.9
     *
     * @return bool Whether a copy was taken.
     */
    public static function capture_not_found_copy() {
        self::$capture_limited = false;

        $state            = get_option( self::NOT_FOUND_STATE );
        $state            = is_array( $state ) ? $state : array();
        $state['attempt'] = time();
        update_option( self::NOT_FOUND_STATE, $state, false );

        // The theme and the address are those of the moment the page is asked
        // for: read after the request, a theme switch during its 5 seconds
        // would label the old page with the new theme (short blind look of B107).
        $theme = (string) get_option( 'stylesheet' );
        $home  = (string) get_option( 'home' );
        $token = 'zz' . strtolower( wp_generate_password( 14, false, false ) );
        $url   = home_url( '/' . $token . '/' );

        // In the pass over a network (Vigilante_Network_Tasks) this request is
        // a visit to the other site, and WordPress answers a visit by starting
        // the tasks that site has due. With many sites, each one started its
        // Security Check and its Site Health check, both of which ask the site
        // itself, until every PHP process was waiting for another one and no
        // page was served. With this header the other site starts nothing
        // (init_subsite_closure()). It is not the doing_wp_cron argument of
        // WordPress because themes and plugins print the address they are
        // asked for, with more arguments behind it: taking it out of the page
        // left links that told a blocked path from a page that is missing
        // (B107, and the first blind review of 3.1.1).
        $ask = array( 'User-Agent' => 'Vigilant-Security-Analyzer/1.0' );
        if ( is_multisite() && ms_is_switched() ) {
            $ask[ self::NO_TASKS_HEADER ] = '1';
        }

        $response = wp_remote_get(
            $url,
            array(
                'timeout'     => 5,
                'redirection' => 0,
                // What WordPress does when it asks itself (spawn_cron(), Site Health).
                'sslverify'   => apply_filters( 'https_local_ssl_verify', false, $url ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- The filter of WordPress itself, applied as core applies it (wp-includes/cron.php:993).
                'headers'     => $ask,
            )
        );

        self::$capture_limited = 429 === (int) wp_remote_retrieve_response_code( $response );

        if ( is_wp_error( $response ) || 404 !== (int) wp_remote_retrieve_response_code( $response ) ) {
            return false;
        }

        $body = (string) wp_remote_retrieve_body( $response );
        $type = self::header_value( wp_remote_retrieve_header( $response, 'content-type' ) );
        if ( '' === $body || strlen( $body ) > self::NOT_FOUND_MAX_BYTES || 0 !== stripos( $type, 'text/html' ) ) {
            return false;
        }

        if ( ! class_exists( 'Vigilante_SA_Helpers' ) ) {
            require_once VIGILANTE_INCLUDES_DIR . 'security-analyzer/class-sa-helpers.php';
        }
        if ( method_exists( 'Vigilante_SA_Helpers', 'challenge_of' ) ) {
            $headers = wp_remote_retrieve_headers( $response );
            $headers = is_object( $headers ) && method_exists( $headers, 'getAll' ) ? $headers->getAll() : (array) $headers;
            if ( '' !== Vigilante_SA_Helpers::challenge_of( 404, $headers, $body ) ) {
                return false;
            }
        }

        $links = wp_remote_retrieve_header( $response, 'link' );
        $links = array_values( array_filter( array_map( array( __CLASS__, 'header_value' ), (array) $links ) ) );
        $ua    = self::header_value( wp_remote_retrieve_header( $response, 'x-ua-compatible' ) );

        $saved = update_option(
            self::NOT_FOUND_OPTION,
            array(
                'body'    => $body,
                'type'    => $type,
                'links'   => $links,
                'extra'   => '' !== $ua ? array( 'X-UA-Compatible' => $ua ) : array(),
                'token'   => $token,
                'theme'   => $theme,
                'home'    => $home,
                'taken'   => time(),
            ),
            false
        );

        // The state only says fresh when the copy is really there: a body the
        // database refuses would have left a day with nothing stored and
        // nothing asked for.
        if ( ! $saved ) {
            return false;
        }

        $state['taken'] = time();
        $state['theme'] = $theme;
        $state['home']  = $home;
        update_option( self::NOT_FOUND_STATE, $state, false );

        return true;
    }

    /**
     * Whether the last capture_not_found_copy() got a 429: too many requests
     *
     * The pass over a network asks every site from the same address, so the
     * rate limit of Vigilant itself can be what answers. Asking the next site
     * then only gets another 429 (see Vigilante_Network_Tasks::run()).
     *
     * @since 3.1.1
     *
     * @return bool
     */
    public static function capture_was_limited() {
        return self::$capture_limited;
    }

    /**
     * A header value from the answer of the site, on one line
     *
     * A header that came more than once arrives as an array; its first value
     * is the one taken (a repeated Content-Type gave no copy at all, first
     * blind review of B107).
     *
     * @since 3.0.9
     *
     * @param mixed $value Value.
     * @return string
     */
    private static function header_value( $value ) {
        if ( is_array( $value ) ) {
            $value = reset( $value );
        }
        return is_string( $value ) ? trim( (string) preg_replace( '/[\r\n]+/', ' ', $value ) ) : '';
    }

    /**
     * Ask for a new copy in the background
     *
     * @since 3.0.9
     */
    public static function schedule_not_found_copy() {
        if ( ! wp_next_scheduled( self::NOT_FOUND_EVENT ) ) {
            wp_schedule_single_event( time(), self::NOT_FOUND_EVENT );
        }
    }

    /**
     * On the Dashboard or a page of Vigilant, ask for a copy when there is
     * none for the current theme and address, or it is more than a day old
     *
     * The daily maintenance renews it too; this covers the first day after
     * turning the hidden login on or updating Vigilant, and the subsites of a
     * network. It reads only the small NOT_FOUND_STATE, never the copy, and
     * it does not ask again within an hour of an attempt, so a capture that
     * keeps failing costs one request an hour at most (first blind review of
     * B107: it ran on every page of wp-admin and asked again every minute).
     *
     * @since 3.0.9
     */
    public static function maybe_schedule_not_found_copy() {
        if ( wp_doing_ajax() || ! current_user_can( 'manage_options' ) ) {
            return;
        }
        $state = get_option( self::NOT_FOUND_STATE );
        $state = is_array( $state ) ? $state : array();
        if ( ! empty( $state['attempt'] ) && ( time() - (int) $state['attempt'] ) < HOUR_IN_SECONDS ) {
            return;
        }
        $fresh = ! empty( $state['taken'] ) && ( time() - (int) $state['taken'] ) <= DAY_IN_SECONDS
            && isset( $state['theme'], $state['home'] )
            && (string) get_option( 'stylesheet' ) === $state['theme']
            && (string) get_option( 'home' ) === $state['home'];
        if ( ! $fresh ) {
            self::schedule_not_found_copy();
        }
    }

    /**
     * Whether a copy still describes the 404 page of this site
     *
     * The theme and the address of the site are compared with the live
     * options, so a theme switch by any route falls back to the plain page.
     * A copy more than a week old is not served either: one that stopped
     * being renewed (captures that keep failing, a subsite nobody opens) would
     * go on serving old asset addresses, or a script a cleanup removed since
     * (first blind review of B107).
     *
     * @since 3.0.9
     *
     * @param mixed $copy What NOT_FOUND_OPTION holds.
     * @return bool
     */
    private static function not_found_copy_is_valid( $copy ) {
        return is_array( $copy )
            && isset( $copy['body'], $copy['type'], $copy['token'], $copy['theme'], $copy['home'], $copy['taken'] )
            && is_string( $copy['body'] ) && '' !== $copy['body']
            && is_string( $copy['token'] ) && strlen( $copy['token'] ) >= 8
            && ( time() - (int) $copy['taken'] ) <= WEEK_IN_SECONDS
            && (string) get_option( 'stylesheet' ) === $copy['theme']
            && (string) get_option( 'home' ) === $copy['home'];
    }

    // =========================================================================
    // The closed login screen of the subsites (3.1.0)
    // =========================================================================

    /**
     * Constant that keeps the login screen of the subsites open
     *
     * define( 'VIGILANTE_SUBSITE_LOGIN_OPEN', true ); in wp-config.php, for
     * whoever cannot sign in to change anything else.
     *
     * @since 3.1.0
     */
    const SUBSITE_LOGIN_SWITCH = 'VIGILANTE_SUBSITE_LOGIN_OPEN';

    /**
     * The screens of wp-login.php that are not the login form
     *
     * The actions wp-login.php knows (its $default_actions,
     * wp-login.php:487-500 in 7.1.5) except 'login' and
     * 'entered_recovery_mode', which has no case of its own and renders the
     * login form with a message (:1278 and :1445).
     *
     * @since 3.1.0
     */
    const OTHER_LOGIN_SCREENS = array( 'confirm_admin_email', 'postpass', 'logout', 'lostpassword', 'retrievepassword', 'resetpass', 'rp', 'register', 'checkemail', 'confirmaction' );

    /**
     * Whether Vigilant closes the login screen of a site of the network
     *
     * The login screen of a site that is not the main site, on a network, is
     * closed when that site has the domain of the main site of its network,
     * Vigilant is active on both, and the main site hides its own login screen
     * with a custom login URL. On a closed site, a visitor who is not signed in
     * gets the 404 page of the site on its wp-login.php and on its own custom
     * login URL, if it has one; everyone signs in on the main site, and in a
     * network of subdirectories that session is valid on every site of the
     * main site's domain (SITECOOKIEPATH is the path of the network and
     * COOKIE_DOMAIN is only defined for subdomains,
     * wp-includes/ms-default-constants.php:65-67 and :84-90 in 7.1.5).
     *
     * A site with a domain of its own never closes, because the session of the
     * main site does not reach it, and that rule also leaves out every subsite
     * of a network of subdomains. The main site never closes. Nothing here
     * waits for the network configuration to be migrated. The constant
     * VIGILANTE_SUBSITE_LOGIN_OPEN, defined as true in wp-config.php, keeps
     * every login screen open.
     *
     * Public signal for other plugins: Vigilante Network Sync asks it, site by
     * site, before standing its own login guard aside. It needs no instance,
     * reads no request data and changes nothing.
     *
     * @since 3.1.0
     *
     * @param int $site_id Site ID; 0, the default, is the current site.
     * @return bool True when Vigilant closes the login screen of that site.
     */
    public static function subsite_login_closed( $site_id = 0 ) {
        return '' === self::subsite_login_open_reason( $site_id );
    }

    /**
     * Why the login screen of a site stays open, or an empty string when Vigilant closes it
     *
     * For the screens of Vigilant; other plugins ask subsite_login_closed().
     * The first reason that applies, in this order: 'single' (not a network),
     * 'switch' (VIGILANTE_SUBSITE_LOGIN_OPEN), 'subdomain', 'no_site',
     * 'main_site', 'own_domain', 'inactive' (Vigilant is not active on that
     * site), 'main_inactive' and 'no_main_login' (the main site does not hide
     * its login screen).
     *
     * @since 3.1.0
     *
     * @param int $site_id Site ID; 0 is the current site.
     * @return string
     */
    public static function subsite_login_open_reason( $site_id = 0 ) {
        $reason = self::network_login_open_reason();
        if ( '' !== $reason ) {
            return $reason;
        }

        $site_id = (int) $site_id;
        $site    = get_site( $site_id > 0 ? $site_id : get_current_blog_id() );
        if ( ! $site instanceof WP_Site ) {
            return 'no_site';
        }

        $main_id = (int) get_main_site_id( (int) $site->network_id );
        if ( (int) $site->blog_id === $main_id ) {
            return 'main_site';
        }

        $main = get_site( $main_id );
        if ( ! $main instanceof WP_Site || strtolower( (string) $main->domain ) !== strtolower( (string) $site->domain ) ) {
            return 'own_domain';
        }

        if ( ! self::vigilant_active_on( $site ) ) {
            return 'inactive';
        }

        if ( ! self::vigilant_active_on( $main ) ) {
            return 'main_inactive';
        }

        if ( '' === self::main_login_slug( $main_id ) ) {
            return 'no_main_login';
        }

        return '';
    }

    /**
     * What keeps every login screen of the network open, whatever the site
     *
     * 'single', 'switch', 'subdomain' or an empty string.
     *
     * @since 3.1.0
     *
     * @return string
     */
    public static function network_login_open_reason() {
        if ( ! is_multisite() ) {
            return 'single';
        }

        if ( defined( self::SUBSITE_LOGIN_SWITCH ) && constant( self::SUBSITE_LOGIN_SWITCH ) ) {
            return 'switch';
        }

        if ( is_subdomain_install() ) {
            return 'subdomain';
        }

        return '';
    }

    /**
     * The address everyone signs in at when the subsites of a network are closed
     *
     * The custom login URL of the main site of that network, or an empty
     * string when the main site does not hide its login screen.
     *
     * @since 3.1.0
     *
     * @param int $network_id Network ID; 0 is the current network.
     * @return string
     */
    public static function main_login_address( $network_id = 0 ) {
        $main_id = (int) get_main_site_id( $network_id > 0 ? (int) $network_id : null );
        $slug    = $main_id > 0 ? self::main_login_slug( $main_id ) : '';

        return '' === $slug ? '' : get_home_url( $main_id, $slug . '/' );
    }

    /**
     * The custom login slug a main site uses, or an empty string
     *
     * Read from the configuration that governs that site, as the plugin reads
     * it there: on a migrated network the network settings with the site's
     * own keys (the slug is one of them), before the migration the site's own
     * option. Login Security switched off hides nothing.
     *
     * @since 3.1.0
     *
     * @param int $main_id Site ID.
     * @return string
     */
    private static function main_login_slug( $main_id ) {
        $own = Vigilante_Settings::get_blog_raw( (int) $main_id, array() );
        $own = is_array( $own ) ? $own : array();

        $stored = Vigilante_Settings::network_config_active()
            ? Vigilante_Settings::with_site_keys( Vigilante_Settings::get_network_raw(), $own )
            : $own;

        $settings = Vigilante_Settings::effective( $stored );

        if ( empty( $settings['modules']['login_security'] ) ) {
            return '';
        }

        $slug = isset( $settings['login_security']['custom_login_url'] ) && is_string( $settings['login_security']['custom_login_url'] )
            ? sanitize_title( $settings['login_security']['custom_login_url'] )
            : '';

        return (string) $slug;
    }

    /**
     * Whether Vigilant is active on a site, for its whole network or on that site
     *
     * @since 3.1.0
     *
     * @param WP_Site $site Site.
     * @return bool
     */
    private static function vigilant_active_on( $site ) {
        $basename = defined( 'VIGILANTE_PLUGIN_BASENAME' ) ? VIGILANTE_PLUGIN_BASENAME : 'vigilante/vigilante.php';
        $sitewide = get_network_option( (int) $site->network_id, 'active_sitewide_plugins', array() );

        if ( is_array( $sitewide ) && isset( $sitewide[ $basename ] ) ) {
            return true;
        }

        return in_array( $basename, (array) get_blog_option( (int) $site->blog_id, 'active_plugins', array() ), true );
    }

    /**
     * Hook the closing of the login screen of this site
     *
     * Registered on every site of a network, whatever its own Login Security
     * toggle says: the closing is decided for the network, as two factor is,
     * and an administrator of a subsite who switched the module off there
     * would otherwise reopen the door to a session valid on the main site.
     * Nothing is asked here: the hooks ask when they run, which on an ordinary
     * request is never.
     *
     * @since 3.1.0
     *
     * @param bool $hidden_here Whether this site hides its own login screen,
     *                          whose instance already keeps the copy of the
     *                          404 page fresh.
     */
    public static function init_subsite_closure( $hidden_here ) {
        if ( ! is_multisite() ) {
            return;
        }

        add_action( 'login_init', array( __CLASS__, 'close_subsite_login' ), 0 );

        // The pass over the network asks this site for its 404 page, and asks
        // it not to start its tasks for that (capture_not_found_copy()). Only
        // in this request, and it opens nothing: any visitor can already do
        // the same with the doing_wp_cron argument of WordPress.
        if ( isset( $_SERVER[ 'HTTP_' . strtoupper( str_replace( '-', '_', self::NO_TASKS_HEADER ) ) ] ) && ! wp_doing_cron() ) {
            add_filter( 'pre_get_ready_cron_jobs', '__return_empty_array', PHP_INT_MAX );
        }

        // A closed site serves the copy of its 404 page as a site with a
        // custom login URL does, so it keeps it fresh the same way, also with
        // no URL of its own (the finding of Albert Calzada of 31 Oct 2026).
        add_action( self::NOT_FOUND_EVENT, array( __CLASS__, 'capture_not_found_copy' ) );

        if ( ! $hidden_here ) {
            add_action( 'switch_theme', array( __CLASS__, 'schedule_closed_copy' ) );
            add_action( 'upgrader_process_complete', array( __CLASS__, 'schedule_closed_copy' ) );
            add_action( 'load-index.php', array( __CLASS__, 'maybe_schedule_closed_copy' ) );
            add_action( 'load-toplevel_page_vigilante', array( __CLASS__, 'maybe_schedule_closed_copy' ) );
        }
    }

    /**
     * Ask for a new copy of the 404 page when this site is closed
     *
     * @since 3.1.0
     */
    public static function schedule_closed_copy() {
        if ( self::subsite_login_closed() ) {
            self::schedule_not_found_copy();
        }
    }

    /**
     * On the Dashboard or a page of Vigilant of a closed site, ask for a copy when it is due
     *
     * The same rule as maybe_schedule_not_found_copy(), asked only once that
     * rule says a copy is due, so an administrator opening the Dashboard does
     * not pay for reading the main site's settings every time.
     *
     * @since 3.1.0
     */
    public static function maybe_schedule_closed_copy() {
        if ( wp_doing_ajax() || ! current_user_can( 'manage_options' ) || wp_next_scheduled( self::NOT_FOUND_EVENT ) ) {
            return;
        }
        $state = get_option( self::NOT_FOUND_STATE );
        $state = is_array( $state ) ? $state : array();
        if ( ! empty( $state['attempt'] ) && ( time() - (int) $state['attempt'] ) < HOUR_IN_SECONDS ) {
            return;
        }
        $fresh = ! empty( $state['taken'] ) && ( time() - (int) $state['taken'] ) <= DAY_IN_SECONDS
            && isset( $state['theme'], $state['home'] )
            && (string) get_option( 'stylesheet' ) === $state['theme']
            && (string) get_option( 'home' ) === $state['home'];
        if ( ! $fresh ) {
            self::schedule_closed_copy();
        }
    }

    /**
     * Answer the login screen of a closed site with its 404 page (login_init, priority 0)
     *
     * Before the hidden login of the site (priority 1), so its own custom
     * login URL, which reaches wp-login.php through wp_loaded_handler(), is
     * closed too.
     *
     * @since 3.1.0
     */
    public static function close_subsite_login() {
        if ( ! self::closes_this_request() || ! self::subsite_login_closed() ) {
            return;
        }

        self::log_closed_login_attempt();
        self::ask_copy_when_missing();
        self::send_not_found();
    }

    /**
     * Ask for the copy of the 404 page when this closed site has none it can serve
     *
     * The closing starts with nothing happening on the subsite (the main site
     * gets a custom login URL, or Vigilant is updated), and until a copy is
     * taken every blocked path of the site serves the plain page, which a
     * real missing page of the same site does not: the two could be told
     * apart (seen by Fernando on 19 Nov 2026, in the first review of 3.1.0 in
     * a browser). The first closed request asks for one, no more than once an
     * hour (the same rule as maybe_schedule_not_found_copy()), and the cron of
     * the site takes it on its next run.
     *
     * @since 3.1.0
     */
    private static function ask_copy_when_missing() {
        if ( self::not_found_copy_is_valid( get_option( self::NOT_FOUND_OPTION ) ) ) {
            return;
        }

        $state = get_option( self::NOT_FOUND_STATE );
        $state = is_array( $state ) ? $state : array();
        if ( ! empty( $state['attempt'] ) && ( time() - (int) $state['attempt'] ) < HOUR_IN_SECONDS ) {
            return;
        }

        self::schedule_not_found_copy();
    }

    /**
     * Whether this request to wp-login.php asks for the login form, from somebody with no way in yet
     *
     * Let through, as the hidden login of the main site does or as the
     * condition list of Vigilante Network Sync asks: a POST (remote managers
     * sign in that way, and nothing is shown), a visitor who is signed in, the
     * re-login box of an expired session in wp-admin (interim-login), a second
     * factor verification already started, and every screen of wp-login.php
     * that is not the login form. Every other method is closed, as the hidden
     * login closes it: wp-login.php renders the form for a HEAD or a PUT too.
     *
     * Which screen it is gets decided the way wp-login.php decides it
     * (wp-login.php:476-505 in 7.1.5), on the value as sent, never on a
     * cleaned copy: sanitize_key() would read ?action=LostPassword as the
     * lost password screen, which wp-login.php does not know and answers with
     * the login form. An action WordPress does not know is the login form,
     * unless something hooks login_form_{action}, which makes it that
     * plugin's own screen (Vigilant's second factor among them). Vigilante
     * Network Sync lets every action through, so ?action=anything showed the
     * login form on a closed subsite.
     *
     * @since 3.1.0
     *
     * @return bool
     */
    private static function closes_this_request() {
        // As sent, the way block_wp_login_access() and wp-login.php compare it:
        // a method spelled "post" is not a POST, PHP reads no body for it and
        // wp-login.php renders the form.
        $method = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : 'GET';
        if ( 'POST' === $method ) {
            return false;
        }

        if ( is_user_logged_in() ) {
            return false;
        }

        // The re-login box that wp-admin opens when a session ends: it loads
        // wp_login_url() with interim-login (wp-includes/functions.php:7594 and
        // :7621 in 7.1.5), which here is this site's own wp-login.php. It
        // passes with or without a cookie: after a logout in another tab, or
        // when a remembered session expires, the browser has none left, and
        // asking for one turned the box into a 404 (fourth blind round of
        // 3.1.0, undoing the change of the third). It shows the form to anyone
        // who asks for it, without the main site's address, and that costs
        // nothing: this closing hides the form, it does not keep anyone out,
        // since a POST always goes through.
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Only whether the re-login box was asked for, read as wp-login.php reads it (:568); nothing is processed.
        if ( isset( $_REQUEST['interim-login'] ) ) {
            return false;
        }

        // The same proof block_wp_login_access() asks for: the pending session
        // itself, not the cookie (trait-two-factor-session.php:91 and :201).
        if ( isset( $_COOKIE['vigilante_2fa_token'] ) ) {
            $pending = get_transient( 'vigilante_2fa_pending_' . sanitize_text_field( wp_unslash( $_COOKIE['vigilante_2fa_token'] ) ) );

            if ( is_array( $pending ) && ! empty( $pending['user_id'] ) ) {
                return false;
            }
        }

        return self::asks_for_login_form();
    }

    /**
     * Whether wp-login.php is about to render the login form for this request
     *
     * @since 3.1.0
     *
     * @return bool
     */
    private static function asks_for_login_form() {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Which screen wp-login.php shows, decided as it decides it (:479-485); nothing is processed.
        if ( isset( $_GET['key'] ) || isset( $_GET['checkemail'] ) ) {
            return false;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read as wp-login.php reads it (:476): only compared, below, with names of screens.
        if ( ! isset( $_REQUEST['action'] ) || ! is_string( $_REQUEST['action'] ) ) {
            return true;
        }

        foreach ( self::OTHER_LOGIN_SCREENS as $screen ) {
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Compared as sent, as wp-login.php compares it (:503); nothing is processed.
            if ( $screen === $_REQUEST['action'] ) {
                return false;
            }
        }

        global $wp_filter;

        foreach ( array_keys( (array) $wp_filter ) as $hook ) {
            if ( 0 !== strpos( (string) $hook, 'login_form_' ) || 'login_form_login' === $hook ) {
                continue;
            }

            // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Compared as sent with the action a hooked callback answers, which is what has_filter( 'login_form_' . $action ) asks in wp-login.php (:503).
            if ( substr( (string) $hook, strlen( 'login_form_' ) ) === $_REQUEST['action'] && has_filter( $hook ) ) {
                return false;
            }
        }

        return true;
    }

    /**
     * Record in the activity log of this site that its closed login screen was asked for
     *
     * @since 3.1.0
     */
    private static function log_closed_login_attempt() {
        if ( ! class_exists( 'Vigilante_Activity_Log' ) || ! class_exists( 'Vigilante_Database' ) ) {
            return;
        }

        $activity_log = new Vigilante_Activity_Log( new Vigilante_Settings(), new Vigilante_Database() );
        $activity_log->log(
            'login',
            'hidden_login_access',
            __( 'Attempt to access hidden wp-login.php', 'vigilante' ),
            array( 'request_uri' => Vigilante_IP_Utils::request_uri() ),
            'warning'
        );
    }

    /**
     * Serve the 404 of the hidden login and end the request
     *
     * The same answer Vigilant gives on every path it hides: status 404, the
     * copy of the 404 page this site served to a visitor without a session,
     * with the path that was asked for in place of the token it was taken
     * with, and no cookie except those that clear one; the plain page of the
     * hidden login when there is no valid copy for the current theme and
     * address. It depends on no instance and on no custom login URL, so it
     * works on a site that has none, and it never returns.
     *
     * Public for Vigilante Network Sync, which until 3.1.0 kept its own copy
     * of this answer.
     *
     * @since 3.1.0
     *
     * @return never
     */
    public static function send_login_not_found() {
        self::send_not_found();
        exit;
    }

    /**
     * Check if user is locked out
     *
     * @param WP_User|WP_Error|null $user     User object or error.
     * @param string                $username Username.
     * @param string                $password Password.
     * @return WP_User|WP_Error
     */
    public function check_lockout( $user, $username, $password ) {
        // Skip if already error or empty credentials
        if ( empty( $username ) || empty( $password ) ) {
            return $user;
        }

        $ip = $this->database->get_client_ip();

        // Check IP whitelist
        if ( $this->is_ip_whitelisted( $ip ) ) {
            return $user;
        }

        // Check if locked out
        $lockout = $this->database->is_locked_out( $ip );

        if ( $lockout ) {
            $remaining = strtotime( $lockout['lockout_until'] ) - time();
            $minutes = ceil( $remaining / 60 );

            // Log the blocked attempt
            if ( $this->activity_log ) {
                $this->activity_log->log(
                    'login',
                    'lockout_blocked',
                    sprintf(
                        /* translators: %s: Username */
                        __( 'Login attempt blocked due to lockout: %s', 'vigilante' ),
                        $username
                    ),
                    array(
                        'ip'          => $ip,
                        'username'    => $username,
                        'lockout_until' => $lockout['lockout_until'],
                    ),
                    'warning'
                );
            }

            // This rejection is ours, not a wrong password. wp_authenticate()
            // still fires wp_login_failed for it, and until 2.11.0 that counted
            // the blocked attempt as one more failure, which rewrote the row's
            // status and produced a fresh lockout, with its critical entry and
            // its email, on every POST made during the lockout (S8). The error
            // code below is what handle_failed_login() reads to leave it alone.
            return new WP_Error(
                'vigilante_lockout',
                sprintf(
                    /* translators: %d: Minutes remaining */
                    __( '<strong>Error</strong>: Too many failed login attempts. Please try again in %d minutes.', 'vigilante' ),
                    $minutes
                )
            );
        }

        return $user;
    }

    /**
     * Error codes of the refusals Vigilant issues itself
     *
     * WordPress treats every WP_Error out of the authenticate chain as a failed
     * login and fires wp_login_failed for it (wp-includes/pluggable.php,
     * wp_authenticate()). These seven are not wrong passwords: the credentials
     * were right and Vigilant stopped the login for a reason of its own, so none
     * of them counts towards the brute force lockout.
     *
     * The rejection identifies itself by the error code it carries. Until
     * 2.11.12 each one instead added a filter that stayed registered for the
     * rest of the request, which meant that one controlled rejection stopped
     * every later failed login of the same request from being counted: measured
     * on 17 Sep 2026, three wrong passwords for a different account, sent in the
     * same request, none of them recorded. A single XML-RPC system.multicall is
     * enough to make that one request.
     *
     * @since 2.11.12
     *
     * @var string[]
     */
    const CONTROLLED_REJECTIONS = array(
        'vigilante_2fa_required',      // Two factor asked for, by app or by email.
        'vigilante_2fa_locked',        // The account used up its wrong codes (B61).
        'vigilante_lockout',           // This address is already locked out.
        'vigilante_force_reset',       // An administrator forced a password reset.
        'vigilante_password_expired',  // Password expiry policy, over XML-RPC.
        'pending_approval',            // Registration awaiting approval.
        'session_limit_exceeded',      // Too many sessions already open.
        'email_not_verified',          // Email address not verified yet.
    );

    /**
     * Handle failed login attempt
     *
     * @since 2.11.12 Receives the WP_Error, so a refusal of Vigilant's own is told
     *                apart from a wrong password by what it is and not by a flag
     *                left behind for the rest of the request.
     *
     * @param string        $username Username that failed.
     * @param WP_Error|null $error    The error WordPress is reporting, if any.
     */
    public function handle_failed_login( $username, $error = null ) {
        // A refusal of ours, not a wrong password.
        if ( $error instanceof WP_Error && array_intersect( $error->get_error_codes(), self::CONTROLLED_REJECTIONS ) ) {
            return;
        }

        // A login cookie that no longer works, not a password tried (3.2.0).
        // wp-login.php calls wp_signon() with no credentials on every load,
        // before it looks at reauth (wp-login.php:1316 in 7.1.5), and with a
        // stale auth cookie wp_authenticate_cookie() answers expired_session
        // (wp-includes/user.php:351), which wp_authenticate() reports through
        // wp_login_failed (pluggable.php:716-718). Until 3.1.x every visit to
        // the login screen after a session ran out, and every reload of it,
        // used up one attempt for that address. Core only raises it when the
        // username and the password are both empty, so it is skipped only
        // then and only when it comes alone: an error that also carries
        // another code, or a username, still counts.
        if ( '' === (string) $username && $error instanceof WP_Error && array( 'expired_session' ) === $error->get_error_codes() ) {
            return;
        }

        // Kept for anything outside the plugin that marks its own controlled
        // rejection. Nothing inside Vigilant sets it any more.
        if ( apply_filters( 'vigilante_skip_failed_login_count', false ) ) {
            return;
        }

        $ip = $this->database->get_client_ip();

        // Skip whitelisted IPs
        if ( $this->is_ip_whitelisted( $ip ) ) {
            return;
        }

        // Record the attempt
        $this->database->record_login_attempt( $ip, $username, 'failed' );

        // Log the attempt
        if ( $this->activity_log ) {
            $this->activity_log->log(
                'login',
                'failed',
                sprintf(
                    /* translators: %s: Username */
                    __( 'Failed login attempt for username: %s', 'vigilante' ),
                    $username
                ),
                array(
                    'ip'       => $ip,
                    'username' => $username,
                ),
                'warning'
            );
        }

        // Check if should be locked out
        $this->maybe_lockout( $ip, $username );
    }

    /**
     * Check if IP should be locked out
     *
     * @param string $ip       IP address.
     * @param string $username Username.
     */
    public function maybe_lockout( $ip, $username ) {
        $max_attempts = absint( $this->options['max_attempts'] ?? 5 );
        $lockout_duration = absint( $this->options['lockout_duration'] ?? 1800 );

        // Get failed attempts in the last hour
        $failed_count = $this->database->get_failed_attempt_count( $ip, 60 );

        if ( $failed_count >= $max_attempts ) {
            // Already locked out: every further POST during the lockout used to
            // write another critical entry and send another email (S8). The
            // lockout itself is what check_lockout() enforces; nothing to add.
            if ( $this->database->is_locked_out( $ip ) ) {
                return;
            }

            // Calculate lockout duration with increment
            if ( ! empty( $this->options['lockout_increment'] ) ) {
                $previous_lockouts = $this->get_previous_lockout_count( $ip );
                $lockout_duration = min(
                    $lockout_duration * pow( 2, $previous_lockouts ),
                    absint( $this->options['max_lockout_duration'] ?? 86400 )
                );
            }

            // Set lockout
            $this->database->set_lockout( $ip, $lockout_duration );

            // Log the lockout
            if ( $this->activity_log ) {
                $this->activity_log->log(
                    'login',
                    'lockout',
                    sprintf(
                        /* translators: 1: IP address, 2: Duration in minutes */
                        __( 'IP %1$s locked out for %2$d minutes', 'vigilante' ),
                        $ip,
                        ceil( $lockout_duration / 60 )
                    ),
                    array(
                        'ip'         => $ip,
                        'username'   => $username,
                        'attempts'   => $failed_count,
                        'duration'   => $lockout_duration,
                    ),
                    'critical'
                );
            }

            // Send notification if enabled
            if ( ! empty( $this->options['notify_on_lockout'] ) ) {
                $this->send_lockout_notification( $ip, $username, $failed_count, $lockout_duration );
            }
        }
    }

    /**
     * Record a failed login attempt (public wrapper)
     *
     * Use this method from external modules (like 2FA) to integrate with the lockout system.
     *
     * @param string $username Username or identifier.
     * @param string $context  Context for logging (e.g., 'password', '2fa').
     */
    public function record_failed_attempt( $username, $context = 'password' ) {
        $ip = $this->database->get_client_ip();

        // Skip whitelisted IPs
        if ( $this->is_ip_whitelisted( $ip ) ) {
            return;
        }

        // Record the attempt
        $this->database->record_login_attempt( $ip, $username, 'failed' );

        // Log the attempt
        if ( $this->activity_log ) {
            $this->activity_log->log(
                'login',
                'failed',
                sprintf(
                    /* translators: 1: Username, 2: Context (password/2fa) */
                    __( 'Failed login attempt for %1$s (%2$s verification)', 'vigilante' ),
                    $username,
                    $context
                ),
                array(
                    'ip'       => $ip,
                    'username' => $username,
                    'context'  => $context,
                ),
                'warning'
            );
        }

        // Check if should be locked out
        $this->maybe_lockout( $ip, $username );
    }

    /**
     * Get remaining attempts before lockout
     *
     * @return int Remaining attempts, or -1 if whitelisted
     */
    public function get_remaining_attempts() {
        $ip = $this->database->get_client_ip();

        if ( $this->is_ip_whitelisted( $ip ) ) {
            return -1;
        }

        $max_attempts = absint( $this->options['max_attempts'] ?? 5 );
        $failed_count = $this->database->get_failed_attempt_count( $ip, 60 );

        return max( 0, $max_attempts - $failed_count );
    }

    /**
     * Get count of previous lockouts for an IP
     *
     * @param string $ip IP address.
     * @return int
     */
    private function get_previous_lockout_count( $ip ) {
        $transient_key = 'vigilante_lockout_count_' . md5( $ip );
        $count = Vigilante_Settings::shared_transient_get( $transient_key );

        if ( false === $count ) {
            $count = 0;
        }

        // Increment and store
        Vigilante_Settings::shared_transient_set( $transient_key, $count + 1, DAY_IN_SECONDS );

        return $count;
    }

    /**
     * Handle successful login
     *
     * @param string  $user_login Username.
     * @param WP_User $user       User object.
     */
    public function handle_successful_login( $user_login, $user ) {
        $ip = $this->database->get_client_ip();

        // Clear the failed attempts of this IP against this account, typed as
        // its user name or as its email address, and leave a lockout that is
        // still running. Until 3.1.0 a good login cleared the failures of the
        // address against every account, so anyone with an account of their
        // own (a shop customer, an open registration) logged in every few
        // failures against somebody else's and the limit was never reached
        // (fourth blind round of 3.1.0; on a network, since 3.1.0, for the
        // attempts of the whole network). And a login that gets through by a
        // way that does not ask the lockout (a whitelisted address, another
        // plugin's form) is no reason to open the site to that address.
        $this->database->reset_login_attempts( $ip, true, self::names_of_this_account( $user ) );

        // Log the successful login
        if ( $this->activity_log ) {
            $this->activity_log->log(
                'login',
                'success',
                sprintf(
                    /* translators: %s: Username */
                    __( 'Successful login: %s', 'vigilante' ),
                    $user_login
                ),
                array(
                    'ip'      => $ip,
                    'user_id' => $user->ID,
                    'role'    => implode( ', ', $user->roles ),
                ),
                'info'
            );
        }
    }

    /**
     * Detect Vigilant-specific error codes on the login page
     *
     * Hooked to 'wp_login_errors' (which receives the full WP_Error object,
     * unlike 'login_errors' that only sees the rendered message string).
     * If any of the codes we recognize is present, sets a flag so that
     * hide_login_errors() lets the message through. Matching by code is
     * locale-independent — checking the message string would break on
     * translated sites because __() returns the translation, not the
     * original English text.
     *
     * @param WP_Error $errors      Errors object.
     * @param string   $redirect_to Redirect URL.
     * @return WP_Error
     */
    public function detect_specific_login_error( $errors, $redirect_to ) {
        // wp_login_errors only fires for the login action, so reaching this
        // method means we are on the login screen — not register, lost-password
        // or reset-password, where masking the message makes no sense.
        $this->in_login_context = true;

        if ( ! ( $errors instanceof WP_Error ) || ! $errors->has_errors() ) {
            return $errors;
        }

        $allowed_codes = array(
            // Login Security
            'vigilante_lockout',
            // Core: the visitor's own login cookie no longer works ("Please
            // log in again."). It says nothing about any account, and masked
            // it read as a wrong password on a plain visit (3.2.0).
            'expired_session',
            // User Security
            'vigilante_force_reset',
            // pending_approval, email_not_verified and session_limit_exceeded
            // are deliberately NOT here since 2.11.0: they are only raised once
            // the password is correct, so letting them through told an
            // unauthenticated visitor which accounts exist (S10). Those users
            // learn their status from the registration and verification emails.
            // Two-Factor Email
            'no_code',
            'code_expired',
            'code_used',
            // Two-Factor TOTP
            'code_reused',
            'invalid_format',
            'not_configured',
            'decrypt_failed',
            'invalid_backup',
            'no_backup_codes',
            'corrupt_data',
        );

        foreach ( $errors->get_error_codes() as $code ) {
            if ( in_array( $code, $allowed_codes, true ) ) {
                $this->show_specific_login_error = true;
                break;
            }
        }

        return $errors;
    }

    /**
     * Hide login error messages
     *
     * Only masks errors on the login action. Register, lost-password and
     * reset-password share the login_errors filter but must keep their real
     * validation messages.
     *
     * @param string $error Error message.
     * @return string
     */
    public function hide_login_errors( $error ) {
        // The login_errors filter is fired by login_header() on every
        // wp-login.php screen, not just the login form. On register,
        // lost-password and reset-password the generic "Invalid username or
        // password" is meaningless, so only mask when we are actually on the
        // login action (detect_specific_login_error, hooked to the
        // login-only wp_login_errors filter, sets this flag).
        if ( ! $this->in_login_context ) {
            return $error;
        }

        // Primary check: a recognized Vigilant error code was seen on the
        // wp_login_errors filter — let the message through verbatim.
        if ( $this->show_specific_login_error ) {
            return $error;
        }

        // Fallback: English string match. Kept for cases where the message
        // arrives without going through wp_login_errors (e.g. a third-party
        // plugin filtering 'login_errors' directly), and as a safety net for
        // any allowed code we may have missed in detect_specific_login_error().
        // Note: this fallback won't match on translated sites — the
        // code-based check above is the locale-safe path.
        $allowed_patterns = array(
            'vigilante_lockout',
            // The pending-approval, unverified-email and session-limit strings
            // were removed in 2.11.0 for the same reason as their codes above (S10).
            'verification code',
            'authenticator app',
            'two-factor',
            'grace period',
            'Password reset required',
        );

        foreach ( $allowed_patterns as $pattern ) {
            if ( stripos( $error, $pattern ) !== false ) {
                return $error;
            }
        }

        return __( '<strong>Error</strong>: Invalid username or password.', 'vigilante' );
    }

    /**
     * Remove shake animation error codes
     *
     * Keeps Vigilante-specific error codes to show the shake animation
     *
     * @param array $codes Error codes.
     * @return array
     */
    public function remove_shake_errors( $codes ) {
        // Keep shake for Vigilante-specific errors that indicate real problems
        // Do NOT include 2FA codes - the form transition should be smooth.
        // The three account-status codes are not here either since 2.11.0: a
        // shake that only plays for existing accounts is the same tell as the
        // message it replaced (S10).
        return array(
            'vigilante_lockout',
            'vigilante_force_reset',
        );
    }


    /**
     * Disable XML-RPC pingback method
     *
     * @param array $methods XML-RPC methods.
     * @return array
     */
    /**
     * Notify admin of admin login
     *
     * @param string  $user_login Username.
     * @param WP_User $user       User object.
     */
    public function notify_admin_login( $user_login, $user ) {
        // Only notify for admin users. On a migrated network, an administrator
        // of any site: with the subsites closed, the main site's form is where
        // they all sign in, and their role there may be none (second blind
        // round of 3.1.0, phase 5). Elsewhere, as always.
        if ( ! Vigilante_Settings::is_policy_admin( $user ) ) {
            return;
        }

        $ip = $this->database->get_client_ip();
        $to = $this->get_notification_email();

        $site_name = get_bloginfo( 'name' );
        $subject = sprintf(
            /* translators: 1: Site name, 2: Username */
            __( '[%1$s] Administrator login: %2$s', 'vigilante' ),
            $site_name,
            $user_login
        );

        $body  = Vigilante_Email_Template::p( __( 'An administrator login has been detected on your site.', 'vigilante' ) );
        $body .= Vigilante_Email_Template::data_table( array(
            __( 'User', 'vigilante' )       => $user_login,
            __( 'IP address', 'vigilante' ) => $ip,
            __( 'Date/Time', 'vigilante' )  => wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) ),
        ) );
        $body .= Vigilante_Email_Template::warning_box( __( 'If this was not you, please check your site security immediately.', 'vigilante' ) );

        Vigilante_Email_Template::send( $to, $subject, __( 'Administrator login detected', 'vigilante' ), $body );
    }

    /**
     * Send lockout notification email
     *
     * @param string $ip       IP address.
     * @param string $username Username.
     * @param int    $attempts Number of attempts.
     * @param int    $duration Lockout duration in seconds.
     */
    private function send_lockout_notification( $ip, $username, $attempts, $duration ) {
        $to = $this->get_notification_email();
        $site_name = get_bloginfo( 'name' );

        $subject = sprintf(
            /* translators: %s: Site name */
            __( '[%s] Login lockout triggered', 'vigilante' ),
            $site_name
        );

        $body  = Vigilante_Email_Template::alert_box( __( 'A login lockout has been triggered on your site. The IP address has been temporarily blocked.', 'vigilante' ) );
        $body .= Vigilante_Email_Template::data_table( array(
            __( 'IP address', 'vigilante' )       => $ip,
            __( 'Username attempted', 'vigilante' ) => $username,
            __( 'Failed attempts', 'vigilante' )  => (string) $attempts,
            __( 'Lockout duration', 'vigilante' ) => ceil( $duration / 60 ) . ' ' . __( 'minutes', 'vigilante' ),
            __( 'Date/Time', 'vigilante' )        => wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) ),
        ) );
        $body .= Vigilante_Email_Template::button( admin_url( 'admin.php?page=vigilante&tab=login#vigilante-section-login-status' ), __( 'View lockouts', 'vigilante' ) );

        Vigilante_Email_Template::send( $to, $subject, __( 'Login lockout triggered', 'vigilante' ), $body, true );
    }

    /**
     * Show remaining attempts on login form
     */
    public function show_remaining_attempts() {
        $ip = $this->database->get_client_ip();

        if ( $this->is_ip_whitelisted( $ip ) ) {
            return;
        }

        $max_attempts = absint( $this->options['max_attempts'] ?? 5 );
        $failed_count = $this->database->get_failed_attempt_count( $ip, 60 );

        if ( $failed_count > 0 && $failed_count < $max_attempts ) {
            $remaining = $max_attempts - $failed_count;
            ?>
            <p class="vigilante-login-warning" style="background: #fff3cd; border-left: 4px solid #ffc107; padding: 10px; margin-bottom: 15px;">
                <?php
                printf(
                    /* translators: %d: Number of remaining attempts */
                    esc_html( _n(
                        'Warning: %d login attempt remaining before lockout.',
                        'Warning: %d login attempts remaining before lockout.',
                        $remaining,
                        'vigilante'
                    ) ),
                    absint( $remaining )
                );
                ?>
            </p>
            <?php
        }
    }

    /**
     * Check if IP is whitelisted
     *
     * @param string $ip IP address.
     * @return bool
     */
    private function is_ip_whitelisted( $ip ) {
        // When the attempts of the whole network go to one table (3.1.0), the
        // exemption from that count and from its lockout has to be the
        // network's too: the main site's list, which on a migrated network only
        // a network administrator changes. A site's own list let that site's
        // administrator switch the brute force limit off, through its login
        // form, for every account of the network (second blind round of 3.1.0,
        // phase 5). This list has no field on any screen.
        if ( $this->database->login_counter_is_shared() ) {
            $main      = Vigilante_Settings::get_blog_raw( (int) get_main_site_id( (int) get_main_network_id() ), array() );
            $whitelist = ( is_array( $main ) && isset( $main['login_security']['ip_whitelist'] ) && is_array( $main['login_security']['ip_whitelist'] ) ) ? $main['login_security']['ip_whitelist'] : array();
        } else {
            $whitelist = $this->options['ip_whitelist'] ?? array();
        }

        return Vigilante_IP_Utils::in_list( $ip, $whitelist );
    }

    /**
     * Turn away an anonymous wp-admin request before WordPress finishes booting
     *
     * The modules are built on init priority 1, so a request that was going to
     * be refused had already paid for the whole boot: the theme, every plugin
     * and every init callback. Measured on a real site, a rejected
     * /wp-admin/index.php cost as much as serving a page.
     *
     * Only the case that can be judged with certainty this early is handled
     * here, an anonymous GET with no session cookie at all; everything else
     * falls through to the usual path untouched. The cookie is only checked for
     * presence: resolving the user here would run is_user_logged_in() before
     * other plugins register their determine_current_user filters, which is how
     * token, JWT and SSO logins are wired.
     *
     * @since 2.9.9
     *
     * @param array $options The plugin options, already read by the caller.
     */
    public static function maybe_block_hidden_admin_early( $options ) {
        if ( self::is_open_admin_endpoint() ) {
            return;
        }

        if ( '' === sanitize_title( $options['login_security']['custom_login_url'] ) ) {
            return;
        }

        if ( self::has_session_cookie() ) {
            return;
        }

        $whitelist = isset( $options['firewall']['ip_whitelist'] ) ? (array) $options['firewall']['ip_whitelist'] : array();

        if ( ! empty( $whitelist ) && Vigilante_IP_Utils::in_list( Vigilante_IP_Utils::get_client_ip(), $whitelist ) ) {
            return;
        }

        /*
         * Last, and only for a request that was about to be turned away: whether
         * anybody is actually there.
         *
         * A remote manager signs its own call with a token and asks for the
         * dashboard before holding any cookie; its connector resolves the user
         * through determine_current_user and only then, on 'init', sets the
         * cookie and redirects. Turning the request away here, three hooks
         * earlier, means the connector never reaches the point where it would
         * have logged itself in, so it reads the 404 as a site that is broken
         * and retries the whole job. Observed in the wild with
         * ModularConnector/3.2.1, whose every request landed here.
         *
         * Which is also why this went unnoticed for two releases: a connector
         * that already holds a cookie by the time it asks for the dashboard
         * leaves at has_session_cookie() above and never reaches this line. How
         * many connectors work that way is not something to guess at here; what
         * is certain is that reports only came from sites where one did not.
         *
         * The criterion is the one block_wp_admin_access() has always applied,
         * brought to the door 2.9.9 put in front of it. It costs nothing on the
         * ordinary request, which left long before reaching this line, and
         * nothing on the database either: with no cookie to validate, the three
         * core determine_current_user callbacks all decline without a query. The
         * rejection below already pays for an INSERT into the activity log, and
         * resolves this very same user one step later to record who was refused.
         */
        if ( get_current_user_id() ) {
            return;
        }

        self::log_early_hidden_admin_attempt();

        /*
         * Deliberately not translated. This runs on plugins_loaded, where asking
         * for a translation triggers the just in time text domain notice of
         * WordPress 6.7 and returns the English string anyway. The reader is an
         * anonymous request to an address that is supposed to look absent.
         *
         * Written here and not with wp_die(), whose template goes through the
         * filters of language_attributes and of wp_robots. On plugins_loaded
         * WordPress has not built its locale switcher yet (wp-settings.php:737
         * in 7.1.3, after the action at :630), and WPML hooks those filters
         * with a call to is_locale_switched(): with WPML active the 404 became
         * a fatal error and a 500, which told a bot that something was there
         * and left a fatal error in the log on every visit (B100, 19 Oct 2026).
         * The page below goes through no template filter: only status_header()
         * and nocache_headers() run filters of their own, as they did before.
         * Since 3.0.9 it is the copy of the 404 page of the site, replayed
         * without running any template either (send_not_found()).
         */
        self::send_not_found();
    }

    /**
     * The 404 of the hidden login: the copy of the 404 page of the site
     *
     * The same answer on every blocked path, early or late, so wp-login.php,
     * wp-admin and an address that does not exist cannot be told apart by
     * their page (B107, decision of Fernando, 26 Oct 2026). The copy is
     * replayed as it was taken, with no template run and no filter of the
     * theme, which keeps the early path as cheap as before and out of the
     * reach of what broke it with WPML (B100). The token of the address it
     * was taken from is replaced with the path asked for, escaped. With no
     * copy for the current theme and address, the plain page, also the same
     * on every path.
     *
     * Headers that other plugins send from PHP on a real 404 (send_headers)
     * are not replayed: only the two WordPress sends itself.
     *
     * @since 3.0.9
     */
    private static function send_not_found() {
        $copy = get_option( self::NOT_FOUND_OPTION );
        if ( ! self::not_found_copy_is_valid( $copy ) ) {
            self::send_plain_404();
        }

        status_header( 404 );
        nocache_headers();

        self::keep_only_clearing_cookies();

        // Guarded like status_header(): with output already sent, header()
        // would add a warning to the log on every visit.
        if ( ! headers_sent() ) {
            header( 'Content-Type: ' . self::header_value( $copy['type'] ) );
            foreach ( (array) ( isset( $copy['links'] ) ? $copy['links'] : array() ) as $link ) {
                $link = self::header_value( $link );
                if ( '' !== $link ) {
                    header( 'Link: ' . $link, false );
                }
            }
            if ( isset( $copy['extra']['X-UA-Compatible'] ) && '' !== self::header_value( $copy['extra']['X-UA-Compatible'] ) ) {
                header( 'X-UA-Compatible: ' . self::header_value( $copy['extra']['X-UA-Compatible'] ) );
            }
        }

        // Themes that print the address that was not found print the token.
        // The path goes in with every character outside letters, digits and
        // / . _ ~ - written as %XX, which is safe in text, in an attribute, in
        // a script and in a URL alike: esc_html() alone was not enough where
        // the browser decodes entities before running script, an inline event
        // handler or a javascript: address (first blind review of B107). One
        // pass and in any case, so a theme that capitalises the token does not
        // leave it in the page, and a path that carries it is not expanded
        // again. A trailing slash is kept only when the request had one.
        $path    = (string) strtok( Vigilante_IP_Utils::request_uri(), '?#' );
        $trimmed = (string) preg_replace_callback(
            '~[^A-Za-z0-9/._\~%-]~',
            function ( $c ) {
                return rawurlencode( $c[0] );
            },
            trim( $path, '/' )
        );
        $slash   = ( '' !== $trimmed && '/' === substr( $path, -1 ) ) ? '/' : '';
        $body    = preg_replace_callback(
            '~' . preg_quote( (string) $copy['token'], '~' ) . '(/?)~i',
            function ( $m ) use ( $trimmed, $slash ) {
                return esc_html( $trimmed ) . ( '' !== $m[1] ? $slash : '' );
            },
            $copy['body']
        );
        // PCRE gives up with null, not an empty string: the plain page then,
        // never a blank 404.
        if ( ! is_string( $body ) ) {
            self::send_plain_404();
        }

        // A whole page, scripts and styles included, that no escaping function
        // can pass through unchanged. Exception to the rule of never silencing
        // a security sniff, decided by Fernando on 26 Oct 2026 for B107.
        echo $body; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- The 404 page this same site served to a visitor without a session (capture_not_found_copy()), replayed as it was; the only part of this request in it is the path, escaped with esc_html() above.
        exit;
    }

    /**
     * Leave in the answer only the cookies that clear one
     *
     * A missing page sends no cookie, and wp-login.php sends some before
     * login_init: wordpress_test_cookie always and wp_lang with ?wp_lang=,
     * which told a blocked wp-login.php apart (first blind review of B107 and
     * the short looks that followed). The only reason to keep a cookie is the
     * one another plugin sends to clear a session before the block, a session
     * timeout that sends the visitor to the login page: without it the
     * browser kept the good cookie. So a cookie stays only when it is already
     * expired (Max-Age of 0 or less, or an Expires in the past).
     *
     * @since 3.0.9
     */
    private static function keep_only_clearing_cookies() {
        if ( headers_sent() ) {
            return;
        }
        $keep = array();
        foreach ( headers_list() as $line ) {
            if ( 0 !== stripos( $line, 'Set-Cookie:' ) ) {
                continue;
            }
            // A Max-Age wins over Expires, and of several the last counts, as
            // browsers read them; one that is not a whole number is ignored,
            // as they ignore it (max-age=0x is no clearing cookie; last short
            // blind look of B107).
            if ( preg_match_all( '/;\s*max-age\s*=\s*(-?\d+)\s*(?=;|$)/i', $line, $m ) ) {
                if ( (int) end( $m[1] ) <= 0 ) {
                    $keep[] = $line;
                }
                continue;
            }
            if ( preg_match( '/;\s*expires=([^;]+)/i', $line, $m ) ) {
                $when = strtotime( trim( $m[1] ) );
                if ( false !== $when && $when < time() ) {
                    $keep[] = $line;
                }
            }
        }
        header_remove( 'Set-Cookie' );
        foreach ( $keep as $line ) {
            header( $line, false );
        }
    }

    /**
     * The plain 404 page of the hidden login, the same on every path
     *
     * Until 3.0.9 the page of the early path and the one of show_404_simple() (now gone),
     * written with wp_die(), translated and with a link, did not look alike,
     * and a bot with a made-up session cookie, which skips the early path,
     * could see both (fifth blind review of 3.0.8). Not translated and with no
     * template filter, for the reasons given in
     * maybe_block_hidden_admin_early(). The character set is the one of the
     * site, as wp_die() writes it.
     *
     * @since 3.0.9
     */
    private static function send_plain_404() {
        status_header( 404 );
        nocache_headers();
        self::keep_only_clearing_cookies();

        $charset = preg_replace( '/[^A-Za-z0-9_-]/', '', (string) get_option( 'blog_charset' ) );
        if ( '' === $charset ) {
            $charset = 'UTF-8';
        }

        // Guarded like status_header() and wp_die(): with output already sent,
        // header() would add a warning to the log on every visit.
        if ( ! headers_sent() ) {
            header( 'Content-Type: text/html; charset=' . $charset );
        }
        echo '<!DOCTYPE html><html><head><meta charset="' . esc_attr( $charset ) . '"><meta name="robots" content="noindex, nofollow"><meta name="viewport" content="width=device-width"><title>404 Not Found</title></head><body><h1>Page not found</h1><p>The page you are looking for does not exist.</p></body></html>';
        exit;
    }

    /**
     * Whether the request carries a WordPress session cookie, without resolving it
     *
     * @since 2.9.9
     *
     * @return bool
     */
    private static function has_session_cookie() {
        if ( defined( 'LOGGED_IN_COOKIE' ) && isset( $_COOKIE[ LOGGED_IN_COOKIE ] ) ) {
            return true;
        }

        foreach ( array_keys( (array) $_COOKIE ) as $name ) {
            if ( 0 === strpos( (string) $name, 'wordpress_logged_in_' ) || 0 === strpos( (string) $name, 'wordpress_sec_' ) ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Record an early rejection in the activity log
     *
     * @since 2.9.9
     */
    private static function log_early_hidden_admin_attempt() {
        require_once VIGILANTE_INCLUDES_DIR . 'class-settings.php';
        require_once VIGILANTE_INCLUDES_DIR . 'class-database.php';
        require_once VIGILANTE_INCLUDES_DIR . 'class-activity-log.php';

        $request = Vigilante_IP_Utils::request_uri();

        $activity_log = new Vigilante_Activity_Log( new Vigilante_Settings(), new Vigilante_Database() );
        $activity_log->log(
            'login',
            'hidden_admin_access',
            'Attempt to access hidden wp-admin',
            array( 'request_uri' => $request ),
            'warning'
        );
    }

    /**
     * Whether the current request comes from an IP that may bypass the
     * hidden wp-admin masking.
     *
     * Reads the firewall's global IP whitelist (the visible "IP whitelist"
     * box) so trusted services such as MainWP or ManageWP, which reach
     * wp-admin without a WordPress session cookie, are not turned away with
     * a 404. This relaxes only the URL masking, never authentication: an
     * exempt IP still has to log in normally.
     *
     * wp-admin only, and that is the point. Until 2.9.9 the same exemption
     * also applied to the two wp-login.php paths, where it did not serve that
     * purpose and did real harm: block_wp_login_access() handed the real login
     * form to any whitelisted IP with the custom login URL active, and
     * block_login_shortcuts() is precisely what stops core's
     * wp_redirect_admin_locations() from answering /login with a 302 to
     * wp_login_url(), which under a custom login URL is the secret slug. So
     * exempting it did not merely expose the form, it handed the slug over in
     * the Location header. Remote managers never needed either one: both
     * blockers already let every POST through, which is how they authenticate.
     *
     * @return bool
     */
    /**
     * Stop this request from putting the secret login address in any URL
     *
     * The filters that rewrite a WordPress login URL into the custom slug are
     * what makes the feature work, and also what leaks it the moment a page is
     * rendered on a path the visitor was not supposed to reach. Dropping them
     * for the rest of the request keeps whatever renders afterwards free of the
     * slug, while everything else about the request goes on as before.
     *
     * The two redirect filters are here because the first version of this list
     * had only the five URL ones, and a POST to ?action=lostpassword still
     * handed the address over in the hidden redirect_to field that
     * lostpassword_redirect fills. Found by the cross review of 2.11.10. Any
     * filter of this class that can put the slug in front of a visitor belongs
     * in this list; if a new one is added, add it here too.
     *
     * @since 2.11.10
     */
    private function stop_emitting_custom_login_url() {
        remove_filter( 'site_url', array( $this, 'filter_site_url' ), 10 );
        remove_filter( 'login_url', array( $this, 'filter_login_url' ), 10 );
        remove_filter( 'logout_url', array( $this, 'filter_logout_url' ), 10 );
        remove_filter( 'lostpassword_url', array( $this, 'filter_lostpassword_url' ), 10 );
        remove_filter( 'register_url', array( $this, 'filter_register_url' ), 10 );
        remove_filter( 'lostpassword_redirect', array( $this, 'filter_lostpassword_redirect' ), 10 );
        remove_filter( 'logout_redirect', array( $this, 'filter_logout_redirect' ), 10 );
    }

    private function is_ip_exempt_from_hiding() {
        $whitelist = $this->settings->get_option( 'firewall', 'ip_whitelist', array() );

        if ( empty( $whitelist ) ) {
            return false;
        }

        return Vigilante_IP_Utils::in_list( $this->database->get_client_ip(), $whitelist );
    }

    /**
     * Get notification email
     *
     * @return string
     */
    /**
     * Get notification recipients (centralized)
     *
     * @return array Array of email addresses.
     */
    private function get_notification_email() {
        return Vigilante_Email_Template::get_admin_recipients();
    }

    /**
     * The names a failed attempt against this account was recorded under, and nobody else's
     *
     * Its user name and its email address, as record_login_attempt() stores
     * them, but only one that, typed at the login, leads to this account and
     * to no other: WordPress tries a typed name as a user name and as an
     * email address (wp-includes/user.php:271-275 in 7.1.5), so an account
     * whose user name is somebody else's email address, or whose email
     * address sanitize_user() turns into somebody else's user name, cleared
     * the failures against that other account with its own good login (fifth
     * blind round of 3.1.0, both found in 3.0.14 too).
     *
     * Never a name that fills the 60 characters of the column: the table
     * stores a longer name cut to 60, so rows under such a name may be the
     * failures typed with a longer email address of another account, whose
     * first 60 characters are this account's user name or the start of its
     * email address (sixth blind round of 3.1.0). An account with a name that
     * long does not clear its own failures by logging in: they expire, as
     * they did for everybody before 3.1.0 for those that were counted at all.
     *
     * @since 3.1.0
     *
     * @param mixed $user The account that logged in.
     * @return string[]
     */
    public static function names_of_this_account( $user ) {
        if ( ! $user instanceof WP_User || empty( $user->ID ) ) {
            return array();
        }

        $names = array();

        foreach ( array( (string) $user->user_login, (string) $user->user_email ) as $raw ) {
            // Looked up whole and as WordPress looks up what was typed:
            // get_user_by() sanitizes a user name itself, as the login does a
            // second time, and takes an email address as it comes. Not
            // through sanitize_user() first, which turned an address with %XX
            // into another account's (eighth blind round of 3.1.0). Deleted as
            // stored, cut to the column.
            $full = $raw;
            $name = Vigilante_Database::login_attempt_name( $raw );

            if ( '' === $name || in_array( $name, $names, true ) ) {
                continue;
            }

            // At the length of the column it may be somebody else's cut name.
            if ( ( function_exists( 'mb_strlen' ) ? mb_strlen( $name ) : strlen( $name ) ) >= Vigilante_Database::LOGIN_NAME_LENGTH ) {
                continue;
            }

            $by_login = get_user_by( 'login', $full );
            $by_email = get_user_by( 'email', $full );
            $mine     = ( $by_login && (int) $by_login->ID === (int) $user->ID ) || ( $by_email && (int) $by_email->ID === (int) $user->ID );
            $other    = ( $by_login && (int) $by_login->ID !== (int) $user->ID ) || ( $by_email && (int) $by_email->ID !== (int) $user->ID );

            if ( $mine && ! $other ) {
                $names[] = $name;
            }
        }

        return $names;
    }

    /**
     * Manually clear lockout for an IP
     *
     * @param string $ip IP address.
     * @return bool
     */
    public function clear_lockout( $ip ) {
        return $this->database->clear_lockout( $ip );
    }

    /**
     * Get currently locked out IPs
     *
     * @return array
     */
    public function get_locked_out_ips() {
        return $this->database->get_locked_out_ips();
    }

}

/**
 * Disabled XML-RPC Server class
 */
class Vigilante_Disabled_XMLRPC_Server {
    /**
     * Constructor - return error for any request
     */
    public function __construct() {
        // Return error for any XML-RPC request
        header( 'HTTP/1.1 403 Forbidden' );
        header( 'Content-Type: text/plain' );
        die( 'XML-RPC is disabled' );
    }
}