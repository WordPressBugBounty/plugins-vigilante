<?php
/**
 * REST API Security Class
 *
 * Manages REST API access restrictions
 *
 * @package Vigilante
 */

// Prevent direct access
if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Class Vigilante_Rest_Api_Security
 *
 * Controls access to WordPress REST API endpoints
 */
class Vigilante_Rest_Api_Security {

    /**
     * Routes the AyudaWP plugins open to visitors on purpose
     *
     * Let through by the 'ayudawp' compatibility switch. Each one is a whole
     * route, never a namespace: the other routes of these plugins ask for a
     * capability, and a visitor has no business reaching them in a strict mode.
     * The list is the inventory of every REST route the family registers with
     * a permission_callback that lets a visitor in (3 Dec 2026); a public route
     * added to one of those plugins has to be added here.
     *
     * @since 3.2.0
     *
     * @var string[]
     */
    const AYUDAWP_PUBLIC_ROUTES = array(
        '/aiss/v1/summary/generate', // AI Summaries & Share Buttons: the visitors' "Generate summary" button.
        '/aiss/v1/track',            // AI Summaries & Share Buttons: the share click counter.
        '/tccl/v1/consent',          // Cookies, Terms & Conditions Consent Log: the consent box.
        '/tccl/v1/cookie-consent',   // Cookies, Terms & Conditions Consent Log: the cookie banner record.
    );

    /**
     * Routes AAWP opens to visitors on purpose
     *
     * Let through by the 'aawp' compatibility switch, which is off until the
     * administrator ticks it (Fernando, 3 Dec 2026). Since AAWP 5.1.2 its
     * script asks this route for the country of the visitor and changes the
     * Amazon links with the answer (includes/hooks.php:600-613 of AAWP 5.1.2,
     * permission_callback __return_true). In authenticated_only mode it got a
     * 401, and the links stayed on the default store with nothing said.
     * Anyone can call the route, and each call can make requests from the
     * server to geolocation services: that is why it is off by default.
     *
     * @since 3.2.0
     *
     * @var string[]
     */
    const AAWP_PUBLIC_ROUTES = array(
        '/aawp/v1/country',
    );

    /**
     * Settings instance
     *
     * @var Vigilante_Settings
     */
    private $settings;

    /**
     * REST API options
     *
     * @var array
     */
    private $options;

    /**
     * Constructor
     *
     * @param Vigilante_Settings $settings Settings instance.
     */
    public function __construct( $settings ) {
        $this->settings = $settings;
        $this->options  = $settings->get_section( 'rest_api_security' );

        if ( empty( $this->options['enabled'] ) ) {
            return;
        }

        // Apply REST API restrictions
        add_filter( 'rest_authentication_errors', array( $this, 'restrict_rest_api' ), 99 );

        // The same verdict for each request inside a batch (B159, 3.2.1).
        add_filter( 'rest_pre_dispatch', array( $this, 'restrict_batch_subrequest' ), 10, 3 );

        // Block user enumeration
        if ( ! empty( $this->options['block_user_enumeration'] ) ) {
            add_filter( 'rest_endpoints', array( $this, 'restrict_user_endpoints' ) );
        }

        // Disable JSONP
        if ( ! empty( $this->options['disable_jsonp'] ) ) {
            add_filter( 'rest_jsonp_enabled', '__return_false' );
        }
    }

    /**
     * Restrict REST API access based on settings
     *
     * @param WP_Error|null|bool $result Current authentication status.
     * @return WP_Error|null|bool
     */
    public function restrict_rest_api( $result ) {
        // If already an error, return it
        if ( is_wp_error( $result ) ) {
            return $result;
        }

        // Logged in users always have access
        if ( is_user_logged_in() ) {
            return $result;
        }

        $verdict = $this->classify_route( $this->get_current_route() );

        if ( 'requires_login' === $verdict ) {
            return new WP_Error(
                'rest_not_logged_in',
                'REST API access requires authentication.',
                array( 'status' => 401 )
            );
        }

        if ( 'protected' === $verdict ) {
            return new WP_Error(
                'rest_forbidden',
                'This endpoint requires authentication.',
                array( 'status' => 403 )
            );
        }

        return $result;
    }

    /**
     * Apply the verdict of restrict_rest_api() to each request inside a batch
     *
     * rest_authentication_errors runs once per HTTP request, for the route of
     * the batch (/batch/v1), and the batch then dispatches its requests itself,
     * each through rest_pre_dispatch (serve_batch_request_v1(),
     * class-wp-rest-server.php:2051 in 7.2). In selective mode a visitor could
     * reach a route of the protected list inside a batch (B159, round D of the
     * blind review of 3.2.0, already in 3.1.x). Only routes that declare
     * allow_batch and only writes get there, so it mattered for a route of a
     * plugin that accepts anonymous writes in a batch. Only while serving a
     * batch over HTTP: a rest_do_request() made by the site itself is not a
     * visitor's request and is left as before.
     *
     * @since 3.2.1
     *
     * @param mixed           $result  Response so far; null to go on.
     * @param WP_REST_Server  $server  Server.
     * @param WP_REST_Request $request The request being dispatched.
     * @return mixed
     */
    public function restrict_batch_subrequest( $result, $server, $request ) {
        // Core goes on to the handler whenever the answer is empty
        // (class-wp-rest-server.php:2053 in 7.2), not only when it is null, so
        // a filter before this one that returns false must not let a protected
        // route through (blind round B of 3.2.1).
        if ( ! empty( $result ) || is_user_logged_in() || ! ( $request instanceof WP_REST_Request ) || ! defined( 'REST_REQUEST' ) || ! REST_REQUEST ) {
            return $result;
        }

        if ( ! self::is_batch_route( $this->get_current_route() ) ) {
            return $result;
        }

        $route = (string) $request->get_route();

        if ( self::is_batch_route( $route ) ) {
            return $result;
        }

        $verdict = $this->classify_route( $route );

        /*
         * As a response, not as a WP_Error: inside a batch, core hands what this
         * filter returns to rest_post_dispatch without converting an error
         * (class-wp-rest-server.php:2085 in 7.2), and a callback of core typed
         * for a response there (_wp_connectors_rest_settings_dispatch(),
         * connectors.php:698) ends the whole request with a fatal error.
         * Measured on 12 Dec 2026 with the first version of this fix.
         */
        if ( 'requires_login' === $verdict ) {
            return rest_convert_error_to_response( new WP_Error( 'rest_not_logged_in', 'REST API access requires authentication.', array( 'status' => 401 ) ) );
        }

        if ( 'protected' === $verdict ) {
            return rest_convert_error_to_response( new WP_Error( 'rest_forbidden', 'This endpoint requires authentication.', array( 'status' => 403 ) ) );
        }

        return $result;
    }

    /**
     * Whether a route is the one of the batch, read as core matches it
     *
     * Core compares a route with '@^' . $route . '$@i'
     * (class-wp-rest-server.php:1388 in 7.2), and that $ also matches before
     * a final line break, so /batch/v1%0A serves the batch as well. Compared
     * as a string it was not the batch, and its requests went unchecked
     * (blind round B of 3.2.1).
     *
     * @since 3.2.1
     *
     * @param string $route Route.
     * @return bool
     */
    private static function is_batch_route( $route ) {
        return 1 === preg_match( '@^/batch/v1$@i', untrailingslashit( (string) $route ) );
    }

    /**
     * What a visitor without a session gets for a route under the current mode
     *
     * The one answer behind restrict_rest_api() and test_endpoint_access(), so
     * the test cannot say something the request does not do. Until 3.2.0 the
     * test answered "requires authentication" for every route in
     * authenticated_only mode, oEmbed and the compatible plugins included, and
     * left the compatible plugins and the public list out of selective mode.
     *
     * - open: every route goes through.
     * - authenticated_only: only the essentials (oEmbed, Site Health) and the
     *   routes of the plugins switched on under plugin_compatibility. It does
     *   not honour the public list of selective mode.
     * - selective: the compatible plugins and the public list go through, what
     *   is in protected_endpoints is refused, and everything else goes through.
     *
     * @since 3.2.0
     *
     * @param string $route Route, with its leading slash.
     * @return string 'open', 'essential', 'compatibility', 'public',
     *                'protected', 'requires_login' or 'not_protected'.
     */
    private function classify_route( $route ) {
        $mode = $this->options['mode'] ?? 'selective';

        if ( 'open' === $mode ) {
            return 'open';
        }

        if ( 'authenticated_only' === $mode ) {
            if ( $this->is_essential_endpoint( $route ) ) {
                return 'essential';
            }

            if ( $this->is_plugin_compatibility_endpoint( $route ) ) {
                return 'compatibility';
            }

            return 'requires_login';
        }

        if ( 'selective' === $mode ) {
            if ( $this->is_plugin_compatibility_endpoint( $route ) ) {
                return 'compatibility';
            }

            if ( $this->is_selective_public_endpoint( $route ) ) {
                return 'public';
            }

            if ( $this->is_protected_endpoint( $route ) ) {
                return 'protected';
            }
        }

        return 'not_protected';
    }

    /**
     * Check if a route is a protected endpoint
     *
     * @param string|null $route Route; the one of the current request when null.
     * @return bool
     */
    private function is_protected_endpoint( $route = null ) {
        $current_route = null === $route ? $this->get_current_route() : $route;

        if ( empty( $current_route ) ) {
            return false;
        }

        $protected = $this->options['protected_endpoints'] ?? array();

        // Core dispatches a route regardless of case (the '@^...$@i' match of
        // class-wp-rest-server.php:1172 in 7.1.5), so /WP/V2/USERS reaches
        // /wp/v2/users. Until 3.2.0 this compared case for case, and any route
        // of the list was served to a visitor who asked for it in capitals
        // (third blind review of 3.2.0, round B).
        $current_route = strtolower( $current_route );

        foreach ( $protected as $endpoint ) {
            $endpoint = strtolower( trim( (string) $endpoint ) );
            if ( empty( $endpoint ) ) {
                continue;
            }
            // Prefix match: /wp/v2/users matches /wp/v2/users and /wp/v2/users/123
            if ( strpos( $current_route, $endpoint ) === 0 ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check if current route matches one of the user-managed "publicly allowed"
     * endpoints used by selective mode. Defaults: /wp/v2/posts, /wp/v2/pages,
     * /wp/v2/categories, /wp/v2/tags, /oembed/.
     *
     * Kept separate from plugin-compatibility so the two reasons for letting
     * a request through stay distinguishable.
     *
     * @param string|null $route Route; the one of the current request when null.
     * @return bool
     */
    private function is_selective_public_endpoint( $route = null ) {
        $current_route = null === $route ? $this->get_current_route() : $route;
        if ( empty( $current_route ) ) {
            return false;
        }

        // Vigilante_Settings::list_or_shipped(): an empty list of a setting with
        // no field on screen is a leftover, not a choice. See its docblock.
        $allowed_public = Vigilante_Settings::list_or_shipped(
            $this->options['allowed_public_endpoints'] ?? array(),
            array( 'rest_api_security', 'allowed_public_endpoints' )
        );

        // Regardless of case, as core dispatches it and as the protected list
        // is read (is_protected_endpoint()).
        $current_route = strtolower( $current_route );

        foreach ( $allowed_public as $endpoint ) {
            if ( strpos( $current_route, strtolower( (string) $endpoint ) ) === 0 ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Backward-compatible wrapper: combines compat plugin endpoints and the
     * selective-mode public list. Kept in case any external code calls it.
     *
     * @return bool
     */
    private function is_plugin_allowed_endpoint() {
        return $this->is_plugin_compatibility_endpoint() || $this->is_selective_public_endpoint();
    }

    /**
     * Check if a route matches a known plugin-compatibility prefix
     * (WooCommerce, Contact Form 7, Gravity Forms, WPForms, Elementor, Jetpack)
     * or one of the public routes of the AyudaWP plugins.
     *
     * Only returns true when the corresponding compatibility toggle is on. Used
     * by classify_route() in selective and in authenticated_only mode, so that
     * authenticated_only doesn't accidentally let public endpoints through but
     * still doesn't break installed e-commerce / form plugins that legitimately
     * call REST without a logged-in user.
     *
     * @param string|null $route Route; the one of the current request when null.
     * @return bool
     */
    private function is_plugin_compatibility_endpoint( $route = null ) {
        $current_route = null === $route ? $this->get_current_route() : $route;

        if ( empty( $current_route ) ) {
            return false;
        }

        $compatibility = $this->options['plugin_compatibility'] ?? array();

        // WooCommerce
        if ( ! empty( $compatibility['woocommerce'] ) ) {
            if ( preg_match( '/^\/(wc|wc-blocks|wc-auth)\//i', $current_route ) ) {
                return true;
            }
        }

        // Contact Form 7
        if ( ! empty( $compatibility['contact_form_7'] ) ) {
            if ( preg_match( '/^\/contact-form-7\//i', $current_route ) ) {
                return true;
            }
        }

        // Gravity Forms
        if ( ! empty( $compatibility['gravity_forms'] ) ) {
            if ( preg_match( '/^\/(gf|gravityforms)\//i', $current_route ) ) {
                return true;
            }
        }

        // WPForms
        if ( ! empty( $compatibility['wpforms'] ) ) {
            if ( preg_match( '/^\/wpforms\//i', $current_route ) ) {
                return true;
            }
        }

        // Elementor
        if ( ! empty( $compatibility['elementor'] ) ) {
            if ( preg_match( '/^\/elementor\//i', $current_route ) ) {
                return true;
            }
        }

        // Jetpack
        if ( ! empty( $compatibility['jetpack'] ) ) {
            if ( preg_match( '/^\/jetpack\//i', $current_route ) ) {
                return true;
            }
        }

        // AyudaWP plugins (3.2.0): each public route whole, never the
        // namespace. Core dispatches a route without its trailing slashes and
        // regardless of case (rest_api_loaded(), wp-includes/rest-api.php:488,
        // and the '@^...$@i' match of class-wp-rest-server.php:1172 in 7.1.5),
        // so the route is compared the same way: what core sends to one of
        // these routes goes through, and nothing else does.
        if ( ! empty( $compatibility['ayudawp'] ) ) {
            if ( in_array( strtolower( untrailingslashit( $current_route ) ), self::AYUDAWP_PUBLIC_ROUTES, true ) ) {
                return true;
            }
        }

        // AAWP (3.2.0): its public route, whole and compared the same way.
        if ( ! empty( $compatibility['aawp'] ) ) {
            if ( in_array( strtolower( untrailingslashit( $current_route ) ), self::AAWP_PUBLIC_ROUTES, true ) ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check if a route is one of the essentials every mode lets through
     *
     * oEmbed and Site Health. In authenticated_only mode, classify_route()
     * lets through these and the compatible plugins, and nothing else: it does
     * NOT honour the 'allowed_public_endpoints' list, which is the definition
     * of what counts as public for the selective mode.
     *
     * @since 3.2.0 Split from is_allowed_unauthenticated_endpoint(), which
     *              answered for the essentials and the compatible plugins
     *              together.
     *
     * @param string $route Route.
     * @return bool
     */
    private function is_essential_endpoint( $route ) {
        $always_allowed = array(
            '/oembed/',      // oEmbed for embeds
            '/wp-site-health/', // Site health
        );

        foreach ( $always_allowed as $endpoint ) {
            if ( strpos( $route, $endpoint ) === 0 ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Get current REST API route
     *
     * @return string
     */
    private function get_current_route() {
        $rest_route = '';

        if ( isset( $GLOBALS['wp']->query_vars['rest_route'] ) ) {
            $rest_route = $GLOBALS['wp']->query_vars['rest_route'];
        } elseif ( isset( $_GET['rest_route'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            $rest_route = sanitize_text_field( wp_unslash( $_GET['rest_route'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        }

        // Clean up route
        $rest_route = '/' . ltrim( $rest_route, '/' );

        return $rest_route;
    }

    /**
     * Restrict user endpoints for unauthenticated users
     *
     * @param array $endpoints REST endpoints.
     * @return array
     */
    public function restrict_user_endpoints( $endpoints ) {
        if ( is_user_logged_in() ) {
            return $endpoints;
        }

        // Remove user endpoints
        $user_endpoints = array(
            '/wp/v2/users',
            '/wp/v2/users/(?P<id>[\d]+)',
            '/wp/v2/users/me',
        );

        foreach ( $user_endpoints as $endpoint ) {
            if ( isset( $endpoints[ $endpoint ] ) ) {
                unset( $endpoints[ $endpoint ] );
            }
        }

        return $endpoints;
    }

    /**
     * Get REST API security status
     *
     * @return array
     */
    public function get_status() {
        return array(
            'enabled'              => ! empty( $this->options['enabled'] ),
            'mode'                 => $this->options['mode'] ?? 'selective',
            'user_enum_blocked'    => ! empty( $this->options['block_user_enumeration'] ),
            'jsonp_disabled'       => ! empty( $this->options['disable_jsonp'] ),
            'protected_endpoints'  => count( $this->options['protected_endpoints'] ?? array() ),
            // Counted from the same value the check uses, or the screen would
            // report zero while five endpoints are exempt.
            'allowed_endpoints'    => count( Vigilante_Settings::list_or_shipped( $this->options['allowed_public_endpoints'] ?? array(), array( 'rest_api_security', 'allowed_public_endpoints' ) ) ),
        );
    }

    /**
     * Test if a specific endpoint would be accessible
     *
     * Answers from classify_route(), the same decision restrict_rest_api()
     * takes for a request, so the two cannot disagree. The endpoint is read as
     * a route: a missing leading slash is added, as get_current_route() does.
     *
     * @since 3.2.0 Reads the same decision as the request. Until then it said
     *              "requires authentication" for every route in
     *              authenticated_only mode and ignored the compatible plugins
     *              and the public list in selective mode.
     *
     * @param string $endpoint Endpoint to test.
     * @param bool   $authenticated Whether user is authenticated.
     * @return array Test result.
     */
    public function test_endpoint_access( $endpoint, $authenticated = false ) {
        $result = array(
            'endpoint'      => $endpoint,
            'authenticated' => $authenticated,
            'allowed'       => false,
            'reason'        => '',
        );

        // Logged in users always have access
        if ( $authenticated ) {
            $result['allowed'] = true;
            $result['reason'] = 'Authenticated users have full access';
            return $result;
        }

        $reasons = array(
            'open'           => 'REST API is in open mode',
            'essential'      => 'Endpoint is always open (oEmbed, Site Health)',
            'compatibility'  => 'Endpoint of a plugin allowed under Plugin Compatibility',
            'public'         => 'Endpoint is in the public list of selective mode',
            'protected'      => 'Endpoint is protected',
            'requires_login' => 'REST API requires authentication',
            'not_protected'  => 'Endpoint is not protected',
        );

        $verdict = $this->classify_route( '/' . ltrim( (string) $endpoint, '/' ) );

        $result['allowed'] = ! in_array( $verdict, array( 'protected', 'requires_login' ), true );
        $result['reason']  = $reasons[ $verdict ];

        return $result;
    }
}