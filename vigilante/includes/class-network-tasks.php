<?php
/**
 * Network tasks: what each site of a network needs, done from the main site
 *
 * @package Vigilante
 * @since   3.1.0
 */

// Prevent direct access
if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Class Vigilante_Network_Tasks
 *
 * Until 3.0.x every site of a network scheduled Vigilant's tasks for itself:
 * the daily maintenance, the file scan, the check of closed plugins. WP-Cron
 * runs a site's tasks only when that site is visited or its wp-cron.php is
 * called, and the usual setup of a network, DISABLE_WP_CRON with a server
 * cron that calls the main site's wp-cron.php, runs none of the subsites'.
 * So the copies of the 404 page the hidden login serves expired on the
 * subsites, their logs kept everything and their two factor codes were never
 * cleaned, while the scan, where it ran, did the same work once per site.
 *
 * On a network that works as one (Vigilante_Settings::network_tasks()) only
 * the main site schedules those tasks (PLAN 4.3). Its daily maintenance starts
 * a pass over the other sites, in batches, with a cursor in the network and a
 * limit of time per run, so a server cron that only calls the main site's
 * wp-cron.php covers every site, and a network with many sites is gone through
 * over several runs instead of in one that the server would stop. For each
 * site it does what is that site's: its log retention, its expired two factor
 * codes and trusted devices, the copy of its 404 page when it hides its login,
 * and it drops the tasks the site scheduled in 3.0.x.
 *
 * The weekly Security Check stays on each site, because it probes that site's
 * own address.
 *
 * @since 3.1.0
 */
class Vigilante_Network_Tasks {

    /**
     * Network option with the state of the pass: cursor, start and end
     */
    const STATE = 'vigilante_network_tasks';

    /**
     * Lock of the pass, a row of the main site's options table
     */
    const LOCK = 'vigilante_network_tasks_lock';

    /**
     * Seconds after which a held lock counts as abandoned
     */
    const LOCK_TIMEOUT = 300;

    /**
     * Event that carries on a pass the limit of time cut
     */
    const CONTINUE_HOOK = 'vigilante_network_tasks';

    /**
     * Seconds of work per run
     */
    const SECONDS = 20;

    /**
     * Sites read per batch
     */
    const BATCH = 50;

    /**
     * Seconds to wait after a 429 before asking the same site again
     *
     * Longer than the block of the rate limit in its usual settings (5 minutes,
     * 10 in the strict ones) and in Under Attack mode (15).
     *
     * @since 3.1.1
     */
    const LIMITED_WAIT = 1200;

    /**
     * Times a site is asked for its copy of the 404 page while it answers 429
     *
     * @since 3.1.1
     */
    const LIMITED_TRIES = 3;

    /**
     * Tasks only the main site schedules on a network that works as one
     *
     * The weekly Security Check is not here: it stays on each site.
     */
    const MAIN_ONLY_HOOKS = array(
        'vigilante_daily_maintenance',
        'vigilante_hourly_checks',
        'vigilante_plugin_status_check',
        'vigilante_file_integrity_scan',
        'vigilante_password_expiry_reminder',
    );

    /**
     * Activity log of the plugin
     *
     * @since 3.1.1
     *
     * @var Vigilante_Activity_Log|null
     */
    private static $activity_log = null;

    /**
     * Give the pass the activity log of the plugin
     *
     * A second Vigilante_Activity_Log would register its hooks again, and what
     * came later in the same request, like the automatic updates of a cron
     * run, would be logged twice.
     *
     * @since 3.1.1
     *
     * @param Vigilante_Activity_Log $activity_log Activity log.
     */
    public static function set_activity_log( $activity_log ) {
        self::$activity_log = $activity_log;
    }

    /**
     * Hook what carries on a pass
     *
     * @since 3.1.0
     */
    public static function register() {
        if ( ! is_multisite() ) {
            return;
        }

        add_action( self::CONTINUE_HOOK, array( __CLASS__, 'continue_pass' ) );
    }

    /**
     * On a subsite of a network that works as one, drop the tasks the main site runs for it
     *
     * Asked on every request of such a subsite; the cron option is autoloaded,
     * so it costs no query while there is nothing to drop.
     *
     * @since 3.1.0
     */
    public static function drop_subsite_tasks() {
        foreach ( self::MAIN_ONLY_HOOKS as $hook ) {
            if ( wp_next_scheduled( $hook ) ) {
                wp_clear_scheduled_hook( $hook );
            }
        }
    }

    /**
     * The state of the pass
     *
     * @since 3.1.0
     *
     * @return array
     */
    public static function get_state() {
        $state = get_network_option( (int) get_main_network_id(), self::STATE, array() );

        return is_array( $state ) ? $state : array();
    }

    /**
     * Store the state of the pass
     *
     * @since 3.1.0
     *
     * @param array $state State.
     */
    private static function save_state( $state ) {
        update_network_option( (int) get_main_network_id(), self::STATE, $state );
    }

    /**
     * From the main site's daily maintenance: start a pass, or carry on the one in course
     *
     * @since 3.1.0
     *
     * @param int|float $seconds Work for about this long; 0 for no limit.
     * @return string 'done', 'partial', 'busy' or 'not_here'.
     */
    public static function start_pass( $seconds = self::SECONDS ) {
        if ( ! self::runs_here() ) {
            return 'not_here';
        }

        $state = self::get_state();

        if ( empty( $state['open'] ) ) {
            self::save_state(
                array(
                    'open'     => true,
                    'started'  => time(),
                    'finished' => isset( $state['finished'] ) ? (int) $state['finished'] : 0,
                    'cursor'   => 0,
                    'sites'    => 0,
                )
            );
        }

        return self::run( (float) $seconds );
    }

    /**
     * The event that carries on a pass the limit of time cut
     *
     * @since 3.1.0
     */
    public static function continue_pass() {
        if ( self::runs_here() ) {
            self::run( self::SECONDS );
        }
    }

    /**
     * Whether this request is where the pass runs
     *
     * @since 3.1.0
     *
     * @return bool
     */
    public static function runs_here() {
        return Vigilante_Settings::network_tasks() && Vigilante_Settings::owns_shared_files();
    }

    /**
     * Schedule the event that carries on the pass, unless it already is
     *
     * @since 3.1.1
     *
     * @param int $seconds From now.
     */
    private static function schedule_next_run( $seconds ) {
        if ( ! wp_next_scheduled( self::CONTINUE_HOOK ) ) {
            wp_schedule_single_event( time() + $seconds, self::CONTINUE_HOOK );
        }
    }

    /**
     * Copies of the 404 page one run may ask for, up to the site it is on
     *
     * Every copy is a request from the address of the server, and on a network
     * the rate limit counts an address for all the sites and blocks it on all
     * of them. With no limit here, a pass over 203 sites asked for 134 copies
     * in 7 seconds and Vigilant blocked its own server for 5 minutes (measured
     * on 1 Dec 2026): the last sites got no copy, and that server could not
     * have started any scheduled task either. A quarter of the limit leaves
     * room for the other requests of the server to itself. Runs are a minute
     * apart, which is the window of the limit. The address of the server is
     * not exempted instead: behind a proxy that does not pass the address of
     * the visitor, it can be the address of every visitor.
     *
     * @since 3.1.1
     *
     * @param Vigilante_Settings $settings Settings of the current site, the one that counts the request.
     * @return int
     */
    private static function copies_per_run( $settings ) {
        $firewall = (array) $settings->get_section( 'firewall' );
        $limit    = isset( $firewall['rate_limiting'] ) && is_array( $firewall['rate_limiting'] ) ? $firewall['rate_limiting'] : array();

        if ( ! $settings->is_module_enabled( 'firewall' ) || empty( $limit['enabled'] ) ) {
            return PHP_INT_MAX;
        }

        // The filter Vigilante_Firewall::check_rate_limit() applies. Under
        // Attack mode lowers the limit with it, and on a network that works as
        // one, the only kind with a pass, the mode is on for every site.
        $requests = absint( apply_filters( 'vigilante_rate_limit_requests', absint( $limit['requests_per_minute'] ?? 0 ) ) );

        return max( 1, (int) floor( $requests / 4 ) );
    }

    /**
     * Note a 429 in the state of the pass, and say whether to wait and ask again
     *
     * The same site is asked up to LIMITED_TRIES times, so one that always
     * answers 429 does not stop the pass. When the next one asked answers 429
     * as well, the block is of the server and not of a site: the rest of the
     * pass asks for no more copies, because waiting for each site would leave
     * the cleanup of the others undone for days. The next pass asks again.
     *
     * @since 3.1.1
     *
     * @param array $state   State of the pass, by reference.
     * @param int   $blog_id Site that answered 429.
     * @return bool True to stop here and ask this site again later.
     */
    private static function wait_after_limit( &$state, $blog_id ) {
        if ( ! empty( $state['gave_up'] ) ) {
            $state['no_copies'] = true;

            if ( self::$activity_log ) {
                self::$activity_log->log(
                    'system',
                    'network_copies_stopped',
                    __( 'The network maintenance stopped asking for copies of the 404 page, because two sites in a row answered "too many requests" (429). The address of this server may be blocked. The cleanup of the sites goes on, and the next maintenance will ask for the copies again.', 'vigilante' ),
                    array( 'site_id' => $blog_id ),
                    'warning'
                );
            }

            return false;
        }

        $same           = isset( $state['limited_site'] ) && (int) $state['limited_site'] === $blog_id;
        $state['tries'] = $same ? (int) $state['tries'] + 1 : 1;

        $state['limited_site'] = $blog_id;

        if ( $state['tries'] >= self::LIMITED_TRIES ) {
            $state['gave_up'] = true;

            if ( self::$activity_log ) {
                self::$activity_log->log(
                    'system',
                    'network_copy_skipped',
                    sprintf(
                        /* translators: 1: address of a site of the network, 2: number of times */
                        __( 'The network maintenance could not renew the copy of the 404 page of %1$s: it answered "too many requests" (429) %2$d times. It goes on with the next site.', 'vigilante' ),
                        get_home_url( $blog_id ),
                        (int) $state['tries']
                    ),
                    array( 'site_id' => $blog_id ),
                    'warning'
                );
            }

            return false;
        }

        $state['wait_until'] = time() + self::LIMITED_WAIT;
        return true;
    }

    /**
     * Go through the sites, from the cursor, for about the time given
     *
     * A run also ends when it has asked for all the copies of the 404 page it
     * may ask for (copies_per_run()), and when a site answers one of them with
     * a 429: that site stays next, and is asked again after LIMITED_WAIT.
     *
     * @since 3.1.0
     *
     * @param float $seconds Seconds of work, 0 for no limit. The copies have theirs in any case.
     * @return string
     */
    private static function run( $seconds ) {
        if ( ! Vigilante_Settings::acquire_option_lock( self::LOCK, self::LOCK_TIMEOUT ) ) {
            return 'busy';
        }

        try {
            $deadline = $seconds > 0 ? microtime( true ) + $seconds : 0;
            $state    = self::get_state();

            if ( empty( $state['open'] ) ) {
                return 'done';
            }

            // The daily maintenance can call before the wait is over.
            $wait = isset( $state['wait_until'] ) ? (int) $state['wait_until'] - time() : 0;
            if ( $wait > 0 ) {
                self::schedule_next_run( $wait );
                return 'partial';
            }
            unset( $state['wait_until'] );

            $copies = 0;

            while ( true ) {
                $ids = self::next_sites( (int) $state['cursor'], self::BATCH );

                // Only IDs past the cursor: a batch that does not move it ends
                // the pass instead of reading the same sites again.
                $moved = false;
                foreach ( $ids as $blog_id ) {
                    if ( $blog_id <= (int) $state['cursor'] ) {
                        continue;
                    }

                    $answer = self::site_work( $blog_id, $copies, empty( $state['no_copies'] ) );

                    if ( 'full' === $answer ) {
                        self::save_state( $state );
                        self::schedule_next_run( MINUTE_IN_SECONDS );
                        return 'partial';
                    }

                    if ( 'limited' === $answer ) {
                        ++$copies;
                        if ( self::wait_after_limit( $state, $blog_id ) ) {
                            self::save_state( $state );
                            self::schedule_next_run( self::LIMITED_WAIT );
                            return 'partial';
                        }
                    } elseif ( 'asked' === $answer ) {
                        ++$copies;
                        unset( $state['gave_up'] );
                    }

                    $state['cursor'] = $blog_id;
                    $state['sites']  = (int) $state['sites'] + 1;
                    $moved           = true;

                    if ( $deadline && microtime( true ) > $deadline ) {
                        self::save_state( $state );
                        self::schedule_next_run( MINUTE_IN_SECONDS );
                        return 'partial';
                    }
                }

                if ( ! $ids || ! $moved ) {
                    $state['open']     = false;
                    $state['finished'] = time();
                    self::save_state( $state );
                    return 'done';
                }

                self::save_state( $state );
            }
        } finally {
            Vigilante_Settings::release_option_lock( self::LOCK );
        }
    }

    /**
     * The next sites of the installation, by ID, leaving out the main site of the main network
     *
     * @since 3.1.0
     *
     * @param int $after Last ID done.
     * @param int $limit How many.
     * @return int[]
     */
    private static function next_sites( $after, $limit ) {
        global $wpdb;

        $main = (int) get_main_site_id( (int) get_main_network_id() );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- a cursor over the sites table by ID, which get_sites() cannot express; read once per batch.
        $ids = $wpdb->get_col( $wpdb->prepare( "SELECT blog_id FROM {$wpdb->blogs} WHERE blog_id > %d AND blog_id <> %d AND deleted = 0 AND archived = '0' AND spam = 0 ORDER BY blog_id ASC LIMIT %d", $after, $main, $limit ) );

        return array_map( 'intval', (array) $ids );
    }

    /**
     * Schedule or drop this site's weekly Security Check to match the network setting
     *
     * The weekly Security Check stays on each site, because it probes that
     * site's own address. On a network where Vigilant is active for every
     * site only the main site's activation scheduled it, so the other sites
     * never ran it while the network setting said that each one did (G15 of
     * the 3.1.0 sketches). Only where Vigilant runs: anywhere else nobody
     * answers the event. The first run is spread over the week by the site
     * ID, so the sites of a network are not all probed in the same day.
     *
     * @since 3.1.0
     *
     * @param Vigilante_Settings $settings Settings of the current site.
     */
    private static function align_weekly_check( $settings ) {
        $hook     = 'vigilante_analyzer_weekly_scan';
        $analyzer = (array) $settings->get_section( 'security_analyzer' );
        $wanted   = ! isset( $analyzer['weekly_scan_enabled'] ) || ! empty( $analyzer['weekly_scan_enabled'] );
        $next     = wp_next_scheduled( $hook );

        if ( ! $wanted || ! self::vigilant_runs_here() ) {
            if ( $next ) {
                wp_unschedule_hook( $hook );
            }
            return;
        }

        if ( ! $next ) {
            wp_schedule_event( time() + DAY_IN_SECONDS + ( get_current_blog_id() % 7 ) * DAY_IN_SECONDS, 'weekly', $hook );
        }
    }

    /**
     * Whether Vigilant is active on the current site, for the whole network or on its own
     *
     * @since 3.1.0
     *
     * @return bool
     */
    private static function vigilant_runs_here() {
        if ( ! defined( 'VIGILANTE_PLUGIN_BASENAME' ) ) {
            return false;
        }

        // The network of that site, which is not always the current one.
        $site     = get_site();
        $sitewide = get_network_option( $site instanceof WP_Site ? (int) $site->network_id : null, 'active_sitewide_plugins', array() );
        if ( is_array( $sitewide ) && isset( $sitewide[ VIGILANTE_PLUGIN_BASENAME ] ) ) {
            return true;
        }

        return in_array( VIGILANTE_PLUGIN_BASENAME, (array) get_option( 'active_plugins', array() ), true );
    }

    /**
     * What one site needs from its daily maintenance
     *
     * @since 3.1.0
     *
     * @param int  $blog_id Site.
     * @param int  $copies  Copies of the 404 page this run has already asked for (since 3.1.1).
     * @param bool $ask     Whether to ask for the copy of this site, if it needs one (since 3.1.1).
     * @return string 'full' when the site needs a copy and the run may ask for no more: nothing was done, and the site
     *                is the first of the next run. Otherwise its work is done, and this is what came of the copy:
     *                'done', not asked for; 'asked'; or 'limited', answered with a 429 (since 3.1.1).
     */
    private static function site_work( $blog_id, $copies = 0, $ask = true ) {
        $answer = 'done';

        switch_to_blog( $blog_id );

        try {
            Vigilante_Settings::flush_stored_cache();

            $settings = new Vigilante_Settings();

            // The copy of the 404 page the hidden login serves, which changes
            // with the theme and expires after a week (B107, and Albert
            // Calzada's finding of 31 Oct 2026: on the subsites only their own
            // cron renewed it).
            // A subsite whose login screen is closed serves it too, with no
            // custom login URL of its own (3.1.0). Where Vigilant does not run,
            // nothing serves the copy or reads the header that keeps the
            // request from starting the tasks of the site (3.1.1).
            $login      = $settings->get_section( 'login_security' );
            $needs_copy = $ask && self::vigilant_runs_here() && method_exists( 'Vigilante_Login_Security', 'capture_not_found_copy' )
                && ( ( $settings->is_module_enabled( 'login_security' ) && ! empty( $login['custom_login_url'] ) )
                    || ( method_exists( 'Vigilante_Login_Security', 'subsite_login_closed' ) && Vigilante_Login_Security::subsite_login_closed( $blog_id ) ) );

            if ( $needs_copy && $copies >= self::copies_per_run( $settings ) ) {
                return 'full';
            }

            self::drop_subsite_tasks();

            $database = new Vigilante_Database();

            // A site where Vigilant never loaded has no tables to clean.
            if ( $database->table_present( $database->get_activity_log_table() ) ) {
                Vigilante_Activity_Log::cleanup_logs_of_current_site( $settings->get_section( 'activity_log' ), $database );
                $database->cleanup_expired_2fa_codes();
                $database->cleanup_expired_trusted_devices();
            }

            if ( $needs_copy ) {
                Vigilante_Login_Security::capture_not_found_copy();
                $answer = method_exists( 'Vigilante_Login_Security', 'capture_was_limited' ) && Vigilante_Login_Security::capture_was_limited() ? 'limited' : 'asked';
            }

            self::align_weekly_check( $settings );
        } finally {
            restore_current_blog();
            Vigilante_Settings::flush_stored_cache();
        }

        return $answer;
    }
}
