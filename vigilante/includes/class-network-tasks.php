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
     * Go through the sites, from the cursor, for about the time given
     *
     * @since 3.1.0
     *
     * @param float $seconds Seconds of work, 0 for no limit.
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

            while ( true ) {
                $ids = self::next_sites( (int) $state['cursor'], self::BATCH );

                // Only IDs past the cursor: a batch that does not move it ends
                // the pass instead of reading the same sites again.
                $moved = false;
                foreach ( $ids as $blog_id ) {
                    if ( $blog_id <= (int) $state['cursor'] ) {
                        continue;
                    }

                    self::site_work( $blog_id );
                    $state['cursor'] = $blog_id;
                    $state['sites']  = (int) $state['sites'] + 1;
                    $moved           = true;

                    if ( $deadline && microtime( true ) > $deadline ) {
                        self::save_state( $state );
                        if ( ! wp_next_scheduled( self::CONTINUE_HOOK ) ) {
                            wp_schedule_single_event( time() + MINUTE_IN_SECONDS, self::CONTINUE_HOOK );
                        }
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

        $sitewide = get_site_option( 'active_sitewide_plugins', array() );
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
     * @param int $blog_id Site.
     */
    private static function site_work( $blog_id ) {
        switch_to_blog( $blog_id );

        try {
            Vigilante_Settings::flush_stored_cache();
            self::drop_subsite_tasks();

            $settings = new Vigilante_Settings();
            $database = new Vigilante_Database();

            // A site where Vigilant never loaded has no tables to clean.
            if ( $database->table_present( $database->get_activity_log_table() ) ) {
                Vigilante_Activity_Log::cleanup_logs_of_current_site( $settings->get_section( 'activity_log' ), $database );
                $database->cleanup_expired_2fa_codes();
                $database->cleanup_expired_trusted_devices();
            }

            // The copy of the 404 page the hidden login serves, which changes
            // with the theme and expires after a week (B107, and Albert
            // Calzada's finding of 31 Oct 2026: on the subsites only their own
            // cron renewed it).
            // A subsite whose login screen is closed serves it too, with no
            // custom login URL of its own (3.1.0).
            $login = $settings->get_section( 'login_security' );
            if ( method_exists( 'Vigilante_Login_Security', 'capture_not_found_copy' )
                && ( ( $settings->is_module_enabled( 'login_security' ) && ! empty( $login['custom_login_url'] ) )
                    || ( method_exists( 'Vigilante_Login_Security', 'subsite_login_closed' ) && Vigilante_Login_Security::subsite_login_closed( $blog_id ) ) ) ) {
                Vigilante_Login_Security::capture_not_found_copy();
            }

            self::align_weekly_check( $settings );
        } finally {
            restore_current_blog();
            Vigilante_Settings::flush_stored_cache();
        }
    }
}
