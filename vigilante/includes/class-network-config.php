<?php
/**
 * Network configuration: the migration from one configuration per site
 *
 * @package Vigilante
 * @since   3.1.0
 */

// Prevent direct access
if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Class Vigilante_Network_Config
 *
 * Until 3.0.x every site of a network kept its own configuration, while the
 * files it is written to, the accounts and the login cookie belong to the whole
 * network. Since 3.1.0 a network has one configuration
 * (Vigilante_Settings::NETWORK_OPTION) and each site keeps only its per-site
 * settings (Vigilante_Settings::get_site_keys()). This class moves a network
 * from the first to the second, once per installation:
 *
 * - From the main site of the main network, on the first admin screen a
 *   network administrator opens after the update, or with
 *   `wp vigilante network-config migrate`. Never from admin-ajax.php, and never
 *   anonymously (the lesson of 2.11.10, see Vigilante_Admin::run_migrations()).
 * - The source is the main site's vigilante_options, which governed the shared
 *   files in 3.0.x. Every other site is read, never written: a subsite keeps its
 *   copy as it was, which is what makes going back to 3.0.x give each site its
 *   own configuration again.
 * - Two settings are taken from every site and not only from the main one, so
 *   the migration does not weaken any site: Redirect HTTP to HTTPS and Fix Mixed
 *   Content end up on for the network if any site had them on. Neither can take
 *   a site offline, because both only act on a site already served over HTTPS
 *   (class-https-enforcer.php).
 * - What each site had different from the main site is kept as a report, with
 *   no values (a login address or a list of addresses is not copied), and the
 *   settings that were stricter on a site, which it loses, apart.
 * - It works in batches with a cursor and under a lock taken with INSERT IGNORE
 *   (Vigilante_Settings::acquire_option_lock()), so it can stop at any point and
 *   carry on where it was, and two requests never run it at once.
 * - The network option is written last. Until it exists nothing reads it, and
 *   every site goes on as in 3.0.x (Vigilante_Settings::network_config_active()).
 *
 * @since 3.1.0
 */
class Vigilante_Network_Config {

    /**
     * Network option with the cursor, the counters and the report
     */
    const MIGRATION_OPTION = 'vigilante_network_migration';

    /**
     * Lock of the migration, a row of the main site's options table
     */
    const LOCK = 'vigilante_network_migration_lock';

    /**
     * Seconds after which a held lock counts as abandoned
     */
    const LOCK_TIMEOUT = 300;

    /**
     * Sites read per batch
     */
    const BATCH = 50;

    /**
     * Seconds of work per admin screen; WP-CLI has no limit
     */
    const ADMIN_SECONDS = 5;

    /**
     * Sites kept with their detail in the report; the rest are only counted
     */
    const REPORT_SITES_MAX = 1000;

    /**
     * User meta that marks an account whose sessions B134's closing already closed (B144)
     */
    const SESSIONS_MARK = 'vigilante_b134_sessions_closed';

    /**
     * Accounts read per batch by the closing of sessions
     */
    const USER_BATCH = 200;

    /**
     * Network option prefix that marks a site changed after the scan read it
     *
     * One row per site, so two requests that note two sites never overwrite
     * each other's mark.
     */
    const CHANGED_PREFIX = 'vigilante_migration_changed_';

    /**
     * Hook the migration where it may run
     *
     * @since 3.1.0
     */
    public static function register() {
        if ( ! is_multisite() ) {
            return;
        }

        // After Vigilante_Admin::run_migrations() (admin_init, 10), so the main
        // site's own copy is repaired by the per-site migrations before it is
        // taken as the source.
        add_action( 'admin_init', array( __CLASS__, 'maybe_run_from_admin' ), 20 );

        // A site that changes its settings after the scan read it, and before
        // the switch, is read again (first blind round of 3.1.0, phase 5: on
        // the admin passes, which can be days apart, it was left out of the
        // report while one that changed before its turn was in it).
        add_action( 'update_option_' . Vigilante_Settings::OPTION_NAME, array( __CLASS__, 'note_site_change' ), 10, 2 );
        add_action( 'add_option_' . Vigilante_Settings::OPTION_NAME, array( __CLASS__, 'note_site_added' ), 10, 2 );

        if ( defined( 'WP_CLI' ) && WP_CLI && class_exists( 'WP_CLI' ) ) {
            WP_CLI::add_command( 'vigilante network-config', 'Vigilante_Network_Config_Command' );
        }
    }

    /**
     * Run a pass on the first screens a network administrator opens
     *
     * @since 3.1.0
     */
    public static function maybe_run_from_admin() {
        if ( ! is_multisite() || wp_doing_ajax() || ! is_user_logged_in() ) {
            return;
        }

        if ( ! is_main_site() || ! is_main_network() || ! current_user_can( 'manage_network_options' ) ) {
            return;
        }

        self::check_main_copy();

        if ( ! Vigilante_Settings::network_config_active() ) {
            self::run( self::ADMIN_SECONDS );
        }
    }

    /**
     * update_option_vigilante_options: note a site the scan already read
     *
     * @since 3.1.0
     *
     * @param mixed $old_value What was stored.
     * @param mixed $value     What is stored now.
     */
    public static function note_site_change( $old_value, $value ) {
        self::note_changed_site( $old_value, $value );
    }

    /**
     * add_option_vigilante_options: same, for a site that had nothing stored
     *
     * @since 3.1.0
     *
     * @param string $option Option name.
     * @param mixed  $value  What is stored now.
     */
    public static function note_site_added( $option, $value ) {
        self::note_changed_site( array(), $value );
    }

    /**
     * Mark this site to be read again before the switch, if the scan read it
     *
     * Only while a migration is under way, only for a site the scan has passed
     * (one ahead of the cursor is read as it is), and only when its network
     * settings change: the per-site migrations that rewrite the option on the
     * first request after an update, without changing what it says, mark
     * nothing.
     *
     * @since 3.1.0
     *
     * @param mixed $old_value What was stored.
     * @param mixed $value     What is stored now.
     */
    private static function note_changed_site( $old_value, $value ) {
        if ( ! is_multisite() || Vigilante_Settings::network_config_active() ) {
            return;
        }

        $network_id = (int) get_main_network_id();
        $blog_id    = (int) get_current_blog_id();

        if ( (int) get_main_site_id( $network_id ) === $blog_id ) {
            return;
        }

        $state  = self::get_state();
        $status = isset( $state['status'] ) ? (string) $state['status'] : '';

        if ( ! in_array( $status, array( 'scan', 'sessions', 'switch' ), true ) || ( 'scan' === $status && $blog_id > (int) ( $state['cursor'] ?? 0 ) ) ) {
            return;
        }

        $before = Vigilante_Settings::fingerprint( Vigilante_Settings::normalize_network( is_array( $old_value ) ? $old_value : array() ) );
        $after  = Vigilante_Settings::fingerprint( Vigilante_Settings::normalize_network( is_array( $value ) ? $value : array() ) );

        if ( $before !== $after ) {
            add_network_option( $network_id, self::CHANGED_PREFIX . $blog_id, time() );
        }
    }

    /**
     * The sites marked by note_changed_site(), by ID
     *
     * @since 3.1.0
     *
     * @return int[]
     */
    private static function changed_sites() {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- the marks as stored right now, written by other requests; read once before the switch.
        $keys = $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT meta_key FROM {$wpdb->sitemeta} WHERE site_id = %d AND meta_key LIKE %s", (int) get_main_network_id(), $wpdb->esc_like( self::CHANGED_PREFIX ) . '%' ) );
        $ids  = array();

        foreach ( (array) $keys as $key ) {
            $id = absint( substr( (string) $key, strlen( self::CHANGED_PREFIX ) ) );
            if ( $id ) {
                $ids[ $id ] = $id;
            }
        }

        return array_values( $ids );
    }

    /**
     * Remove the marks of the given sites
     *
     * @since 3.1.0
     *
     * @param int[] $ids Site IDs.
     */
    private static function forget_changed_sites( $ids ) {
        foreach ( $ids as $id ) {
            delete_network_option( (int) get_main_network_id(), self::CHANGED_PREFIX . (int) $id );
        }
    }

    /**
     * Read again a site that changed after the scan read it
     *
     * What it says now is added to what was noted, never taken from it: a site
     * that relaxed a setting since then stays as it was read, so the report
     * may say more than there is, never less. Its other counts (sites read,
     * ignored files) were taken on the first read.
     *
     * @since 3.1.0
     *
     * @param int   $blog_id  Site ID.
     * @param array $main_eff Main site's network settings, merged with the defaults.
     * @param array $state    Migration state, by reference.
     */
    private static function rescan_site( $blog_id, $main_eff, &$state ) {
        $raw      = self::blog_raw( $blog_id );
        $raw      = is_array( $raw ) ? $raw : array();
        $site_eff = Vigilante_Settings::effective( Vigilante_Settings::normalize_network( $raw ) );

        foreach ( array_keys( $state['https'] ) as $key ) {
            if ( ! empty( $site_eff['security_headers'][ $key ] ) && empty( $state['https'][ $key ] ) ) {
                $state['https'][ $key ] = 1;
            }
        }

        if ( ! self::same_two_factor( $site_eff, $main_eff ) ) {
            $state['two_factor_all_equal'] = false;

            $demand = self::two_factor_demand( $site_eff );
            if ( $demand && self::demands_more( $demand, self::two_factor_demand( $main_eff ) )
                && ( isset( $state['report']['two_factor'][ $blog_id ] ) || count( $state['report']['two_factor'] ) < self::REPORT_SITES_MAX ) ) {
                $state['report']['two_factor'][ $blog_id ] = $demand;
            }
        }

        $differs  = self::differences( $main_eff, $site_eff );
        $stricter = array();

        foreach ( $differs as $path ) {
            if ( self::is_stricter( $path, $main_eff, $site_eff ) ) {
                $stricter[] = $path;
            }
        }

        if ( ! $differs ) {
            return;
        }

        $old = isset( $state['report']['sites'][ $blog_id ] ) && is_array( $state['report']['sites'][ $blog_id ] ) ? $state['report']['sites'][ $blog_id ] : null;

        if ( null === $old ) {
            // Beyond the cap it was counted, and stays counted, when first read.
            if ( count( $state['report']['sites'] ) >= self::REPORT_SITES_MAX ) {
                return;
            }

            ++$state['with_diffs'];
            if ( $stricter ) {
                ++$state['stricter_sites'];
            }
            $old = array( 'differs' => array(), 'stricter' => array() );
        } elseif ( $stricter && empty( $old['stricter'] ) ) {
            ++$state['stricter_sites'];
        }

        $all_stricter = array_values( array_unique( array_merge( isset( $old['stricter'] ) ? (array) $old['stricter'] : array(), $stricter ) ) );
        $entry        = array(
            'differs'  => array_values( array_diff( array_unique( array_merge( isset( $old['differs'] ) ? (array) $old['differs'] : array(), $differs ) ), $all_stricter ) ),
            'stricter' => $all_stricter,
        );

        if ( in_array( 'wp_hardening.xmlrpc_mode', $all_stricter, true )
            && ( ! empty( $old['xmlrpc_unsaved'] ) || in_array( 'wp_hardening.xmlrpc_mode', $stricter, true ) )
            && ! isset( $raw['wp_hardening']['xmlrpc_mode'] )
            && ! isset( $raw['login_security']['disable_xmlrpc'] )
            && ! isset( $raw['login_security']['disable_xmlrpc_pingback'] ) ) {
            $entry['xmlrpc_unsaved'] = true;
        }

        $state['report']['sites'][ $blog_id ] = $entry;
    }

    /**
     * Whether this request is in the place the migration runs from
     *
     * @since 3.1.0
     *
     * @return bool
     */
    public static function can_run_here() {
        return is_multisite() && is_main_site() && is_main_network();
    }

    /**
     * The migration state as stored
     *
     * @since 3.1.0
     *
     * @return array
     */
    public static function get_state() {
        if ( ! is_multisite() ) {
            return array();
        }

        $state = get_network_option( (int) get_main_network_id(), self::MIGRATION_OPTION, array() );

        return is_array( $state ) ? $state : array();
    }

    /**
     * Store the migration state
     *
     * @since 3.1.0
     *
     * @param array $state State.
     */
    private static function save_state( $state ) {
        update_network_option( (int) get_main_network_id(), self::MIGRATION_OPTION, $state );
    }

    /**
     * A state for a migration that starts now
     *
     * @since 3.1.0
     *
     * @param string $main_print Fingerprint of the main site's network settings.
     * @param string $reason     Why it starts: 'update' or 'main_changed'.
     * @return array
     */
    private static function fresh_state( $main_print, $reason = 'update' ) {
        return array(
            'status'         => 'scan',
            'reason'         => $reason,
            'version'        => defined( 'VIGILANTE_VERSION' ) ? VIGILANTE_VERSION : '',
            'started'        => time(),
            'finished'       => 0,
            'cursor'         => 0,
            'passes'         => 0,
            'main_print'     => $main_print,
            'scanned'        => 0,
            'without_option' => 0,
            'with_diffs'     => 0,
            'stricter_sites' => 0,
            'two_factor_all_equal' => true,
            'https'          => array(
                'redirect_http_to_https' => 0,
                'fix_mixed_content'      => 0,
            ),
            'sessions_cursor' => 0,
            'sessions_closed' => 0,
            'ignores'         => array(
                'files'   => array(),
                'hashes'  => array(),
                'dropped' => 0,
            ),
            'report'         => array(
                'sites'      => array(),
                'two_factor' => array(),
                'more_sites' => 0,
            ),
        );
    }

    /**
     * Run the migration, or the next part of it
     *
     * @since 3.1.0
     *
     * @param int|float $seconds Work for about this long; 0 for no limit.
     * @return string 'done', 'partial', 'busy' or 'not_here'.
     */
    public static function run( $seconds = 0 ) {
        if ( Vigilante_Settings::network_config_active() ) {
            self::mark_done_if_switched();
            return 'done';
        }

        if ( ! self::can_run_here() ) {
            return 'not_here';
        }

        if ( ! Vigilante_Settings::acquire_option_lock( self::LOCK, self::LOCK_TIMEOUT ) ) {
            return 'busy';
        }

        try {
            return self::run_locked( (float) $seconds );
        } finally {
            Vigilante_Settings::release_option_lock( self::LOCK );
        }
    }

    /**
     * The body of run(), with the lock held
     *
     * @since 3.1.0
     *
     * @param float $seconds Seconds of work, 0 for no limit.
     * @return string
     */
    private static function run_locked( $seconds ) {
        // Another request may have finished it between the check and the lock.
        Vigilante_Settings::flush_stored_cache();
        if ( Vigilante_Settings::network_config_active() ) {
            return 'done';
        }

        $deadline   = $seconds > 0 ? microtime( true ) + $seconds : 0;
        $main_raw   = Vigilante_Settings::get_site_raw( array() );
        $main_raw   = is_array( $main_raw ) ? $main_raw : array();
        $main_print = Vigilante_Settings::fingerprint( $main_raw );
        $state      = self::get_state();

        // A main site changed since the scan began is the source of a new scan:
        // what was compared would no longer be what the network gets.
        if ( empty( $state['status'] ) || 'done' === $state['status'] || ( isset( $state['main_print'] ) && $state['main_print'] !== $main_print ) ) {
            $carry = ( isset( $state['reason'] ) && 'done' !== ( $state['status'] ?? '' ) ) ? $state : array();
            $state = self::fresh_state( $main_print, isset( $carry['reason'] ) ? $carry['reason'] : 'update' );

            // A scan from the start reads every site as it is now.
            self::forget_changed_sites( self::changed_sites() );

            foreach ( array( 'two_factor_was', 'two_factor_before' ) as $key ) {
                if ( isset( $carry[ $key ] ) ) {
                    $state[ $key ] = $carry[ $key ];
                }
            }
        }

        ++$state['passes'];

        $main_net = Vigilante_Settings::normalize_network( $main_raw );
        $main_eff = Vigilante_Settings::effective( $main_net );

        while ( 'scan' === $state['status'] ) {
            $ids = self::next_sites( (int) $state['cursor'], self::BATCH );

            if ( ! $ids ) {
                $state['status'] = 'sessions';
                break;
            }

            // Only IDs past the cursor, in order. A batch that does not move the
            // cursor forward ends the scan instead of reading the same sites
            // again: a cursor that never moves would be a loop with no end.
            $moved = false;
            foreach ( $ids as $blog_id ) {
                if ( $blog_id <= (int) $state['cursor'] ) {
                    continue;
                }
                self::scan_site( $blog_id, $main_eff, $state );
                $state['cursor'] = $blog_id;
                $moved           = true;
            }

            if ( ! $moved ) {
                $state['status'] = 'sessions';
                break;
            }

            self::save_state( $state );

            // A pass with no time limit (WP-CLI) can last longer than the
            // lock's timeout on a very large network: while it is alive it
            // keeps the lock fresh, so no other request takes it as abandoned
            // (first blind round of 3.1.0, phase 5).
            Vigilante_Settings::refresh_option_lock( self::LOCK );

            if ( $deadline && microtime( true ) > $deadline ) {
                return 'partial';
            }
        }

        /*
         * B144 (PLAN 4.5): close, once for the whole network, the sessions of
         * the accounts that have to use the authenticator app and have not set
         * it up. Before the switch, because it has to ask each site's two factor
         * policy while those are still the ones in force.
         */
        while ( 'sessions' === $state['status'] ) {
            $after = (int) ( $state['sessions_cursor'] ?? 0 );
            $ids   = self::next_session_holders( $after, self::USER_BATCH );

            if ( ! $ids ) {
                $state['status'] = 'switch';
                break;
            }

            $moved = false;
            foreach ( $ids as $user_id ) {
                if ( $user_id <= (int) ( $state['sessions_cursor'] ?? 0 ) ) {
                    continue;
                }
                if ( self::close_sessions_once( $user_id ) ) {
                    $state['sessions_closed'] = (int) ( $state['sessions_closed'] ?? 0 ) + 1;
                }
                $state['sessions_cursor'] = $user_id;
                $moved                    = true;
            }

            if ( ! $moved ) {
                $state['status'] = 'switch';
                break;
            }

            self::save_state( $state );

            // A pass with no time limit (WP-CLI) can last longer than the
            // lock's timeout on a very large network: while it is alive it
            // keeps the lock fresh, so no other request takes it as abandoned
            // (first blind round of 3.1.0, phase 5).
            Vigilante_Settings::refresh_option_lock( self::LOCK );

            if ( $deadline && microtime( true ) > $deadline ) {
                return 'partial';
            }
        }

        if ( 'switch' === $state['status'] && ! empty( $state['sessions_closed'] ) && empty( $state['sessions_logged'] ) ) {
            self::log_sessions_closed( (int) $state['sessions_closed'] );
            $state['sessions_logged'] = true;
            self::save_state( $state );
        }

        if ( 'switch' === $state['status'] ) {
            // The main site may have changed while this pass read the network,
            // and the network is made from the copy read when it began. Read
            // again, from its table: a different network part starts the scan
            // over at the next pass, as a change between passes does, and its
            // own keys go with the switch as they are now. Until the first
            // blind round of 3.1.0 a change made during the last pass (the
            // only one under WP-CLI) was lost from the network and from the
            // main site's copy.
            $now_raw = self::blog_raw( get_current_blog_id() );
            $now_raw = is_array( $now_raw ) ? $now_raw : array();

            $changed = self::changed_sites();
            foreach ( $changed as $changed_id ) {
                if ( get_site( $changed_id ) ) {
                    self::rescan_site( $changed_id, $main_eff, $state );
                }
            }

            if ( Vigilante_Settings::fingerprint( $now_raw ) !== $main_print ) {
                return 'partial';
            }

            self::switch_to_network( $now_raw, $main_net, $state );
            self::forget_changed_sites( $changed );
        }

        return 'done';
    }

    /**
     * The next sites to read, by ID, leaving out the main site of the main network
     *
     * By ID and not by offset, so a site created or deleted in the middle does
     * not make the cursor skip or repeat one. Every network of the
     * installation, because the configuration is the installation's.
     *
     * @since 3.1.0
     *
     * @param int $after Last ID read.
     * @param int $limit How many.
     * @return int[]
     */
    private static function next_sites( $after, $limit ) {
        global $wpdb;

        $main = (int) get_main_site_id( get_main_network_id() );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- a cursor over the sites table by ID, which get_sites() cannot express; read once per batch.
        $ids = $wpdb->get_col( $wpdb->prepare( "SELECT blog_id FROM {$wpdb->blogs} WHERE blog_id > %d AND blog_id <> %d ORDER BY blog_id ASC LIMIT %d", $after, $main, $limit ) );

        return array_map( 'intval', (array) $ids );
    }

    /**
     * Another site's vigilante_options, read from its table without switching to it
     *
     * switch_to_blog() plus get_option() loads every autoloaded option of the
     * site into the cache, and keeps it there for the rest of the request; on a
     * large network that is the memory of all of them. One row is all this
     * needs. The value is unserialized as get_option() would.
     *
     * @since 3.1.0
     *
     * @param int $blog_id Site ID.
     * @return mixed False when the site has no vigilante_options (or no options table).
     */
    private static function blog_raw( $blog_id ) {
        global $wpdb;

        $table    = $wpdb->get_blog_prefix( $blog_id ) . 'options';
        $suppress = $wpdb->suppress_errors( true );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.NotPrepared -- one row of another site's options table, named with %i (WordPress 6.2+, the plugin's minimum); read once by the migration.
        $value = $wpdb->get_var( $wpdb->prepare( 'SELECT option_value FROM %i WHERE option_name = %s LIMIT 1', $table, Vigilante_Settings::OPTION_NAME ) );

        $wpdb->suppress_errors( $suppress );

        return null === $value ? false : maybe_unserialize( $value );
    }

    /**
     * Another site's option, read from its table without switching to it
     *
     * Same as blog_raw(), for the options of File Integrity.
     *
     * @since 3.1.0
     *
     * @param int    $blog_id Site ID.
     * @param string $name    Option name.
     * @return mixed False when the site does not have it.
     */
    private static function blog_option( $blog_id, $name ) {
        global $wpdb;

        $table    = $wpdb->get_blog_prefix( $blog_id ) . 'options';
        $suppress = $wpdb->suppress_errors( true );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.NotPrepared -- one row of another site's options table, named with %i (WordPress 6.2+, the plugin's minimum); read once by the migration.
        $value = $wpdb->get_var( $wpdb->prepare( 'SELECT option_value FROM %i WHERE option_name = %s LIMIT 1', $table, $name ) );

        $wpdb->suppress_errors( $suppress );

        return null === $value ? false : maybe_unserialize( $value );
    }

    /**
     * Keep, of a site's ignore list, what is in its own uploads (#78, PLAN 4.2)
     *
     * On a network that works as one the ignore list is the network's, and a
     * site administrator may only ignore what is in the site's own uploads.
     * What a subsite ignored there in 3.0.x goes to the network list; the rest
     * (a core file, a plugin, the root, another site's uploads) is not that
     * site's to silence for everyone, so it is left out, never merged, and
     * counted for the report. The subsite's own list stays as it was, for going
     * back to 3.0.x.
     *
     * A site whose uploads are not in the default place (an upload_path of
     * its own) keeps nothing, because which of its entries are its own cannot
     * be told from here.
     *
     * @since 3.1.0
     *
     * @param int   $blog_id Site ID.
     * @param array $state   Migration state, by reference.
     */
    private static function collect_ignores( $blog_id, &$state ) {
        $files = self::blog_option( $blog_id, 'vigilante_ignored_files' );

        if ( ! is_array( $files ) || ! $files ) {
            return;
        }

        $hashes  = self::blog_option( $blog_id, 'vigilante_ignored_hashes' );
        $hashes  = is_array( $hashes ) ? $hashes : array();
        $custom  = self::blog_option( $blog_id, 'upload_path' );
        $content = wp_normalize_path( WP_CONTENT_DIR );
        $root    = wp_normalize_path( ABSPATH );
        $base    = 0 === strpos( $content, $root ) ? ltrim( substr( $content, strlen( $root ) ), '/' ) : 'wp-content';
        $prefix  = ( is_string( $custom ) && '' !== $custom ) ? '' : $base . '/uploads/sites/' . (int) $blog_id . '/';

        if ( ! isset( $state['ignores'] ) || ! is_array( $state['ignores'] ) ) {
            $state['ignores'] = array(
                'files'   => array(),
                'hashes'  => array(),
                'dropped' => 0,
            );
        }

        foreach ( $files as $file ) {
            $file = (string) $file;

            if ( '' !== $prefix && 0 === strpos( $file, $prefix ) ) {
                $state['ignores']['files'][] = $file;
                if ( isset( $hashes[ $file ] ) ) {
                    $state['ignores']['hashes'][ $file ] = (string) $hashes[ $file ];
                }
            } else {
                ++$state['ignores']['dropped'];
            }
        }
    }

    /**
     * The report line about the ignored files of subsites that were not kept
     *
     * collect_ignores() keeps what each subsite ignored inside its own
     * uploads and drops the rest, because silencing a plugin, core or the
     * root for the whole network is not one site's call. The plan says it is
     * dropped with a warning: this is the warning, for the report of the
     * migration (R2), which shows it only when something was dropped. It
     * carries the count and no paths, because the report keeps no values.
     * Text approved by Fernando on 19 Nov 2026 (F3 of the 3.1.0 mockups).
     *
     * @since 3.1.0
     *
     * @param array|null $state Migration state; the stored one when null.
     * @return string The line, or '' when nothing was dropped.
     */
    public static function dropped_ignores_line( $state = null ) {
        if ( null === $state ) {
            $state = self::get_state();
        }

        $dropped = ( is_array( $state ) && isset( $state['ignores']['dropped'] ) ) ? (int) $state['ignores']['dropped'] : 0;

        if ( $dropped < 1 ) {
            return '';
        }

        return sprintf(
            /* translators: %d: number of files */
            _n(
                '%d file that a subsite ignored was not kept: it is outside that site\'s own uploads, and on a network only a network administrator ignores those.',
                '%d files that subsites ignored were not kept: they are outside each site\'s own uploads, and on a network only a network administrator ignores those.',
                $dropped,
                'vigilante'
            ),
            $dropped
        );
    }

    /**
     * Give the network what the main site's scan kept (#78, PLAN 4.2)
     *
     * The main site scanned the whole installation in 3.0.x too, so its
     * results, their date and its record of closed plugins become the
     * network's. Its ignore list becomes the network's, with what each subsite
     * ignored in its own uploads (collect_ignores()), the main site's
     * fingerprint winning for a path both had. The main site's own options are
     * left as they are, for going back to 3.0.x.
     *
     * @since 3.1.0
     *
     * @param array $state Migration state.
     */
    private static function move_task_options( $state ) {
        $network_id = (int) get_main_network_id();

        // The state of the self-protection check too (PLAN 4.1): the main site's
        // becomes the network's, and the other sites' are left and no longer read.
        // And Under Attack's, which hardens the network settings (3.4). And the
        // folders too large to be checked whole, which the rows say (B168, 3.2.1).
        foreach ( array( 'vigilante_last_integrity_results', 'vigilante_last_integrity_scan', 'vigilante_update_leftovers_kept', 'vigilante_integrity_folders_cut', 'vigilante_plugin_status_state', 'vigilante_plugin_status_last_check', 'vigilante_ignored_closed_plugins', 'vigilante_self_integrity_state', 'vigilante_under_attack_mode' ) as $name ) {
            $value = get_option( $name, null );

            if ( null === $value ) {
                delete_network_option( $network_id, $name );
            } else {
                update_network_option( $network_id, $name, $value );
            }
        }

        $ignores = ( isset( $state['ignores'] ) && is_array( $state['ignores'] ) ) ? $state['ignores'] : array();
        $files   = get_option( 'vigilante_ignored_files', array() );
        $hashes  = get_option( 'vigilante_ignored_hashes', array() );
        $files   = array_values( array_unique( array_merge( is_array( $files ) ? $files : array(), isset( $ignores['files'] ) ? (array) $ignores['files'] : array() ) ) );
        $hashes  = array_merge( isset( $ignores['hashes'] ) ? (array) $ignores['hashes'] : array(), is_array( $hashes ) ? $hashes : array() );

        /*
         * Never Vigilant's own files. Nothing can add them since 3.0.0, and the
         * 3.0.0 step of Vigilante_Admin::run_migrations() takes the ones a
         * 2.x install left out of the site's own list, but a network that jumps
         * from 2.x and is migrated with WP-CLI before anybody opens a screen
         * copied them here first, and self-protection reads this list: the
         * check of those files was silenced for good (blind round on
         * self-protection, 3.1.0 phase 5, medium).
         */
        if ( ! class_exists( 'Vigilante_Self_Integrity' ) && defined( 'VIGILANTE_INCLUDES_DIR' ) ) {
            require_once VIGILANTE_INCLUDES_DIR . 'class-self-integrity.php';
        }
        $files = array_values(
            array_filter(
                $files,
                function ( $file ) {
                    return ! Vigilante_Self_Integrity::is_own_file_path( (string) $file );
                }
            )
        );
        foreach ( array_keys( $hashes ) as $file ) {
            if ( Vigilante_Self_Integrity::is_own_file_path( (string) $file ) ) {
                unset( $hashes[ $file ] );
            }
        }

        update_network_option( $network_id, 'vigilante_ignored_files', $files );
        update_network_option( $network_id, 'vigilante_ignored_hashes', $hashes );
    }

    /**
     * Compare one site with the main site and note what it has different
     *
     * @since 3.1.0
     *
     * @param int   $blog_id  Site ID.
     * @param array $main_eff Main site's network settings, merged with the defaults.
     * @param array $state    Migration state, by reference.
     */
    private static function scan_site( $blog_id, $main_eff, &$state ) {
        $raw = self::blog_raw( $blog_id );

        ++$state['scanned'];

        self::collect_ignores( $blog_id, $state );

        if ( ! is_array( $raw ) ) {
            ++$state['without_option'];
            $raw = array();
        }

        // As 3.0.x read it, what the site stored over the defaults, and
        // validated like the main site's, so a value stored as '1' and one
        // stored as true are not told apart.
        $site_eff = Vigilante_Settings::effective( Vigilante_Settings::normalize_network( $raw ) );

        foreach ( array_keys( $state['https'] ) as $key ) {
            if ( ! empty( $site_eff['security_headers'][ $key ] ) ) {
                ++$state['https'][ $key ];
            }
        }

        if ( ! self::same_two_factor( $site_eff, $main_eff ) ) {
            $state['two_factor_all_equal'] = false;

            $demand = self::two_factor_demand( $site_eff );
            if ( $demand && self::demands_more( $demand, self::two_factor_demand( $main_eff ) ) && count( $state['report']['two_factor'] ) < self::REPORT_SITES_MAX ) {
                $state['report']['two_factor'][ $blog_id ] = $demand;
            }
        }

        $differs  = self::differences( $main_eff, $site_eff );
        $stricter = array();

        foreach ( $differs as $path ) {
            if ( self::is_stricter( $path, $main_eff, $site_eff ) ) {
                $stricter[] = $path;
            }
        }

        if ( ! $differs ) {
            return;
        }

        ++$state['with_diffs'];
        if ( $stricter ) {
            ++$state['stricter_sites'];
        }

        if ( count( $state['report']['sites'] ) >= self::REPORT_SITES_MAX ) {
            ++$state['report']['more_sites'];
            return;
        }

        $entry = array(
            'differs'  => array_values( array_diff( $differs, $stricter ) ),
            'stricter' => $stricter,
        );

        // XML-RPC blocked whole only because the site never saved the setting:
        // nobody chose it there, and the network takes the main site's choice
        // (decision 22). The report says so apart (R2).
        if ( in_array( 'wp_hardening.xmlrpc_mode', $stricter, true )
            && ! isset( $raw['wp_hardening']['xmlrpc_mode'] )
            && ! isset( $raw['login_security']['disable_xmlrpc'] )
            && ! isset( $raw['login_security']['disable_xmlrpc_pingback'] ) ) {
            $entry['xmlrpc_unsaved'] = true;
        }

        $state['report']['sites'][ $blog_id ] = $entry;
    }

    /**
     * Network settings that differ between the main site and another site
     *
     * Leaves out what the report tells apart: two factor (its own block, and
     * nothing of it is lost until it is confirmed), Redirect HTTP to HTTPS and
     * Fix Mixed Content (taken from every site), and the per-site settings. The
     * XML-RPC setting is compared as it is resolved, because a site that never
     * stored it blocks XML-RPC whole (Vigilante_Comment_Security::resolve_xmlrpc_mode()).
     *
     * @since 3.1.0
     *
     * @param array $main_eff Main site.
     * @param array $site_eff Other site.
     * @return string[] Dotted paths.
     */
    private static function differences( $main_eff, $site_eff ) {
        $skip = array(
            'security_headers.redirect_http_to_https',
            'security_headers.fix_mixed_content',
            'wp_hardening.xmlrpc_mode',
            'login_security.disable_xmlrpc',
            'login_security.disable_xmlrpc_pingback',
        );

        $paths = array();

        foreach ( Vigilante_Settings::changed_paths( $main_eff, $site_eff ) as $path ) {
            if ( in_array( $path, $skip, true ) || 0 === strpos( $path, 'login_security.two_factor' ) ) {
                continue;
            }
            $paths[] = $path;
        }

        if ( self::xmlrpc_mode( $main_eff ) !== self::xmlrpc_mode( $site_eff ) ) {
            $paths[] = 'wp_hardening.xmlrpc_mode';
        }

        return $paths;
    }

    /**
     * The XML-RPC mode a configuration resolves to (as resolve_xmlrpc_mode())
     *
     * @since 3.1.0
     *
     * @param array $eff Configuration merged with the defaults.
     * @return string
     */
    private static function xmlrpc_mode( $eff ) {
        $mode = isset( $eff['wp_hardening']['xmlrpc_mode'] ) ? (string) $eff['wp_hardening']['xmlrpc_mode'] : '';

        if ( in_array( $mode, array( 'full', 'pingback', 'none' ), true ) ) {
            return $mode;
        }

        $login = isset( $eff['login_security'] ) && is_array( $eff['login_security'] ) ? $eff['login_security'] : array();

        if ( array_key_exists( 'disable_xmlrpc', $login ) || array_key_exists( 'disable_xmlrpc_pingback', $login ) ) {
            if ( ! empty( $login['disable_xmlrpc'] ) ) {
                return 'full';
            }
            return ! empty( $login['disable_xmlrpc_pingback'] ) ? 'pingback' : 'none';
        }

        return 'full';
    }

    /**
     * Whether a setting was stricter on the other site than on the main site
     *
     * Only for the report: a setting this cannot rank is reported as different,
     * which is the honest answer. The direction of each kind of setting:
     *
     * - A switch is stricter on, except the ones that open something up when
     *   on (report only, remembering devices, excluding administrators from the
     *   session limit, the REST compatibility exceptions, resending
     *   verification) and a few that are not about protection at all.
     * - A number is stricter lower or higher depending on what it counts.
     * - A choice is stricter further along its own scale.
     * - A list is stricter when it strictly contains the other (roles that are
     *   asked more, endpoints protected) or is strictly contained in it (users
     *   excluded, endpoints left public, paths not scanned).
     *
     * @since 3.1.0
     *
     * @param string $path     Dotted path.
     * @param array  $main_eff Main site.
     * @param array  $site_eff Other site.
     * @return bool
     */
    private static function is_stricter( $path, $main_eff, $site_eff ) {
        if ( 'wp_hardening.xmlrpc_mode' === $path ) {
            return self::rank( array( 'none', 'pingback', 'full' ), self::xmlrpc_mode( $site_eff ), self::xmlrpc_mode( $main_eff ) );
        }

        $found = false;
        $main  = self::value_at( $main_eff, $path, $found );
        $site  = self::value_at( $site_eff, $path, $found );

        $neutral = array(
            'wp_hardening.disable_wp_cron',
            'wp_hardening.close_old_comments',
            'user_security.session_management.show_in_profile',
            'login_security.notify_on_login_url_change',
            'audit_alerts.threshold.window',
        );
        $off_is_stricter = array(
            'security_headers.csp.report_only',
            'user_security.session_limits.exclude_admins',
            'user_security.email_verification.allow_resend',
            'rest_api_security.plugin_compatibility.*',
        );
        $lower_is_stricter = array(
            'login_security.max_attempts',
            'firewall.rate_limiting.requests_per_minute',
            'user_security.session_limits.max_sessions',
            'user_security.password_expiration.expire_days',
            'user_security.email_verification.token_expiry_hours',
            'user_security.email_verification.auto_delete_days',
            'wp_hardening.close_comments_after_days',
            'audit_alerts.cooldown_minutes',
        );
        $higher_is_stricter = array(
            'login_security.lockout_duration',
            'login_security.max_lockout_duration',
            'firewall.rate_limiting.block_duration',
            'firewall.rate_limiting.max_block_duration',
            'user_security.min_password_length',
            'user_security.password_expiration.password_history',
            'security_headers.hsts.max_age',
            'activity_log.retention_days',
            'activity_log.max_entries',
        );
        $scales = array(
            'rest_api_security.mode'           => array( 'open', 'selective', 'authenticated_only' ),
            'security_headers.x_frame_options' => array( '', 'SAMEORIGIN', 'DENY' ),
            'file_integrity.scan_frequency'    => array( 'weekly', 'daily' ),
            'audit_alerts.immediate.min_severity' => array( 'critical', 'warning' ),
        );
        $more_is_stricter = array(
            'rest_api_security.protected_endpoints',
            'user_security.insecure_usernames',
            'user_security.password_expiration.affected_roles',
            'user_security.registration_approval.affected_roles',
            'activity_log.tracked_options',
        );
        $fewer_is_stricter = array(
            'rest_api_security.allowed_public_endpoints',
            'firewall.allowed_http_methods',
            'file_integrity.excluded_paths',
            'file_integrity.excluded_extensions',
            'user_security.password_expiration.excluded_users',
            'activity_log.excluded_users',
        );

        if ( self::matches( $path, $neutral ) ) {
            return false;
        }

        if ( 'user_security.password_policy.affected_roles' === $path ) {
            // Empty means every role.
            if ( array() === (array) $main ) {
                return false;
            }
            return array() === (array) $site || self::strictly_contains( (array) $site, (array) $main );
        }

        if ( 0 === strpos( $path, 'audit_alerts.threshold.categories.' ) ) {
            // 0 switches the category off; otherwise fewer events is stricter.
            $main = (int) $main;
            $site = (int) $site;
            return $site > 0 && ( 0 === $main || $site < $main );
        }

        if ( isset( $scales[ $path ] ) ) {
            return self::rank( $scales[ $path ], (string) $site, (string) $main );
        }

        if ( is_bool( $site ) && is_bool( $main ) ) {
            return self::matches( $path, $off_is_stricter ) ? ( ! $site && $main ) : ( $site && ! $main );
        }

        if ( is_numeric( $site ) && is_numeric( $main ) ) {
            if ( self::matches( $path, $lower_is_stricter ) ) {
                return (float) $site < (float) $main;
            }
            if ( self::matches( $path, $higher_is_stricter ) ) {
                return (float) $site > (float) $main;
            }
            return false;
        }

        if ( is_array( $site ) && is_array( $main ) ) {
            if ( self::matches( $path, $more_is_stricter ) ) {
                return self::strictly_contains( $site, $main );
            }
            if ( self::matches( $path, $fewer_is_stricter ) ) {
                return self::strictly_contains( $main, $site );
            }
        }

        return false;
    }

    /**
     * Whether a path matches one of a list of paths, where a trailing * is a wildcard
     *
     * @since 3.1.0
     *
     * @param string   $path     Path.
     * @param string[] $patterns Patterns.
     * @return bool
     */
    private static function matches( $path, $patterns ) {
        foreach ( $patterns as $pattern ) {
            if ( $path === $pattern || ( '*' === substr( $pattern, -1 ) && 0 === strpos( $path, substr( $pattern, 0, -1 ) ) ) ) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether $value is further along a scale than $other
     *
     * @since 3.1.0
     *
     * @param string[] $scale Values from least to most strict.
     * @param string   $value One value.
     * @param string   $other The other.
     * @return bool
     */
    private static function rank( $scale, $value, $other ) {
        $a = array_search( $value, $scale, true );
        $b = array_search( $other, $scale, true );

        return false !== $a && false !== $b && $a > $b;
    }

    /**
     * Whether a list has every entry of another and at least one more
     *
     * @since 3.1.0
     *
     * @param array $big   List.
     * @param array $small List.
     * @return bool
     */
    private static function strictly_contains( $big, $small ) {
        $big   = array_map( 'strval', array_filter( $big, 'is_scalar' ) );
        $small = array_map( 'strval', array_filter( $small, 'is_scalar' ) );

        return ! array_diff( $small, $big ) && (bool) array_diff( $big, $small );
    }

    /**
     * The value at a dotted path
     *
     * @since 3.1.0
     *
     * @param array  $tree  Tree.
     * @param string $path  Dotted path.
     * @param bool   $found Set to whether it exists.
     * @return mixed
     */
    private static function value_at( $tree, $path, &$found ) {
        $found = false;

        foreach ( explode( '.', $path ) as $key ) {
            if ( ! is_array( $tree ) || ! array_key_exists( $key, $tree ) ) {
                return null;
            }
            $tree = $tree[ $key ];
        }

        $found = true;
        return $tree;
    }

    /**
     * Whether two configurations ask exactly the same second factor
     *
     * @since 3.1.0
     *
     * @param array $a Configuration merged with the defaults.
     * @param array $b The other.
     * @return bool
     */
    private static function same_two_factor( $a, $b ) {
        return ! empty( $a['modules']['login_security'] ) === ! empty( $b['modules']['login_security'] )
            && ( $a['login_security']['two_factor'] ?? array() ) == ( $b['login_security']['two_factor'] ?? array() ); // phpcs:ignore Universal.Operators.StrictComparisons.LooseEqual -- same settings in any key order.
    }

    /**
     * What a configuration asks of its accounts as a second factor, without values that identify anyone
     *
     * @since 3.1.0
     *
     * @param array $eff Configuration merged with the defaults.
     * @return array|null Method and roles, or null when it asks for nothing.
     */
    private static function two_factor_demand( $eff ) {
        $tf = ( isset( $eff['login_security']['two_factor'] ) && is_array( $eff['login_security']['two_factor'] ) ) ? $eff['login_security']['two_factor'] : array();

        if ( empty( $eff['modules']['login_security'] ) || empty( $tf['enabled'] ) ) {
            return null;
        }

        $method = isset( $tf['method'] ) && in_array( $tf['method'], array( 'email', 'totp' ), true ) ? $tf['method'] : 'email';
        $roles  = isset( $tf['enforced_roles'] ) ? array_values( array_map( 'sanitize_key', array_filter( (array) $tf['enforced_roles'], 'is_scalar' ) ) ) : array( 'administrator', 'editor' );

        // Who is excluded, not how many: a site that excluded account 9 and not
        // account 5 asked more of account 5 than a main site that excluded
        // only account 5, with the same count (first blind round of phase 5).
        $excluded = isset( $tf['excluded_users'] ) ? array_values( array_unique( array_filter( array_map( 'absint', array_filter( (array) $tf['excluded_users'], 'is_scalar' ) ) ) ) ) : array();
        sort( $excluded );

        return array(
            'method'   => $method,
            'roles'    => $roles,
            'excluded' => $excluded,
        );
    }

    /**
     * Whether one second factor demand asks more than another
     *
     * @since 3.1.0
     *
     * @param array      $site Demand of the other site.
     * @param array|null $main Demand of the main site.
     * @return bool
     */
    private static function demands_more( $site, $main ) {
        if ( ! $main ) {
            return true;
        }

        return ( 'totp' === $site['method'] && 'email' === $main['method'] )
            || (bool) array_diff( $site['roles'], $main['roles'] )
            || (bool) array_diff( (array) $main['excluded'], (array) $site['excluded'] );
    }

    /**
     * The next accounts with sessions stored, by ID
     *
     * Only accounts that have sessions can have any to close, and the
     * session_tokens meta is where core keeps them on every network
     * (WP_User_Meta_Session_Tokens). By ID, so the cursor never skips or
     * repeats one, and with no cap: the per-site step of 3.0.14 looked at the
     * first 2,000 accounts of each site and no further.
     *
     * @since 3.1.0
     *
     * @param int $after Last ID read.
     * @param int $limit How many.
     * @return int[]
     */
    private static function next_session_holders( $after, $limit ) {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- a cursor by user ID over the accounts that have sessions, which WP_User_Query cannot express; read once per batch by the migration.
        $ids = $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT user_id FROM {$wpdb->usermeta} WHERE meta_key = 'session_tokens' AND user_id > %d ORDER BY user_id ASC LIMIT %d", $after, $limit ) );

        return array_map( 'intval', (array) $ids );
    }

    /**
     * Close the sessions of one account, once, if B134's closing applies to it (B144)
     *
     * In 3.0.14 each site closed, on its own migration, the sessions of its
     * members that had to use the authenticator app and had not set it up. The
     * sessions belong to the account and not to a site, so an account that was
     * a member of several sites lost them once per site, days or weeks apart
     * (reported by Albert Calzada on 19 Nov 2026). Here it is asked once for
     * the whole network, the way the login asks (who requires a second factor
     * of the account, whether every site that asks wants an app, and whether
     * it has an enrolment anywhere), and the account is marked when its
     * sessions are closed, so no later pass closes them again. The
     * administrator who runs it keeps the session in use, as in 3.0.14.
     *
     * An account the per-site step of 3.0.14 already closed carries no mark,
     * so it loses its sessions once more here, and logs in again with the
     * emailed code: the one extra closing the plan accepts, against closing
     * too few (PLAN 4.5, decided by Fernando on 19 Nov 2026).
     *
     * @since 3.1.0
     *
     * @param int $user_id Account.
     * @return bool Whether its sessions were closed.
     */
    private static function close_sessions_once( $user_id ) {
        if ( get_user_meta( $user_id, self::SESSIONS_MARK, true ) ) {
            return false;
        }

        $user = get_userdata( $user_id );
        if ( ! $user ) {
            return false;
        }

        if ( ! Vigilante_Settings::two_factor_required_for( $user ) || ! Vigilante_Settings::two_factor_app_setup_due( $user ) ) {
            return false;
        }

        $database = new Vigilante_Database();
        $row      = $database->get_totp_data( $user_id );
        if ( $row && ! empty( $row['is_configured'] ) ) {
            return false;
        }

        $sessions = WP_Session_Tokens::get_instance( $user_id );
        if ( ! $sessions->get_all() ) {
            return false;
        }

        $keep = ( get_current_user_id() === (int) $user_id ) ? wp_get_session_token() : '';
        if ( '' !== $keep ) {
            $sessions->destroy_others( $keep );
        } else {
            $sessions->destroy_all();
        }

        update_user_meta( $user_id, self::SESSIONS_MARK, time() );

        return true;
    }

    /**
     * Whether Vigilant is active on the main site of the main network, for the whole network or for that site
     *
     * Where it is, the migration of the network configuration runs there and
     * does the network work (the closing of sessions of B144 among it); where
     * it is not, each site goes on as in 3.0.x (PLAN 5, step 2).
     *
     * @since 3.1.0
     *
     * @return bool
     */
    public static function active_on_main_site() {
        if ( ! is_multisite() ) {
            return false;
        }

        static $on_main = null;

        $basename = defined( 'VIGILANTE_PLUGIN_BASENAME' ) ? VIGILANTE_PLUGIN_BASENAME : 'vigilante/vigilante.php';
        $network  = (int) get_main_network_id();
        $sitewide = get_network_option( $network, 'active_sitewide_plugins', array() );

        if ( is_array( $sitewide ) && isset( $sitewide[ $basename ] ) ) {
            return true;
        }

        // Read once per request: get_blog_option() of another site switches to
        // it, and this is asked on every request of a network where Vigilant
        // is active site by site.
        if ( null === $on_main ) {
            $on_main = in_array( $basename, (array) get_blog_option( (int) get_main_site_id( $network ), 'active_plugins', array() ), true );
        }

        return $on_main;
    }

    /**
     * Log, on the main site, how many accounts the closing of sessions reached
     *
     * @since 3.1.0
     *
     * @param int $closed Accounts.
     */
    private static function log_sessions_closed( $closed ) {
        self::log(
            'sessions_closed_without_app',
            sprintf(
                /* translators: %d: number of accounts */
                _n(
                    'The sessions of %d account that has to use the authenticator app and has not set it up were closed once on the update: it now logs in with a code sent by email.',
                    'The sessions of %d accounts that have to use the authenticator app and have not set it up were closed once on the update: they now log in with a code sent by email.',
                    $closed,
                    'vigilante'
                ),
                $closed
            ),
            array( 'accounts' => $closed ),
            'warning'
        );
    }

    /**
     * Write the network configuration and leave the migration done
     *
     * In this order, so a request that dies halfway leaves nothing that reads
     * as migrated: the main site's copy, the state, and the network option
     * last. Once it exists, network_config_active() is true.
     *
     * @since 3.1.0
     *
     * @param array $main_raw Main site's vigilante_options.
     * @param array $main_net Main site's network settings, normalized.
     * @param array $state    Migration state, by reference.
     */
    private static function switch_to_network( $main_raw, $main_net, &$state ) {
        $network = $main_net;

        foreach ( $state['https'] as $key => $sites ) {
            if ( $sites > 0 ) {
                $network['security_headers'][ $key ] = true;
            }
        }

        $network = Vigilante_Settings::normalize_network( $network );

        // The main site's copy of the network configuration, so going back to
        // 3.0.x leaves it, and through it the shared files, as the network is.
        Vigilante_Settings::put_site_raw( Vigilante_Settings::with_site_keys( $network, $main_raw ) );
        Vigilante_Settings::flush_stored_cache();

        // Confirmed by itself when every site asked what the main site asks;
        // and, when this starts over because the main site's copy changed,
        // still confirmed if it was and its two factor settings are the ones
        // the network had when it stopped reading them (check_main_copy()).
        $confirm = ! empty( $state['two_factor_all_equal'] )
            || ( 'main_changed' === $state['reason']
                && isset( $state['two_factor_was'], $state['two_factor_before'] )
                && 'network' === $state['two_factor_was']
                && self::same_two_factor( Vigilante_Settings::effective( $network ), Vigilante_Settings::effective( $state['two_factor_before'] ) ) );

        update_network_option(
            (int) get_main_network_id(),
            Vigilante_Settings::NETWORK_STATE,
            array(
                'version'          => defined( 'VIGILANTE_VERSION' ) ? VIGILANTE_VERSION : '',
                'migrated_at'      => time(),
                'mirror'           => Vigilante_Settings::fingerprint( Vigilante_Settings::get_site_raw( array() ) ),
                'two_factor'       => $confirm ? 'network' : 'union',
            )
        );

        // What the main site's scan kept becomes the network's before the
        // network option exists, so nothing reads it half moved (#78).
        self::move_task_options( $state );

        self::create_network_option( $network );

        $state['status']       = 'done';
        $state['finished']     = time();
        $state['login_closed'] = self::subsite_login_closes();
        self::save_state( $state );

        self::log(
            'network_config_migrated',
            sprintf(
                /* translators: 1: number of sites read, 2: number of sites with settings different from the main site */
                __( 'The network now uses one Vigilant configuration, taken from the main site. Sites read: %1$d; with different settings: %2$d.', 'vigilante' ),
                (int) $state['scanned'],
                (int) $state['with_diffs']
            ),
            array(
                'scanned'        => (int) $state['scanned'],
                'with_diffs'     => (int) $state['with_diffs'],
                'stricter_sites' => (int) $state['stricter_sites'],
                'reason'         => $state['reason'],
            ),
            $state['stricter_sites'] ? 'warning' : 'info'
        );
    }

    /**
     * Create the network option once
     *
     * wp_sitemeta has no unique index on meta_key, so an add that races
     * another one, or that trusts a stale "does not exist" in this process,
     * inserts a second row and get_network_option() returns whichever comes
     * first (measured in 2.11.3, see Vigilante_File_Integrity). The migration
     * holds its lock here and nothing else creates this option, but any row
     * left behind (one that is not an array, from a broken write) is removed
     * first, so there is exactly one.
     *
     * @since 3.1.0
     *
     * @param array $network Network configuration.
     */
    private static function create_network_option( $network ) {
        $network_id = (int) get_main_network_id();

        delete_network_option( $network_id, Vigilante_Settings::NETWORK_OPTION );
        wp_cache_delete( $network_id . ':notoptions', 'site-options' );
        add_network_option( $network_id, Vigilante_Settings::NETWORK_OPTION, $network );
        Vigilante_Settings::flush_stored_cache();
    }

    /**
     * Leave the migration state as done when the switch happened but its last write did not
     *
     * @since 3.1.0
     */
    private static function mark_done_if_switched() {
        $state = self::get_state();

        if ( isset( $state['status'] ) && 'switch' === $state['status'] && self::can_run_here() ) {
            $state['status']       = 'done';
            $state['finished']     = time();
            $state['login_closed'] = self::subsite_login_closes();
            self::save_state( $state );
        }
    }

    /**
     * Whether the login screen of the subsites that share the main site's domain is closed
     *
     * Noted when the migration ends, so the report tells the super
     * administrator, who is the one to tell whoever signed in on a subsite's
     * own login screen (phase 4 of the 3.1.0 plan, approved by Fernando on
     * 19 Nov 2026). Only what the network decides: a site with a domain of
     * its own keeps its login screen anyway.
     *
     * @since 3.1.0
     *
     * @return bool
     */
    private static function subsite_login_closes() {
        return method_exists( 'Vigilante_Login_Security', 'network_login_open_reason' )
            && '' === Vigilante_Login_Security::network_login_open_reason()
            && '' !== Vigilante_Login_Security::main_login_address();
    }

    /**
     * Take the main site as the source again if its copy changed outside Vigilant
     *
     * Every write of the network configuration is copied into the main site's
     * vigilante_options, with its fingerprint noted (Vigilante_Settings::store()).
     * A different fingerprint means something else wrote that copy: 3.0.x, after
     * going back to it and coming forward again, or a direct write. In 3.0.x the
     * main site governs, so its copy is what was configured last, and the
     * network configuration is rebuilt from it with a new report. Until that is
     * done every site runs on its own copy again, as during the first migration.
     *
     * The second factor policy confirmed before stays confirmed only when the
     * main site's two factor settings did not change meanwhile.
     *
     * @since 3.1.0
     *
     * @return bool Whether it started over.
     */
    public static function check_main_copy() {
        if ( ! self::can_run_here() || ! Vigilante_Settings::network_config_active() ) {
            return false;
        }

        $state = Vigilante_Settings::get_network_state();
        $print = Vigilante_Settings::fingerprint( Vigilante_Settings::get_site_raw( array() ) );

        if ( empty( $state['mirror'] ) ) {
            Vigilante_Settings::update_network_state( array( 'mirror' => $print ) );
            return false;
        }

        if ( $state['mirror'] === $print ) {
            return false;
        }

        if ( ! Vigilante_Settings::acquire_option_lock( self::LOCK, self::LOCK_TIMEOUT ) ) {
            return false;
        }

        try {
            $network_id = (int) get_main_network_id();
            $network    = Vigilante_Settings::get_network_raw();
            $fresh      = self::fresh_state( '', 'main_changed' );

            // What the two factor policy was when the network stopped being
            // read, for switch_to_network() to tell whether the main site's copy
            // changed it.
            $fresh['two_factor_was']    = isset( $state['two_factor'] ) ? (string) $state['two_factor'] : 'union';
            $fresh['two_factor_before'] = array(
                'modules'        => array( 'login_security' => ! empty( $network['modules']['login_security'] ) ),
                'login_security' => array( 'two_factor' => ( isset( $network['login_security']['two_factor'] ) && is_array( $network['login_security']['two_factor'] ) ) ? $network['login_security']['two_factor'] : array() ),
            );

            delete_network_option( $network_id, Vigilante_Settings::NETWORK_OPTION );
            self::save_state( $fresh );
            Vigilante_Settings::flush_stored_cache();

            // The main site governs again with its own copy: the shared files
            // are rewritten from it on the next request, as after an update.
            // Without this, a refresh that ran earlier from the network as it
            // was before going back stayed in the file (first blind round of
            // 3.1.0, phase 5). Not the version mark: emptying it would reopen
            // the window of the header recovery of 2.10.1.
            update_option( 'vigilante_server_files_pending', 1 );
        } finally {
            Vigilante_Settings::release_option_lock( self::LOCK );
        }

        self::log(
            'network_config_restarted',
            __( 'The main site\'s Vigilant settings were changed outside the network configuration, as happens after going back to an earlier version. The network configuration is being taken from the main site again.', 'vigilante' ),
            array(),
            'warning'
        );

        return true;
    }

    /**
     * Confirm the network two factor policy (PLAN 3.2)
     *
     * From then on the network policy is the one in force, and what each site
     * asked for no longer counts.
     *
     * @since 3.1.0
     *
     * @return bool
     */
    public static function confirm_two_factor() {
        if ( ! Vigilante_Settings::network_config_active() || ! Vigilante_Settings::can_write_shared_files() ) {
            return false;
        }

        Vigilante_Settings::update_network_state( array( 'two_factor' => 'network' ) );

        self::log(
            'network_two_factor_confirmed',
            __( 'The network two-factor policy was confirmed and now applies to the whole network.', 'vigilante' ),
            array(),
            'warning'
        );

        return true;
    }

    /**
     * Write an entry in the activity log of the current site
     *
     * @since 3.1.0
     *
     * @param string $action   Event.
     * @param string $message  Message.
     * @param array  $data     Context.
     * @param string $severity Severity.
     */
    private static function log( $action, $message, $data, $severity ) {
        if ( ! class_exists( 'Vigilante_Activity_Log' ) || ! class_exists( 'Vigilante_Database' ) ) {
            return;
        }

        $log = new Vigilante_Activity_Log( new Vigilante_Settings(), new Vigilante_Database() );
        $log->log( 'settings', $action, $message, $data, $severity );
    }
}

if ( defined( 'WP_CLI' ) && WP_CLI && class_exists( 'WP_CLI_Command' ) ) {

    /**
     * Vigilant network configuration (3.1.0).
     *
     * @since 3.1.0
     */
    class Vigilante_Network_Config_Command extends WP_CLI_Command {

        /**
         * Move the network to one Vigilant configuration, taken from the main site.
         *
         * Runs to the end, or carries on a migration that stopped halfway. Does
         * nothing if the network is already migrated. Run it on the main site.
         *
         * ## EXAMPLES
         *
         *     wp vigilante network-config migrate
         *
         * @param array $args       Positional arguments.
         * @param array $assoc_args Named arguments.
         */
        public function migrate( $args, $assoc_args ) {
            // As the admin screen does: if the main site's copy changed outside
            // the network configuration (3.0.x after going back), start over from it.
            Vigilante_Network_Config::check_main_copy();

            // A pass ends 'partial' under WP-CLI only when the main site changed
            // while it ran, and the next one starts over from it.
            $tries = 0;
            do {
                $result = Vigilante_Network_Config::run( 0 );
            } while ( 'partial' === $result && ++$tries < 5 );

            if ( 'not_here' === $result ) {
                WP_CLI::error( 'Run it on the main site of the main network.' );
            }
            if ( 'busy' === $result ) {
                WP_CLI::error( 'Another request is running the migration right now. Try again in a few minutes.' );
            }

            $this->status( array(), array() );
        }

        /**
         * Say whether the network is migrated, and what the migration found.
         *
         * Counts only: the report keeps no values.
         *
         * @param array $args       Positional arguments.
         * @param array $assoc_args Named arguments.
         */
        public function status( $args, $assoc_args ) {
            $state   = Vigilante_Network_Config::get_state();
            $network = Vigilante_Settings::get_network_state();

            WP_CLI::line( 'active: ' . ( Vigilante_Settings::network_config_active() ? 'yes' : 'no' ) );
            WP_CLI::line( 'status: ' . ( $state['status'] ?? 'none' ) );
            WP_CLI::line( 'sites read: ' . (int) ( $state['scanned'] ?? 0 ) . ', without settings: ' . (int) ( $state['without_option'] ?? 0 ) . ', different: ' . (int) ( $state['with_diffs'] ?? 0 ) . ', stricter: ' . (int) ( $state['stricter_sites'] ?? 0 ) );
            WP_CLI::line( 'two factor: ' . ( $network['two_factor'] ?? 'none' ) );
        }

        /**
         * Confirm the network two-factor policy.
         *
         * Until then, what each site asked for keeps applying.
         *
         * @subcommand confirm-two-factor
         *
         * @param array $args       Positional arguments.
         * @param array $assoc_args Named arguments.
         */
        public function confirm_two_factor( $args, $assoc_args ) {
            if ( ! Vigilante_Network_Config::confirm_two_factor() ) {
                WP_CLI::error( 'The network is not migrated, or this is not the main site.' );
            }
            WP_CLI::success( 'Network two-factor policy confirmed.' );
        }
    }
}
