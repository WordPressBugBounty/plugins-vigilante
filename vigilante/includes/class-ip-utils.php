<?php
/**
 * IP matching utilities
 *
 * Shared IP/pattern matching for the firewall and login modules. Supports
 * exact addresses, CIDR ranges and wildcards, for both IPv4 and IPv6. It is
 * also where the plugin reads what the client sends about the request: the
 * client address (get_client_ip()) and the request target (request_uri()).
 *
 * @package Vigilante
 */

// Prevent direct access
if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Class Vigilante_IP_Utils
 *
 * Stateless helpers. All methods are static.
 */
class Vigilante_IP_Utils {

    /**
     * Check whether an IP matches a single pattern.
     *
     * Supported pattern forms (IPv4 and IPv6 alike):
     * - Exact address: 203.0.113.5 / 2a02:c207::1
     * - CIDR range:    203.0.113.0/24 / 2a02:c207::/32
     * - Wildcard:      203.0.113.* / 2a02:c207:*
     *
     * @param string $ip      IP address to test.
     * @param string $pattern Pattern to match against.
     * @return bool True on match.
     */
    public static function matches( $ip, $pattern ) {
        $ip      = trim( (string) $ip );
        $pattern = trim( (string) $pattern );

        if ( '' === $ip || '' === $pattern ) {
            return false;
        }

        // Exact match, comparing what the addresses ARE and not how they are
        // written (see same_address()).
        if ( self::same_address( $ip, $pattern ) ) {
            return true;
        }

        // CIDR notation.
        if ( false !== strpos( $pattern, '/' ) ) {
            return self::cidr_match( $ip, $pattern );
        }

        // Wildcard notation.
        if ( false !== strpos( $pattern, '*' ) ) {
            return self::wildcard_match( $ip, $pattern );
        }

        return false;
    }

    /**
     * Check whether an IP matches any pattern in a list.
     *
     * @param string $ip   IP address to test.
     * @param array  $list List of patterns.
     * @return bool True if any pattern matches.
     */
    public static function in_list( $ip, $list ) {
        if ( empty( $list ) || ! is_array( $list ) ) {
            return false;
        }

        foreach ( $list as $pattern ) {
            if ( self::matches( $ip, (string) $pattern ) ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether an address is in a list, matching exact addresses and CIDR only.
     *
     * The strict cousin of in_list(), for deciding identity rather than
     * filtering traffic. A wildcard entry (1.2.* or a bare *) is never honoured
     * here: a proxy the site delegates its client IP to is a specific machine
     * or a specific range, and a wildcard in that role is the trust-everyone
     * footgun that would reopen the forwarded-header spoofing (6.1) this release
     * closes, since matches() turns a bare * into /^.*$/ and trusts every peer.
     * Kept apart from in_list() on purpose, so the firewall whitelist keeps its
     * wildcards while the proxy-trust decision cannot grow one.
     *
     * @since 2.11.9
     *
     * @param string $ip   Address to test.
     * @param array  $list List of exact addresses or CIDR ranges.
     * @return bool
     */
    public static function in_list_ip_or_cidr( $ip, $list ) {
        if ( empty( $list ) || ! is_array( $list ) ) {
            return false;
        }

        $ip = trim( (string) $ip );
        if ( '' === $ip ) {
            return false;
        }

        foreach ( $list as $pattern ) {
            $pattern = trim( (string) $pattern );

            if ( '' === $pattern || false !== strpos( $pattern, '*' ) ) {
                continue;
            }

            if ( self::same_address( $ip, $pattern ) ) {
                return true;
            }

            if ( false !== strpos( $pattern, '/' ) ) {
                // A range too wide to name anything is ignored here as well as
                // rejected on the way in: an entry can arrive by import or from
                // an older version, and it must not turn every peer into a
                // trusted proxy. See proxy_prefix_is_sane().
                if ( ! self::proxy_prefix_is_sane( $pattern ) ) {
                    continue;
                }

                if ( self::cidr_match( $ip, $pattern ) ) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Whether a string is a pattern this class can actually match.
     *
     * The counterpart of matches(): everything this returns true for is
     * something the matcher understands, and everything else is noise that
     * would sit in an IP list looking effective while matching nothing. Kept
     * next to the matcher on purpose, so validation and matching cannot drift
     * apart again.
     *
     * @since 2.9.9
     *
     * @param string $pattern Candidate pattern.
     * @return bool
     */
    public static function is_valid_pattern( $pattern ) {
        $pattern = trim( (string) $pattern );

        if ( '' === $pattern ) {
            return false;
        }

        // Exact address, IPv4 or IPv6.
        if ( filter_var( $pattern, FILTER_VALIDATE_IP ) ) {
            return true;
        }

        // CIDR range: same criterion cidr_match() applies, family included.
        if ( false !== strpos( $pattern, '/' ) ) {
            $parts = explode( '/', $pattern, 2 );
            if ( 2 !== count( $parts ) ) {
                return false;
            }

            $subnet = trim( $parts[0] );
            $bits   = trim( $parts[1] );

            if ( '' === $bits || ! ctype_digit( $bits ) ) {
                return false;
            }

            if ( ! filter_var( $subnet, FILTER_VALIDATE_IP ) ) {
                return false;
            }

            $packed = inet_pton( $subnet );
            if ( false === $packed ) {
                return false;
            }

            return ( (int) $bits <= strlen( $packed ) * 8 );
        }

        // Wildcard: what is left once the asterisks are gone has to be a
        // plausible prefix, of one family only.
        if ( false !== strpos( $pattern, '*' ) ) {
            return self::is_valid_wildcard( $pattern );
        }

        return false;
    }

    /**
     * Split a list into the patterns that can match and the ones that cannot.
     *
     * @since 2.9.9
     *
     * @param array|string $list List of patterns, or a newline separated string.
     * @return array{valid: string[], rejected: string[]}
     */
    public static function split_list( $list ) {
        if ( is_string( $list ) ) {
            $list = preg_split( '/[\r\n]+/', $list );
        }

        $valid    = array();
        $rejected = array();

        foreach ( (array) $list as $entry ) {
            $entry = trim( (string) $entry );

            if ( '' === $entry ) {
                continue;
            }

            if ( self::is_valid_pattern( $entry ) ) {
                $valid[] = $entry;
            } else {
                $rejected[] = $entry;
            }
        }

        return array(
            'valid'    => array_values( array_unique( $valid ) ),
            'rejected' => array_values( array_unique( $rejected ) ),
        );
    }

    /**
     * Whether a string is a proxy address this class trusts to set a header.
     *
     * A valid pattern that is not a wildcard: an exact address or a CIDR range.
     * The counterpart of in_list_ip_or_cidr() for the save path, so a wildcard
     * typed into the trusted proxies field is rejected with feedback instead of
     * sitting there matching nothing (or, before the strict matcher, everything).
     *
     * @since 2.11.9
     *
     * @param string $pattern Candidate pattern.
     * @return bool
     */
    public static function is_valid_proxy( $pattern ) {
        $pattern = trim( (string) $pattern );

        if ( false !== strpos( $pattern, '*' ) || ! self::is_valid_pattern( $pattern ) ) {
            return false;
        }

        return self::proxy_prefix_is_sane( $pattern );
    }

    /**
     * Whether a CIDR entry is narrow enough to name a proxy
     *
     * A prefix length of zero matches every address, so 0.0.0.0/0 and ::/0 say
     * exactly what the rejected '*' says, written as a CIDR. Rejecting the
     * wildcard and accepting those was the same footgun with another spelling:
     * with either one in the list every peer counts as a trusted proxy and any
     * visitor picks the address the firewall sees, which is the forwarded-header
     * spoofing (6.1) this list exists to prevent. Found by the file-by-file
     * review of 2.11.10.
     *
     * Stopping at zero was not enough, and that is the second cross review of
     * 2.11.10: 0.0.0.0/1 and 128.0.0.0/1 are two accepted entries that between
     * them cover the whole internet, with the same effect and no warning. So the
     * question is not "is it zero" but "can this range name a proxy". The floors
     * are 8 for IPv4, the widest range that still names something real (the
     * classic private network is 10.0.0.0/8), and 7 for IPv6, because fc00::/7 is
     * how the whole IPv6 private space is written and this very class treats it
     * as the own network in is_own_network(). A first version put the IPv6 floor
     * at 16 and refused fc00::/7, fd00::/8 (what Docker hands out) and fe80::/10,
     * so a list that already held one of them stopped honouring the header
     * altogether and every visitor came out with the proxy's address: the tool
     * contradicting itself about what a private network is. Found by the third
     * cross review of 2.11.10. With 7, ::/0 and 2000::/3, which is all of the
     * routable internet, are still refused.
     *
     * Measured against what the CDNs publish, and all of them pass: Cloudflare
     * (/13, /15, /29), Fastly (/16, /32), Akamai (/10, /11, /13, /24), Sucuri
     * (/22, /23), Bunny (/32), CloudFront (/15) and Google (/16, /22).
     *
     * Kept deliberately as a floor and not as a warning: an entry this wide is
     * indistinguishable from the wildcard that is already refused, and the cost
     * of being wrong is that any visitor chooses their own address.
     *
     * @since 2.11.10
     *
     * @param string $pattern Address or CIDR range.
     * @return bool True when it is an exact address or a narrow enough range.
     */
    public static function proxy_prefix_is_sane( $pattern ) {
        $pattern = trim( (string) $pattern );

        if ( false === strpos( $pattern, '/' ) ) {
            return true;
        }

        $parts = explode( '/', $pattern, 2 );

        if ( 2 !== count( $parts ) ) {
            return false;
        }

        $subnet = trim( $parts[0] );
        $bits   = (int) trim( $parts[1] );
        $packed = inet_pton( $subnet );

        if ( false === $packed ) {
            return false;
        }

        $minimo = ( 4 === strlen( $packed ) ) ? 8 : 7;

        return ( $bits >= $minimo );
    }

    /**
     * Whether two written addresses are the same address
     *
     * Comparing the strings was enough for IPv4 and wrong for IPv6, where the
     * same address has many spellings: 2001:DB8::1, 2001:db8::1 and
     * 2001:0db8:0000:0000:0000:0000:0000:0001 are one address written three
     * ways, and only the last two compared equal to each other. It mattered
     * because the .htaccess side normalises with inet_pton()/inet_ntop() before
     * writing its rule, so Apache exempted a peer that PHP did not recognise,
     * which is the direction that opens something: measured against a real
     * Apache by the second cross review of 2.11.10.
     *
     * Falls back to the string comparison when either side is not an address, so
     * nothing that used to match stops matching.
     *
     * @since 2.11.10
     *
     * @param string $a First address.
     * @param string $b Second address.
     * @return bool
     */
    public static function same_address( $a, $b ) {
        if ( $a === $b ) {
            return true;
        }

        $pa = inet_pton( $a );
        $pb = inet_pton( $b );

        if ( false === $pa || false === $pb ) {
            return false;
        }

        return ( $pa === $pb );
    }

    /**
     * Split a list into the proxy addresses that are valid and the ones that are not.
     *
     * Like split_list(), but rejecting wildcards: the trusted proxies list feeds
     * an identity decision, and only exact addresses and CIDR ranges belong there.
     *
     * @since 2.11.9
     *
     * @param array|string $list List of patterns, or a newline separated string.
     * @return array{valid: string[], rejected: string[]}
     */
    public static function split_list_ip_or_cidr( $list ) {
        if ( is_string( $list ) ) {
            $list = preg_split( '/[\r\n]+/', $list );
        }

        $valid    = array();
        $rejected = array();

        foreach ( (array) $list as $entry ) {
            $entry = trim( (string) $entry );

            if ( '' === $entry ) {
                continue;
            }

            if ( self::is_valid_proxy( $entry ) ) {
                $valid[] = $entry;
            } else {
                $rejected[] = $entry;
            }
        }

        return array(
            'valid'    => array_values( array_unique( $valid ) ),
            'rejected' => array_values( array_unique( $rejected ) ),
        );
    }

    /**
     * Whether a wildcard pattern is plausible for one address family.
     *
     * A bare '*' is rejected on purpose: as a whitelist it would let everyone
     * in and as a blacklist it would lock everyone out, and nobody types that
     * meaning to.
     *
     * @since 2.9.9
     *
     * @param string $pattern Wildcard pattern.
     * @return bool
     */
    private static function is_valid_wildcard( $pattern ) {
        $bare = str_replace( '*', '', $pattern );

        if ( '' === $bare || '.' === $bare || ':' === $bare ) {
            return false;
        }

        // IPv6 when there is a colon, IPv4 otherwise. The two never mix.
        if ( false !== strpos( $pattern, ':' ) ) {
            if ( ! preg_match( '/^[0-9A-Fa-f:*]+$/', $pattern ) ) {
                return false;
            }

            $groups = explode( ':', $pattern );
            if ( count( $groups ) > 8 ) {
                return false;
            }

            foreach ( $groups as $group ) {
                if ( '' === $group || '*' === $group ) {
                    continue;
                }
                if ( ! preg_match( '/^[0-9A-Fa-f]{1,4}\*?$/', $group ) ) {
                    return false;
                }
            }

            return true;
        }

        if ( ! preg_match( '/^[0-9.*]+$/', $pattern ) ) {
            return false;
        }

        $octets = explode( '.', $pattern );
        if ( count( $octets ) > 4 ) {
            return false;
        }

        foreach ( $octets as $octet ) {
            if ( '' === $octet || '*' === $octet ) {
                continue;
            }
            // A partial octet such as 2* is a prefix, so it is not range checked.
            if ( ! preg_match( '/^[0-9]{1,3}\*?$/', $octet ) ) {
                return false;
            }
            if ( '*' !== substr( $octet, -1 ) && (int) $octet > 255 ) {
                return false;
            }
        }

        return true;
    }

    /**
     * Match an IP against a CIDR range. Works for IPv4 and IPv6.
     *
     * The comparison is done on the packed binary form, so the textual
     * representation of an IPv6 address (compressed or not) does not matter.
     *
     * @param string $ip   IP address to test.
     * @param string $cidr CIDR range (e.g. 203.0.113.0/24 or 2a02::/32).
     * @return bool True on match.
     */
    private static function cidr_match( $ip, $cidr ) {
        $parts = explode( '/', $cidr, 2 );
        if ( 2 !== count( $parts ) ) {
            return false;
        }

        $subnet = trim( $parts[0] );
        $bits   = trim( $parts[1] );

        // Prefix length must be a plain integer.
        if ( '' === $bits || ! ctype_digit( $bits ) ) {
            return false;
        }
        $bits = (int) $bits;

        // Validate both addresses before packing so inet_pton never warns.
        if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) || ! filter_var( $subnet, FILTER_VALIDATE_IP ) ) {
            return false;
        }

        $ip_packed     = inet_pton( $ip );
        $subnet_packed = inet_pton( $subnet );
        if ( false === $ip_packed || false === $subnet_packed ) {
            return false;
        }

        // Different address family (4 bytes for IPv4, 16 for IPv6).
        if ( strlen( $ip_packed ) !== strlen( $subnet_packed ) ) {
            return false;
        }

        $max_bits = strlen( $ip_packed ) * 8;
        if ( $bits < 0 || $bits > $max_bits ) {
            return false;
        }

        // Compare whole bytes first.
        $whole_bytes = intdiv( $bits, 8 );
        if ( $whole_bytes > 0 && substr( $ip_packed, 0, $whole_bytes ) !== substr( $subnet_packed, 0, $whole_bytes ) ) {
            return false;
        }

        // Then the remaining bits of the partial byte, if any.
        $remaining = $bits % 8;
        if ( $remaining > 0 ) {
            $mask    = 0xFF << ( 8 - $remaining ) & 0xFF;
            $ip_byte = ord( $ip_packed[ $whole_bytes ] );
            $sub_byte = ord( $subnet_packed[ $whole_bytes ] );
            if ( ( $ip_byte & $mask ) !== ( $sub_byte & $mask ) ) {
                return false;
            }
        }

        return true;
    }

    /**
     * Match an IP against a wildcard pattern (e.g. 203.0.113.* or 2a02:c207:*).
     *
     * Operates on the textual form. The '*' stands for any run of characters;
     * every other character is matched literally, so it works for the dots of
     * IPv4 and the colons of IPv6.
     *
     * @param string $ip      IP address to test.
     * @param string $pattern Wildcard pattern.
     * @return bool True on match.
     */
    private static function wildcard_match( $ip, $pattern ) {
        $quoted = preg_quote( $pattern, '/' );
        $regex  = '/^' . str_replace( '\*', '.*', $quoted ) . '$/';

        return (bool) preg_match( $regex, $ip );
    }

    /**
     * Proxy headers an admin may declare as trusted, mapped to their $_SERVER key.
     *
     * @return array<string,string>
     */
    public static function trusted_header_map() {
        return array(
            'cf-connecting-ip' => 'HTTP_CF_CONNECTING_IP',
            'x-forwarded-for'  => 'HTTP_X_FORWARDED_FOR',
            'x-real-ip'        => 'HTTP_X_REAL_IP',
        );
    }

    /**
     * The proxy header the admin has declared as trusted, or '' for none.
     *
     * @return string
     */
    public static function trusted_proxy_header() {
        $options = Vigilante_Settings::get_stored( false );
        if ( is_array( $options ) && ! empty( $options['firewall']['trusted_proxy_header'] ) ) {
            $header = (string) $options['firewall']['trusted_proxy_header'];
            if ( isset( self::trusted_header_map()[ $header ] ) ) {
                return $header;
            }
        }
        return '';
    }

    /**
     * The proxy IPs/CIDRs the admin declared their forwarded header comes from.
     *
     * @since 2.11.9
     *
     * @return string[]
     */
    public static function trusted_proxies() {
        $options = Vigilante_Settings::get_stored( false );
        $list    = ( is_array( $options ) && isset( $options['firewall']['trusted_proxies'] ) ) ? $options['firewall']['trusted_proxies'] : array();
        return is_array( $list ) ? $list : array();
    }

    /**
     * Cloudflare's published edge ranges, so CF-Connecting-IP verifies itself.
     *
     * From https://www.cloudflare.com/ips/ (stable, changes rarely). Bundled so
     * a site behind Cloudflare does not have to list them by hand; if they ever
     * change, the admin can add the new ones to the trusted proxies list.
     *
     * @since 2.11.9
     *
     * @return string[]
     */
    public static function cloudflare_ranges() {
        return array(
            '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
            '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
            '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
            '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
            '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
            '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
        );
    }

    /**
     * Whether the TCP peer may be trusted to have set the forwarded header
     *
     * The reviewer of 2.11.8 was right: honouring CF-Connecting-IP,
     * X-Forwarded-For or X-Real-IP without checking who sent them lets any
     * visitor whose request reaches PHP directly forge the address the firewall,
     * the whitelist and the rate limiter act on. So the header is honoured only
     * when the real connection, REMOTE_ADDR, is a proxy we have reason to trust:
     *
     * - an exact address or CIDR range in the admin's trusted proxies list
     *   (wins for any header); a wildcard there is ignored, see
     *   in_list_ip_or_cidr();
     * - for CF-Connecting-IP, one of Cloudflare's published ranges, since only
     *   Cloudflare sends that header;
     * - with no list configured, an address of your own network (a reverse proxy
     *   in front of PHP, a load balancer in a private subnet), which a visitor
     *   hitting a public origin directly is not.
     *
     * A public load balancer that connects from a public address needs its IPs
     * in the trusted proxies list; until then its header is not honoured and the
     * connection address is used, which is safe.
     *
     * @since 2.11.9
     *
     * @param string   $remote          Validated REMOTE_ADDR.
     * @param string   $header          Trusted header key.
     * @param string[] $trusted_proxies Configured proxy IPs/CIDRs.
     * @return bool
     */
    private static function peer_is_trusted_proxy( $remote, $header, $trusted_proxies ) {
        // A dual-stack proxy connects as ::ffff:10.0.0.5; read it as the IPv4 it
        // is, so a private reverse proxy is recognised as own network and a peer
        // listed by its IPv4 matches. client_from_chain() already unmaps, this
        // keeps the two sides symmetric (found by the cross review of 2.11.9).
        $remote = self::unmap_ipv4( $remote );

        if ( ! empty( $trusted_proxies ) && self::in_list_ip_or_cidr( $remote, $trusted_proxies ) ) {
            return true;
        }

        if ( 'cf-connecting-ip' === $header && self::in_list_ip_or_cidr( $remote, self::cloudflare_ranges() ) ) {
            return true;
        }

        return empty( $trusted_proxies ) && self::is_own_network( $remote );
    }

    /**
     * Resolve the client IP from a $_SERVER-like array.
     *
     * Only the real TCP peer (REMOTE_ADDR) is trusted by default, because it
     * cannot be spoofed. A forwarded-for / connecting-ip header is honoured only
     * when the admin has declared their site sits behind that proxy AND the
     * connection actually comes from a proxy we trust (see
     * peer_is_trusted_proxy()); otherwise any visitor could forge the header and
     * impersonate any IP, bypassing the whitelist, evading the blacklist and
     * poisoning the rate limiter. Reported by the wp.org review of 2.11.8.
     *
     * @param array    $server          A $_SERVER-like array.
     * @param string   $trusted_header  One of the keys in trusted_header_map(), or '' for none.
     * @param string[] $trusted_proxies Configured proxy IPs/CIDRs.
     * @return string Validated IP, or '0.0.0.0' when none could be determined.
     */
    public static function resolve_client_ip( $server, $trusted_header = '', $trusted_proxies = array() ) {
        $map    = self::trusted_header_map();
        $remote = '';

        if ( ! empty( $server['REMOTE_ADDR'] ) ) {
            $candidate = trim( (string) $server['REMOTE_ADDR'] );
            if ( filter_var( $candidate, FILTER_VALIDATE_IP ) ) {
                $remote = $candidate;
            }
        }

        if ( '' !== $trusted_header && isset( $map[ $trusted_header ] ) && '' !== $remote
            && ! empty( $server[ $map[ $trusted_header ] ] )
            && self::peer_is_trusted_proxy( $remote, $trusted_header, $trusted_proxies )
        ) {
            $value = self::client_from_chain( (string) $server[ $map[ $trusted_header ] ] );
            if ( '' !== $value ) {
                return $value;
            }
        }

        return '' !== $remote ? $remote : '0.0.0.0';
    }

    /**
     * The visitor address in a forwarded header, read from the proxy's end
     *
     * A proxy adds the address it received the connection from to the END of
     * X-Forwarded-For, and keeps whatever the visitor sent in front of it. So
     * in "a, b, c" the visitor wrote a and b, and only c was written by the
     * proxy the site trusts. Until 2.11.7 this took the first entry, the one
     * the visitor chooses, and on a site set to X-Forwarded-For anybody could
     * pick the address the firewall saw: out of the blacklist, into the
     * whitelist, a new address per request for the rate limit and the login
     * lockout. Found by the audit of the firewall for 2.11.8.
     *
     * Read from the right, an address of the site's own network (see
     * is_own_network()) is taken as one more proxy and passed over, and the
     * first address outside it is the visitor. When there is none, the nearest
     * valid address is. An entry that is not an address stops the reading,
     * since nothing left of it can be told apart from what the visitor wrote,
     * and the caller falls back to the connection address.
     *
     * The first version of this, in the same release, told the two apart with
     * FILTER_FLAG_NO_PRIV_RANGE and FILTER_FLAG_NO_RES_RANGE, and what those
     * flags cover changes with the PHP version: from 8.3 an IPv4 address
     * written as IPv6 (::ffff:a.b.c.d, as a dual stack proxy writes it) counts
     * as reserved, so it was passed over and the visitor's own entry won
     * again. Found by the cross review of 2.11.8. The ranges are written out
     * now, and a mapped address is read as the IPv4 it is.
     *
     * Behind a CDN with a reverse proxy in front of PHP that adds to the
     * header, or a load balancer that adds its own public address, this reads
     * the address of that CDN or balancer. That is the price of not believing
     * the visitor; the header of the CDN itself is the setting that fits
     * there, and the Firewall tab says so when the administrator's own request
     * shows that shape.
     *
     * @since 2.11.8
     *
     * @param string $value Header value.
     * @return string Address, or '' when there is none to trust.
     */
    public static function client_from_chain( $value ) {
        $entries = array_reverse( array_map( 'trim', explode( ',', (string) $value ) ) );
        $nearest = '';

        foreach ( $entries as $entry ) {
            $address = self::unmap_ipv4( self::strip_port( $entry ) );

            if ( ! filter_var( $address, FILTER_VALIDATE_IP ) ) {
                break;
            }

            if ( ! self::is_own_network( $address ) ) {
                return $address;
            }

            if ( '' === $nearest ) {
                $nearest = $address;
            }
        }

        return $nearest;
    }

    /**
     * The X-Forwarded-For header of this request, when the site trusts it
     *
     * Only for showing: the Firewall tab compares both readings of the
     * administrator's own request. The firewall resolves the address with
     * get_client_ip(). It lives here so that every read of a proxy header stays
     * in this class, which a permanent harness checks.
     *
     * @since 2.11.8
     *
     * @return string Header value, or '' when it is not trusted or not sent.
     */
    public static function trusted_forwarded_for() {
        if ( 'x-forwarded-for' !== self::trusted_proxy_header() || ! isset( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) {
            return '';
        }

        return sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) );
    }

    /**
     * The public addresses of a forwarded chain, in the order they were written
     *
     * An address of the site's own network is left out (see is_own_network()),
     * and so is anything that is not an address. Used to tell whether a chain
     * holds more than one public address, the shape in which the last one may
     * belong to a CDN or a load balancer rather than to the visitor.
     *
     * @since 3.0.14
     *
     * @param string $chain Header value.
     * @return string[]
     */
    public static function chain_public_entries( $chain ) {
        $public = array();

        foreach ( explode( ',', (string) $chain ) as $entry ) {
            $address = self::unmap_ipv4( self::strip_port( trim( $entry ) ) );

            if ( filter_var( $address, FILTER_VALIDATE_IP ) && ! self::is_own_network( $address ) ) {
                $public[] = $address;
            }
        }

        return $public;
    }

    /**
     * Headers a proxy, a CDN or a load balancer writes the visitor address in
     *
     * The keys of $_SERVER for the headers of rule 21 of the release rules and
     * a few more that CDNs and load balancers use. Their presence is all that
     * whitelist_offer_blocker() looks at.
     *
     * @since 3.0.14
     *
     * @return string[]
     */
    public static function forwarded_header_keys() {
        return array(
            'HTTP_X_FORWARDED_FOR',
            'HTTP_X_REAL_IP',
            'HTTP_CF_CONNECTING_IP',
            'HTTP_FORWARDED',
            'HTTP_TRUE_CLIENT_IP',
            'HTTP_CLIENT_IP',
            'HTTP_X_CLUSTER_CLIENT_IP',
            'HTTP_FASTLY_CLIENT_IP',
            'HTTP_X_SUCURI_CLIENTIP',
            // Added after the cross review of 3.0.14: headers some proxies,
            // CDNs and load balancers write without X-Forwarded-For.
            'HTTP_X_CLIENT_IP',
            'HTTP_X_AZURE_CLIENTIP',
            'HTTP_CLOUDFRONT_VIEWER_ADDRESS',
            'HTTP_X_FORWARDED',
            'HTTP_FORWARDED_FOR',
            'HTTP_VIA',
        );
    }

    /**
     * The public addresses a forwarded header names, as far as they can be read
     *
     * A list separated by commas, with ports, or the for= parameters of the
     * standard Forwarded header. What is not an address, such as the proxies
     * of a Via header, is left out.
     *
     * @since 3.0.14
     *
     * @param string $key   Key of the header in $_SERVER.
     * @param string $value Its value.
     * @return string[]
     */
    private static function header_public_addresses( $key, $value ) {
        if ( 'HTTP_FORWARDED' !== $key ) {
            return self::chain_public_entries( (string) $value );
        }

        $public = array();
        if ( preg_match_all( '/for\s*=\s*"?\[?([0-9a-f:.]+)\]?(?::\d+)?"?/i', (string) $value, $found ) ) {
            foreach ( $found[1] as $address ) {
                $address = self::unmap_ipv4( $address );
                if ( filter_var( $address, FILTER_VALIDATE_IP ) && ! self::is_own_network( $address ) ) {
                    $public[] = $address;
                }
            }
        }

        return $public;
    }

    /**
     * Why the address of a request cannot be offered for the IP whitelist
     *
     * The Firewall tab offers to write the administrator's own address into
     * the whitelist, and a whitelisted address skips every firewall check,
     * rate limiting included. When the address Vigilant sees is not the
     * administrator's but that of a proxy, a CDN or a load balancer in front
     * of the site, whitelisting it lets every visitor who comes through it
     * skip the firewall. So the offer is only made when nothing says the
     * address may be somebody else's:
     *
     * - it is not a private, loopback or shared address (is_own_network()),
     *   which nobody reaches the site from on the internet, nor one of the
     *   site's own addresses (own_site_addresses()), the shape of a proxy on
     *   the same server;
     * - it is not a Cloudflare edge address, nor one in the trusted proxies
     *   list;
     * - when it is the connection address, because no forwarded header was
     *   honoured, the request carries no forwarded header at all: one that is
     *   there and was not honoured means something in front of PHP wrote it,
     *   and the connection address is then probably that proxy's. This covers
     *   every case of the proxy detection notice of the dashboard
     *   (Vigilante_Admin::show_admin_notices()), and still holds after that
     *   notice is dismissed;
     * - when X-Forwarded-For was honoured, the header holds one public address
     *   at most, since with more the one Vigilant reads may be a CDN's (the
     *   Firewall tab warns about that shape).
     *
     * This decides a button on the administrator's own screen, never a
     * request, and what is saved still goes through the normal save of the
     * tab. The headers are chosen by whoever sends the request and whatever
     * sits in front of the site; one that is present only ever hides the
     * button. A proxy that writes no header at all cannot be told apart from
     * a direct connection, which is why the confirmation says what
     * whitelisting does.
     *
     * @since 3.0.14
     *
     * @param string   $ip              The address Vigilant resolved for the request.
     * @param array    $server          A $_SERVER-like array: REMOTE_ADDR and the keys of forwarded_header_keys().
     * @param string   $trusted_header  One of the keys of trusted_header_map(), or ''.
     * @param string[] $trusted_proxies Configured proxy IPs and ranges.
     * @param string[] $own_addresses   The site's own addresses.
     * @return string '' when it can be offered; otherwise 'invalid', 'private', 'own_site', 'proxy' or 'forwarded'.
     */
    public static function whitelist_offer_blocker( $ip, $server, $trusted_header, $trusted_proxies, $own_addresses ) {
        $ip = self::unmap_ipv4( trim( (string) $ip ) );

        if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) || '0.0.0.0' === $ip || '::' === $ip ) {
            return 'invalid';
        }

        if ( self::is_own_network( $ip ) ) {
            return 'private';
        }

        foreach ( (array) $own_addresses as $own ) {
            $own = self::unmap_ipv4( (string) $own );
            if ( filter_var( $own, FILTER_VALIDATE_IP ) && self::same_address( $ip, $own ) ) {
                return 'own_site';
            }
        }

        if ( self::in_list_ip_or_cidr( $ip, self::cloudflare_ranges() ) ) {
            return 'proxy';
        }

        $trusted_proxies = (array) $trusted_proxies;
        if ( ! empty( $trusted_proxies ) && self::in_list_ip_or_cidr( $ip, $trusted_proxies ) ) {
            return 'proxy';
        }

        $server = (array) $server;
        $remote = isset( $server['REMOTE_ADDR'] ) ? self::unmap_ipv4( trim( (string) $server['REMOTE_ADDR'] ) ) : '';

        // The connection address, or nothing to compare with: then no header
        // may be there, honoured or not.
        if ( '' === $remote || ! filter_var( $remote, FILTER_VALIDATE_IP ) || self::same_address( $ip, $remote ) ) {
            foreach ( self::forwarded_header_keys() as $key ) {
                if ( isset( $server[ $key ] ) && '' !== trim( (string) $server[ $key ] ) ) {
                    return 'forwarded';
                }
            }

            return '';
        }

        // The address came from the trusted header. If a forwarded header,
        // that one or another, names another public address, there is one more
        // hop in front: two public addresses in an honoured X-Forwarded-For
        // (the last one can be a CDN), or a CDN that is not Cloudflare in front
        // of a proxy that writes its address into X-Real-IP. A header that names
        // the same address, the X-Forwarded-For a local nginx writes next to
        // X-Real-IP, says nothing against it.
        foreach ( self::forwarded_header_keys() as $key ) {
            if ( ! isset( $server[ $key ] ) ) {
                continue;
            }
            foreach ( self::header_public_addresses( $key, (string) $server[ $key ] ) as $named ) {
                if ( ! self::same_address( $ip, $named ) ) {
                    return 'forwarded';
                }
            }
        }

        return '';
    }

    /**
     * whitelist_offer_blocker() for the request being served
     *
     * @since 3.0.14
     *
     * @return string See whitelist_offer_blocker().
     */
    public static function whitelist_offer_blocker_for_request() {
        $server = array();

        foreach ( array_merge( array( 'REMOTE_ADDR' ), self::forwarded_header_keys() ) as $key ) {
            if ( isset( $_SERVER[ $key ] ) && is_string( $_SERVER[ $key ] ) ) {
                $server[ $key ] = sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) );
                // Only whether it is there counts for most of them, and
                // sanitizing can empty a value that was there (a tag, a %XX):
                // such a header still counts as present. sanitize_key() keeps
                // its letters and digits, and a value with none is no address.
                if ( '' === $server[ $key ] && '' !== sanitize_key( wp_unslash( $_SERVER[ $key ] ) ) ) {
                    $server[ $key ] = '-';
                }
            }
        }

        return self::whitelist_offer_blocker(
            self::get_client_ip(),
            $server,
            self::trusted_proxy_header(),
            self::trusted_proxies(),
            self::own_site_addresses()
        );
    }

    /**
     * Whether an address belongs to a network no visitor comes from
     *
     * Private, loopback, link-local and the shared address space providers use
     * inside their own networks, for IPv4 and IPv6. Written out rather than
     * taken from filter_var() flags, whose ranges change between PHP versions.
     *
     * @since 2.11.8
     *
     * @param string $address Valid IP address, IPv4 written as IPv4.
     * @return bool
     */
    public static function is_own_network( $address ) {
        $ranges = array(
            '10.0.0.0/8',
            '172.16.0.0/12',
            '192.168.0.0/16',
            '127.0.0.0/8',
            '169.254.0.0/16',
            '100.64.0.0/10',
            '::1/128',
            'fc00::/7',
            'fe80::/10',
        );

        foreach ( $ranges as $range ) {
            if ( self::cidr_match( $address, $range ) ) {
                return true;
            }
        }

        return false;
    }

    /**
     * An IPv4 address written as IPv6, as the IPv4 address it is
     *
     * Covers both spellings, ::ffff:203.0.113.7 and ::ffff:cb00:7107. Anything
     * else comes back as it was.
     *
     * @since 2.11.8
     *
     * @param string $address Address as written in the header.
     * @return string
     */
    public static function unmap_ipv4( $address ) {
        if ( ! filter_var( $address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
            return $address;
        }

        $packed = inet_pton( $address );

        if ( false !== $packed && 16 === strlen( $packed ) && str_repeat( "\0", 10 ) . "\xff\xff" === substr( $packed, 0, 12 ) ) {
            $ipv4 = inet_ntop( substr( $packed, 12 ) );

            return false === $ipv4 ? $address : $ipv4;
        }

        return $address;
    }

    /**
     * An address written by a proxy with its port, without the port
     *
     * Some proxies append the port the connection came from (Azure App
     * Service, Application Gateway and IIS with ARR write "203.0.113.7:51234"
     * and "[2001:db8::1]:443"). Until 3.0.9 such an entry stopped the reading
     * of the header, so on those hosts every visitor was the proxy: one rate
     * limit and one login lockout for everybody, and the IP lists never
     * matched. Reported by kta1kri against VigIA, where the same fix shipped
     * in 2.8.3.
     *
     * Only two shapes are taken apart: an IPv4 address with a port, and an
     * IPv6 address in brackets with or without one. A bare IPv6 address has
     * colons too, so anything that already is an address comes back as it
     * was. Anything else comes back as it was as well, and fails the address
     * check of the caller.
     *
     * @since 3.0.10
     *
     * @param string $entry One address as written in a proxy header.
     * @return string
     */
    public static function strip_port( $entry ) {
        $entry = trim( (string) $entry );

        if ( filter_var( $entry, FILTER_VALIDATE_IP ) ) {
            return $entry;
        }

        if ( preg_match( '/^\[([0-9a-fA-F:.]+)\](?::(\d{1,5}))?$/', $entry, $m ) ) {
            $port = isset( $m[2] ) ? $m[2] : '';

            if ( filter_var( $m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) && ( '' === $port || self::is_port( $port ) ) ) {
                return $m[1];
            }

            return $entry;
        }

        if ( preg_match( '/^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/', $entry, $m )
            && filter_var( $m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 )
            && self::is_port( $m[2] )
        ) {
            return $m[1];
        }

        return $entry;
    }

    /**
     * Whether a written port is one, 1 to 65535
     *
     * @since 3.0.10
     *
     * @param string $port Digits after the colon.
     * @return bool
     */
    private static function is_port( $port ) {
        return ( (int) $port >= 1 && (int) $port <= 65535 );
    }

    /**
     * Current request client IP, honouring the configured trusted proxy header.
     *
     * Reads only the needed headers, each sanitized at the point of access, so
     * the input-sanitization sniff is satisfied without any suppression.
     *
     * @return string
     */
    public static function get_client_ip() {
        $trusted = self::trusted_proxy_header();
        $server  = array();

        if ( isset( $_SERVER['REMOTE_ADDR'] ) ) {
            $server['REMOTE_ADDR'] = sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) );
        }

        if ( '' !== $trusted ) {
            $map = self::trusted_header_map();
            $key = $map[ $trusted ];
            if ( isset( $_SERVER[ $key ] ) ) {
                $server[ $key ] = sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) );
            }
        }

        return self::resolve_client_ip( $server, $trusted, self::trusted_proxies() );
    }

    /**
     * Whether the visitor reached the site over HTTPS
     *
     * is_ssl() only sees the connection that reaches PHP. Behind a proxy that
     * ends the TLS and talks to the server over http (Cloudflare in Flexible
     * mode, a load balancer), that connection is http while the visitor's is
     * https, and a redirect to https loops for ever (B105). The proxy says so
     * in X-Forwarded-Proto, and the header is believed only when the
     * connection comes from a proxy trusted by the rule the client address
     * uses (see forwarded_proto_is_https()), so a visitor who reaches PHP
     * directly cannot use it.
     *
     * Only decides whether Vigilant leaves a request alone: no redirect, and
     * the mixed content fixes run. It never sends anybody elsewhere.
     *
     * @since 3.2.0
     *
     * @return bool
     */
    public static function request_is_https() {
        if ( is_ssl() ) {
            return true;
        }

        $remote = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
        $proto  = isset( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) ) : '';

        return self::forwarded_proto_is_https( $remote, $proto, self::trusted_proxies() );
    }

    /**
     * Whether an X-Forwarded-Proto value can be believed and says https
     *
     * The peer has to be a proxy trusted as for the client address
     * (peer_is_trusted_proxy()): an address in the trusted proxies list,
     * one of Cloudflare's ranges, since Cloudflare sends this header as it
     * sends CF-Connecting-IP, or, with no list, the site's own network.
     * Proxies in a chain add their value at the end, so the last one is the
     * one the trusted peer wrote.
     *
     * @since 3.2.0
     *
     * @param string   $remote          REMOTE_ADDR of the request.
     * @param string   $proto           X-Forwarded-Proto as received, '' for none.
     * @param string[] $trusted_proxies Configured proxy IPs/CIDRs.
     * @return bool
     */
    public static function forwarded_proto_is_https( $remote, $proto, $trusted_proxies ) {
        $remote = trim( (string) $remote );

        if ( '' === trim( (string) $proto ) || ! filter_var( $remote, FILTER_VALIDATE_IP ) ) {
            return false;
        }

        $values = explode( ',', (string) $proto );

        if ( 'https' !== strtolower( trim( (string) end( $values ) ) ) ) {
            return false;
        }

        return self::peer_is_trusted_proxy( $remote, 'cf-connecting-ip', is_array( $trusted_proxies ) ? $trusted_proxies : array() );
    }

    /**
     * The request target as the client wrote it: path and query, with the
     * percent-encoding and the UTF-8 bytes intact.
     *
     * The one reader of REQUEST_URI for everything that is not the firewall's
     * pattern haystack. sanitize_text_field() is the wrong tool for it: it
     * deletes every %XX octet instead of decoding it (_sanitize_text_fields(),
     * wp-includes/formatting.php), so /categor%C3%ADa/ came out as /categora/
     * and a path in Cyrillic as //. The redirects built from that value landed
     * on a 404, the hidden login address written in a non-Latin script never
     * matched, and the activity log kept the evidence with the evidence removed
     * (measured on 1 oct 2026 against 3.0.1).
     *
     * esc_url_raw() keeps the %XX octets and the raw UTF-8, writes a space as
     * %20, drops what a URL cannot carry (< > " { } ^ ` and control characters)
     * and leaves a target that starts with a slash alone. Its liberties, none of
     * which matters to the callers: [ ] become %5B %5D, a ;// becomes ://, and a
     * target that does not start with a slash (OPTIONS *, an absolute-form
     * request line) comes back with a scheme added or empty, which is why a
     * caller that needs a path checks for the leading slash itself.
     *
     * Not for the firewall's pattern checks, which need the bytes untouched and
     * read their own raw copy (Vigilante_Firewall::gather_request_data()).
     *
     * @since 3.0.2
     *
     * @return string Path and query as sent, or '' when the server gives none.
     */
    public static function request_uri() {
        if ( ! isset( $_SERVER['REQUEST_URI'] ) || ! is_string( $_SERVER['REQUEST_URI'] ) ) {
            return '';
        }

        return esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) );
    }

    /**
     * Addresses of this site itself
     *
     * The loopback addresses, the ones the web server says it answers on
     * (SERVER_ADDR, and LOCAL_ADDR on IIS) and, when asked, the IPv4 addresses
     * the host of the site address resolves to. The requests WordPress sends
     * to itself, such as the REST API test of Site Health and the call to
     * wp-cron.php, come from one of them, so a blacklist entry that matches
     * one stops WordPress from reaching itself. Until 3.0.9 nothing kept such
     * an entry out, and a site that had blacklisted its own server had WP-Cron
     * stopped without a word (B104).
     *
     * Behind NAT or a CDN none of them has to be the address a request to
     * itself arrives from, so this backs a warning and never a decision about
     * a request. Every value comes from the server or from DNS, none from the
     * request.
     *
     * @since 3.0.9
     *
     * @param bool $resolve Whether to look up the host of the site in DNS, which can take a moment.
     * @return string[] Valid addresses, without repeats.
     */
    public static function own_site_addresses( $resolve = true ) {
        $addresses = array( '127.0.0.1', '::1' );

        if ( isset( $_SERVER['SERVER_ADDR'] ) && is_string( $_SERVER['SERVER_ADDR'] ) ) {
            $addresses[] = trim( sanitize_text_field( wp_unslash( $_SERVER['SERVER_ADDR'] ) ) );
        }
        if ( isset( $_SERVER['LOCAL_ADDR'] ) && is_string( $_SERVER['LOCAL_ADDR'] ) ) {
            $addresses[] = trim( sanitize_text_field( wp_unslash( $_SERVER['LOCAL_ADDR'] ) ) );
        }

        $host = wp_parse_url( home_url(), PHP_URL_HOST );
        if ( $resolve && is_string( $host ) && '' !== $host ) {
            $literal = trim( $host, '[]' );
            if ( false !== filter_var( $literal, FILTER_VALIDATE_IP ) ) {
                $addresses[] = $literal;
            } else {
                $addresses = array_merge( $addresses, self::resolve_own_host( $host ) );
            }
        }

        $valid = array();
        foreach ( $addresses as $address ) {
            if ( false !== filter_var( $address, FILTER_VALIDATE_IP ) && ! in_array( $address, $valid, true ) ) {
                $valid[] = $address;
            }
        }

        return $valid;
    }

    /**
     * IPv4 addresses the host of the site resolves to, remembered for a while
     *
     * The Dashboard asks on every view while the blacklist has entries, and a
     * lookup waits for the resolver, its whole timeout each time when DNS is
     * broken. And the hosting can disable gethostbynamel(): in PHP 8 a disabled
     * function does not exist, so calling it was a fatal error on the
     * Dashboard and when saving the Firewall tab (first blind review of 3.0.9,
     * measured with disable_functions). Twelve hours for an answer, ten
     * minutes for none.
     *
     * @since 3.0.9
     *
     * @param string $host Host name.
     * @return string[]
     */
    private static function resolve_own_host( $host ) {
        $key    = 'vigilante_own_ips_' . md5( strtolower( (string) $host ) );
        $cached = get_transient( $key );
        if ( is_array( $cached ) ) {
            return $cached;
        }

        $found = function_exists( 'gethostbynamel' ) ? gethostbynamel( (string) $host ) : false;
        $found = is_array( $found ) ? array_values( array_filter( $found, 'is_string' ) ) : array();
        set_transient( $key, $found, empty( $found ) ? 10 * MINUTE_IN_SECONDS : 12 * HOUR_IN_SECONDS );

        return $found;
    }

    /**
     * Entries of a list of patterns that match any of the given addresses
     *
     * @since 3.0.9
     *
     * @param array    $list      Patterns, in any form matches() accepts.
     * @param string[] $addresses Addresses to test.
     * @return string[] The entries that match, in the order of the list.
     */
    public static function entries_matching( $list, $addresses ) {
        $hits = array();

        foreach ( (array) $list as $entry ) {
            foreach ( (array) $addresses as $address ) {
                if ( self::matches( (string) $address, (string) $entry ) ) {
                    $hits[] = (string) $entry;
                    break;
                }
            }
        }

        return $hits;
    }
}
