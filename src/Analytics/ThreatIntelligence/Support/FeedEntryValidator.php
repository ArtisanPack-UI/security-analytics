<?php

/**
 * Checks entries of external threat feeds.
 *
 * @package    ArtisanPack_UI
 * @subpackage SecurityAnalytics
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      1.2.1
 */

declare( strict_types=1 );

namespace ArtisanPackUI\SecurityAnalytics\Analytics\ThreatIntelligence\Support;

use ArtisanPackUI\SecurityAnalytics\Models\ThreatIndicator;

/**
 * Decides whether an entry of a feed may become a threat indicator.
 *
 * A feed is somebody else's data. An entry such as 127.0.0.1 or 10.0.0.1 would
 * mark the app's own server or network as a threat.
 *
 * @since 1.2.1
 */
class FeedEntryValidator
{
    /**
     * Check one entry.
     *
     * @since 1.2.1
     *
     * @param  mixed  $type   The indicator type.
     * @param  mixed  $value  The indicator value.
     *
     * @return bool
     */
    public static function accepts( mixed $type, mixed $value ): bool
    {
        if ( ! is_string( $value ) || '' === $value || strlen( $value ) > 500 ) {
            return false;
        }

        return match ( $type ) {
            ThreatIndicator::TYPE_IP     => self::isPublicIp( $value ),
            ThreatIndicator::TYPE_DOMAIN => self::isPublicDomain( $value ),
            ThreatIndicator::TYPE_URL    => self::isPublicUrl( $value ),
            ThreatIndicator::TYPE_EMAIL  => false !== filter_var( $value, FILTER_VALIDATE_EMAIL ),
            ThreatIndicator::TYPE_HASH   => 1 === preg_match( '/^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})$/i', $value ),
            default                      => false,
        };
    }

    /**
     * Check that an address is a single public IP address.
     *
     * @since 1.2.1
     *
     * @param  string  $value  The address.
     *
     * @return bool
     */
    protected static function isPublicIp( string $value ): bool
    {
        return false !== filter_var( $value, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE );
    }

    /**
     * Check that a value is a full domain name.
     *
     * @since 1.2.1
     *
     * @param  string  $value  The domain name.
     *
     * @return bool
     */
    protected static function isPublicDomain( string $value ): bool
    {
        return strlen( $value ) <= 253
            && 1 === preg_match( '/^(?:[\p{L}\p{N}_](?:[\p{L}\p{N}_-]{0,61}[\p{L}\p{N}_])?\.)+\p{L}[\p{L}\p{N}-]{1,62}$/u', $value )
            && 1 !== preg_match( '/\.(?:localhost|local|internal|localdomain)$/i', $value );
    }

    /**
     * Check that a value is a web address on a public host.
     *
     * @since 1.2.1
     *
     * @param  string  $value  The address.
     *
     * @return bool
     */
    protected static function isPublicUrl( string $value ): bool
    {
        $host   = parse_url( $value, PHP_URL_HOST );
        $scheme = parse_url( $value, PHP_URL_SCHEME );

        if ( ! is_string( $host ) || ! is_string( $scheme ) || ! in_array( strtolower( $scheme ), ['http', 'https', 'ftp'], true ) ) {
            return false;
        }

        $host = trim( $host, '[]' );

        return self::isPublicIp( $host ) || self::isPublicDomain( $host );
    }
}
