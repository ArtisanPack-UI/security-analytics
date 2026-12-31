<?php

/**
 * Removes secrets from request addresses before they are stored.
 *
 * @package    ArtisanPack_UI
 * @subpackage SecurityAnalytics
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      1.2.1
 */

declare( strict_types=1 );

namespace ArtisanPackUI\SecurityAnalytics\Support;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use Throwable;

/**
 * Turns a request into an address that is safe to keep in an audit trail.
 *
 * Reset links, verification links, invitations and magic links carry a secret
 * in the path or the query string. Anyone who can read the event list, the log
 * channel or an export could use it, so only the path is kept and secret
 * looking parts of it are replaced.
 *
 * @since 1.2.1
 */
class UrlSanitizer
{
    /**
     * Text that replaces a removed value.
     *
     * @since 1.2.1
     */
    public const REDACTED = '[redacted]';

    /**
     * Length of the `url` column on the security_events table.
     *
     * @since 1.2.1
     */
    protected const MAX_LENGTH = 2048;

    /**
     * Route parameter names that hold a secret.
     *
     * @since 1.2.1
     */
    protected const SECRET_PARAMETERS = '/(token|hash|signature|secret|password|otp|nonce|invitation|invite|code$|key$)/i';

    /**
     * Path segments that are followed by a secret.
     *
     * @since 1.2.1
     */
    protected const SECRET_FOLLOWS = '/^(reset|reset-password|password-reset|magic|magic-link|magic-login|login-link|invite|invites|invitation|invitations|unsubscribe)$/i';

    /**
     * Get the path of a request without its query string and secrets.
     *
     * @since 1.2.1
     *
     * @param  Request|null  $request  The request to describe.
     *
     * @return string|null The safe path, or null without a request.
     */
    public static function fromRequest( ?Request $request ): ?string
    {
        if ( null === $request ) {
            return null;
        }

        return self::clean( $request->getRequestUri(), self::secretRouteValues( $request ) );
    }

    /**
     * Clean an address that was stored before addresses were sanitized.
     *
     * The address is matched against the app's routes, so a secret is also
     * found when only the name of its route parameter gives it away.
     *
     * @since 1.2.1
     *
     * @param  string       $url     The stored address.
     * @param  string|null  $method  The request method, when it is known.
     *
     * @return string The address without its query string and secrets.
     */
    public static function fromStored( string $url, ?string $method = null ): string
    {
        $secrets = [];

        try {
            $request = Request::create( $url, $method ?? 'GET' );
            $route   = Route::getRoutes()->match( $request );

            $request->setRouteResolver( fn () => $route );

            $secrets = self::secretRouteValues( $request );
        } catch ( Throwable ) {
            // The route is gone or the address is malformed: the patterns
            // below still apply.
        }

        return self::clean( $url, $secrets );
    }

    /**
     * Remove the query string and replace secret segments.
     *
     * @since 1.2.1
     *
     * @param  string              $address  The address to clean.
     * @param  array<int, string>  $secrets  Values of secret route parameters.
     *
     * @return string
     */
    protected static function clean( string $address, array $secrets ): string
    {
        $path = explode( '?', $address, 2 )[0];
        $path = explode( '#', $path, 2 )[0];

        $segments = explode( '/', $path );
        $previous = '';

        foreach ( $segments as $index => $segment ) {
            $value = rawurldecode( $segment );

            if ( '' !== $value && self::isSecret( $value, $previous, $secrets ) ) {
                $segments[ $index ] = self::REDACTED;
            }

            $previous = $value;
        }

        return mb_substr( mb_scrub( implode( '/', $segments ), 'UTF-8' ), 0, self::MAX_LENGTH );
    }

    /**
     * Get the values of route parameters whose name says they are secret.
     *
     * @since 1.2.1
     *
     * @param  Request  $request  The request to read.
     *
     * @return array<int, string>
     */
    protected static function secretRouteValues( Request $request ): array
    {
        $route = $request->route();

        if ( ! is_object( $route ) || ! method_exists( $route, 'originalParameters' ) || ! $route->hasParameters() ) {
            return [];
        }

        $values = [];

        foreach ( $route->originalParameters() as $name => $value ) {
            if ( is_string( $value ) && 1 === preg_match( self::SECRET_PARAMETERS, (string) $name ) ) {
                $values[] = $value;
            }
        }

        return $values;
    }

    /**
     * Decide whether one path segment must not be stored.
     *
     * @since 1.2.1
     *
     * @param  string              $value     The decoded segment.
     * @param  string              $previous  The decoded segment before it.
     * @param  array<int, string>  $secrets   Values of secret route parameters.
     *
     * @return bool
     */
    protected static function isSecret( string $value, string $previous, array $secrets ): bool
    {
        if ( in_array( $value, $secrets, true ) ) {
            return true;
        }

        // A route such as /account/{token}.json. Short values are left out,
        // because they turn up in ordinary segments too.
        foreach ( $secrets as $secret ) {
            if ( strlen( $secret ) >= 4 && 1 === preg_match( '/(?<![A-Za-z0-9])' . preg_quote( $secret, '/' ) . '(?![A-Za-z0-9])/', $value ) ) {
                return true;
            }
        }

        if ( 1 === preg_match( self::SECRET_FOLLOWS, $previous ) ) {
            return true;
        }

        // Long unbroken values: hex digests, random strings and base64.
        if ( 1 === preg_match( '/^[A-Za-z0-9+=]{32,}$/', $value ) ) {
            return true;
        }

        // Url-safe base64 and signed tokens. Mixed case plus a digit keeps
        // long readable slugs and lower case UUIDs intact.
        return strlen( $value ) >= 32
            && 1 === preg_match( '/^[A-Za-z0-9_.~=-]+$/', $value )
            && 1 === preg_match( '/[A-Z]/', $value )
            && 1 === preg_match( '/[a-z]/', $value )
            && 1 === preg_match( '/[0-9]/', $value );
    }
}
