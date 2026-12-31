<?php

/**
 * LogAuthenticationEvents event listener.
 *
 * @package    ArtisanPack_UI
 * @subpackage SecurityAnalytics
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      1.0.0
 */

declare( strict_types=1 );

namespace ArtisanPackUI\SecurityAnalytics\Listeners;

use ArtisanPackUI\SecurityAnalytics\Contracts\SecurityEventLoggerInterface;
use ArtisanPackUI\SecurityAnalytics\Models\SecurityEvent;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Lockout;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Illuminate\Auth\Events\OtherDeviceLogout;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Auth\Events\Registered;
use Illuminate\Auth\Events\Verified;
use Illuminate\Events\Dispatcher;
use Throwable;
use WeakMap;

class LogAuthenticationEvents
{
    /**
     * Events that were already recorded, so that an app that also subscribes
     * this listener itself does not get every row twice.
     *
     * @since 1.2.1
     *
     * @var WeakMap<object, bool>|null
     */
    protected static ?WeakMap $recorded = null;

    public function __construct(
        protected SecurityEventLoggerInterface $logger,
    ) {
    }

    /**
     * Register the listeners for the subscriber.
     */
    public function subscribe( Dispatcher $events ): void
    {
        $events->listen( Login::class, [self::class, 'handleLogin'] );
        $events->listen( Failed::class, [self::class, 'handleFailed'] );
        $events->listen( Logout::class, [self::class, 'handleLogout'] );
        $events->listen( Lockout::class, [self::class, 'handleLockout'] );
        $events->listen( PasswordReset::class, [self::class, 'handlePasswordReset'] );
        $events->listen( Registered::class, [self::class, 'handleRegistered'] );
        $events->listen( Verified::class, [self::class, 'handleVerified'] );
        $events->listen( OtherDeviceLogout::class, [self::class, 'handleOtherDeviceLogout'] );
    }

    /**
     * Handle successful login events.
     */
    public function handleLogin( Login $event ): void
    {
        if ( ! $this->shouldRecord( 'loginSuccess', $event ) ) {
            return;
        }

        $this->record( $event, 'login_success', [
            'user_id'  => $event->user->getAuthIdentifier(),
            'guard'    => $event->guard,
            'remember' => $event->remember,
        ], SecurityEvent::SEVERITY_INFO );
    }

    /**
     * Handle failed login events.
     */
    public function handleFailed( Failed $event ): void
    {
        if ( ! $this->shouldRecord( 'loginFailed', $event ) ) {
            return;
        }

        $this->record( $event, 'login_failed', [
            'user_id'     => $event->user?->getAuthIdentifier(),
            'guard'       => $event->guard,
            'credentials' => $this->sanitizeCredentials( $event->credentials ),
        ], SecurityEvent::SEVERITY_WARNING );
    }

    /**
     * Handle logout events.
     */
    public function handleLogout( Logout $event ): void
    {
        if ( ! $this->shouldRecord( 'logout', $event ) ) {
            return;
        }

        $this->record( $event, 'logout', [
            'user_id' => $event->user?->getAuthIdentifier(),
            'guard'   => $event->guard,
        ], SecurityEvent::SEVERITY_INFO );
    }

    /**
     * Handle lockout events.
     */
    public function handleLockout( Lockout $event ): void
    {
        if ( ! $this->shouldRecord( 'lockout', $event ) ) {
            return;
        }

        $email = $event->request->input( 'email' );

        $this->record( $event, 'lockout', [
            'ip_address' => $event->request->ip(),
            'email'      => is_string( $email ) && '' !== $email ? $this->maskEmail( $email ) : null,
        ], SecurityEvent::SEVERITY_WARNING );
    }

    /**
     * Handle password reset events.
     */
    public function handlePasswordReset( PasswordReset $event ): void
    {
        if ( ! $this->shouldRecord( 'passwordReset', $event ) ) {
            return;
        }

        $this->record( $event, 'password_reset', [
            'user_id' => $event->user->getAuthIdentifier(),
        ], SecurityEvent::SEVERITY_INFO );
    }

    /**
     * Handle user registered events.
     */
    public function handleRegistered( Registered $event ): void
    {
        if ( ! $this->shouldRecord( 'registered', $event ) ) {
            return;
        }

        $this->record( $event, 'registered', [
            'user_id' => $event->user->getAuthIdentifier(),
        ], SecurityEvent::SEVERITY_INFO );
    }

    /**
     * Handle email verified events.
     */
    public function handleVerified( Verified $event ): void
    {
        if ( ! $this->shouldRecord( 'emailVerified', $event ) ) {
            return;
        }

        $this->record( $event, 'email_verified', [
            'user_id' => $event->user->getAuthIdentifier(),
        ], SecurityEvent::SEVERITY_INFO );
    }

    /**
     * Handle other device logout events.
     */
    public function handleOtherDeviceLogout( OtherDeviceLogout $event ): void
    {
        if ( ! $this->shouldRecord( 'otherDeviceLogout', $event ) ) {
            return;
        }

        $this->record( $event, 'other_device_logout', [
            'user_id' => $event->user->getAuthIdentifier(),
            'guard'   => $event->guard,
        ], SecurityEvent::SEVERITY_INFO );
    }

    /**
     * Decide whether an event still has to be recorded.
     *
     * @since 1.2.1
     *
     * @param  string  $name   The switch in the config file.
     * @param  object  $event  The Laravel event.
     *
     * @return bool
     */
    protected function shouldRecord( string $name, object $event ): bool
    {
        // The two `auto_log_auth_events` switches were documented before 1.2.1
        // without being read. They are honoured for apps that set them.
        if (
            ! config( 'artisanpack.security-analytics.logging.auto_log_auth_events', true )
            || ! config( 'artisanpack.security-analytics.auto_log_auth_events', true )
        ) {
            return false;
        }

        return $this->isEventEnabled( $name ) && ! isset( self::recorded()[ $event ] );
    }

    /**
     * Record an event without ever failing the request it belongs to.
     *
     * @since 1.2.1
     *
     * @param  object                $event     The Laravel event.
     * @param  string                $name      The event name to store.
     * @param  array<string, mixed>  $data      Details to store.
     * @param  string                $severity  The severity to store.
     */
    protected function record( object $event, string $name, array $data, string $severity ): void
    {
        self::recorded()[ $event ] = true;

        try {
            $this->logger->authentication( $name, $data, $severity );
        } catch ( Throwable $e ) {
            try {
                report( $e );
            } catch ( Throwable ) {
                // The log is what failed. Signing in still has to work.
            }
        }
    }

    /**
     * Get the map of recorded events.
     *
     * @since 1.2.1
     *
     * @return WeakMap<object, bool>
     */
    protected static function recorded(): WeakMap
    {
        return self::$recorded ??= new WeakMap();
    }

    /**
     * Check if a specific authentication event is enabled.
     */
    protected function isEventEnabled( string $event ): bool
    {
        return config( "artisanpack.security-analytics.events.authentication.events.{$event}", true );
    }

    /**
     * Sanitize credentials to remove sensitive data.
     */
    protected function sanitizeCredentials( array $credentials ): array
    {
        $sanitized = $credentials;

        // Remove password-related fields
        unset(
            $sanitized['password'],
            $sanitized['password_confirmation'],
            $sanitized['current_password'],
            $sanitized['new_password'],
        );

        // Apps can sign people in with other secrets than a password.
        $sanitized = array_filter(
            $sanitized,
            fn ( $key ) => 1 !== preg_match( '/pass|token|secret|code|otp|pin$|key$/i', (string) $key ),
            ARRAY_FILTER_USE_KEY,
        );

        // Mask email if present
        if ( isset( $sanitized['email'] ) ) {
            $sanitized['email'] = is_string( $sanitized['email'] ) ? $this->maskEmail( $sanitized['email'] ) : '***';
        }

        return $sanitized;
    }

    /**
     * Mask an email address for privacy.
     */
    protected function maskEmail( string $email ): string
    {
        $parts = explode( '@', $email );

        if ( 2 !== count( $parts ) ) {
            return '***';
        }

        $name   = $parts[0];
        $domain = $parts[1];

        if ( strlen( $name ) <= 2 ) {
            $maskedName = str_repeat( '*', strlen( $name ) );
        } else {
            $maskedName = substr( $name, 0, 1 ) . str_repeat( '*', strlen( $name ) - 2 ) . substr( $name, -1 );
        }

        return $maskedName . '@' . $domain;
    }
}
