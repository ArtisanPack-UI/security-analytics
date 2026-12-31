<?php

/**
 * RespondToAnomaly event listener.
 *
 * @package    ArtisanPack_UI
 * @subpackage SecurityAnalytics
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      1.2.1
 */

declare( strict_types=1 );

namespace ArtisanPackUI\SecurityAnalytics\Listeners;

use ArtisanPackUI\SecurityAnalytics\Analytics\Alerting\AlertManager;
use ArtisanPackUI\SecurityAnalytics\Analytics\IncidentResponse\IncidentResponder;
use ArtisanPackUI\SecurityAnalytics\Events\AnomalyDetected;
use Closure;
use Throwable;

/**
 * Passes a detected anomaly to the alert rules and to incident response.
 *
 * Only what an administrator set up is run: active alert rules and active
 * playbooks. An incident is opened for the anomaly, but the built-in default
 * actions (notify_admin, block_ip and revoke_sessions) are left to the
 * AnalyzeAnomalies job and to direct calls of IncidentResponder::respond().
 *
 * @since 1.2.1
 */
class RespondToAnomaly
{
    /**
     * How many callers currently handle incident response themselves.
     *
     * @since 1.2.1
     */
    protected static int $paused = 0;

    /**
     * Run a callback that detects anomalies and responds to them itself.
     *
     * @since 1.2.1
     *
     * @template TReturn
     *
     * @param  Closure(): TReturn  $callback  The callback to run.
     *
     * @return TReturn
     */
    public static function withoutIncidentResponse( Closure $callback ): mixed
    {
        self::$paused++;

        try {
            return $callback();
        } finally {
            self::$paused--;
        }
    }

    /**
     * Handle the event.
     *
     * Detection can run during a request, so nothing may escape from here.
     *
     * @since 1.2.1
     *
     * @param  AnomalyDetected  $event  The detected anomaly.
     */
    public function handle( AnomalyDetected $event ): void
    {
        try {
            app( AlertManager::class )->processAnomaly( $event->anomaly );
        } catch ( Throwable $e ) {
            report( $e );
        }

        if ( self::$paused > 0 ) {
            return;
        }

        try {
            app( IncidentResponder::class )->respond( $event->anomaly, [] );
        } catch ( Throwable $e ) {
            report( $e );
        }
    }
}
