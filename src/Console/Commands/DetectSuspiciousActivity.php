<?php

/**
 * `DetectSuspiciousActivity` Artisan command.
 *
 * @package    ArtisanPack_UI
 * @subpackage SecurityAnalytics
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      1.0.0
 */

declare( strict_types=1 );

namespace ArtisanPackUI\SecurityAnalytics\Console\Commands;

use ArtisanPackUI\SecurityAnalytics\Contracts\SecurityEventLoggerInterface;
use ArtisanPackUI\SecurityAnalytics\Notifications\SuspiciousActivityNotification;
use Illuminate\Console\Command;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Notification;
use Throwable;

class DetectSuspiciousActivity extends Command
{
    /**
     * The name and signature of the console command.
     *
     * @var string
     */
    protected $signature = 'security:detect
                            {--notify : Send notifications for detected suspicious activity}';

    /**
     * The console command description.
     *
     * @var string
     */
    protected $description = 'Detect suspicious activity patterns';

    /**
     * Execute the console command.
     */
    public function handle( SecurityEventLoggerInterface $logger ): int
    {
        $this->info( 'Analyzing security events for suspicious activity...' );
        $this->newLine();

        $suspicious = $logger->detectSuspiciousActivity();

        if ( $suspicious->isEmpty() ) {
            $this->info( 'No suspicious activity detected.' );

            return self::SUCCESS;
        }

        $this->warn( "Detected {$suspicious->count()} suspicious pattern(s):" );
        $this->newLine();

        foreach ( $suspicious as $item ) {
            $this->displaySuspiciousItem( $item );
        }

        if ( $this->option( 'notify' ) ) {
            $this->sendNotifications( $suspicious );
        }

        return self::SUCCESS;
    }

    /**
     * Display a suspicious activity item.
     */
    protected function displaySuspiciousItem( array $item ): void
    {
        $type      = $item['type'];
        $threshold = $item['threshold'];
        $count     = $item['count'];
        $window    = $item['window_minutes'];

        switch ( $type ) {
            case 'failed_logins_per_ip':
                $this->line( "<fg=red>Failed Logins from IP:</> {$item['ip_address']}" );
                $this->line( "  Count: {$count} (threshold: {$threshold})" );
                $this->line( "  Window: {$window} minutes" );
                break;

            case 'failed_logins_per_user':
                $this->line( "<fg=red>Failed Logins for User:</> {$item['user_id']}" );
                $this->line( "  Count: {$count} (threshold: {$threshold})" );
                $this->line( "  Window: {$window} minutes" );
                break;

            case 'permission_denials_per_user':
                $this->line( "<fg=yellow>Permission Denials for User:</> {$item['user_id']}" );
                $this->line( "  Count: {$count} (threshold: {$threshold})" );
                $this->line( "  Window: {$window} minutes" );
                break;

            default:
                $this->line( "<fg=yellow>Unknown Pattern:</> {$type}" );
                $this->line( '  Details: ' . json_encode( $item ) );
        }

        $this->newLine();
    }

    /**
     * Send notifications for suspicious activity.
     */
    protected function sendNotifications( Collection $suspicious ): void
    {
        $alertingConfig = config( 'artisanpack.security-analytics.alerting', [] );

        if ( ! ( $alertingConfig['enabled'] ?? false ) ) {
            $this->warn( 'Alerting is disabled in configuration.' );

            return;
        }

        $recipients = $alertingConfig['recipients'] ?? '';

        $recipientsArray = is_string( $recipients )
            ? array_values( array_filter( array_map( 'trim', explode( ',', $recipients ) ) ) )
            : (array) $recipients;

        if ( [] === $recipientsArray ) {
            $this->warn( 'No alert recipients configured.' );

            return;
        }

        $throttle = (int) ( $alertingConfig['throttleMinutes'] ?? 15 );

        if ( $throttle > 0 ) {
            // add() claims a pattern, so two runs at once mail it only once.
            $suspicious = $suspicious->filter( fn ( array $item ): bool => Cache::add( $this->throttleKey( $item ), true, now()->addMinutes( $throttle ) ) )->values();
        }

        if ( $suspicious->isEmpty() ) {
            $this->info( __( 'These patterns were already mailed in the last :minutes minutes.', ['minutes' => $throttle] ) );

            return;
        }

        $this->info( 'Sending notifications...' );

        try {
            Notification::route( 'mail', $recipientsArray )
                ->notify( new SuspiciousActivityNotification( $suspicious ) );
        } catch ( Throwable $e ) {
            // Nothing was mailed, so the next run has to try again.
            $suspicious->each( fn ( array $item ) => Cache::forget( $this->throttleKey( $item ) ) );

            throw $e;
        }

        $this->info( 'Notifications sent to: ' . implode( ', ', $recipientsArray ) );
    }

    /**
     * Get the cache key that marks a pattern as mailed.
     *
     * @since 1.2.1
     *
     * @param  array<string, mixed>  $item  The pattern.
     *
     * @return string
     */
    protected function throttleKey( array $item ): string
    {
        return 'security_detect_notified:' . sha1( implode( '|', [$item['type'] ?? '', $item['ip_address'] ?? '', $item['user_id'] ?? ''] ) );
    }
}
