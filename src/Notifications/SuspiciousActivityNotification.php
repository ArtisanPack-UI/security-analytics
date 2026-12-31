<?php

/**
 * SuspiciousActivityNotification notification.
 *
 * @package    ArtisanPack_UI
 * @subpackage SecurityAnalytics
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      1.2.1
 */

declare( strict_types=1 );

namespace ArtisanPackUI\SecurityAnalytics\Notifications;

use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;
use Illuminate\Support\Collection;

/**
 * Mails the patterns that `security:detect --notify` found.
 *
 * @since 1.2.1
 */
class SuspiciousActivityNotification extends Notification
{
    /**
     * Create a new notification instance.
     *
     * @since 1.2.1
     *
     * @param  Collection<int, array<string, mixed>>  $suspicious  The detected patterns.
     */
    public function __construct(
        protected Collection $suspicious,
    ) {
    }

    /**
     * Get the notification's delivery channels.
     *
     * @since 1.2.1
     *
     * @param  object  $notifiable  The recipient.
     *
     * @return array<int, string>
     */
    public function via( object $notifiable ): array
    {
        return ['mail'];
    }

    /**
     * Get the mail representation of the notification.
     *
     * @since 1.2.1
     *
     * @param  object  $notifiable  The recipient.
     *
     * @return MailMessage
     */
    public function toMail( object $notifiable ): MailMessage
    {
        $count = $this->suspicious->count();

        $mail = ( new MailMessage() )
            ->subject( __( '[Security] Suspicious activity on :app', ['app' => config( 'app.name' )] ) )
            ->greeting( __( 'Suspicious activity detected' ) )
            ->line( trans_choice( ':count pattern passed its threshold.|:count patterns passed their threshold.', $count, ['count' => $count] ) );

        foreach ( $this->suspicious as $item ) {
            $mail->line( '- ' . $this->describe( $item ) );
        }

        return $mail->line( __( 'Run php artisan security:events:list to see the events.' ) );
    }

    /**
     * Describe one detected pattern.
     *
     * @since 1.2.1
     *
     * @param  array<string, mixed>  $item  The pattern.
     *
     * @return string
     */
    protected function describe( array $item ): string
    {
        $values = [
            'count'     => $item['count'] ?? 0,
            'minutes'   => $item['window_minutes'] ?? 0,
            'threshold' => $item['threshold'] ?? 0,
            'ip'        => $item['ip_address'] ?? '',
            'user'      => $item['user_id'] ?? '',
            'type'      => $item['type'] ?? '',
        ];

        return match ( $item['type'] ?? null ) {
            'failed_logins_per_ip'        => __( ':count failed logins from :ip in :minutes minutes (threshold :threshold)', $values ),
            'failed_logins_per_user'      => __( ':count failed logins for user :user in :minutes minutes (threshold :threshold)', $values ),
            'permission_denials_per_user' => __( ':count permission denials for user :user in :minutes minutes (threshold :threshold)', $values ),
            default                       => __( ':type: :count in :minutes minutes (threshold :threshold)', $values ),
        };
    }
}
