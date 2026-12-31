<?php

/**
 * AbstractAction incident response action.
 *
 * @package    ArtisanPack_UI
 * @subpackage SecurityAnalytics
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      1.0.0
 */

declare( strict_types=1 );

namespace ArtisanPackUI\SecurityAnalytics\Analytics\IncidentResponse\Actions;

use ArtisanPackUI\SecurityAnalytics\Analytics\IncidentResponse\Contracts\ResponseActionInterface;
use ArtisanPackUI\SecurityAnalytics\Models\Anomaly;
use ArtisanPackUI\SecurityAnalytics\Models\SecurityIncident;
use Symfony\Component\HttpFoundation\IpUtils;

abstract class AbstractAction implements ResponseActionInterface
{
    /**
     * {@inheritdoc}
     */
    public function requiresApproval(): bool
    {
        return false;
    }

    /**
     * {@inheritdoc}
     */
    public function validate( array $config = [] ): array
    {
        return []; // No errors by default
    }

    /**
     * Create a success result.
     *
     * @param  array<string, mixed>  $data
     *
     * @return array<string, mixed>
     */
    protected function success( string $message, array $data = [] ): array
    {
        return [
            'success'     => true,
            'action'      => $this->getName(),
            'message'     => $message,
            'data'        => $data,
            'executed_at' => now()->toIso8601String(),
        ];
    }

    /**
     * Create a result for an action that only leaves a mark for the app.
     *
     * The package stores the mark but has nothing that acts on it, so the
     * result must not read as if the user or address was stopped.
     *
     * @since 1.2.1
     *
     * @param  string                $message  What was stored.
     * @param  string                $check    The method the app has to check.
     * @param  array<string, mixed>  $data     Extra result data.
     *
     * @return array<string, mixed>
     */
    protected function marked( string $message, string $check, array $data = [] ): array
    {
        return $this->success(
            $message . ' ' . __( 'It only takes effect where your app checks :check.', ['check' => $check] ),
            array_merge( $data, ['enforced' => false] ),
        );
    }

    /**
     * Check whether an address is the machine itself.
     *
     * Marking it would hit every visitor of an app behind a local proxy whose
     * trusted proxies are not set up, and never an attacker.
     *
     * @since 1.2.1
     *
     * @param  string  $ip  The address to check.
     *
     * @return bool
     */
    protected function isLoopback( string $ip ): bool
    {
        return IpUtils::checkIp( $ip, ['127.0.0.0/8', '0.0.0.0/32', '::1/128', '::/128', '::ffff:127.0.0.0/104'] );
    }

    /**
     * Create a failure result.
     *
     * @param  array<string, mixed>  $data
     *
     * @return array<string, mixed>
     */
    protected function failure( string $message, array $data = [] ): array
    {
        return [
            'success'     => false,
            'action'      => $this->getName(),
            'message'     => $message,
            'data'        => $data,
            'executed_at' => now()->toIso8601String(),
        ];
    }

    /**
     * Log the action to the incident.
     *
     * @param  array<string, mixed>  $result
     */
    protected function logToIncident( SecurityIncident $incident, array $result ): void
    {
        $incident->addAction( $this->getName(), $result );
    }

    /**
     * Get user ID from anomaly metadata.
     */
    protected function getUserIdFromAnomaly( Anomaly $anomaly ): ?int
    {
        return $anomaly->user_id ?? ( $anomaly->metadata['user_id'] ?? null );
    }

    /**
     * Get IP address from anomaly metadata.
     */
    protected function getIpFromAnomaly( Anomaly $anomaly ): ?string
    {
        // First check the ip_address column, then fall back to metadata
        return $anomaly->ip_address ?? ( $anomaly->metadata['ip'] ?? ( $anomaly->metadata['ip_address'] ?? null ) );
    }
}
