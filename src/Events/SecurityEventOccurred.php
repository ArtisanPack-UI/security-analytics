<?php

/**
 * SecurityEventOccurred event.
 *
 * @package    ArtisanPack_UI
 * @subpackage SecurityAnalytics
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      1.0.0
 */

declare( strict_types=1 );

namespace ArtisanPackUI\SecurityAnalytics\Events;

use ArtisanPackUI\SecurityAnalytics\Models\SecurityEvent;
use Illuminate\Broadcasting\InteractsWithSockets;
use Illuminate\Broadcasting\PrivateChannel;
use Illuminate\Contracts\Broadcasting\ShouldBroadcast;
use Illuminate\Foundation\Events\Dispatchable;
use Illuminate\Queue\SerializesModels;

class SecurityEventOccurred implements ShouldBroadcast
{
    use Dispatchable;
use InteractsWithSockets;
use SerializesModels;

    public const TYPE_AUTHENTICATION = 'authentication';

    public const TYPE_AUTHORIZATION = 'authorization';

    public const TYPE_ACCESS = 'access';

    public const TYPE_THREAT = 'threat';

    public const TYPE_COMPLIANCE = 'compliance';

    public const TYPE_SYSTEM = 'system';

    public const SEVERITY_INFO = 'info';

    public const SEVERITY_LOW = 'low';

    public const SEVERITY_MEDIUM = 'medium';

    public const SEVERITY_HIGH = 'high';

    public const SEVERITY_CRITICAL = 'critical';

    /**
     * Whether the event may be sent to the broadcaster.
     *
     * @since 1.2.1
     */
    protected bool $broadcastable = true;

    /**
     * Create a new event instance.
     *
     * @param  array<string, mixed>  $metadata
     */
    public function __construct(
        public string $eventType,
        public string $category,
        public string $severity,
        public string $message,
        public array $metadata = [],
        public ?int $userId = null,
        public ?string $ipAddress = null,
        public ?SecurityEvent $securityEvent = null,
    ) {
    }

    /**
     * Describe a stored security event.
     *
     * The result is not broadcast. The details of a stored event can hold
     * personal data, and before 1.2.1 nothing the package stored was sent to
     * a broadcaster.
     *
     * @since 1.2.1
     *
     * @param  SecurityEvent  $event  The stored event.
     *
     * @return self
     */
    public static function fromSecurityEvent( SecurityEvent $event ): self
    {
        $occurred = new self(
            eventType: $event->event_name,
            category: match ( $event->event_type ) {
                SecurityEvent::TYPE_ROLE_CHANGE,
                SecurityEvent::TYPE_PERMISSION_CHANGE  => self::TYPE_AUTHORIZATION,
                SecurityEvent::TYPE_API_ACCESS,
                SecurityEvent::TYPE_TOKEN_MANAGEMENT   => self::TYPE_ACCESS,
                SecurityEvent::TYPE_SECURITY_VIOLATION => self::TYPE_THREAT,
                default                                => $event->event_type,
            },
            severity: match ( $event->severity ) {
                SecurityEvent::SEVERITY_CRITICAL => self::SEVERITY_CRITICAL,
                SecurityEvent::SEVERITY_ERROR    => self::SEVERITY_HIGH,
                SecurityEvent::SEVERITY_WARNING  => self::SEVERITY_MEDIUM,
                default                          => self::SEVERITY_INFO,
            },
            message: "Security Event [{$event->event_type}]: {$event->event_name}",
            metadata: $event->details ?? [],
            userId: $event->user_id,
            ipAddress: $event->ip_address,
            securityEvent: $event,
        );

        $occurred->broadcastable = false;

        return $occurred;
    }

    /**
     * Decide whether the event is broadcast.
     *
     * @since 1.2.1
     *
     * @return bool
     */
    public function broadcastWhen(): bool
    {
        return $this->broadcastable;
    }

    /**
     * Get the channels the event should broadcast on.
     *
     * @return array<int, \Illuminate\Broadcasting\Channel>
     */
    public function broadcastOn(): array
    {
        return [
            new PrivateChannel( 'security.dashboard' ),
            new PrivateChannel( 'security.events' ),
        ];
    }

    /**
     * Get the data to broadcast.
     *
     * @return array<string, mixed>
     */
    public function broadcastWith(): array
    {
        return [
            'event_type' => $this->eventType,
            'category'   => $this->category,
            'severity'   => $this->severity,
            'message'    => $this->message,
            'metadata'   => $this->metadata,
            'user_id'    => $this->userId,
            'ip_address' => $this->ipAddress,
            'timestamp'  => now()->toIso8601String(),
        ];
    }

    /**
     * The event's broadcast name.
     */
    public function broadcastAs(): string
    {
        return 'security.event';
    }

    /**
     * Create an authentication event.
     *
     * @param  array<string, mixed>  $metadata
     */
    public static function authentication(
        string $action,
        string $message,
        string $severity = self::SEVERITY_INFO,
        array $metadata = [],
        ?int $userId = null,
        ?string $ipAddress = null,
    ): self {
        return new self(
            eventType: $action,
            category: self::TYPE_AUTHENTICATION,
            severity: $severity,
            message: $message,
            metadata: $metadata,
            userId: $userId,
            ipAddress: $ipAddress,
        );
    }

    /**
     * Create an authorization event.
     *
     * @param  array<string, mixed>  $metadata
     */
    public static function authorization(
        string $action,
        string $message,
        string $severity = self::SEVERITY_INFO,
        array $metadata = [],
        ?int $userId = null,
        ?string $ipAddress = null,
    ): self {
        return new self(
            eventType: $action,
            category: self::TYPE_AUTHORIZATION,
            severity: $severity,
            message: $message,
            metadata: $metadata,
            userId: $userId,
            ipAddress: $ipAddress,
        );
    }

    /**
     * Create a threat event.
     *
     * @param  array<string, mixed>  $metadata
     */
    public static function threat(
        string $threatType,
        string $message,
        string $severity = self::SEVERITY_HIGH,
        array $metadata = [],
        ?int $userId = null,
        ?string $ipAddress = null,
    ): self {
        return new self(
            eventType: $threatType,
            category: self::TYPE_THREAT,
            severity: $severity,
            message: $message,
            metadata: $metadata,
            userId: $userId,
            ipAddress: $ipAddress,
        );
    }

    /**
     * Create an access event.
     *
     * @param  array<string, mixed>  $metadata
     */
    public static function access(
        string $action,
        string $message,
        string $severity = self::SEVERITY_INFO,
        array $metadata = [],
        ?int $userId = null,
        ?string $ipAddress = null,
    ): self {
        return new self(
            eventType: $action,
            category: self::TYPE_ACCESS,
            severity: $severity,
            message: $message,
            metadata: $metadata,
            userId: $userId,
            ipAddress: $ipAddress,
        );
    }

    /**
     * Create a compliance event.
     *
     * @param  array<string, mixed>  $metadata
     */
    public static function compliance(
        string $control,
        string $message,
        string $severity = self::SEVERITY_INFO,
        array $metadata = [],
        ?int $userId = null,
        ?string $ipAddress = null,
    ): self {
        return new self(
            eventType: $control,
            category: self::TYPE_COMPLIANCE,
            severity: $severity,
            message: $message,
            metadata: $metadata,
            userId: $userId,
            ipAddress: $ipAddress,
        );
    }

    /**
     * Create a system event.
     *
     * @param  array<string, mixed>  $metadata
     */
    public static function system(
        string $eventType,
        string $message,
        string $severity = self::SEVERITY_INFO,
        array $metadata = [],
    ): self {
        return new self(
            eventType: $eventType,
            category: self::TYPE_SYSTEM,
            severity: $severity,
            message: $message,
            metadata: $metadata,
        );
    }
}
