<?php

declare( strict_types=1 );

use ArtisanPackUI\SecurityAnalytics\Contracts\SecurityEventLoggerInterface;
use ArtisanPackUI\SecurityAnalytics\Events\SecurityEventOccurred;
use ArtisanPackUI\SecurityAnalytics\Models\SecurityEvent;
use Illuminate\Broadcasting\BroadcastEvent;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Queue;

uses( RefreshDatabase::class );

it( 'announces a stored event', function (): void {
    Event::fake( [SecurityEventOccurred::class] );

    $stored = app( SecurityEventLoggerInterface::class )->authentication( 'login_failed', ['user_id' => 7], 'warning' );

    Event::assertDispatchedTimes( SecurityEventOccurred::class, 1 );
    Event::assertDispatched( SecurityEventOccurred::class, fn ( SecurityEventOccurred $event ): bool => 'login_failed' === $event->eventType
        && SecurityEventOccurred::TYPE_AUTHENTICATION === $event->category
        && SecurityEventOccurred::SEVERITY_MEDIUM === $event->severity
        && 7 === $event->userId
        && $stored->is( $event->securityEvent ) );
} );

it( 'stays quiet when nothing was stored', function (): void {
    Event::fake( [SecurityEventOccurred::class] );
    config( ['artisanpack.security-analytics.storage.database' => false] );

    app( SecurityEventLoggerInterface::class )->authentication( 'login_failed' );

    Event::assertNotDispatched( SecurityEventOccurred::class );
} );

it( 'survives a listener that throws', function (): void {
    Event::listen( SecurityEventOccurred::class, fn () => throw new RuntimeException( 'listener failed' ) );

    $stored = app( SecurityEventLoggerInterface::class )->authentication( 'login_failed' );

    expect( $stored )->toBeInstanceOf( SecurityEvent::class );
} );

it( 'does not broadcast stored events, but still broadcasts events an app fires', function (): void {
    Queue::fake();

    app( SecurityEventLoggerInterface::class )->authentication( 'login_failed', ['email' => 'a@b.test'] );
    Queue::assertNotPushed( BroadcastEvent::class );

    event( SecurityEventOccurred::threat( 'scan', 'Port scan' ) );
    Queue::assertPushed( BroadcastEvent::class, 1 );
} );
