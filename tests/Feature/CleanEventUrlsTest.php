<?php

declare( strict_types=1 );

use ArtisanPackUI\SecurityAnalytics\Models\SecurityEvent;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Route;

uses( RefreshDatabase::class );

function storedEvent( ?string $url, string $method = 'GET' ): SecurityEvent
{
    return SecurityEvent::create( [
        'event_type' => SecurityEvent::TYPE_AUTHENTICATION,
        'event_name' => 'visited',
        'severity'   => SecurityEvent::SEVERITY_INFO,
        'ip_address' => '127.0.0.1',
        'url'        => $url,
        'method'     => $method,
    ] );
}

it( 'cleans stored addresses', function ( string $before, string $after ): void {
    Route::get( '/account/{token}', fn () => 'ok' );
    $event = storedEvent( $before );

    $this->artisan( 'security:events:clean-urls', ['--force' => true] )
        ->expectsOutput( 'Cleaned 1 security event(s).' )
        ->assertSuccessful();

    expect( $event->fresh()->url )->toBe( $after );
} )->with( [
    'query string'          => ['/posts?email=a@b.test&api_key=abc', '/posts'],
    'reset token'           => ['/reset-password/SECRETTOKEN?email=a@b.test', '/reset-password/[redacted]'],
    'named route parameter' => ['/account/abc123', '/account/[redacted]'],
    'route is gone'         => ['/old/da39a3ee5e6b4b0d3255bfef95601890afd80709', '/old/[redacted]'],
    'with a host'           => ['https://app.test/account/abc123?x=1', 'https://app.test/account/[redacted]'],
    'malformed address'     => ['///?token=abc', '///'],
] );

it( 'finds the secret when the event came from another method', function (): void {
    Route::post( '/account/{token}', fn () => 'ok' );
    $event = storedEvent( '/account/abc123', 'POST' );

    $this->artisan( 'security:events:clean-urls', ['--force' => true] )->assertSuccessful();

    expect( $event->fresh()->url )->toBe( '/account/[redacted]' );
} );

it( 'leaves clean events alone and can run twice', function (): void {
    storedEvent( null );
    storedEvent( '/posts/42' );
    storedEvent( '/reset-password/abc' );

    $this->artisan( 'security:events:clean-urls', ['--force' => true] )
        ->expectsOutput( 'Cleaned 1 security event(s).' );
    $this->artisan( 'security:events:clean-urls', ['--force' => true] )
        ->expectsOutput( 'Cleaned 0 security event(s).' );

    expect( SecurityEvent::orderBy( 'id' )->pluck( 'url' )->all() )
        ->toBe( [null, '/posts/42', '/reset-password/[redacted]'] );
} );

it( 'cleans more events than one chunk holds', function (): void {
    SecurityEvent::query()->toBase()->insert( array_fill( 0, 501, [
        'event_type' => 'authentication',
        'event_name' => 'visited',
        'severity'   => 'info',
        'ip_address' => '127.0.0.1',
        'url'        => '/posts?token=abc',
        'created_at' => now(),
    ] ) );

    $this->artisan( 'security:events:clean-urls', ['--force' => true] )
        ->expectsOutput( 'Cleaned 501 security event(s).' );

    expect( SecurityEvent::where( 'url', 'like', '%token%' )->count() )->toBe( 0 );
} );

it( 'changes nothing on a dry run', function (): void {
    $event = storedEvent( '/posts?token=abc' );

    $this->artisan( 'security:events:clean-urls', ['--dry-run' => true] )
        ->expectsOutput( '1 security event(s) would be cleaned.' )
        ->assertSuccessful();

    expect( $event->fresh()->url )->toBe( '/posts?token=abc' );
} );

it( 'changes nothing when it is not confirmed', function (): void {
    $event = storedEvent( '/posts?token=abc' );

    $this->artisan( 'security:events:clean-urls' )
        ->expectsConfirmation( 'This will remove query strings and tokens from stored event addresses. It cannot be undone. Continue?', 'no' )
        ->assertSuccessful();

    expect( $event->fresh()->url )->toBe( '/posts?token=abc' );
} );
