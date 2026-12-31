<?php

declare( strict_types=1 );

use ArtisanPackUI\SecurityAnalytics\Contracts\SecurityEventLoggerInterface;
use ArtisanPackUI\SecurityAnalytics\Models\SecurityEvent;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;

uses( RefreshDatabase::class );

function logFromRoute( string $uri ): void
{
    Route::get( $uri, function () {
        app( SecurityEventLoggerInterface::class )->authentication( 'visited' );

        return 'ok';
    } );
}

it( 'keeps secrets out of the stored address', function ( string $uri, string $visited, string $stored ): void {
    logFromRoute( $uri );

    $this->get( $visited )->assertOk();

    expect( SecurityEvent::first()->url )->toBe( $stored );
} )->with( [
    'query string'               => ['/posts', '/posts?email=a@b.test&api_key=abc', '/posts'],
    'named reset token'          => ['/account/{token}', '/account/abc123?email=a@b.test', '/account/[redacted]'],
    'token with a suffix'        => ['/account/{token}.json', '/account/abc123.json', '/account/[redacted]'],
    'short code in a longer one' => ['/{code}/orders-{number}', '/42/orders-1424', '/[redacted]/orders-1424'],
    'reset token, other name'    => ['/reset-password/{t}', '/reset-password/SECRETTOKEN', '/reset-password/[redacted]'],
    'verification hash'          => ['/email/verify/{id}/{hash}', '/email/verify/7/da39a3ee5e?expires=1&signature=x', '/email/verify/7/[redacted]'],
    'long hex value'             => ['/go/{x}', '/go/da39a3ee5e6b4b0d3255bfef95601890afd80709', '/go/[redacted]'],
    'url-safe base64 value'      => ['/go/{x}', '/go/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.a-B_c1', '/go/[redacted]'],
] );

it( 'keeps ordinary addresses readable', function ( string $path ): void {
    logFromRoute( '/{any}/{more?}' );

    $this->get( $path )->assertOk();

    expect( SecurityEvent::first()->url )->toBe( $path );
} )->with( [
    '/posts/42',
    '/posts/a-very-long-and-readable-post-title-about-2026',
    '/orders/9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d',
] );

it( 'keeps secrets out of the log channel too', function (): void {
    Log::spy();
    logFromRoute( '/reset-password/{token}' );

    $this->get( '/reset-password/SECRETTOKEN?email=a@b.test' )->assertOk();

    Log::shouldHaveReceived( 'info' )
        ->withArgs( fn ( string $message, array $context ): bool => '/reset-password/[redacted]' === $context['url'] )
        ->once();
} );

it( 'shortens addresses that are longer than the column', function (): void {
    logFromRoute( '/{any}' );

    $this->get( '/' . str_repeat( 'a-', 1500 ) )->assertOk();

    expect( strlen( SecurityEvent::first()->url ) )->toBe( 2048 );
} );
