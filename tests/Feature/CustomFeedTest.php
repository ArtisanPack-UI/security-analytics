<?php

declare( strict_types=1 );

use ArtisanPackUI\SecurityAnalytics\Analytics\ThreatIntelligence\Providers\CustomFeedProvider;
use ArtisanPackUI\SecurityAnalytics\Analytics\ThreatIntelligence\Support\FeedEntryValidator;
use ArtisanPackUI\SecurityAnalytics\Models\ThreatIndicator;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Http;

uses( RefreshDatabase::class );

const FEED = <<<'TXT'
8.8.4.4
evil.example.com
https://evil.example.com/login
da39a3ee5e6b4b0d3255bfef95601890afd80709
127.0.0.1
10.0.0.1
192.168.1.0/24
::1
localhost
http://127.0.0.1/admin
not an address
TXT;

const PUBLIC_ENTRIES = ['8.8.4.4', 'da39a3ee5e6b4b0d3255bfef95601890afd80709', 'evil.example.com', 'https://evil.example.com/login'];

it( 'finds listed values', function ( string $method, string $type, string $value ): void {
    ThreatIndicator::factory()->create( ['type' => $type, 'value' => $value, 'confidence' => 90, 'expires_at' => null] );

    expect( ( new CustomFeedProvider( ['enabled' => true] ) )->{$method}( $value ) )
        ->toMatchArray( ['indicator' => $value, 'is_malicious' => true] );
} )->with( [
    ['checkIp', 'ip', '203.0.113.5'],
    ['checkDomain', 'domain', 'evil.example.com'],
    ['checkUrl', 'url', 'https://evil.example.com/x'],
    ['checkHash', 'hash', 'da39a3ee5e6b4b0d3255bfef95601890afd80709'],
] );

it( 'imports only valid public entries', function ( string $body, string $format ): void {
    Http::fake( ['*' => Http::response( $body )] );

    $result = ( new CustomFeedProvider( ['enabled' => true] ) )->syncFeed( 'list', ['url' => 'https://feed.test', 'format' => $format] );

    expect( ThreatIndicator::orderBy( 'value' )->pluck( 'value' )->all() )->toBe( PUBLIC_ENTRIES )
        ->and( $result )->toMatchArray( ['success' => true, 'imported' => 4, 'skipped' => 7] );
} )->with( [
    'plain'   => [FEED, 'plain'],
    'strings' => [json_encode( explode( "\n", FEED ) ), 'json'],
    'objects' => [json_encode( ['indicators' => array_map( fn ( $v ) => ['value' => $v], explode( "\n", FEED ) )] ), 'json'],
] );

it( 'imports only valid public entries from the sync command', function (): void {
    Http::fake( ['*' => Http::response( FEED )] );

    $this->artisan( 'security:threat-feeds:sync', ['--feed' => ['https://feed.test/list.txt']] )
        ->expectsOutputToContain( 'Skipped 7 entries' )
        ->assertSuccessful();

    expect( ThreatIndicator::orderBy( 'value' )->pluck( 'value' )->all() )->toBe( PUBLIC_ENTRIES );
} );

it( 'skips entries without a known type', function (): void {
    Http::fake( ['*' => Http::response( json_encode( [['type' => 'asn', 'value' => 'AS1'], ['value' => '8.8.4.4'], 'x', ['type' => 'ip', 'value' => '8.8.8.8']] ) )] );

    $this->artisan( 'security:threat-feeds:sync', ['--feed' => ['https://feed.test/list.json']] )->assertSuccessful();

    expect( ThreatIndicator::pluck( 'value' )->all() )->toBe( ['8.8.8.8'] );
} );

it( 'accepts only public, well formed values', function ( string $type, string $value, bool $accepted ): void {
    expect( FeedEntryValidator::accepts( $type, $value ) )->toBe( $accepted );
} )->with( [
    ['ip', '2606:4700:4700::1111', true],
    ['ip', 'ff02::1', false],
    ['ip', '224.0.0.1', false],
    ['ip', '239.255.255.250', false],
    ['ip', '223.5.5.5', true],
    ['url', 'http://[ff02::1]/', false],
    ['url', 'https://example.com/bad path', false],
    ['url', "https://example.com/\nnext", false],
    ['email', 'user@example.com', true],
    ['email', 'user@host.local', false],
    ['email', 'user@[127.0.0.1]', false],
    ['email', 'user@[8.8.8.8]', true],
] );
