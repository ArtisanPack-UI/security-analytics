<?php

declare( strict_types=1 );

use ArtisanPackUI\SecurityAnalytics\Analytics\Siem\Exporters\WebhookExporter;
use ArtisanPackUI\SecurityAnalytics\Analytics\Siem\Formatters\EventFormatter;
use Illuminate\Support\Facades\Http;

function hostileEvent(): array
{
    return [
        'event_type'    => "login|x\nCEF:0|fake",
        'event_id'      => "id with\nspaces" . str_repeat( 'x', 40 ),
        'description'   => "a\\|10|src=1.1.1.1\r\nCEF:0|fake\u{2028}",
        'message'       => "a|10|src=1.1.1.1\nLEEF:0|fake",
        'category'      => "auth\nCEF:0",
        'severity'      => 7,
        'severity_name' => 'high',
        'source_ip'     => "198.51.100.7\nCEF:0",
    ];
}

/**
 * Splits a header on the pipes that are not escaped.
 */
function headerFields( string $message ): array
{
    return preg_split( '/(?<!\\\\)(?:\\\\\\\\)*\K\|/', $message );
}

it( 'keeps one event on one line with one header', function ( string $format, int $fields ): void {
    $message = EventFormatter::{$format}( hostileEvent() );

    expect( preg_match( '/[\r\n]|\x{2028}/u', $message ) )->toBe( 0 )
        ->and( headerFields( explode( 'src=198', $message )[0] ) )->toHaveCount( $fields );
} )->with( [['toCef', 8], ['toLeef', 6]] );

it( 'reads the escaped header back as it was', function (): void {
    $fields = headerFields( EventFormatter::toCef( ['event_type' => 'x', 'description' => 'C:\\temp|b', 'severity' => 5] ) );

    expect( stripslashes( $fields[5] ) )->toBe( 'C:\\temp|b' )
        ->and( $fields[6] )->toBe( '5' );
} );

it( 'sends a valid syslog message id', function (): void {
    $parts = explode( ' ', EventFormatter::toSyslog( hostileEvent() ) );

    expect( $parts[5] )->toMatch( '/^[\x21-\x7e]{1,32}$/' )
        ->and( $parts[6] )->toBe( '-' );
} );

it( 'escapes what the webhook exporter sends', function ( string $format, int $fields ): void {
    Http::fake();

    $result = ( new WebhookExporter( ['enabled' => true, 'url' => 'https://siem.test', 'format' => $format] ) )->export( hostileEvent() );
    $body   = Http::recorded()[0][0]->body();

    expect( $result['success'] )->toBeTrue()
        ->and( $body )->not->toContain( "\n" )
        ->and( headerFields( explode( 'src=198', $body )[0] ) )->toHaveCount( $fields );
} )->with( [['cef', 8], ['leef', 6]] );
