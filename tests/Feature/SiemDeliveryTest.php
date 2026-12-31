<?php

declare( strict_types=1 );

use ArtisanPackUI\SecurityAnalytics\Analytics\Siem\SiemExportService;
use ArtisanPackUI\SecurityAnalytics\Jobs\ExportToSiem;
use ArtisanPackUI\SecurityAnalytics\Models\Anomaly;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;

uses( RefreshDatabase::class );

function useSplunk( array $siem = [] ): SiemExportService
{
    config( ['artisanpack.security-analytics.siem' => array_replace( config( 'artisanpack.security-analytics.siem' ), [
        'enabled'   => true,
        'providers' => ['splunk' => ['enabled' => true, 'hec_url' => 'https://splunk.test/hec', 'hec_token' => 't']],
    ], $siem )] );
    app()->forgetInstance( SiemExportService::class );

    return app( SiemExportService::class );
}

beforeEach( fn () => Http::fake() );

it( 'reads the batch section of the config file', function (): void {
    useSplunk( ['batch' => ['enabled' => false]] )->exportAnomaly( Anomaly::factory()->create() );
    Http::assertSentCount( 1 );

    $service = useSplunk( ['batch' => ['enabled' => true, 'size' => '2']] );
    $service->exportAnomaly( Anomaly::factory()->create() );
    Http::assertSentCount( 1 );
    $service->exportAnomaly( Anomaly::factory()->create() );
    Http::assertSentCount( 2 );
} );

it( 'still accepts the flat keys', function (): void {
    useSplunk( ['batch_enabled' => false] )->exportAnomaly( Anomaly::factory()->create() );

    Http::assertSentCount( 1 );
} );

it( 'sends buffered events when the request ends', function (): void {
    useSplunk();
    $anomaly = Anomaly::factory()->create();
    Route::get( '/export', function () use ( $anomaly ): string {
        app( SiemExportService::class )->exportAnomaly( $anomaly );
        Http::assertNothingSent();

        return 'ok';
    } );

    $this->get( '/export' )->assertOk();

    Http::assertSentCount( 1 );
    expect( app( SiemExportService::class )->getBufferSize() )->toBe( 0 );
} );

it( 'sends buffered events after a job', function (): void {
    useSplunk();
    $anomaly = Anomaly::factory()->create();

    dispatch( fn () => app( SiemExportService::class )->exportAnomaly( $anomaly ) );

    Http::assertSentCount( 1 );
} );

it( 'sends the event of the export job right away', function (): void {
    useSplunk();

    app()->call( [ExportToSiem::forAnomaly( Anomaly::factory()->create() ), 'handle'] );

    Http::assertSentCount( 1 );
} );

it( 'sends recent anomalies from the process command, each one once', function (): void {
    useSplunk();
    $anomaly = Anomaly::factory()->create( ['detected_at' => now()->subMinutes( 5 ), 'resolved_at' => null] );

    $this->artisan( 'security:analytics:process', ['--export-siem' => true] )
        ->expectsOutputToContain( 'Exported 1 events to SIEM.' )
        ->assertSuccessful();
    $this->artisan( 'security:analytics:process', ['--export-siem' => true] )
        ->expectsOutputToContain( 'Exported 0 events to SIEM.' );
    Http::assertSentCount( 1 );

    $anomaly->resolve();
    $this->artisan( 'security:analytics:process', ['--export-siem' => true] );
    Http::assertSentCount( 2 );
} );

it( 'keeps events that could not be delivered', function (): void {
    Http::swap( new Illuminate\Http\Client\Factory() );
    Http::fake( ['*' => Http::response( '', 500 )] );
    useSplunk();
    Anomaly::factory()->create( ['detected_at' => now()->subMinutes( 5 )] );

    $this->artisan( 'security:analytics:process', ['--export-siem' => true] )
        ->expectsOutputToContain( '1 events could not be sent to SIEM.' );
} );
