<?php

declare( strict_types=1 );

use ArtisanPackUI\SecurityAnalytics\Analytics\Siem\Contracts\SiemExporterInterface;
use ArtisanPackUI\SecurityAnalytics\Analytics\Siem\SiemExportService;
use ArtisanPackUI\SecurityAnalytics\Jobs\ExportToSiem;
use ArtisanPackUI\SecurityAnalytics\Models\Anomaly;
use ArtisanPackUI\SecurityAnalytics\Models\SecurityIncident;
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

function fakeExporter( string $name, bool $works = true, array $config = [] ): SiemExporterInterface
{
    return new class( $name, $works, $config ) implements SiemExporterInterface {
        public array $received = [];

        public int $calls = 0;

        public function __construct( private string $name, public bool $works, private array $config )
        {
        }

        public function getName(): string
        {
            return $this->name;
        }

        public function isEnabled(): bool
        {
            return true;
        }

        public function export( array $event ): array
        {
            return $this->exportBatch( [$event] );
        }

        public function exportBatch( array $events ): array
        {
            $this->calls++;

            if ( $this->works ) {
                array_push( $this->received, ...array_column( $events, 'event_id' ) );
            }

            return ['success' => $this->works];
        }

        public function getConfig(): array
        {
            return $this->config;
        }
    };
}

function siemWith( SiemExporterInterface ...$exporters ): SiemExportService
{
    $service = new SiemExportService( ['enabled' => true, 'batch_size' => 100, 'batch_interval_seconds' => 30] );
    array_map( fn ( $exporter ) => $service->registerExporter( $exporter ), $exporters );
    app()->instance( SiemExportService::class, $service );

    return $service;
}

function siemEvent( string $id ): array
{
    return ['event_id' => $id, 'event_type' => 'login', 'category' => 'authentication'];
}

it( 'tries a failed exporter again without repeating the others', function (): void {
    $service = siemWith( $good = fakeExporter( 'good' ), $bad = fakeExporter( 'bad', false ) );
    $service->exportEvent( siemEvent( 'one' ) );

    expect( $service->flush()['success'] )->toBeFalse()
        ->and( $service->getBufferSize() )->toBe( 1 );

    $bad->works = true;

    expect( $service->flush()['success'] )->toBeTrue()
        ->and( $service->getBufferSize() )->toBe( 0 )
        ->and( $good->received )->toBe( ['one'] )
        ->and( $bad->received )->toBe( ['one'] );
} );

it( 'does not try a failed exporter after every job', function (): void {
    $service = siemWith( $bad = fakeExporter( 'bad', false ) );
    $service->exportEvent( siemEvent( 'one' ) );

    foreach ( range( 1, 3 ) as $i ) {
        dispatch( fn () => null );
    }
    expect( $bad->calls )->toBe( 1 );

    $this->travel( 31 )->seconds();
    $bad->works = true;
    dispatch( fn () => null );

    expect( $bad->received )->toBe( ['one'] );
} );

it( 'keeps the newest thousand events of an exporter that is down', function (): void {
    $service = siemWith( $bad = fakeExporter( 'bad', false ) );

    foreach ( range( 1, 1005 ) as $i ) {
        $service->exportEvent( siemEvent( "e{$i}" ) );
    }
    expect( $service->getBufferSize() )->toBe( 1000 );

    $bad->works = true;
    $service->flush();

    expect( $bad->received )->toHaveCount( 1000 )
        ->and( $bad->received[0] )->toBe( 'e6' );
} );

it( 'sends recent records to an exporter that was added or moved', function (): void {
    Anomaly::factory()->create( ['detected_at' => now()->subMinutes( 5 )] );
    $export = function ( SiemExporterInterface ...$exporters ): void {
        $service = siemWith( ...$exporters );
        $service->exportRecentAnomalies();
        $service->flush();
    };

    $export( $first = fakeExporter( 'first' ) );
    $export( $first, $second = fakeExporter( 'second' ) );
    $export( $moved = fakeExporter( 'first', true, ['host' => 'new'] ), $second );

    expect( $first->received )->toHaveCount( 1 )
        ->and( $second->received )->toHaveCount( 1 )
        ->and( $moved->received )->toHaveCount( 1 );
} );

it( 'sends a record that went back to an earlier state', function (): void {
    $service  = siemWith( $exporter = fakeExporter( 'one' ) );
    $incident = SecurityIncident::factory()->create( ['status' => 'investigating'] );

    foreach ( ['investigating', 'contained', 'investigating', 'investigating'] as $status ) {
        $incident->update( ['status' => $status] );
        $service->exportRecentIncidents();
        $service->flush();
    }

    expect( $exporter->received )->toHaveCount( 3 );
} );

it( 'sends the test event with the shipped list of exported events', function (): void {
    useSplunk();

    $this->artisan( 'security:siem:test', ['--send-test' => true] )->expectsOutputToContain( 'Test event sent successfully.' );
} );
