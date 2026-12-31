<?php

declare( strict_types=1 );

use ArtisanPackUI\SecurityAnalytics\Analytics\Alerting\AlertManager;
use ArtisanPackUI\SecurityAnalytics\Analytics\AnomalyDetection\AnomalyDetectionService;
use ArtisanPackUI\SecurityAnalytics\Analytics\AnomalyDetection\Contracts\DetectorInterface;
use ArtisanPackUI\SecurityAnalytics\Analytics\IncidentResponse\Actions\BlockIpAction;
use ArtisanPackUI\SecurityAnalytics\Analytics\IncidentResponse\IncidentResponder;
use ArtisanPackUI\SecurityAnalytics\Events\AnomalyDetected;
use ArtisanPackUI\SecurityAnalytics\Jobs\AnalyzeAnomalies;
use ArtisanPackUI\SecurityAnalytics\Models\AlertHistory;
use ArtisanPackUI\SecurityAnalytics\Models\AlertRule;
use ArtisanPackUI\SecurityAnalytics\Models\Anomaly;
use ArtisanPackUI\SecurityAnalytics\Models\ResponsePlaybook;
use ArtisanPackUI\SecurityAnalytics\Models\SecurityIncident;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Schema;

uses( RefreshDatabase::class );

beforeEach( function (): void {
    config( ['mail.default' => 'array', 'mail.from.address' => 'from@b.test'] );
} );

function criticalAnomaly(): Anomaly
{
    return Anomaly::factory()->create( [
        'detector'   => 'brute_force',
        'category'   => Anomaly::CATEGORY_AUTHENTICATION,
        'severity'   => Anomaly::SEVERITY_CRITICAL,
        'ip_address' => '198.51.100.7',
        'metadata'   => ['ip' => '198.51.100.7'],
    ] );
}

function enableAlerting(): void
{
    config( ['artisanpack.security-analytics.alerting.enabled' => true] );
    app()->forgetInstance( AlertManager::class );

    AlertRule::create( [
        'name'             => 'Everything',
        'conditions'       => [],
        'severity'         => 'critical',
        'channels'         => ['email'],
        'recipients'       => ['email' => ['a@b.test']],
        'is_active'        => true,
        'cooldown_minutes' => 0,
    ] );
}

function useOneAnomalyDetector( Anomaly $anomaly ): void
{
    $service = new AnomalyDetectionService();
    array_map( fn ( string $name ) => $service->removeDetector( $name ), array_keys( $service->getDetectors() ) );
    $service->registerDetector( new class( $anomaly ) implements DetectorInterface {
        public function __construct( private Anomaly $anomaly )
        {
        }

        public function getName(): string
        {
            return 'fake';
        }

        public function detect( array $data ): Collection
        {
            return collect( [$this->anomaly] );
        }

        public function isEnabled(): bool
        {
            return true;
        }

        public function getConfig(): array
        {
            return [];
        }
    } );
    app()->instance( AnomalyDetectionService::class, $service );
}

it( 'sends the alerts of matching rules and opens an incident', function (): void {
    enableAlerting();

    event( new AnomalyDetected( criticalAnomaly() ) );

    expect( AlertHistory::where( 'status', 'sent' )->count() )->toBe( 1 )
        ->and( SecurityIncident::count() )->toBe( 1 );
} );

it( 'sends no alerts while alerting is off', function (): void {
    enableAlerting();
    config( ['artisanpack.security-analytics.alerting.enabled' => false] );
    app()->forgetInstance( AlertManager::class );

    event( new AnomalyDetected( criticalAnomaly() ) );

    expect( AlertHistory::count() )->toBe( 0 );
} );

it( 'does not start the default actions by itself', function (): void {
    event( new AnomalyDetected( criticalAnomaly() ) );

    expect( BlockIpAction::isBlocked( '198.51.100.7' ) )->toBeFalse()
        ->and( Mail::mailer()->getSymfonyTransport()->messages() )->toHaveCount( 0 );
} );

it( 'runs the playbooks an administrator activated', function (): void {
    ResponsePlaybook::create( [
        'name'               => 'Log it',
        'trigger_conditions' => [],
        'actions'            => [['action' => 'log_event', 'channel' => 'null']],
        'is_active'          => true,
        'requires_approval'  => false,
    ] );

    event( new AnomalyDetected( criticalAnomaly() ) );

    expect( SecurityIncident::first()->actions_taken[0]['action'] )->toBe( 'log_event' );
} );

it( 'does nothing when incident response is off', function (): void {
    config( ['artisanpack.security-analytics.incident_response.enabled' => false] );
    app()->forgetInstance( IncidentResponder::class );

    event( new AnomalyDetected( criticalAnomaly() ) );

    expect( SecurityIncident::count() )->toBe( 0 );
} );

it( 'handles an anomaly once when the job responds too', function (): void {
    enableAlerting();
    useOneAnomalyDetector( criticalAnomaly() );

    app()->call( [new AnalyzeAnomalies(), 'handle'] );

    expect( SecurityIncident::count() )->toBe( 1 )
        ->and( AlertHistory::count() )->toBe( 1 )
        ->and( collect( SecurityIncident::first()->actions_taken )->where( 'action', 'notify_admin' ) )->toHaveCount( 1 );
} );

it( 'does not respond when the job was told not to', function (): void {
    useOneAnomalyDetector( criticalAnomaly() );

    app()->call( [new AnalyzeAnomalies( autoRespond: false ), 'handle'] );

    expect( SecurityIncident::count() )->toBe( 0 );

    event( new AnomalyDetected( criticalAnomaly() ) );

    expect( SecurityIncident::count() )->toBe( 1 );
} );

it( 'reuses the incident when an app responds to the same anomaly itself', function (): void {
    $anomaly = criticalAnomaly();

    event( new AnomalyDetected( $anomaly ) );
    app( IncidentResponder::class )->respond( $anomaly, [] );

    expect( SecurityIncident::count() )->toBe( 1 );
} );

it( 'never fails the caller', function (): void {
    enableAlerting();
    $anomaly = criticalAnomaly();
    Schema::drop( 'alert_history' );
    Schema::drop( 'security_incidents' );

    event( new AnomalyDetected( $anomaly ) );
} )->throwsNoExceptions();
