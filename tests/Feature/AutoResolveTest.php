<?php

declare( strict_types=1 );

use ArtisanPackUI\SecurityAnalytics\Analytics\AnomalyDetection\AnomalyDetectionService;
use ArtisanPackUI\SecurityAnalytics\Models\Anomaly;
use Illuminate\Foundation\Testing\RefreshDatabase;

uses( RefreshDatabase::class );

it( 'leaves old high and critical anomalies open', function (): void {
    foreach ( ['info', 'low', 'medium', 'high', 'critical'] as $severity ) {
        Anomaly::factory()->create( ['severity' => $severity, 'detected_at' => now()->subDays( 5 ), 'resolved_at' => null] );
    }

    expect( app( AnomalyDetectionService::class )->autoResolveOld() )->toBe( 3 )
        ->and( Anomaly::unresolved()->orderBy( 'severity' )->pluck( 'severity' )->all() )->toBe( ['critical', 'high'] );
} );
