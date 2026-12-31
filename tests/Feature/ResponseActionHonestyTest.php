<?php

declare( strict_types=1 );

use ArtisanPackUI\SecurityAnalytics\Analytics\IncidentResponse\Actions\BlockIpAction;
use ArtisanPackUI\SecurityAnalytics\Analytics\IncidentResponse\Actions\BlockUserAction;
use ArtisanPackUI\SecurityAnalytics\Analytics\IncidentResponse\Actions\EnableEnhancedLoggingAction;
use ArtisanPackUI\SecurityAnalytics\Analytics\IncidentResponse\Actions\ForcePasswordResetAction;
use ArtisanPackUI\SecurityAnalytics\Analytics\IncidentResponse\Actions\LockAccountAction;
use ArtisanPackUI\SecurityAnalytics\Analytics\IncidentResponse\Actions\RateLimitIpAction;
use ArtisanPackUI\SecurityAnalytics\Analytics\IncidentResponse\Actions\RequireTwoFactorAction;
use ArtisanPackUI\SecurityAnalytics\Analytics\IncidentResponse\Actions\RevokeSessionsAction;
use ArtisanPackUI\SecurityAnalytics\Models\Anomaly;
use ArtisanPackUI\SecurityAnalytics\Models\SecurityIncident;
use Illuminate\Foundation\Testing\RefreshDatabase;

uses( RefreshDatabase::class );

it( 'says that a mark is not enforced by the package', function ( string $action, string $check ): void {
    $incident = SecurityIncident::factory()->create( ['actions_taken' => []] );
    $anomaly  = Anomaly::factory()->create( ['user_id' => 7, 'metadata' => ['ip' => '198.51.100.7']] );

    $result = ( new $action() )->execute( $anomaly, $incident );

    expect( $result['success'] )->toBeTrue()
        ->and( $result['data']['enforced'] )->toBeFalse()
        ->and( $result['message'] )->toContain( "It only takes effect where your app checks {$check}" )
        ->and( $incident->fresh()->actions_taken[0]['details']['enforced'] )->toBeFalse();
} )->with( [
    [BlockIpAction::class, 'BlockIpAction::isBlocked()'],
    [BlockUserAction::class, 'BlockUserAction::isBlocked()'],
    [LockAccountAction::class, 'LockAccountAction::isLocked()'],
    [RateLimitIpAction::class, 'RateLimitIpAction::shouldAllowRequest()'],
    [RequireTwoFactorAction::class, 'RequireTwoFactorAction::isRequired()'],
    [ForcePasswordResetAction::class, 'ForcePasswordResetAction::isRequired()'],
    [EnableEnhancedLoggingAction::class, 'EnableEnhancedLoggingAction::isEnabledForUser()'],
] );

it( 'never marks the server itself', function ( string $action, string $ip ): void {
    $anomaly = Anomaly::factory()->create( ['ip_address' => $ip] );

    expect( ( new $action() )->execute( $anomaly )['success'] )->toBeFalse()
        ->and( BlockIpAction::isBlocked( $ip ) )->toBeFalse()
        ->and( RateLimitIpAction::isRateLimited( $ip ) )->toBeFalse();
} )->with( [BlockIpAction::class, RateLimitIpAction::class] )->with( ['127.0.0.1', '127.1.2.3', '::1', '::ffff:127.0.0.1'] );

it( 'reports a reset mail only when it was sent', function (): void {
    $anomaly = Anomaly::factory()->create( ['user_id' => 7] );

    expect( ( new ForcePasswordResetAction() )->execute( $anomaly )['data']['email_sent'] )->toBeFalse();
} );

it( 'reports sessions it cannot revoke', function (): void {
    config( ['session.driver' => 'file'] );

    $result = ( new RevokeSessionsAction() )->execute( Anomaly::factory()->create( ['user_id' => 7] ) );

    expect( $result['success'] )->toBeFalse()
        ->and( $result['message'] )->toContain( 'database session driver' );
} );

it( 'reports a permanent two-factor requirement it cannot store', function (): void {
    $result = ( new RequireTwoFactorAction() )->execute( Anomaly::factory()->create( ['user_id' => 7] ), null, ['permanent' => true] );

    expect( $result['success'] )->toBeFalse();
} );

it( 'does not take a temporary two-factor requirement for a permanent one', function (): void {
    $anomaly = Anomaly::factory()->create( ['user_id' => 7] );
    ( new RequireTwoFactorAction() )->execute( $anomaly );

    expect( ( new RequireTwoFactorAction() )->execute( $anomaly, null, ['permanent' => true] )['success'] )->toBeFalse();
} );

it( 'says whether the remember token was cleared', function (): void {
    config( ['session.driver' => 'file'] );

    $result = ( new RevokeSessionsAction() )->execute( Anomaly::factory()->create( ['user_id' => 999] ) );

    expect( $result['data']['remember_token_cleared'] )->toBeFalse();
} );
