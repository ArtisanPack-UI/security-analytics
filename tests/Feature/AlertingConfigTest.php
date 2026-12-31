<?php

declare( strict_types=1 );

use ArtisanPackUI\SecurityAnalytics\Analytics\Alerting\AlertManager;
use ArtisanPackUI\SecurityAnalytics\Analytics\IncidentResponse\Actions\NotifyAdminAction;
use ArtisanPackUI\SecurityAnalytics\Models\Anomaly;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Route;

uses( RefreshDatabase::class );

it( 'defines every section of the config once', function (): void {
    preg_match_all( "/^    '(\w+)' => /m", file_get_contents( __DIR__ . '/../../config/artisanpack/security-analytics.php' ), $matches );

    expect( $matches[1] )->toBe( array_values( array_unique( $matches[1] ) ) );
} );

it( 'keeps both sets of alerting and dashboard settings', function (): void {
    expect( config( 'artisanpack.security-analytics.alerting' ) )
        ->toHaveKeys( ['enabled', 'recipients', 'throttleMinutes', 'default_cooldown', 'channels.email', 'channels.slack', 'channels.pagerduty', 'channels.webhook', 'escalation'] )
        ->and( config( 'artisanpack.security-analytics.dashboard' ) )
        ->toHaveKeys( ['enabled', 'routePrefix', 'middleware', 'realtime', 'refresh_interval', 'widgets'] );
} );

it( 'leaves alerting off and the dashboard behind its gate', function (): void {
    expect( config( 'artisanpack.security-analytics.alerting.enabled' ) )->toBeFalse()
        ->and( Route::getRoutes()->getByName( 'security.analytics.index' )->gatherMiddleware() )
        ->toContain( 'can:viewSecurityDashboard' );
} );

it( 'accepts the channel list of a config file published before 1.2.1', function (): void {
    config( ['artisanpack.security-analytics.alerting' => [
        'enabled' => true, 'channels' => ['mail'], 'recipients' => 'a@b.test', 'throttleMinutes' => 15,
    ]] );
    app()->forgetInstance( AlertManager::class );

    expect( app( AlertManager::class )->getChannel( 'email' )->isEnabled() )->toBeTrue();
} );

it( 'notifies the configured recipients', function ( array $alerting ): void {
    config( ['artisanpack.security-analytics.alerting' => $alerting, 'mail.from.address' => 'from@b.test', 'mail.default' => 'array'] );

    ( new NotifyAdminAction() )->execute( Anomaly::factory()->create() );

    $sent = Mail::mailer()->getSymfonyTransport()->messages();

    expect( $sent )->toHaveCount( 2 )
        ->and( $sent[0]->getEnvelope()->getRecipients()[0]->getAddress() )->toBe( 'one@b.test' )
        ->and( $sent[1]->getEnvelope()->getRecipients()[0]->getAddress() )->toBe( 'two@b.test' );
} )->with( [
    'email channel'     => [['channels' => ['email' => ['default_recipients' => ['one@b.test', 'two@b.test']]]]],
    'older flat config' => [['channels' => ['mail'], 'recipients' => 'one@b.test, two@b.test']],
] );
