<?php

declare( strict_types=1 );

use ArtisanPackUI\SecurityAnalytics\Models\SecurityEvent;
use ArtisanPackUI\SecurityAnalytics\Notifications\SuspiciousActivityNotification;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Notifications\AnonymousNotifiable;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Notification;

uses( RefreshDatabase::class );

function failedLogins(): void
{
    foreach ( range( 1, 6 ) as $i ) {
        SecurityEvent::create( [
            'event_type' => SecurityEvent::TYPE_AUTHENTICATION,
            'event_name' => 'login_failed',
            'severity'   => SecurityEvent::SEVERITY_WARNING,
            'ip_address' => '198.51.100.7',
        ] );
    }
}

beforeEach( function (): void {
    config( [
        'mail.default'                                              => 'array',
        'mail.from.address'                                         => 'from@b.test',
        'artisanpack.security-analytics.alerting.enabled'           => true,
        'artisanpack.security-analytics.alerting.recipients'        => 'a@b.test, c@d.test',
        'artisanpack.security-analytics.alerting.throttleMinutes'   => 15,
    ] );

    failedLogins();
} );

it( 'mails every recipient what was found', function (): void {
    $this->artisan( 'security:detect', ['--notify' => true] )
        ->expectsOutputToContain( 'Notifications sent to: a@b.test, c@d.test' )
        ->assertSuccessful();

    $message = Mail::mailer()->getSymfonyTransport()->messages()->first()->getOriginalMessage();

    expect( array_map( fn ( $to ) => $to->getAddress(), $message->getTo() ) )->toBe( ['a@b.test', 'c@d.test'] )
        ->and( $message->getTextBody() )->toContain( '6 failed logins from 198.51.100.7' );
} );

it( 'mails the same pattern once per throttle period', function (): void {
    Notification::fake();

    $this->artisan( 'security:detect', ['--notify' => true] );
    $this->artisan( 'security:detect', ['--notify' => true] )->expectsOutputToContain( 'already mailed' );
    Notification::assertSentTimes( SuspiciousActivityNotification::class, 1 );

    $this->travel( 16 )->minutes();
    failedLogins();
    $this->artisan( 'security:detect', ['--notify' => true] );
    Notification::assertSentTimes( SuspiciousActivityNotification::class, 2 );
} );

it( 'mails nothing while alerting is off', function (): void {
    Notification::fake();
    config( ['artisanpack.security-analytics.alerting.enabled' => false] );

    $this->artisan( 'security:detect', ['--notify' => true] )->assertSuccessful();

    Notification::assertNothingSentTo( new AnonymousNotifiable() );
} );

it( 'tries again when the mail could not be sent', function (): void {
    config( ['mail.default' => 'missing'] );
    expect( fn () => $this->artisan( 'security:detect', ['--notify' => true] )->run() )->toThrow( InvalidArgumentException::class );

    config( ['mail.default' => 'array'] );
    $this->artisan( 'security:detect', ['--notify' => true] )->expectsOutputToContain( 'Notifications sent to' );
} );
