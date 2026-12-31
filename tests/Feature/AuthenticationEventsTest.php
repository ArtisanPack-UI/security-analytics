<?php

declare( strict_types=1 );

use ArtisanPackUI\SecurityAnalytics\Contracts\SecurityEventLoggerInterface;
use ArtisanPackUI\SecurityAnalytics\Events\SecurityEventOccurred;
use ArtisanPackUI\SecurityAnalytics\Listeners\LogAuthenticationEvents;
use ArtisanPackUI\SecurityAnalytics\Models\SecurityEvent;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Lockout;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Illuminate\Auth\Events\OtherDeviceLogout;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Auth\Events\Registered;
use Illuminate\Auth\Events\Verified;
use Illuminate\Foundation\Auth\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;
use Monolog\Handler\AbstractProcessingHandler;
use Monolog\Logger;
use Monolog\LogRecord;

uses( RefreshDatabase::class );

function authEventUser( int $id = 7 ): User
{
    return ( new class extends User implements Illuminate\Contracts\Auth\MustVerifyEmail {
    } )->forceFill( ['id' => $id, 'email' => 'someone@example.test'] );
}

it( 'records Laravel auth events without any wiring in the app', function ( Closure $event, string $name ): void {
    event( $event() );

    expect( SecurityEvent::pluck( 'event_name' )->all() )->toBe( [$name] );
} )->with( [
    'login'               => [fn () => new Login( 'web', authEventUser(), false ), 'login_success'],
    'failed'              => [fn () => new Failed( 'web', null, ['email' => 'a@b.test'] ), 'login_failed'],
    'logout'              => [fn () => new Logout( 'web', authEventUser() ), 'logout'],
    'lockout'             => [fn () => new Lockout( new Request( ['email' => 'a@b.test'] ) ), 'lockout'],
    'password reset'      => [fn () => new PasswordReset( authEventUser() ), 'password_reset'],
    'registered'          => [fn () => new Registered( authEventUser() ), 'registered'],
    'verified'            => [fn () => new Verified( authEventUser() ), 'email_verified'],
    'other device logout' => [fn () => new OtherDeviceLogout( 'web', authEventUser() ), 'other_device_logout'],
] );

it( 'respects the switches', function ( string $key ): void {
    config( ["artisanpack.security-analytics.{$key}" => false] );

    event( new Failed( 'web', null, ['email' => 'a@b.test'] ) );

    expect( SecurityEvent::count() )->toBe( 0 );
} )->with( [
    'enabled',
    'events.authentication.enabled',
    'events.authentication.events.loginFailed',
    'logging.auto_log_auth_events',
    'auto_log_auth_events',
] );

it( 'records an event once when the app subscribed the listener itself', function (): void {
    Event::subscribe( LogAuthenticationEvents::class );

    event( new Failed( 'web', null, ['email' => 'a@b.test'] ) );
    event( new Failed( 'web', null, ['email' => 'a@b.test'] ) );

    expect( SecurityEvent::count() )->toBe( 2 );
} );

it( 'never fails the request when the event cannot be stored', function (): void {
    Schema::drop( 'security_events' );

    event( new Failed( 'web', null, ['email' => 'a@b.test'] ) );
} )->throwsNoExceptions();

it( 'copes with an email field that is not a string', function (): void {
    event( new Lockout( new Request( ['email' => ['a@b.test']] ) ) );
    event( new Failed( 'web', null, ['email' => ['a@b.test']] ) );

    expect( SecurityEvent::count() )->toBe( 2 );
} );

it( 'keeps secrets out of the stored credentials', function (): void {
    event( new Failed( 'web', null, ['email' => 'jane@b.test', 'password' => 'x', 'otp_code' => '123456', 'remember_token' => 'abc'] ) );

    expect( SecurityEvent::first()->details['credentials'] )->toBe( ['email' => 'j**e@b.test'] );
} );

it( 'links a failed sign-in to the account that was tried', function (): void {
    event( new Failed( 'web', authEventUser( 7 ), ['email' => 'a@b.test'] ) );

    expect( SecurityEvent::first()->user_id )->toBe( 7 );
} );

it( 'never fails the request when the log cannot be written either', function (): void {
    config( ['logging.default' => 'broken', 'logging.channels.broken' => ['driver' => 'custom', 'via' => fn () => new Logger( 'broken', [new class() extends AbstractProcessingHandler {
        protected function write( LogRecord $record ): void
        {
            throw new RuntimeException( 'disk full' );
        }
    }] )]] );
    Event::listen( SecurityEventOccurred::class, function () use ( &$announced ): void {
        $announced = true;
    } );

    event( new Failed( 'web', null, ['email' => 'a@b.test'] ) );

    expect( SecurityEvent::count() )->toBe( 1 )
        ->and( $announced )->toBeTrue();
} );

it( 'accepts any kind of number as the user of an event', function ( mixed $given, ?int $stored ): void {
    $event = app( SecurityEventLoggerInterface::class )->authentication( 'login_failed', ['user_id' => $given] );

    expect( $event->fresh()->user_id )->toBe( $stored );
} )->with( [[7, 7], ['7', 7], [7.0, 7], [7.5, null], ['abc', null], [['7'], null]] );
