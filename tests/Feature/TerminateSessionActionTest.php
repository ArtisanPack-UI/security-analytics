<?php

declare( strict_types=1 );

use ArtisanPackUI\SecurityAnalytics\Analytics\IncidentResponse\Actions\TerminateSessionAction;
use ArtisanPackUI\SecurityAnalytics\Models\Anomaly;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

uses( RefreshDatabase::class );

beforeEach( function (): void {
    config( ['session.driver' => 'database'] );

    if ( ! Schema::hasTable( 'sessions' ) ) {
        Schema::create( 'sessions', function ( Blueprint $table ): void {
            $table->string( 'id' )->primary();
            $table->foreignId( 'user_id' )->nullable();
            $table->string( 'ip_address', 45 )->nullable();
            $table->longText( 'payload' );
            $table->integer( 'last_activity' );
        } );
    }

    foreach ( [['jane-office', 1, '198.51.100.7'], ['jane-home', 1, '198.51.100.8'], ['joe-office', 2, '198.51.100.7']] as [$id, $user, $ip] ) {
        DB::table( 'sessions' )->insert( ['id' => $id, 'user_id' => $user, 'ip_address' => $ip, 'payload' => '', 'last_activity' => 1] );
    }
} );

it( 'ends only the sessions it should', function ( array $anomaly, array $config, array $left ): void {
    $result = ( new TerminateSessionAction() )->execute( Anomaly::factory()->create( $anomaly ), null, $config );

    expect( DB::table( 'sessions' )->orderBy( 'id' )->pluck( 'id' )->all() )->toBe( $left )
        ->and( $result['success'] )->toBe( 3 !== count( $left ) );
} )->with( [
    'the user at the address, not their colleagues' => [['user_id' => 1, 'ip_address' => '198.51.100.7'], [], ['jane-home', 'joe-office']],
    'every session of the user'                     => [['user_id' => 1, 'ip_address' => '198.51.100.7'], ['terminate_all' => true], ['joe-office']],
    'one session'                                   => [['user_id' => 1, 'ip_address' => '198.51.100.7'], ['session_id' => 'jane-home'], ['jane-office', 'joe-office']],
    'nobody when no user is known'                  => [['user_id' => null, 'ip_address' => '198.51.100.7'], [], ['jane-home', 'jane-office', 'joe-office']],
    'everyone at an address that was asked for'     => [['user_id' => null, 'ip_address' => null], ['ip' => '198.51.100.7'], ['jane-home']],
] );

it( 'says so when the session driver has no table to delete from', function (): void {
    config( ['session.driver' => 'redis'] );
    DB::table( 'sessions' )->delete();

    $result = ( new TerminateSessionAction() )->execute( Anomaly::factory()->create( ['user_id' => 1, 'ip_address' => '198.51.100.7'] ) );

    expect( $result['success'] )->toBeFalse();
} );

it( 'leaves old rows alone when sessions live somewhere else', function (): void {
    config( ['session.driver' => 'redis'] );

    $result = ( new TerminateSessionAction() )->execute( Anomaly::factory()->create( ['user_id' => 1, 'ip_address' => '198.51.100.7'] ) );

    expect( $result['success'] )->toBeFalse()
        ->and( DB::table( 'sessions' )->count() )->toBe( 3 );
} );
