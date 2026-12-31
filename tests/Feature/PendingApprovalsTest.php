<?php

declare( strict_types=1 );

use ArtisanPackUI\SecurityAnalytics\Analytics\IncidentResponse\Actions\BlockUserAction;
use ArtisanPackUI\SecurityAnalytics\Analytics\IncidentResponse\IncidentResponder;
use ArtisanPackUI\SecurityAnalytics\Models\Anomaly;
use Illuminate\Foundation\Testing\RefreshDatabase;

uses( RefreshDatabase::class );

function nextRequestResponder(): IncidentResponder
{
    app()->forgetInstance( IncidentResponder::class );

    return app( IncidentResponder::class );
}

function queueApproval( int $userId ): string
{
    return nextRequestResponder()->executeAction( 'block_user', Anomaly::factory()->create( ['user_id' => $userId] ) )['approval_id'];
}

it( 'lists approvals that earlier requests queued', function (): void {
    $first  = queueApproval( 1 );
    $second = queueApproval( 2 );

    $pending = nextRequestResponder()->getPendingApprovals();

    expect( array_keys( $pending ) )->toBe( [$first, $second] )
        ->and( $pending[ $first ]['action'] )->toBe( 'block_user' );
} );

it( 'takes decided approvals off the list', function (): void {
    $approved = queueApproval( 1 );
    $rejected = queueApproval( 2 );
    $open     = queueApproval( 3 );

    nextRequestResponder()->approve( $approved );
    nextRequestResponder()->reject( $rejected );

    expect( array_keys( nextRequestResponder()->getPendingApprovals() ) )->toBe( [$open] )
        ->and( BlockUserAction::isBlocked( 1 ) )->toBeTrue()
        ->and( BlockUserAction::isBlocked( 2 ) )->toBeFalse();
} );

it( 'drops approvals that expired', function (): void {
    $responder = nextRequestResponder();
    $responder->executeAction( 'block_user', Anomaly::factory()->create( ['user_id' => 1] ) );

    $this->travel( 24 )->hours();
    $this->travel( 1 )->minutes();

    expect( $responder->getPendingApprovals() )->toBe( [] );
} );

it( 'forgets approvals that another process decided', function (): void {
    $id     = queueApproval( 1 );
    $reader = nextRequestResponder();
    $reader->getPendingApprovals();

    nextRequestResponder()->reject( $id );

    expect( $reader->getPendingApprovals() )->toBe( [] );
} );
