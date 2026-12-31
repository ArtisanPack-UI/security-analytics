<?php

declare( strict_types=1 );

use ArtisanPackUI\SecurityAnalytics\Analytics\Reports\ReportGenerator;
use ArtisanPackUI\SecurityAnalytics\Exceptions\ReportDeliveryException;
use ArtisanPackUI\SecurityAnalytics\Jobs\GenerateScheduledReport;
use ArtisanPackUI\SecurityAnalytics\Models\ScheduledReport;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Mail\Events\MessageSending;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Mail;

uses( RefreshDatabase::class );

beforeEach( function (): void {
    $this->dir = sys_get_temp_dir() . '/sa-reports-' . uniqid();
    config( [
        'artisanpack.security-analytics.reporting.storage_path' => $this->dir,
        'mail.default'                                          => 'array',
        'mail.from.address'                                     => 'from@b.test',
    ] );
    app()->forgetInstance( ReportGenerator::class );
    $this->travelTo( '2026-03-31 09:00:00' );
} );

afterEach( fn () => File::deleteDirectory( $this->dir ) );

function scheduledReport( array $attributes = [] ): ScheduledReport
{
    return ScheduledReport::create( array_merge( [
        'name'            => 'Weekly',
        'report_type'     => 'executive_summary',
        'format'          => 'html',
        'cron_expression' => '0 6 * * 1',
        'recipients'      => ['a@b.test'],
        'options'         => [],
        'is_active'       => true,
        'next_run_at'     => now()->subMinute(),
    ], $attributes ) );
}

it( 'covers the period of the schedule', function ( string $cron, string $from, string $to ): void {
    $period = scheduledReport( ['cron_expression' => $cron] )->getReportPeriod();

    expect( $period['start_date']->format( 'Y-m-d H:i' ) )->toBe( "{$from} 00:00" )
        ->and( $period['end_date']->format( 'Y-m-d H:i' ) )->toBe( "{$to} 23:59" );
} )->with( [
    'daily'               => ['30 6 * * *', '2026-03-30', '2026-03-30'],
    'daily shortcut'      => ['@daily', '2026-03-30', '2026-03-30'],
    'weekly on a friday'  => ['0 6 * * 5', '2026-03-23', '2026-03-29'],
    'weekly shortcut'     => ['@weekly', '2026-03-23', '2026-03-29'],
    'monthly on the 31st' => ['0 6 31 * *', '2026-02-01', '2026-02-28'],
    'monthly shortcut'    => ['@monthly', '2026-02-01', '2026-02-28'],
    'anything else'       => ['0 */6 * * *', '2026-03-24', '2026-03-30'],
] );

it( 'uses the dates set in the options', function (): void {
    $period = scheduledReport( ['options' => ['start_date' => '2026-01-01', 'end_date' => '2026-01-31']] )->getReportPeriod();

    expect( $period['start_date']->format( 'Y-m-d' ) )->toBe( '2026-01-01' )
        ->and( $period['end_date']->format( 'Y-m-d' ) )->toBe( '2026-01-31' );
} );

it( 'plans the next run from the cron expression', function (): void {
    $report = scheduledReport( ['cron_expression' => '0 6 1 * *'] );
    $report->markAsRun();

    expect( $report->fresh()->next_run_at->format( 'Y-m-d H:i' ) )->toBe( '2026-04-01 06:00' );
} );

it( 'generates and mails a scheduled report', function (): void {
    $report = scheduledReport( ['format' => 'pdf'] );

    app()->call( [new GenerateScheduledReport( $report->id ), 'handle'] );

    $message    = Mail::mailer()->getSymfonyTransport()->messages()->first()->getOriginalMessage();
    $attachment = $message->getAttachments()[0];
    $files      = File::files( $this->dir );

    expect( $files )->toHaveCount( 1 )
        ->and( $files[0]->getExtension() )->toBe( 'html' )
        ->and( $message->getSubject() )->toContain( 'Mar 23 to Mar 29, 2026' )
        ->and( $attachment->getFilename() )->toEndWith( '.html' )
        ->and( $attachment->getMediaType() . '/' . $attachment->getMediaSubtype() )->toBe( 'text/html' )
        ->and( $attachment->getBody() )->toContain( '2026-03-23' )
        ->and( $report->fresh()->last_run_at )->not->toBeNull()
        ->and( $report->fresh()->next_run_at->format( 'Y-m-d H:i' ) )->toBe( '2026-04-06 06:00' );
} );

it( 'runs due reports for the scheduled period', function (): void {
    scheduledReport();

    $result = app( ReportGenerator::class )->runDueReports()[0];

    expect( $result['status'] )->toBe( 'success' )
        ->and( File::get( $result['path'] ) )->toContain( '2026-03-23' )->toContain( '2026-03-29' );
} );

it( 'labels a report by what it is', function (): void {
    $options = ['start_date' => now()->subWeek(), 'end_date' => now(), 'format' => 'pdf'];
    $result  = app( ReportGenerator::class )->generate( 'executive_summary', $options );

    expect( $result )->toMatchArray( ['format' => 'html', 'requested_format' => 'pdf'] )
        ->and( $result['path'] )->toEndWith( '.html' );
} );

it( 'generates every report type from the command', function ( string $type, string $format ): void {
    $this->artisan( 'security:report:generate', ['type' => $type, '--format' => $format, '--from' => '2026-03-01', '--to' => '2026-03-15'] )
        ->assertSuccessful();

    $files = File::files( $this->dir );

    expect( $files )->toHaveCount( 1 )
        ->and( $files[0]->getExtension() )->toBe( $format )
        ->and( 'json' !== $format || is_array( json_decode( $files[0]->getContents(), true ) ) )->toBeTrue();
} )->with( ['executive_summary', 'threat_report', 'compliance_report', 'incident_report', 'user_activity', 'trend_report'] )->with( ['json', 'html', 'csv'] );

it( 'writes the asked file, honestly named, and leaves no copy', function (): void {
    File::ensureDirectoryExists( $this->dir . '/out' );

    $this->artisan( 'security:report:generate', ['type' => 'executive_summary', '--format' => 'pdf', '--output' => $this->dir . '/out/report.pdf'] )
        ->expectsOutputToContain( 'cannot be rendered as PDF' )
        ->assertSuccessful();

    expect( File::exists( $this->dir . '/out/report.html' ) )->toBeTrue()
        ->and( File::exists( $this->dir . '/out/report.pdf' ) )->toBeFalse()
        ->and( File::files( $this->dir ) )->toHaveCount( 0 );
} );

it( 'keeps the asked file when it is the one the generator wrote', function (): void {
    $this->travelTo( '2026-03-15 08:00:00' );
    $path = $this->dir . '/security_executive_summary_2026-03-15_08-00-00.html';

    $this->artisan( 'security:report:generate', ['type' => 'executive_summary', '--format' => 'html', '--output' => $path] )
        ->assertSuccessful();

    expect( File::exists( $path ) )->toBeTrue()
        ->and( File::files( $this->dir ) )->toHaveCount( 1 );
} );

it( 'uses one date set in the options', function ( array $options, string $from, string $to ): void {
    $period = scheduledReport( ['options' => $options] )->getReportPeriod();

    expect( $period['start_date']->format( 'Y-m-d' ) )->toBe( $from )
        ->and( $period['end_date']->format( 'Y-m-d' ) )->toBe( $to );
} )->with( [
    'start'                   => [['start_date' => '2026-03-01'], '2026-03-01', '2026-03-29'],
    'end'                     => [['end_date' => '2026-03-25'], '2026-03-23', '2026-03-25'],
    'end before the period'   => [['end_date' => '2026-03-05'], '2026-02-27', '2026-03-05'],
    'start after the period'  => [['start_date' => '2026-03-30'], '2026-03-30', '2026-04-05'],
] );

it( 'does not skip a short month', function (): void {
    $this->travelTo( '2026-01-31 09:00:00' );
    $report = scheduledReport( ['cron_expression' => '@monthly'] );
    $report->markAsRun();

    expect( $report->fresh()->next_run_at->format( 'Y-m-d' ) )->toBe( '2026-02-01' );
} );

it( 'tries again only for the recipients it missed', function (): void {
    $report = scheduledReport( ['recipients' => ['a@b.test', 'c@d.test']] );
    $broken = true;
    $sent   = [];
    Event::listen( MessageSending::class, function ( MessageSending $event ) use ( &$broken, &$sent ): void {
        $to = $event->message->getTo()[0]->getAddress();

        if ( $broken && 'a@b.test' === $to ) {
            throw new RuntimeException( 'refused' );
        }

        $sent[] = $to;
    } );
    $run = fn () => app()->call( [new GenerateScheduledReport( $report->id ), 'handle'] );

    expect( $run )->toThrow( ReportDeliveryException::class )
        ->and( $report->fresh()->last_run_at )->toBeNull()
        ->and( $sent )->toBe( ['c@d.test'] );

    $broken = false;
    $run();

    expect( $sent )->toBe( ['c@d.test', 'a@b.test'] )
        ->and( $report->fresh()->last_run_at )->not->toBeNull();
} );

it( 'moves on when an address never works', function (): void {
    $report = scheduledReport();

    ( new GenerateScheduledReport( $report->id ) )->failed( new RuntimeException( 'disk full' ) );
    expect( $report->fresh()->next_run_at->isPast() )->toBeTrue();

    ( new GenerateScheduledReport( $report->id ) )->failed( new ReportDeliveryException( 'refused' ) );
    expect( $report->fresh()->next_run_at->isFuture() )->toBeTrue();
} );
