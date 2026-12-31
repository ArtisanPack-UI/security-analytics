<?php

/**
 * GenerateScheduledReport background job.
 *
 * @package    ArtisanPack_UI
 * @subpackage SecurityAnalytics
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      1.0.0
 */

declare( strict_types=1 );

namespace ArtisanPackUI\SecurityAnalytics\Jobs;

use ArtisanPackUI\SecurityAnalytics\Analytics\Reports\ReportGenerator;
use ArtisanPackUI\SecurityAnalytics\Exceptions\ReportDeliveryException;
use ArtisanPackUI\SecurityAnalytics\Models\ScheduledReport;
use Carbon\Carbon;
use Exception;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\SerializesModels;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Mail;
use Log;
use RuntimeException;
use Throwable;

class GenerateScheduledReport implements ShouldQueue
{
    use Dispatchable;
use InteractsWithQueue;
use Queueable;
use SerializesModels;

    /**
     * The number of times the job may be attempted.
     *
     * @var int
     */
    public int $tries = 3;

    /**
     * The number of seconds the job can run before timing out.
     *
     * @var int
     */
    public int $timeout = 300;

    /**
     * Create a new job instance.
     */
    public function __construct(
        protected int $scheduledReportId,
    ) {
    }

    /**
     * Execute the job.
     */
    public function handle( ReportGenerator $reportGenerator ): void
    {
        $scheduledReport = ScheduledReport::find( $this->scheduledReportId );

        if ( ! $scheduledReport || ! $scheduledReport->is_active ) {
            Log::info( 'Scheduled report not found or inactive', [
                'scheduled_report_id' => $this->scheduledReportId,
            ] );

            return;
        }

        $period  = $this->calculateReportPeriod( $scheduledReport );
        $options = array_merge( $scheduledReport->options ?? [], [
            'start_date' => $period['from'],
            'end_date'   => $period['to'],
            'format'     => $scheduledReport->format,
        ] );

        try {
            $result  = $reportGenerator->generate( $scheduledReport->report_type, $options );
            $content = is_readable( $result['path'] ) ? file_get_contents( $result['path'] ) : false;

            if ( false === $content ) {
                throw new RuntimeException( "The report could not be written to {$result['path']}" );
            }

            // Send to recipients. Throws when one of them was not reached, so
            // the queue tries again before the schedule moves on.
            $this->sendToRecipients(
                $scheduledReport,
                $content,
                $this->generateFilename( $scheduledReport, $period, $result['format'] ),
                $period,
                $result['format'],
            );

            // Update last run time and calculate next run
            $scheduledReport->update( [
                'last_run_at' => now(),
                'next_run_at' => $this->calculateNextRun( $scheduledReport ),
            ] );

            Log::info( 'Scheduled report generated successfully', [
                'scheduled_report_id' => $scheduledReport->id,
                'report_type'         => $scheduledReport->report_type,
                'path'                => $result['path'],
            ] );
        } catch ( Exception $e ) {
            Log::error( 'Failed to generate scheduled report', [
                'scheduled_report_id' => $scheduledReport->id,
                'exception'           => $e->getMessage(),
            ] );

            throw $e;
        }
    }

    /**
     * Handle a job failure.
     */
    public function failed( Throwable $exception ): void
    {
        Log::error( 'Scheduled report generation failed permanently', [
            'scheduled_report_id' => $this->scheduledReportId,
            'exception'           => $exception->getMessage(),
        ] );

        // An address that never works must not hold up the next report.
        if ( $exception instanceof ReportDeliveryException ) {
            ScheduledReport::find( $this->scheduledReportId )?->markAsRun();
        }
    }

    /**
     * Get the tags that should be assigned to the job.
     *
     * @return array<int, string>
     */
    public function tags(): array
    {
        return [
            'security',
            'report',
            "scheduled_report:{$this->scheduledReportId}",
        ];
    }

    /**
     * Calculate the report period based on cron expression.
     *
     * @return array{from: Carbon, to: Carbon}
     */
    protected function calculateReportPeriod( ScheduledReport $scheduledReport ): array
    {
        $period = $scheduledReport->getReportPeriod();

        return ['from' => $period['start_date'], 'to' => $period['end_date']];
    }

    /**
     * Generate filename for the report.
     *
     * @param  array{from: Carbon, to: Carbon}  $period
     */
    protected function generateFilename( ScheduledReport $scheduledReport, array $period, ?string $format = null ): string
    {
        $extension = match ( $format ?? $scheduledReport->format ) {
            'pdf'   => 'pdf',
            'html'  => 'html',
            'csv'   => 'csv',
            'json'  => 'json',
            default => 'txt',
        };

        return sprintf(
            '%s_%s_to_%s.%s',
            str_replace( '_', '-', $scheduledReport->report_type ),
            $period['from']->format( 'Y-m-d' ),
            $period['to']->format( 'Y-m-d' ),
            $extension,
        );
    }

    /**
     * Send report to recipients.
     *
     * @param  array{from: Carbon, to: Carbon}  $period
     */
    protected function sendToRecipients(
        ScheduledReport $scheduledReport,
        string $content,
        string $filename,
        array $period,
        ?string $format = null,
    ): void {
        $recipients = $scheduledReport->getEmailRecipients();

        if ( empty( $recipients ) ) {
            return;
        }

        $subject = sprintf(
            '[Security] %s - %s to %s',
            ucwords( str_replace( '_', ' ', $scheduledReport->report_type ) ),
            $period['from']->format( 'M d' ),
            $period['to']->format( 'M d, Y' ),
        );

        $mimeType = match ( $format ?? $scheduledReport->format ) {
            'pdf'   => 'application/pdf',
            'html'  => 'text/html',
            'csv'   => 'text/csv',
            'json'  => 'application/json',
            default => 'text/plain',
        };

        $deliveredKey = "scheduled_report_delivered:{$scheduledReport->id}:" . sha1( $filename );
        $delivered    = Cache::get( $deliveredKey, [] );
        $missed       = 0;

        foreach ( array_diff( $recipients, $delivered ) as $recipient ) {
            try {
                Mail::raw(
                    "Please find attached the scheduled security report.\n\nReport: {$scheduledReport->name}\nPeriod: {$period['from']->format( 'Y-m-d' )} to {$period['to']->format( 'Y-m-d' )}",
                    function ( $message ) use ( $recipient, $subject, $content, $filename, $mimeType ): void {
                        $message->to( $recipient )
                            ->subject( $subject )
                            ->attachData( $content, $filename, [
                                'mime' => $mimeType,
                            ] );
                    },
                );

                $delivered[] = $recipient;
                Log::debug( 'Report sent to recipient', ['recipient' => $recipient] );
            } catch ( Exception $e ) {
                Log::error( 'Failed to send report to recipient', [
                    'recipient' => $recipient,
                    'exception' => $e->getMessage(),
                ] );
                $missed++;
            }
        }

        if ( $missed > 0 ) {
            // The next attempt leaves out who already has the report.
            Cache::put( $deliveredKey, $delivered, now()->addDay() );

            throw new ReportDeliveryException( "The report could not be sent to {$missed} recipient(s)" );
        }

        Cache::forget( $deliveredKey );
    }

    /**
     * Calculate next run time based on cron expression.
     */
    protected function calculateNextRun( ScheduledReport $scheduledReport ): Carbon
    {
        $scheduledReport->calculateNextRun();

        return Carbon::instance( $scheduledReport->next_run_at );
    }
}
