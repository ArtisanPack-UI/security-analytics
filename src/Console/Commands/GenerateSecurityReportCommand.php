<?php

/**
 * `GenerateSecurityReportCommand` Artisan command.
 *
 * @package    ArtisanPack_UI
 * @subpackage SecurityAnalytics
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      1.0.0
 */

declare( strict_types=1 );

namespace ArtisanPackUI\SecurityAnalytics\Console\Commands;

use ArtisanPackUI\SecurityAnalytics\Analytics\Reports\ReportGenerator;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Mail;
use RuntimeException;
use Throwable;

class GenerateSecurityReportCommand extends Command
{
    /**
     * The name and signature of the console command.
     *
     * @var string
     */
    protected $signature = 'security:report:generate
                            {type : Report type (executive_summary, threat_report, compliance_report, incident_report, user_activity, trend_report)}
                            {--format=pdf : Output format (pdf, html, csv, json)}
                            {--from= : Start date (Y-m-d format)}
                            {--to= : End date (Y-m-d format)}
                            {--email=* : Email addresses to send report to}
                            {--output= : Output file path}
                            {--user= : User ID for user_activity report}';

    /**
     * The console command description.
     *
     * @var string
     */
    protected $description = 'Generate security reports';

    public function __construct(
        protected ReportGenerator $reportGenerator,
    ) {
        parent::__construct();
    }

    /**
     * Execute the console command.
     */
    public function handle(): int
    {
        $type   = $this->argument( 'type' );
        $format = $this->option( 'format' );

        try {
            // Parse date options inside the try block so invalid input is
            // caught and surfaced as a friendly error instead of letting
            // Carbon's exception bubble out of the command.
            $fromOption = $this->option( 'from' );
            $toOption   = $this->option( 'to' );

            $from = $fromOption
                ? \Carbon\Carbon::createFromFormat( 'Y-m-d', $fromOption )
                : now()->subDays( 7 );
            $to = $toOption
                ? \Carbon\Carbon::createFromFormat( 'Y-m-d', $toOption )
                : now();

            if ( false === $from || null === $from ) {
                $this->error( "Invalid --from value '{$fromOption}'. Expected YYYY-MM-DD." );

                return Command::FAILURE;
            }

            if ( false === $to || null === $to ) {
                $this->error( "Invalid --to value '{$toOption}'. Expected YYYY-MM-DD." );

                return Command::FAILURE;
            }

            if ( $from->startOfDay()->greaterThan( $to->endOfDay() ) ) {
                $this->error( "Invalid range: --from ({$from->toDateString()}) is after --to ({$to->toDateString()})." );

                return Command::FAILURE;
            }

            $this->info( "Generating {$type} report..." );

            $options = [
                'start_date' => $from,
                'end_date'   => $to,
                'format'     => $format,
            ];

            // Validate --user before casting so a non-numeric value doesn't
            // collapse to 0 and silently disable the user-scoped filter
            // inside UserActivityReport.
            $userOption = $this->option( 'user' );
            if ( null !== $userOption && '' !== $userOption ) {
                if ( ! is_numeric( $userOption ) ) {
                    $this->error( "Invalid --user value '{$userOption}'. Expected a numeric user id." );

                    return Command::FAILURE;
                }
                $options['user_id'] = (int) $userOption;
            }

            $report  = $this->reportGenerator->generate( $type, $options );
            $content = is_readable( $report['path'] ) ? file_get_contents( $report['path'] ) : false;

            if ( false === $content ) {
                throw new RuntimeException( "Failed to write report to: {$report['path']}" );
            }

            if ( $format !== $report['format'] ) {
                $this->warn( __( 'The shipped reports cannot be rendered as :format. The report is :actual.', [
                    'format' => strtoupper( $format ),
                    'actual' => strtoupper( $report['format'] ),
                ] ) );
                $format = $report['format'];
            }

            // Handle output
            $outputPath = $this->option( 'output' );
            $emails     = $this->option( 'email' );
            $savedPath  = null;

            if ( $outputPath ) {
                $savedPath = $this->saveReport( $content, $outputPath, $format );
            }

            if ( ! empty( $emails ) ) {
                $this->emailReport( $content, $emails, $type, $format, $from, $to );
            }

            if ( ! $outputPath && empty( $emails ) ) {
                $this->info( "Report saved to: {$report['path']}" );
            } elseif ( null === $savedPath || realpath( $savedPath ) !== realpath( $report['path'] ) ) {
                // The report went where it was asked for, so leave no copy
                @unlink( $report['path'] );
            }

            $this->info( 'Report generated successfully.' );

            // Display summary
            $this->displayReportSummary( $report['data'] );

            return Command::SUCCESS;
        } catch ( Throwable $e ) {
            $this->error( "Error generating report: {$e->getMessage()}" );

            return Command::FAILURE;
        }
    }

    /**
     * Save report to file.
     *
     * @return string The path the report was written to.
     */
    protected function saveReport( string $content, string $path, string $format ): string
    {
        // Ensure path has correct extension
        $extension = $this->getExtension( $format );
        if ( 'html' === $extension && str_ends_with( $path, '.pdf' ) ) {
            $path = substr( $path, 0, -4 );
        }

        if ( ! str_ends_with( $path, ".{$extension}" ) ) {
            $path .= ".{$extension}";
        }

        // file_put_contents returns false on failure (and the number of
        // bytes written on success). Throw so the caller's catch block
        // can surface a clear "Error generating report" message rather
        // than the previous silent success.
        $bytes = @file_put_contents( $path, $content );
        if ( false === $bytes ) {
            throw new RuntimeException( "Failed to write report to: {$path}" );
        }

        $this->info( "Report saved to: {$path}" );

        return $path;
    }

    /**
     * Email report to recipients.
     *
     * @param  array<int, string>  $emails
     */
    protected function emailReport(
        string $content,
        array $emails,
        string $type,
        string $format,
        \Carbon\Carbon $from,
        \Carbon\Carbon $to,
    ): void {
        $filename = $this->generateFilename( $type, $format, $from, $to );
        $subject  = $this->getEmailSubject( $type, $from, $to );

        foreach ( $emails as $email ) {
            Mail::raw(
                "Please find attached the {$type} security report for the period {$from->format( 'Y-m-d' )} to {$to->format( 'Y-m-d' )}.",
                function ( $message ) use ( $email, $subject, $content, $filename, $format ): void {
                    $message->to( $email )
                        ->subject( $subject )
                        ->attachData( $content, $filename, [
                            'mime' => $this->getMimeType( $format ),
                        ] );
                },
            );

            $this->info( "Report emailed to: {$email}" );
        }
    }

    /**
     * Generate filename for report.
     */
    protected function generateFilename( string $type, string $format, \Carbon\Carbon $from, \Carbon\Carbon $to ): string
    {
        $extension = $this->getExtension( $format );

        return sprintf(
            '%s_%s_to_%s.%s',
            str_replace( '_', '-', $type ),
            $from->format( 'Y-m-d' ),
            $to->format( 'Y-m-d' ),
            $extension,
        );
    }

    /**
     * Get file extension for format.
     */
    protected function getExtension( string $format ): string
    {
        return match ( $format ) {
            'pdf'   => 'pdf',
            'html'  => 'html',
            'csv'   => 'csv',
            'json'  => 'json',
            default => 'txt',
        };
    }

    /**
     * Get MIME type for format.
     */
    protected function getMimeType( string $format ): string
    {
        return match ( $format ) {
            'pdf'   => 'application/pdf',
            'html'  => 'text/html',
            'csv'   => 'text/csv',
            'json'  => 'application/json',
            default => 'text/plain',
        };
    }

    /**
     * Get email subject for report type.
     */
    protected function getEmailSubject( string $type, \Carbon\Carbon $from, \Carbon\Carbon $to ): string
    {
        $typeLabels = [
            'executive_summary' => 'Executive Security Summary',
            'threat_report'     => 'Security Threat Report',
            'compliance_report' => 'Compliance Status Report',
            'incident_report'   => 'Security Incident Report',
            'user_activity'     => 'User Activity Report',
            'trend_report'      => 'Security Trend Analysis',
        ];

        $label = $typeLabels[ $type ] ?? ucwords( str_replace( '_', ' ', $type ) );

        return "[Security] {$label} - {$from->format( 'M d' )} to {$to->format( 'M d, Y' )}";
    }

    /**
     * Display report summary.
     *
     * @param  array<string, mixed>  $data
     */
    protected function displayReportSummary( array $data ): void
    {
        if ( isset( $data['summary'] ) ) {
            $this->newLine();
            $this->info( 'Report Summary:' );

            $rows = [];
            foreach ( $data['summary'] as $key => $value ) {
                if ( is_scalar( $value ) ) {
                    $rows[] = [ucwords( str_replace( '_', ' ', $key ) ), $value];
                }
            }

            if ( ! empty( $rows ) ) {
                $this->table( ['Metric', 'Value'], $rows );
            }
        }
    }
}
