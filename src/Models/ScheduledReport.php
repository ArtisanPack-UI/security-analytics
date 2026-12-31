<?php

/**
 * ScheduledReport Eloquent model.
 *
 * @package    ArtisanPack_UI
 * @subpackage SecurityAnalytics
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      1.0.0
 */

declare( strict_types=1 );

namespace ArtisanPackUI\SecurityAnalytics\Models;

use ArtisanPackUI\SecurityAnalytics\Database\Factories\ScheduledReportFactory;
use Carbon\Carbon;
use Cron\CronExpression;
use DateTime;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;

class ScheduledReport extends Model
{
    /** @use HasFactory<ScheduledReportFactory> */
    use HasFactory;

    /**
     * Report formats.
     */
    public const FORMAT_PDF = 'pdf';

    public const FORMAT_HTML = 'html';

    public const FORMAT_CSV = 'csv';

    public const FORMAT_JSON = 'json';

    /**
     * Report types.
     */
    public const TYPE_EXECUTIVE = 'executive_summary';

    public const TYPE_THREAT = 'threat_report';

    public const TYPE_COMPLIANCE = 'compliance_report';

    public const TYPE_INCIDENT = 'incident_report';

    public const TYPE_USER_ACTIVITY = 'user_activity';

    public const TYPE_TREND = 'trend_report';

    /**
     * The table associated with the model.
     */
    protected $table = 'scheduled_reports';

    /**
     * The attributes that are mass assignable.
     *
     * @var array<int, string>
     */
    protected $fillable = [
        'report_type',
        'name',
        'cron_expression',
        'recipients',
        'options',
        'format',
        'is_active',
        'last_run_at',
        'next_run_at',
    ];

    /**
     * Check if the report should run now.
     */
    public function shouldRunNow(): bool
    {
        if ( ! $this->is_active ) {
            return false;
        }

        if ( null === $this->next_run_at ) {
            return true;
        }

        return $this->next_run_at->isPast();
    }

    /**
     * Calculate the next run time based on cron expression.
     */
    public function calculateNextRun(): void
    {
        $this->next_run_at = $this->parseNextCronRun();
    }

    /**
     * Get the period a run of this report covers.
     *
     * A daily, weekly or monthly schedule covers the previous day, week or
     * month. Any other schedule covers the last seven full days. Dates set in
     * the report options win.
     *
     * @since 1.2.1
     *
     * @return array{start_date: Carbon, end_date: Carbon}
     */
    public function getReportPeriod(): array
    {
        $options = $this->options ?? [];
        $now     = Carbon::now();

        $cron = trim( (string) $this->cron_expression );

        $period = match ( true ) {
            '@daily' === $cron, 1 === preg_match( '/^\d+ \d+ \* \* \*$/', $cron ) => [
                'start_date' => $now->copy()->subDay()->startOfDay(),
                'end_date'   => $now->copy()->subDay()->endOfDay(),
            ],
            '@weekly' === $cron, 1 === preg_match( '/^\d+ \d+ \* \* (?:[0-7]|[a-z]{3})$/i', $cron ) => [
                'start_date' => $now->copy()->subWeek()->startOfWeek(),
                'end_date'   => $now->copy()->subWeek()->endOfWeek(),
            ],
            '@monthly' === $cron, 1 === preg_match( '/^\d+ \d+ \d+ \* \*$/', $cron ) => [
                'start_date' => $now->copy()->subMonthNoOverflow()->startOfMonth(),
                'end_date'   => $now->copy()->subMonthNoOverflow()->endOfMonth(),
            ],
            default => [
                'start_date' => $now->copy()->subDays( 7 )->startOfDay(),
                'end_date'   => $now->copy()->subDay()->endOfDay(),
            ],
        };

        $days  = (int) $period['start_date']->diffInDays( $period['end_date'], true );
        $start = empty( $options['start_date'] ) ? null : Carbon::parse( $options['start_date'] );
        $end   = empty( $options['end_date'] ) ? null : Carbon::parse( $options['end_date'] );

        $period['start_date'] = $start ?? $period['start_date'];
        $period['end_date']   = $end ?? $period['end_date'];

        // One date on its own can fall outside the period of the schedule.
        // Move the other one along, so the period keeps its length.
        if ( $period['start_date']->gt( $period['end_date'] ) ) {
            if ( null === $start ) {
                $period['start_date'] = $period['end_date']->copy()->subDays( $days )->startOfDay();
            } elseif ( null === $end ) {
                $period['end_date'] = $period['start_date']->copy()->addDays( $days )->endOfDay();
            }
        }

        return $period;
    }

    /**
     * Mark the report as run.
     */
    public function markAsRun(): void
    {
        $this->last_run_at = now();
        $this->calculateNextRun();
        $this->save();
    }

    /**
     * Get an option value.
     */
    public function getOption( string $key, mixed $default = null ): mixed
    {
        return data_get( $this->options, $key, $default );
    }

    /**
     * Set an option value.
     */
    public function setOption( string $key, mixed $value ): void
    {
        $options = $this->options ?? [];
        data_set( $options, $key, $value );
        $this->options = $options;
    }

    /**
     * Get the email recipients.
     *
     * @return array<int, string>
     */
    public function getEmailRecipients(): array
    {
        $recipients = $this->recipients ?? [];

        return array_filter( $recipients, function ( $recipient ) {
            return false !== filter_var( $recipient, FILTER_VALIDATE_EMAIL );
        } );
    }

    /**
     * Scope a query to active reports.
     *
     * @param  \Illuminate\Database\Eloquent\Builder<ScheduledReport>  $query
     *
     * @return \Illuminate\Database\Eloquent\Builder<ScheduledReport>
     */
    public function scopeActive( $query )
    {
        return $query->where( 'is_active', true );
    }

    /**
     * Scope a query to due reports.
     *
     * @param  \Illuminate\Database\Eloquent\Builder<ScheduledReport>  $query
     *
     * @return \Illuminate\Database\Eloquent\Builder<ScheduledReport>
     */
    public function scopeDue( $query )
    {
        return $query->where( 'is_active', true )
            ->where( function ( $q ): void {
                $q->whereNull( 'next_run_at' )
                    ->orWhere( 'next_run_at', '<=', now() );
            } );
    }

    /**
     * Scope a query to a specific report type.
     *
     * @param  \Illuminate\Database\Eloquent\Builder<ScheduledReport>  $query
     *
     * @return \Illuminate\Database\Eloquent\Builder<ScheduledReport>
     */
    public function scopeOfType( $query, string $type )
    {
        return $query->where( 'report_type', $type );
    }

    /**
     * Scope a query to a specific format.
     *
     * @param  \Illuminate\Database\Eloquent\Builder<ScheduledReport>  $query
     *
     * @return \Illuminate\Database\Eloquent\Builder<ScheduledReport>
     */
    public function scopeFormat( $query, string $format )
    {
        return $query->where( 'format', $format );
    }

    /**
     * Create a new factory instance for the model.
     */
    protected static function newFactory(): ScheduledReportFactory
    {
        return ScheduledReportFactory::new();
    }

    /**
     * Get the attributes that should be cast.
     *
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'recipients'  => 'array',
            'options'     => 'array',
            'is_active'   => 'boolean',
            'last_run_at' => 'datetime',
            'next_run_at' => 'datetime',
        ];
    }

    /**
     * Parse the cron expression and return the next run time.
     */
    protected function parseNextCronRun(): ?DateTime
    {
        // Common shortcuts
        $shortcuts = [
            '@daily'   => now()->addDay()->startOfDay(),
            '@weekly'  => now()->addWeek()->startOfWeek(),
            '@monthly' => now()->startOfMonth()->addMonth(),
            '@hourly'  => now()->addHour()->startOfHour(),
        ];

        if ( isset( $shortcuts[ $this->cron_expression ] ) ) {
            return $shortcuts[ $this->cron_expression ];
        }

        if ( class_exists( CronExpression::class ) && CronExpression::isValidExpression( (string) $this->cron_expression ) ) {
            return Carbon::instance( ( new CronExpression( $this->cron_expression ) )->getNextRunDate( now() ) );
        }

        // An unreadable schedule runs daily at midnight.
        return now()->addDay()->startOfDay();
    }
}
