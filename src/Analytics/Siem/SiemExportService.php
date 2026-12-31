<?php

/**
 * SiemExportService SIEM service.
 *
 * @package    ArtisanPack_UI
 * @subpackage SecurityAnalytics
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      1.0.0
 */

declare( strict_types=1 );

namespace ArtisanPackUI\SecurityAnalytics\Analytics\Siem;

use ArtisanPackUI\SecurityAnalytics\Analytics\Siem\Contracts\SiemExporterInterface;
use ArtisanPackUI\SecurityAnalytics\Analytics\Siem\Exporters\ElasticsearchExporter;
use ArtisanPackUI\SecurityAnalytics\Analytics\Siem\Exporters\SplunkExporter;
use ArtisanPackUI\SecurityAnalytics\Analytics\Siem\Exporters\SyslogExporter;
use ArtisanPackUI\SecurityAnalytics\Analytics\Siem\Formatters\EventFormatter;
use ArtisanPackUI\SecurityAnalytics\Models\Anomaly;
use ArtisanPackUI\SecurityAnalytics\Models\SecurityIncident;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use Throwable;

class SiemExportService
{

    /**
     * The most events that wait for one exporter. The oldest are dropped first.
     *
     * @since 1.2.1
     */
    protected const MAX_WAITING = 1000;

    /**
     * @var array<string, SiemExporterInterface>
     */
    protected array $exporters = [];

    /**
     * @var array<string, mixed>
     */
    protected array $config;

    /**
     * The events that wait, for each exporter.
     *
     * Every exporter has its own list, so one that fails is tried again
     * without sending anything twice to the others.
     *
     * @var array<string, array<int, array<string, mixed>>>
     */
    protected array $buffer = [];

    /**
     * When an exporter that failed may be tried again, as a timestamp.
     *
     * @since 1.2.1
     *
     * @var array<string, int>
     */
    protected array $retryAt = [];

    /**
     * @param  array<string, mixed>  $config
     */
    public function __construct( array $config = [] )
    {
        $this->config = array_merge( $this->getDefaultConfig(), $this->flattenBatchConfig( $config ), $config );
        $this->registerDefaultExporters();
    }

    /**
     * Register an exporter.
     */
    public function registerExporter( SiemExporterInterface $exporter ): self
    {
        $this->exporters[ $exporter->getName() ] = $exporter;

        return $this;
    }

    /**
     * Get an exporter by name.
     */
    public function getExporter( string $name ): ?SiemExporterInterface
    {
        return $this->exporters[ $name ] ?? null;
    }

    /**
     * Get all enabled exporters.
     *
     * @return array<string, SiemExporterInterface>
     */
    public function getEnabledExporters(): array
    {
        return array_filter( $this->exporters, fn ( $e ) => $e->isEnabled() );
    }

    /**
     * Check if SIEM export is enabled.
     */
    public function isEnabled(): bool
    {
        return $this->config['enabled'] && ! empty( $this->getEnabledExporters() );
    }

    /**
     * Export an anomaly to SIEM.
     *
     * @return array<string, mixed>
     */
    public function exportAnomaly( Anomaly $anomaly ): array
    {
        $event = EventFormatter::fromAnomaly( $anomaly );

        return $this->exportEvent( $event );
    }

    /**
     * Export an incident to SIEM.
     *
     * @return array<string, mixed>
     */
    public function exportIncident( SecurityIncident $incident ): array
    {
        $event = EventFormatter::fromIncident( $incident );

        return $this->exportEvent( $event );
    }

    /**
     * Export a generic event to SIEM.
     *
     * @param  array<string, mixed>  $event
     *
     * @return array<string, mixed>
     */
    public function exportEvent( array $event ): array
    {
        if ( ! $this->isEnabled() ) {
            return ['skipped' => true, 'reason' => 'SIEM export is disabled'];
        }

        // Check if this event type should be exported
        $eventType = $event['event_type'] ?? 'unknown';
        $category  = $event['category'] ?? 'general';

        if ( ! $this->shouldExportEvent( $category, $eventType ) ) {
            return ['skipped' => true, 'reason' => "Event category '{$category}' is not configured for export"];
        }

        if ( $this->config['batch_enabled'] ) {
            return $this->addToBuffer( $event );
        }

        return $this->sendToExporters( $event );
    }

    /**
     * Export multiple events.
     *
     * @param  array<int, array<string, mixed>>  $events
     *
     * @return array<string, mixed>
     */
    public function exportEvents( array $events ): array
    {
        if ( ! $this->isEnabled() ) {
            return ['skipped' => true, 'reason' => 'SIEM export is disabled'];
        }

        // Filter events based on configured export types
        $filteredEvents = array_filter( $events, function ( $event ) {
            $category  = $event['category'] ?? 'general';
            $eventType = $event['event_type'] ?? null;

            return $this->shouldExportEvent( $category, $eventType );
        } );

        if ( $this->config['batch_enabled'] ) {
            $flushResults = [];
            foreach ( $filteredEvents as $event ) {
                $result = $this->addToBuffer( $event );
                if ( is_array( $result ) && isset( $result['results'] ) ) {
                    // The buffer overflowed and addToBuffer triggered a flush
                    // — surface its result so callers can see export failures
                    // instead of silently treating buffered+flushed as success.
                    $flushResults[] = $result;
                }
            }

            return [
                'buffered'      => $this->getBufferSize(),
                'flush_results' => $flushResults,
            ];
        }

        return $this->sendBatchToExporters( $filteredEvents );
    }

    /**
     * Flush the event buffer.
     *
     * Events stay in the buffer until their exporter confirmed them.
     *
     * @param  bool  $onlyDue  Leave out exporters that failed a moment ago.
     *
     * @return array<string, mixed>
     */
    public function flush( bool $onlyDue = false ): array
    {
        $waiting = array_filter( $this->buffer );

        if ( [] === $waiting ) {
            return ['flushed' => 0];
        }

        if ( $onlyDue ) {
            $waiting = array_filter(
                $waiting,
                fn ( string $name ): bool => ( $this->retryAt[ $name ] ?? 0 ) <= now()->getTimestamp(),
                ARRAY_FILTER_USE_KEY,
            );

            if ( [] === $waiting ) {
                return ['deferred' => true, 'buffer_size' => $this->getBufferSize()];
            }
        }

        $result = $this->sendBatches( $waiting );

        foreach ( $result['results'] as $name => $exporterResult ) {
            if ( $exporterResult['success'] ?? false ) {
                unset( $this->buffer[ $name ], $this->retryAt[ $name ] );
            } else {
                $this->retryAt[ $name ] = now()->getTimestamp() + max( 1, (int) $this->config['batch_interval_seconds'] );
            }
        }

        return $result;
    }

    /**
     * Export recent anomalies to SIEM.
     *
     * @return array<string, mixed>
     */
    public function exportRecentAnomalies( int $hours = 1 ): array
    {
        $anomalies = Anomaly::where( 'detected_at', '>=', now()->subHours( $hours ) )->get();

        $events = $anomalies->map( fn ( $a ) => EventFormatter::fromAnomaly( $a ) )->toArray();

        return $this->exportUndelivered( $events );
    }

    /**
     * Export recent incidents to SIEM.
     *
     * @return array<string, mixed>
     */
    public function exportRecentIncidents( int $hours = 1 ): array
    {
        $incidents = SecurityIncident::where( 'updated_at', '>=', now()->subHours( $hours ) )->get();

        $events = $incidents->map( fn ( $i ) => EventFormatter::fromIncident( $i ) )->toArray();

        return $this->exportUndelivered( $events );
    }

    /**
     * Get export statistics.
     *
     * @return array<string, mixed>
     */
    public function getStatistics(): array
    {
        $stats = [
            'enabled'           => $this->isEnabled(),
            'enabled_exporters' => array_keys( $this->getEnabledExporters() ),
            'buffer_size'       => $this->getBufferSize(),
            'config'            => [
                'batch_enabled' => $this->config['batch_enabled'],
                'batch_size'    => $this->config['batch_size'],
                'export_events' => $this->config['export_events'],
            ],
        ];

        // Get per-exporter stats from cache
        foreach ( $this->getEnabledExporters() as $name => $exporter ) {
            $stats['exporters'][ $name ] = [
                'total_exported' => (int) Cache::get( "siem_stats:{$name}:total", 0 ),
                'last_export'    => Cache::get( "siem_stats:{$name}:last_export" ),
                'errors'         => (int) Cache::get( "siem_stats:{$name}:errors", 0 ),
            ];
        }

        return $stats;
    }

    /**
     * Get buffer size.
     */
    public function getBufferSize(): int
    {
        return [] === $this->buffer ? 0 : max( array_map( 'count', $this->buffer ) );
    }

    /**
     * Clear the buffer without exporting.
     */
    public function clearBuffer(): void
    {
        $this->buffer  = [];
        $this->retryAt = [];
    }

    /**
     * Get default configuration.
     *
     * @return array<string, mixed>
     */
    protected function getDefaultConfig(): array
    {
        return [
            'enabled'                => false,
            'format'                 => 'cef',
            'batch_enabled'          => true,
            'batch_size'             => 100,
            'batch_interval_seconds' => 30,
            'export_events'          => [
                'authentication',
                'authorization',
                'threat',
                'anomaly',
                'incident',
            ],
            'providers' => [],
        ];
    }

    /**
     * Read the nested `batch` section of the config file.
     *
     * The flat keys keep working and win when both are set.
     *
     * @since 1.2.1
     *
     * @param  array<string, mixed>  $config  The `siem` section of the config.
     *
     * @return array<string, mixed>
     */
    protected function flattenBatchConfig( array $config ): array
    {
        $batch = is_array( $config['batch'] ?? null ) ? $config['batch'] : [];

        return array_filter( [
            'batch_enabled'          => $batch['enabled'] ?? null,
            'batch_size'             => $batch['size'] ?? null,
            'batch_interval_seconds' => $batch['interval_seconds'] ?? null,
        ], fn ( mixed $value ): bool => null !== $value );
    }

    /**
     * Export anomalies and incidents to the exporters that miss them.
     *
     * The process command looks back a full hour each time it runs, usually
     * every few minutes. A record that changed since then is sent again.
     *
     * @since 1.2.1
     *
     * @param  array<int, array<string, mixed>>  $events  The formatted events.
     *
     * @return array<string, mixed>
     */
    protected function exportUndelivered( array $events ): array
    {
        if ( ! $this->isEnabled() ) {
            return ['skipped' => true, 'reason' => 'SIEM export is disabled'];
        }

        $events = array_filter(
            $events,
            fn ( array $event ): bool => $this->shouldExportEvent( $event['category'] ?? 'general', $event['event_type'] ?? null ),
        );

        $batches = [];

        foreach ( array_keys( $this->getEnabledExporters() ) as $name ) {
            $batches[ $name ] = array_values( array_filter(
                $events,
                fn ( array $event ): bool => Cache::get( $this->deliveredKey( $name, $event ) ) !== $this->payloadHash( $event ),
            ) );
        }

        if ( ! $this->config['batch_enabled'] ) {
            return $this->sendBatches( array_filter( $batches ) );
        }

        foreach ( $batches as $name => $batch ) {
            foreach ( $batch as $event ) {
                $this->wait( $name, $event );
            }
        }

        $flushResults = $this->isBufferFull() ? [$this->flush( true )] : [];

        return ['buffered' => $this->getBufferSize(), 'flush_results' => $flushResults];
    }

    /**
     * Remember which anomalies and incidents an exporter received.
     *
     * @since 1.2.1
     *
     * @param  string                            $exporter  The exporter's name.
     * @param  array<int, array<string, mixed>>  $events    The delivered events.
     */
    protected function rememberDelivered( string $exporter, array $events ): void
    {
        foreach ( $events as $event ) {
            if ( $this->isRecord( $event ) ) {
                Cache::put( $this->deliveredKey( $exporter, $event ), $this->payloadHash( $event ), now()->addDay() );
            }
        }
    }

    /**
     * Check whether an event describes a stored anomaly or incident.
     *
     * @since 1.2.1
     *
     * @param  array<string, mixed>  $event  The formatted event.
     *
     * @return bool
     */
    protected function isRecord( array $event ): bool
    {
        return isset( $event['event_id'] )
            && in_array( $event['event_type'] ?? null, ['security_anomaly', 'security_incident'], true );
    }

    /**
     * Get the cache key that holds what an exporter last received of a record.
     *
     * The settings are part of it: the same exporter with another address is
     * another destination.
     *
     * @since 1.2.1
     *
     * @param  string                $exporter  The exporter's name.
     * @param  array<string, mixed>  $event     The formatted event.
     *
     * @return string
     */
    protected function deliveredKey( string $exporter, array $event ): string
    {
        $config = json_encode( $this->exporters[ $exporter ]->getConfig(), JSON_PARTIAL_OUTPUT_ON_ERROR );

        return 'siem_delivered:' . hash( 'sha256', "{$exporter}|{$config}|{$event['event_id']}" );
    }

    /**
     * Get the hash of what is sent about a record.
     *
     * @since 1.2.1
     *
     * @param  array<string, mixed>  $event  The formatted event.
     *
     * @return string
     */
    protected function payloadHash( array $event ): string
    {
        return hash( 'sha256', serialize( $event ) );
    }

    /**
     * Register default exporters.
     */
    protected function registerDefaultExporters(): void
    {
        $providerConfigs = $this->config['providers'] ?? [];

        if ( ! empty( $providerConfigs['splunk'] ) ) {
            $this->registerExporter( new SplunkExporter( $providerConfigs['splunk'] ) );
        }

        if ( ! empty( $providerConfigs['elasticsearch'] ) ) {
            $this->registerExporter( new ElasticsearchExporter( $providerConfigs['elasticsearch'] ) );
        }

        if ( ! empty( $providerConfigs['syslog'] ) ) {
            $this->registerExporter( new SyslogExporter( $providerConfigs['syslog'] ) );
        }
    }

    /**
     * Check if an event category should be exported.
     */
    protected function shouldExportEvent( string $category, ?string $eventType = null ): bool
    {
        $exportEvents = $this->config['export_events'] ?? [];

        if ( empty( $exportEvents ) ) {
            return true; // Export all if not specified
        }

        // Check if category is in allowed list
        if ( in_array( $category, $exportEvents, true ) ) {
            return true;
        }

        // Check if event type indicates a special category (incident, anomaly)
        if ( null !== $eventType ) {
            // Map event types to export category names
            $eventTypeMapping = [
                'security_incident' => 'incident',
                'security_anomaly'  => 'anomaly',
            ];

            $mappedType = $eventTypeMapping[ $eventType ] ?? null;
            if ( null !== $mappedType && in_array( $mappedType, $exportEvents, true ) ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Add event to buffer for batch export.
     *
     * @param  array<string, mixed>  $event
     *
     * @return array<string, mixed>
     */
    protected function addToBuffer( array $event ): array
    {
        foreach ( array_keys( $this->getEnabledExporters() ) as $name ) {
            $this->wait( $name, $event );
        }

        $result = $this->isBufferFull() ? $this->flush( true ) : ['deferred' => true];

        return isset( $result['results'] ) ? $result : ['buffered' => true, 'buffer_size' => $this->getBufferSize()];
    }

    /**
     * Put an event on the list of one exporter.
     *
     * @since 1.2.1
     *
     * @param  string                $exporter  The exporter's name.
     * @param  array<string, mixed>  $event     The event.
     */
    protected function wait( string $exporter, array $event ): void
    {
        $waiting = $this->buffer[ $exporter ] ?? [];

        // A record that already waits is replaced by its latest state.
        if ( $this->isRecord( $event ) ) {
            $waiting = array_values( array_filter(
                $waiting,
                fn ( array $other ): bool => ! $this->isRecord( $other ) || $other['event_id'] !== $event['event_id'],
            ) );
        }

        $waiting[] = $event;
        $limit     = max( self::MAX_WAITING, (int) $this->config['batch_size'] );

        if ( count( $waiting ) > $limit ) {
            array_shift( $waiting );
            Log::warning( 'The oldest event that waited for a SIEM exporter was dropped', ['exporter' => $exporter, 'limit' => $limit] );
        }

        $this->buffer[ $exporter ] = $waiting;
    }

    /**
     * Check whether enough events wait to send them.
     *
     * @since 1.2.1
     *
     * @return bool
     */
    protected function isBufferFull(): bool
    {
        return $this->getBufferSize() >= max( 1, (int) $this->config['batch_size'] );
    }

    /**
     * Send a single event to all enabled exporters.
     *
     * @param  array<string, mixed>  $event
     *
     * @return array<string, mixed>
     */
    protected function sendToExporters( array $event ): array
    {
        $results         = [];
        $successfulSinks = 0;

        foreach ( $this->getEnabledExporters() as $name => $exporter ) {
            // Wrap each sink in try/catch so one bad exporter (HTTP timeout,
            // serialization error, schema mismatch, etc.) doesn't abort the
            // remaining sinks for this event. Per-exporter failures show up
            // in $results so the caller still has full visibility.
            try {
                $result           = $exporter->export( $event );
                $results[ $name ] = $result;
                if ( $result['success'] ?? false ) {
                    $successfulSinks++;
                    $this->rememberDelivered( $name, [$event] );
                }
            } catch ( Throwable $e ) {
                Log::error( 'SiemExportService: exporter threw on export', [
                    'exporter' => $name,
                    'message'  => $e->getMessage(),
                ] );
                $results[ $name ] = [
                    'success' => false,
                    'error'   => $e->getMessage(),
                    'code'    => $e->getCode(),
                ];
            }
        }

        // Report the actual number of exporters that confirmed delivery
        // for this event rather than always saying 1 — callers and
        // downstream metrics need an accurate success signal.
        return [
            'success'  => $successfulSinks > 0,
            'exported' => $successfulSinks,
            'results'  => $results,
        ];
    }

    /**
     * Send batch of events to all enabled exporters.
     *
     * @param  array<int, array<string, mixed>>  $events
     *
     * @return array<string, mixed>
     */
    protected function sendBatchToExporters( array $events ): array
    {
        return $this->sendBatches( empty( $events ) ? [] : array_map( fn () => $events, $this->getEnabledExporters() ) );
    }

    /**
     * Send each exporter its own batch of events.
     *
     * @since 1.2.1
     *
     * @param  array<string, array<int, array<string, mixed>>>  $batches  The events for each exporter.
     *
     * @return array<string, mixed>
     */
    protected function sendBatches( array $batches ): array
    {
        if ( [] === $batches ) {
            return ['success' => true, 'exported' => 0, 'results' => []];
        }

        $results = [];

        foreach ( $batches as $name => $events ) {
            try {
                $results[ $name ] = $this->exporters[ $name ]->exportBatch( $events );
            } catch ( Throwable $e ) {
                Log::error( 'SiemExportService: exporter threw on batch export', [
                    'exporter' => $name,
                    'message'  => $e->getMessage(),
                ] );
                $results[ $name ] = [
                    'success'  => false,
                    'exported' => 0,
                    'error'    => $e->getMessage(),
                    'code'     => $e->getCode(),
                ];
            }
        }

        // Sum the per-exporter acknowledged counts so the reported
        // `exported` reflects what actually shipped. Falling back to a
        // full-batch count when an exporter reports success without an
        // explicit count, and to 0 when it failed.
        //
        // The overall `success` flag is all-or-nothing. flush() looks at each
        // exporter's own result to decide what stays in the buffer.
        $allSuccessful  = true;
        $exportedTotal  = 0;
        foreach ( $results as $name => $result ) {
            if ( $result['success'] ?? false ) {
                $exportedTotal += (int) ( $result['exported'] ?? count( $batches[ $name ] ) );
                $this->rememberDelivered( $name, $batches[ $name ] );
            } else {
                $allSuccessful = false;
                $exportedTotal += (int) ( $result['exported'] ?? 0 );
            }
        }

        return [
            'success'  => $allSuccessful,
            'exported' => $exportedTotal,
            'results'  => $results,
        ];
    }
}
