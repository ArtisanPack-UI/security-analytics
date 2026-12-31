<?php

/**
 * `CleanEventUrlsCommand` Artisan command.
 *
 * @package    ArtisanPack_UI
 * @subpackage SecurityAnalytics
 *
 * @author     Jacob Martella <support@artisanpackui.dev>
 *
 * @since      1.2.1
 */

declare( strict_types=1 );

namespace ArtisanPackUI\SecurityAnalytics\Console\Commands;

use ArtisanPackUI\SecurityAnalytics\Models\SecurityEvent;
use ArtisanPackUI\SecurityAnalytics\Support\UrlSanitizer;
use Illuminate\Console\Command;
use Illuminate\Support\Collection;

/**
 * Removes query strings and secrets from event addresses stored before 1.2.1.
 *
 * @since 1.2.1
 */
class CleanEventUrlsCommand extends Command
{
    /**
     * The name and signature of the console command.
     *
     * @since 1.2.1
     *
     * @var string
     */
    protected $signature = 'security:events:clean-urls
                            {--dry-run : Count the events without changing them}
                            {--force : Skip confirmation}';

    /**
     * The console command description.
     *
     * @since 1.2.1
     *
     * @var string
     */
    protected $description = 'Remove query strings and tokens from the addresses of stored security events';

    /**
     * Execute the console command.
     *
     * @since 1.2.1
     *
     * @return int The exit code.
     */
    public function handle(): int
    {
        $dryRun = (bool) $this->option( 'dry-run' );

        if ( ! $dryRun && ! $this->option( 'force' )
            && ! $this->confirm( 'This will remove query strings and tokens from stored event addresses. It cannot be undone. Continue?' ) ) {
            $this->info( 'Operation cancelled.' );

            return self::SUCCESS;
        }

        $changed = 0;

        SecurityEvent::query()
            ->toBase()
            ->select( ['id', 'url', 'method'] )
            ->whereNotNull( 'url' )
            ->chunkById( 500, function ( Collection $events ) use ( $dryRun, &$changed ): void {
                foreach ( $events as $event ) {
                    $clean = UrlSanitizer::fromStored( $event->url, $event->method );

                    if ( $clean === $event->url ) {
                        continue;
                    }

                    $changed++;

                    if ( ! $dryRun ) {
                        SecurityEvent::query()->toBase()->where( 'id', $event->id )->update( ['url' => $clean] );
                    }
                }
            } );

        $this->info( $dryRun
            ? "{$changed} security event(s) would be cleaned."
            : "Cleaned {$changed} security event(s)." );

        return self::SUCCESS;
    }
}
