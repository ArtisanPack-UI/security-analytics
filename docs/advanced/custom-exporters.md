---
title: Custom SIEM Exporters
---

# Custom SIEM Exporters

Implement `SiemExporterInterface`. Events are arrays, already normalized by `EventFormatter`.

```php
namespace App\SecurityAnalytics\Exporters;

use ArtisanPackUI\SecurityAnalytics\Analytics\Siem\Contracts\SiemExporterInterface;
use Illuminate\Support\Facades\Http;

class SumoLogicExporter implements SiemExporterInterface
{
    public function __construct( protected array $config = [] )
    {
    }

    public function getName(): string
    {
        return 'sumologic';
    }

    public function isEnabled(): bool
    {
        return ! empty( $this->config['url'] );
    }

    public function getConfig(): array
    {
        return $this->config;
    }

    public function export( array $event ): array
    {
        return $this->exportBatch( [ $event ] );
    }

    public function exportBatch( array $events ): array
    {
        $response = Http::withBody( implode( "\n", array_map( 'json_encode', $events ) ) )
            ->post( $this->config['url'] );

        return [
            'success'  => $response->successful(),
            'exported' => $response->successful() ? count( $events ) : 0,
        ];
    }
}
```

## Registering

```php
use ArtisanPackUI\SecurityAnalytics\Analytics\Siem\SiemExportService;
use App\SecurityAnalytics\Exporters\SumoLogicExporter;

$this->app->afterResolving( SiemExportService::class, function ( SiemExportService $siem ): void {
    $siem->registerExporter( new SumoLogicExporter( [ 'url' => config( 'services.sumologic.url' ) ] ) );
} );
```

Every enabled exporter receives every event. Set `siem.enabled` to `true` as well.
