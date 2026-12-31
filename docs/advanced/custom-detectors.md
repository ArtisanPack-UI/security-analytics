---
title: Custom Detectors
---

# Custom Detectors

Extend `AbstractDetector`. It implements `isEnabled()` and `getConfig()`, and offers `createAnomaly()` and `determineSeverity()`.

```php
namespace App\SecurityAnalytics\Detectors;

use ArtisanPackUI\SecurityAnalytics\Analytics\AnomalyDetection\Detectors\AbstractDetector;
use ArtisanPackUI\SecurityAnalytics\Models\Anomaly;
use Illuminate\Support\Collection;

class WeekendAdminAccessDetector extends AbstractDetector
{
    public function getName(): string
    {
        return 'weekend_admin_access';
    }

    public function detect( array $data ): Collection
    {
        if ( ! ( $data['is_admin'] ?? false ) || ! now()->isWeekend() ) {
            return collect();
        }

        return collect( [ $this->createAnomaly(
            category: Anomaly::CATEGORY_ACCESS,
            description: 'Admin access on a weekend',
            severity: Anomaly::SEVERITY_MEDIUM,
            score: 70,
            userId: $data['user_id'] ?? null,
            ip: $data['ip'] ?? null,
        ) ] );
    }

    protected function getDefaultConfig(): array
    {
        return [ 'enabled' => true ];
    }
}
```

`$data` is what was passed to `AnomalyDetectionService::detect()`. It is empty when `security:analytics:process` runs detection, so a detector for the scheduler queries the database itself.

## Registering

```php
use ArtisanPackUI\SecurityAnalytics\Analytics\AnomalyDetection\AnomalyDetectionService;
use App\SecurityAnalytics\Detectors\WeekendAdminAccessDetector;

$this->app->afterResolving( AnomalyDetectionService::class, function ( AnomalyDetectionService $detection ): void {
    $detection->registerDetector( new WeekendAdminAccessDetector() );
} );
```

A detector with the name of an existing one replaces it. `removeDetector( 'statistical' )` takes one out.
