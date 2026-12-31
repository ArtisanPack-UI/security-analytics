---
title: Custom Alert Channels
---

# Custom Alert Channels

Implement `AlertChannelInterface`:

```php
namespace App\SecurityAnalytics\Channels;

use ArtisanPackUI\SecurityAnalytics\Analytics\Alerting\Contracts\AlertChannelInterface;
use ArtisanPackUI\SecurityAnalytics\Models\AlertRule;
use ArtisanPackUI\SecurityAnalytics\Models\Anomaly;
use Illuminate\Support\Facades\Http;

class DiscordChannel implements AlertChannelInterface
{
    public function __construct( protected array $config = [] )
    {
    }

    public function getName(): string
    {
        return 'discord';
    }

    public function isEnabled(): bool
    {
        return ! empty( $this->config['webhook_url'] );
    }

    public function getConfig(): array
    {
        return $this->config;
    }

    public function send( Anomaly $anomaly, AlertRule $rule, array $recipients ): array
    {
        $response = Http::post( $this->config['webhook_url'], [
            'content' => "[{$anomaly->severity}] {$anomaly->description}",
        ] );

        return $response->successful()
            ? [ 'success' => true ]
            : [ 'success' => false, 'error' => "HTTP {$response->status()}" ];
    }
}
```

## Registering

```php
use ArtisanPackUI\SecurityAnalytics\Analytics\Alerting\AlertManager;
use App\SecurityAnalytics\Channels\DiscordChannel;

$this->app->afterResolving( AlertManager::class, function ( AlertManager $alerts ): void {
    $alerts->registerChannel( new DiscordChannel( [ 'webhook_url' => config( 'services.discord.security_webhook' ) ] ) );
} );
```

`discord` can now be used in the `channels` of an `AlertRule`. The result of `send()` is written to `AlertHistory`.
