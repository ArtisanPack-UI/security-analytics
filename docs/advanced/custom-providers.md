---
title: Custom Threat Intel Providers
---

# Custom Threat Intel Providers

Implement `ThreatIntelProviderInterface`. Return `null` when the provider knows nothing about an indicator.

```php
namespace App\SecurityAnalytics\Providers;

use ArtisanPackUI\SecurityAnalytics\Analytics\ThreatIntelligence\Contracts\ThreatIntelProviderInterface;

class PartnerListProvider implements ThreatIntelProviderInterface
{
    public function __construct( protected array $addresses )
    {
    }

    public function getName(): string
    {
        return 'partner_list';
    }

    public function isEnabled(): bool
    {
        return true;
    }

    public function getSupportedTypes(): array
    {
        return [ 'ip' ];
    }

    public function checkIp( string $ip ): ?array
    {
        if ( ! in_array( $ip, $this->addresses, true ) ) {
            return null;
        }

        return [
            'provider'     => $this->getName(),
            'indicator'    => $ip,
            'is_malicious' => true,
            'confidence'   => 90,
        ];
    }

    public function checkDomain( string $domain ): ?array
    {
        return null;
    }

    public function checkUrl( string $url ): ?array
    {
        return null;
    }

    public function checkHash( string $hash ): ?array
    {
        return null;
    }
}
```

## Registering

```php
use ArtisanPackUI\SecurityAnalytics\Analytics\ThreatIntelligence\ThreatIntelligenceService;
use App\SecurityAnalytics\Providers\PartnerListProvider;

$this->app->afterResolving( ThreatIntelligenceService::class, function ( ThreatIntelligenceService $threats ): void {
    $threats->registerProvider( new PartnerListProvider( config( 'security.partner_list', [] ) ) );
} );
```

All enabled providers are asked. An indicator counts as malicious when any of them says so.
