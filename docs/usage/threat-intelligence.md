---
title: Threat Intelligence
---

# Threat Intelligence

`ThreatIntelligenceService` looks an indicator up in the local `threat_indicators` table first, then asks the providers.

## Providers

`abuseipdb` and `virustotal` are registered when they are enabled under `threat_intelligence.providers`. `GoogleSafeBrowsingProvider`, `IpQualityScoreProvider` and `CustomFeedProvider` ship too, and you register them with `registerProvider()`. The `shodan` and `greynoise` entries in the config have no provider yet.

## Looking something up

```php
use ArtisanPackUI\SecurityAnalytics\Analytics\ThreatIntelligence\ThreatIntelligenceService;

$threats = app( ThreatIntelligenceService::class );

$result = $threats->checkIp( '198.51.100.1' );
$result['is_malicious'];   // true when any provider says so
$result['confidence'];     // 0 to 100

$threats->checkDomain( 'example.com' );
$threats->checkUrl( 'https://example.com/login' );
$threats->checkHash( $sha256 );
```

Provider answers are cached for `threat_intelligence.cache_ttl`.

## Threat feeds

List feed addresses in the config, as plain text, CSV or JSON:

```php
'threat_intelligence' => [
    'custom_feeds' => [ 'https://example.com/feed.txt' ],
],
```

```php
Schedule::command( 'security:threat-feeds:sync --cleanup' )->daily();
```

Since 1.2.1 only valid, public entries are imported: public IP addresses, full domain names, web addresses, mail addresses and file hashes. Private, reserved and malformed entries, such as `127.0.0.1` or `10.0.0.1`, are skipped and counted. Address ranges are not supported.

Entries of your own, private ones included, can be added with `ThreatIntelligenceService::importIndicators()`, which does not filter.

## Your own provider

See [Custom providers](../advanced/custom-providers.md).
