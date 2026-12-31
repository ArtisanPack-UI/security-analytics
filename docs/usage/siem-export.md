---
title: SIEM Export
---

# SIEM Export

`SiemExportService` sends anomalies and incidents to your SIEM. Rows of `security_events` are not exported automatically.

## Exporters

`splunk` (HTTP Event Collector), `elasticsearch` and `syslog` (RFC 5424) are registered from the config. Every enabled one receives every event:

```php
'siem' => [
    'enabled'   => env( 'SECURITY_SIEM_ENABLED', false ),
    'providers' => [
        'splunk' => [
            'enabled'   => true,
            'hec_url'   => env( 'SPLUNK_HEC_URL' ),
            'hec_token' => env( 'SPLUNK_HEC_TOKEN' ),
        ],
    ],
    'batch'     => [
        'enabled' => true,
        'size'    => 100,
    ],
],
```

`DatadogExporter` and `WebhookExporter` ship too. Register them with `registerExporter()`, as shown in [Custom exporters](../advanced/custom-exporters.md).

## Sending

Schedule the command. It sends the anomalies and incidents of the last hour, and each version of a record once:

```php
Schedule::command( 'security:analytics:process --export-siem' )->everyFiveMinutes();
```

Or send one record from code:

```php
use ArtisanPackUI\SecurityAnalytics\Analytics\Siem\SiemExportService;
use ArtisanPackUI\SecurityAnalytics\Jobs\ExportToSiem;

dispatch( ExportToSiem::forAnomaly( $anomaly ) );             // on a queue
app( SiemExportService::class )->exportAnomaly( $anomaly );   // now
```

## Batching

With batching on, events wait in memory. The buffer is sent when it is full, after the response, after each queue job, and at the end of the commands. If sending fails at that point, a warning is logged and the events of that request are lost, so prefer the queue job for events you cannot miss.

Before 1.2.1 the `batch` section was ignored and events that did not fill a batch were lost.

## Formats

`EventFormatter` offers `toCef()`, `toLeef()`, `toSyslog()` and more. Pipes, backslashes and line breaks in event text are escaped, so text from a visitor cannot forge fields or events.

## Testing the connection

```bash
php artisan security:siem:test
php artisan security:siem:test --provider=splunk --send-test
```

## Your own exporter

See [Custom exporters](../advanced/custom-exporters.md).
