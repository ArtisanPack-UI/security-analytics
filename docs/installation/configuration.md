---
title: Configuration
---

# Configuration

Publish the shipped config:

```bash
php artisan vendor:publish --tag=security-analytics-config
```

Lives at `config/artisanpack/security-analytics.php`. The comments in that file describe every key. The sections:

| Section | Purpose |
|---|---|
| `enabled`, `metrics` | Metric collection |
| `anomaly_detection` | The detectors registered by default |
| `threat_intelligence` | Providers, cache time and `custom_feeds` |
| `incident_response` | On by default. Opens incidents and runs playbooks |
| `alerting` | Off by default. Rules, channels and the recipients of `security:detect --notify` |
| `dashboard` | Routes, prefix and middleware |
| `reporting` | Where reports are stored |
| `siem` | Off by default. Providers and batching |
| `events` | Which security events are stored |
| `suspiciousActivity` | Thresholds of `security:detect` |

`logging.auto_log_auth_events` is not in the file, but is read when you add it: `false` stops the automatic recording of Laravel's auth events.

Some keys are not read by the package yet. In particular `anomaly_detection.schedule`, `anomaly_detection.auto_resolve_hours`, `threat_intelligence.sync_schedule` and the class lists in `incident_response.actions` and `reporting.templates` have no effect.

## Published before 1.2.1?

The file shipped with 1.2.0 contained `alerting` and `dashboard` twice. PHP keeps only the second, so the channels, the cooldown, the escalation, the refresh interval and the widgets had no effect. A published copy still has both. Merge them into one section each, as in the current file:

```php
'alerting' => [
    'enabled'          => env( 'SECURITY_ALERTS_ENABLED', false ),
    'recipients'       => env( 'SECURITY_ALERT_RECIPIENTS', '' ),
    'throttleMinutes'  => 15,
    'default_cooldown' => 15,
    'channels'         => [ /* email, slack, pagerduty */ ],
],

'dashboard' => [
    'enabled'          => env( 'SECURITY_DASHBOARD_ENABLED', true ),
    'routePrefix'      => 'security',
    'middleware'       => [ 'web', 'auth', 'can:viewSecurityDashboard' ],
    'refresh_interval' => 30,
],
```

> **Warning:** Keep `can:viewSecurityDashboard` in the middleware when you merge. Without it every signed-in user reaches the JSON endpoints.
