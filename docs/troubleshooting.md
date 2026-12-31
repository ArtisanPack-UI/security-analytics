---
title: Troubleshooting
---

# Troubleshooting

## `View [security::livewire.*] not found`

This was a 0.x bug where the Livewire components referenced the wrong view namespace (`security::` from the 1.x days). Fixed in the v1.0 release — the components now use `security-analytics::`.

If you still see this error, you're running a pre-1.0 build. Update to ^1.0.

## Livewire dashboard returns 403

Either:
1. The user isn't authenticated. Add `'auth'` to the `dashboard.middleware` config (it's there by default).
2. The user lacks one of the two abilities, `viewSecurityDashboard` and `view-security-dashboard`. Grant both via Gate or RBAC.

## `Class [livewire] does not exist` in tests

The package's tests load Livewire's service provider in the base `TestCase`. If you've subclassed `TestCase` in your own tests and overridden `getPackageProviders`, make sure you still include `LivewireServiceProvider::class`.

## SIEM exports are silently failing

Check three things:

1. Is `'siem.enabled' => true` set? Default is false.
2. Is `security:analytics:process --export-siem` scheduled, or does your code export records? Nothing is sent otherwise.
3. Run `php artisan security:siem:test --send-test`. It sends one event and says for each exporter whether that worked.

The log has a warning when buffered events could not be sent. It names the reason only when the exporter threw an error, not when the server answered with one.

## The dashboard charts are empty

The shipped Blade views render placeholder text rather than actual charts — by design, to avoid forcing a charting library dependency on consumers. The chart data is available on the components' public properties (`$eventsByTypeChart`, etc.); override the views to render with Chart.js / ApexCharts / whatever fits your stack.

## Anomaly detection isn't producing results

1. Has detection actually run? Try `php artisan security:analytics:process --anomalies`, and check that it is scheduled.
2. Is the detector registered? Only the statistical, behavioral and rule-based detectors are by default.
3. Is there enough event data? Statistical / behavioral detectors need baseline data — run `security:baselines:update` and wait at least a few days for them to settle.

## Alerts are being deduplicated

`AlertRule::cooldown_minutes` suppresses duplicate fires within the window. Either lower the cooldown or set it to 0 if you want every event to alert.

## Clearing security events is too slow

Run `security:events:clear` more often so each run deletes less, or partition the table by month at the database level.

## Threat intel calls are slow on first hit

External APIs (VirusTotal, AbuseIPDB) take ~1-2s per cold-path lookup. The package caches responses (default 1 hour TTL); subsequent calls are sub-millisecond.

For latency-sensitive paths (e.g. inline middleware checks), import known indicators with `security:threat-feeds:sync`, because local indicators are checked first.

## Tests fail with `no such table: security_events`

Add `RefreshDatabase` to your test class:

```php
use Illuminate\Foundation\Testing\RefreshDatabase;

uses( RefreshDatabase::class );
```

The package's migrations run automatically when `RefreshDatabase` (or `DatabaseMigrations`) is in use.

## Migration `2025_12_24_000008_create_suspicious_activities_table` conflicts with `security-advanced-auth`

Both `security-analytics` and `security-advanced-auth` shipped a `suspicious_activities` migration during the extraction. They're the same table.

As of 1.2.0 every `security-analytics` migration is guarded with `Schema::hasTable()`, so on `php artisan migrate` whichever package runs its migration first creates the table and the other is skipped automatically — no manual intervention needed for installation ([#10](https://github.com/ArtisanPack-UI/security-analytics/issues/10)). If you're on an earlier version, skip one of the two migrations manually or upgrade to 1.2.0.

> **Rollback caveat when both packages are installed.** Laravel still records a guarded migration as *applied* even when its `up()` skipped creation, so `php artisan migrate:rollback` will call that migration's `down()`, which drops `suspicious_activities`. If `security-advanced-auth` created the table and you roll back `security-analytics` (or vice versa), the shared table — and its data — is removed even though the other package still relies on it. When both packages are installed, roll back with care: target specific batches, or re-run the surviving package's migration afterward to recreate the table.

## Still stuck?

Open an issue at https://github.com/ArtisanPack-UI/security-analytics/issues with:

- PHP and Laravel versions
- Which subsystem you're using (logging, detection, SIEM, alerting, etc.)
- The exact error / behavior + a minimal reproduction
- Any relevant config (with secrets redacted)
