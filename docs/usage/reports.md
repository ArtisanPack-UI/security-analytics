---
title: Reports
---

# Reports

`ReportGenerator` builds reports from the package's tables.

## Report types

`executive_summary`, `threat_report`, `incident_report`, `compliance_report`, `user_activity` and `trend_report`.

The compliance report counts `security_metrics` rows in the `compliance` category. The package records none itself, so the report shows zero until your app does.

## Formats

`html`, `csv` and `json`. The shipped reports have **no PDF renderer**: when `pdf` is asked for, you get HTML, saved and labelled as HTML since 1.2.1. Earlier versions named that file `.pdf`. A report class of your own can return a real PDF from `toPdf()`.

## Generating on demand

```php
use ArtisanPackUI\SecurityAnalytics\Analytics\Reports\ReportGenerator;

$report = app( ReportGenerator::class )->generate( 'executive_summary', [
    'start_date' => now()->subMonth(),
    'end_date'   => now(),
    'format'     => 'html',
] );

$report['path'];     // the file, in reporting.storage_path
$report['format'];   // what the file really is
$report['data'];     // the numbers
```

From the command line:

```bash
php artisan security:report:generate executive_summary --from=2026-04-01 --to=2026-04-30 --format=html
php artisan security:report:generate threat_report --format=csv --output=/path/threats.csv
php artisan security:report:generate incident_report --format=html --email=security@example.com
```

## Scheduled reports

```php
use ArtisanPackUI\SecurityAnalytics\Models\ScheduledReport;

ScheduledReport::create( [
    'name'            => 'Weekly summary',
    'report_type'     => 'executive_summary',
    'format'          => 'html',
    'cron_expression' => '0 6 * * 1',
    'recipients'      => [ 'security@example.com' ],
    'is_active'       => true,
    'next_run_at'     => now(),
] );
```

The package does not run them by itself. Add this to your scheduler:

```php
Schedule::call( fn () => app( ReportGenerator::class )->runDueReports() )->everyFifteenMinutes();
```

A daily, weekly or monthly schedule covers the previous day, week or month. Other schedules cover the last seven full days. `start_date` and `end_date` in `options` override that, together or one at a time. The report is mailed as an attachment.

## Your own report

Extend `AbstractReport` and register it:

```php
app( ReportGenerator::class )->registerReportType( 'my_report', MyReport::class );
```
