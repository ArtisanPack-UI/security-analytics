---
title: Artisan Commands
---

# Artisan Commands

The package schedules nothing itself. Run `php artisan help <command>` for every option.

| Command | Purpose |
|---|---|
| `security:analytics:process` | Runs `--flush-metrics`, `--anomalies` and `--export-siem`, or `--all` of them |
| `security:detect` | Prints repeated failed sign-ins and permission denials. `--notify` mails them |
| `security:baselines:update` | Recalculates the behavior baselines of users |
| `security:threat-feeds:sync` | Imports the configured threat feeds |
| `security:analytics:prune` | Deletes old metrics, anomalies, alerts, indicators, incidents and profiles. Not security events |
| `security:events:clean-urls` | Removes query strings and tokens from the addresses of events stored before 1.2.1. `--dry-run` only counts them |
| `security:events:clear` | Deletes old security events |
| `security:events:list` | Lists recent security events |
| `security:events:stats` | Shows counts of security events |
| `security:events:export` | Writes security events to a CSV or JSON file |
| `security:report:generate` | Generates one report |
| `security:siem:test` | Tests the SIEM connection. `--send-test` sends an event |

## Scheduling

In `routes/console.php`:

```php
use Illuminate\Support\Facades\Schedule;

Schedule::command( 'security:analytics:process --all' )->everyFiveMinutes();
Schedule::command( 'security:detect --notify' )->everyTenMinutes();
Schedule::command( 'security:baselines:update' )->daily();
Schedule::command( 'security:threat-feeds:sync --cleanup' )->daily();
Schedule::command( 'security:analytics:prune --all' )->daily();
Schedule::command( 'security:events:clear --days=90 --keep-critical --force' )->daily();
```

Scheduled reports need their own line, see [Reports](reports.md#scheduled-reports).

## Examples

```bash
php artisan security:events:list --type=authentication --severity=warning --limit=20
php artisan security:events:stats --days=7
php artisan security:events:export storage/app/events.csv --format=csv --days=30
php artisan security:analytics:prune --all --dry-run
```
