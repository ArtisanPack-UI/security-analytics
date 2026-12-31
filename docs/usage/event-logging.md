---
title: Event Logging
---

# Event Logging

`SecurityEventLogger` writes structured rows to the `security_events` table. The dashboard and `security:detect` read that table.

## Logging an event

Inject the contract, or resolve it from the container:

```php
use ArtisanPackUI\SecurityAnalytics\Contracts\SecurityEventLoggerInterface;

app( SecurityEventLoggerInterface::class )->log(
    type: 'authentication',
    name: 'magic_link_requested',
    data: [ 'user_id' => $user->id ],   // stored as JSON in `details`
    severity: 'info',                   // debug | info | warning | error | critical
);
```

There are shortcuts for the shipped types: `authentication()`, `authorization()`, `apiAccess()`, `securityViolation()`, `roleChange()`, `permissionChange()` and `tokenManagement()`. Each takes the event name, the data and a severity.

Never put passwords or tokens in `data`: it is stored as it is.

## Fields written

| Column | Source |
|---|---|
| `event_type`, `event_name`, `severity` | the arguments |
| `user_id` | the signed-in user, or `data['user_id']` when nobody is signed in |
| `ip_address`, `user_agent`, `method` | the current request |
| `url` | the address of the current request, without its query string and with tokens replaced (since 1.2.1) |
| `details` | the `data` array |

> **Note:** Rows written before 1.2.1 still hold full addresses, including password reset tokens and query strings. Run `php artisan security:events:clean-urls` once to clean them. `--dry-run` counts them first. Log files, backups and events already sent to a SIEM are not changed.

## Automatic Laravel auth event capture

Since 1.2.1 the package listens to Laravel's own authentication events and stores them as `login_success`, `login_failed`, `logout`, `lockout`, `password_reset`, `registered`, `email_verified` and `other_device_logout`. Earlier versions documented this but never connected the listener.

To opt out, set this in `config/artisanpack/security-analytics.php`:

```php
'logging' => [ 'auto_log_auth_events' => false ],
```

Single events can be switched off in the `events` section of the config. If your app already logs these events itself, use one or the other, or each sign-in is stored twice.

A failure while recording is reported to your exception handler and never stops the sign-in.

## The `SecurityEventOccurred` event

After a row is stored, the package dispatches `SecurityEventOccurred` (since 1.2.1):

```php
use ArtisanPackUI\SecurityAnalytics\Events\SecurityEventOccurred;
use Illuminate\Support\Facades\Event;

Event::listen( SecurityEventOccurred::class, function ( SecurityEventOccurred $event ): void {
    // $event->securityEvent is the stored row
} );
```

Nothing in the package reacts to it: alert rules, playbooks and SIEM export work on anomalies and incidents. Stored events are not broadcast.

## Querying events

```php
use ArtisanPackUI\SecurityAnalytics\Models\SecurityEvent;

SecurityEvent::where( 'event_name', 'login_failed' )
    ->where( 'created_at', '>=', now()->subDay() )
    ->latest()
    ->get();
```

## Pruning

Nothing is deleted automatically. Schedule the command yourself:

```php
Schedule::command( 'security:events:clear --days=90 --keep-critical --force' )->daily();
```
