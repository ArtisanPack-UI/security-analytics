---
title: Getting Started
---

# Getting Started

Five minutes from install to logged event + dashboard render.

## 1. Install

```bash
composer require artisanpack-ui/security-analytics
php artisan migrate
```

Creates 10 tables for events, anomalies, profiles, threat indicators, incidents, alerts, etc.

## 2. Log your first event

```php
use ArtisanPackUI\SecurityAnalytics\Contracts\SecurityEventLoggerInterface;

app( SecurityEventLoggerInterface::class )->authentication( 'magic_link_requested', [ 'user_id' => $user->id ] );
```

Laravel's own authentication events (`Login`, `Failed`, `Logout` and so on) are stored automatically since 1.2.1.

## 3. Visit the dashboard

With `livewire/livewire` installed, the dashboard pages are at `/security/dashboard`, `/security/events`, `/security/stats` and `/security/suspicious-activity`. The prefix is `dashboard.routePrefix` in the config.

The dashboard checks two abilities: `viewSecurityDashboard` in the route middleware and `view-security-dashboard` in the dashboard page. Define both:

```php
// app/Providers/AppServiceProvider.php, in boot()
Gate::define( 'viewSecurityDashboard', fn ( $user ) => $user->is_admin );
Gate::define( 'view-security-dashboard', fn ( $user ) => $user->is_admin );
```

## 4. Turn alerting on

Set `SECURITY_ALERTS_ENABLED=true` and create a rule. It is checked for every new anomaly:

```php
use ArtisanPackUI\SecurityAnalytics\Models\AlertRule;

AlertRule::create( [
    'name'       => 'Critical anomalies',
    'conditions' => [ 'severity' => 'critical' ],
    'severity'   => 'critical',
    'channels'   => [ 'email' ],
    'recipients' => [ 'email' => [ 'security@example.com' ] ],
    'is_active'  => true,
] );
```

## 5. Schedule the maintenance commands

Nothing is scheduled automatically. See [Artisan commands](usage/artisan-commands.md#scheduling) for the lines to add to `routes/console.php`.

## Next steps

- [Usage](usage.md) — per-subsystem reference
- [Advanced](advanced.md) — extending detectors, channels, exporters, actions
- [Installation](installation.md) — full config reference
