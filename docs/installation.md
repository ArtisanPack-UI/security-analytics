---
title: Installation
---

# Installation

## Install via Composer

```bash
composer require artisanpack-ui/security-analytics
```

Auto-registers via Laravel's package discovery.

## Run migrations

```bash
php artisan migrate
```

Creates the 10 tables: `security_events`, `security_metrics`, `anomalies`, `user_behavior_profiles`, `threat_indicators`, `response_playbooks`, `security_incidents`, `alert_rules`, `alert_history`, `suspicious_activities`.

## (Optional) Publish the config

```bash
php artisan vendor:publish --tag=security-analytics-config
```

Publishes `config/artisanpack/security-analytics.php`.

## Schedule the maintenance commands

Nothing is scheduled automatically. See [Artisan commands](usage/artisan-commands.md#scheduling) for the lines to add to `routes/console.php`.

## Dashboard access

The dashboard checks two abilities: `viewSecurityDashboard` in the route middleware and `view-security-dashboard` in the dashboard page. Define both:

```php
// app/Providers/AppServiceProvider.php, in boot()
Gate::define( 'viewSecurityDashboard', fn ( $user ) => $user->is_admin );
Gate::define( 'view-security-dashboard', fn ( $user ) => $user->is_admin );
```

With `artisanpack-ui/rbac`, create permissions with those names and grant them to the right roles.

## Deeper topics

- [Requirements](installation/requirements.md)
- [Configuration](installation/configuration.md)
