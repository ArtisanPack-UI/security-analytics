---
title: Alerting
---

# Alerting

`AlertManager` sends an anomaly to the channels of every `AlertRule` that matches it, and records each delivery in `AlertHistory`.

Alerting is **off by default**. Set `SECURITY_ALERTS_ENABLED=true` to turn it on.

## When alerts are sent

Since 1.2.1 the package listens to `AnomalyDetected` and runs the active rules for every new anomaly. With no rules nothing is sent. Alerts go out during the call that detected the anomaly, so run detection on a queue or from the scheduler.

Security events in `security_events` do not trigger alert rules.

## Rules

```php
use ArtisanPackUI\SecurityAnalytics\Models\AlertRule;

AlertRule::create( [
    'name'             => 'Critical anomalies',
    'conditions'       => [ 'severity' => [ 'high', 'critical' ] ],
    'severity'         => 'critical',
    'channels'         => [ 'email', 'slack' ],
    'recipients'       => [ 'email' => [ 'security@example.com' ] ],
    'is_active'        => true,
    'cooldown_minutes' => 30,
] );
```

`conditions` can use `category`, `severity`, `score`, `detector`, `user_id` and any key of the anomaly's metadata. A value must match exactly, an array lists accepted values, and `[ 'operator' => '>=', 'value' => 80 ]` compares. All conditions must hold.

## Channels

`email`, `slack` and `pagerduty` are registered from `alerting.channels` in the config. The package also ships `DatabaseChannel`, `TeamsChannel`, `OpsGenieChannel`, `SmsChannel` and `WebhookChannel`, which you register yourself:

```php
use ArtisanPackUI\SecurityAnalytics\Analytics\Alerting\AlertManager;
use ArtisanPackUI\SecurityAnalytics\Analytics\Alerting\Channels\TeamsChannel;

$this->app->afterResolving( AlertManager::class, function ( AlertManager $alerts ): void {
    $alerts->registerChannel( new TeamsChannel( [
        'enabled'     => true,
        'webhook_url' => config( 'services.teams.security_webhook' ),
    ] ) );
} );
```

## Sending an alert without a rule

```php
app( AlertManager::class )->sendDirectAlert( $anomaly, [ 'email' ], [ 'security@example.com' ] );
```

## History and acknowledgement

```php
$alerts = app( AlertManager::class );

$alerts->getUnacknowledged( 'critical' );
$alerts->acknowledge( $alertId, $user->id );
```

## Suspicious sign-in mails

`php artisan security:detect --notify` is separate from the rules. It mails repeated failed sign-ins and permission denials to `alerting.recipients` (`SECURITY_ALERT_RECIPIENTS`, comma separated). The same pattern is mailed at most once per `alerting.throttleMinutes`.
