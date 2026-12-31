---
title: Anomaly Detection
---

# Anomaly Detection

`AnomalyDetectionService` passes data to its detectors and stores what they find as `Anomaly` rows.

## Detectors

`StatisticalDetector`, `BehavioralDetector` and `RuleBasedDetector` are registered by default and configured under `anomaly_detection.detectors` as `statistical`, `behavioral` and `rule_based`.

`BruteForceDetector`, `CredentialStuffingDetector`, `GeoVelocityDetector`, `PrivilegeEscalationDetector` and `AccessPatternDetector` ship with the package, but you register them yourself:

```php
use ArtisanPackUI\SecurityAnalytics\Analytics\AnomalyDetection\AnomalyDetectionService;
use ArtisanPackUI\SecurityAnalytics\Analytics\AnomalyDetection\Detectors\BruteForceDetector;

$this->app->afterResolving( AnomalyDetectionService::class, function ( AnomalyDetectionService $detection ): void {
    $detection->registerDetector( new BruteForceDetector() );
} );
```

## Running detection

Nothing is scheduled automatically.

```php
Schedule::command( 'security:analytics:process --anomalies' )->everyFiveMinutes();
```

From code:

```php
$detection = app( AnomalyDetectionService::class );

$detection->detect( $data );
$detection->detectWith( 'rule_based', $data );
$detection->analyzeUser( $user->id );
$detection->analyzeAuthEvent( 'login_failed', [ 'ip' => $request->ip() ] );
```

Each returns a collection of `Anomaly` models. The `AnalyzeAnomalies` job does the same on a queue, and runs the built-in incident response as well.

`security:detect` is something else: it counts failed sign-ins and permission denials in `security_events` and prints them. It creates no anomalies.

## Baselines

The behavioral detector compares users with their own baseline:

```php
Schedule::command( 'security:baselines:update --days=30' )->daily();
```

## Reacting to detections

`AnomalyDetected` fires for every new anomaly. Since 1.2.1 the package itself runs your [alert rules](alerting.md) and [playbooks](incident-response.md) on it. Remove your own listener if it did the same.

```php
use ArtisanPackUI\SecurityAnalytics\Events\AnomalyDetected;

Event::listen( AnomalyDetected::class, function ( AnomalyDetected $event ): void {
    // $event->anomaly
} );
```

## Resolving

```php
$detection->resolveAnomaly( $anomalyId, $user->id, 'Known travel' );
$detection->autoResolveOld( 72 );
```

`autoResolveOld()` closes anomalies older than the given hours, except high and critical ones, which stay open until somebody resolves them. The package never calls it by itself.

## Your own detector

See [Custom detectors](../advanced/custom-detectors.md).
