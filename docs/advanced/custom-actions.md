---
title: Custom Incident Response Actions
---

# Custom Incident Response Actions

Extend `AbstractAction`. It implements the rest of `ResponseActionInterface` and offers `success()`, `failure()`, `getIpFromAnomaly()`, `getUserIdFromAnomaly()` and `logToIncident()`.

```php
namespace App\SecurityAnalytics\Actions;

use ArtisanPackUI\SecurityAnalytics\Analytics\IncidentResponse\Actions\AbstractAction;
use ArtisanPackUI\SecurityAnalytics\Models\Anomaly;
use ArtisanPackUI\SecurityAnalytics\Models\SecurityIncident;

class PauseSubscriptionAction extends AbstractAction
{
    public function getName(): string
    {
        return 'pause_subscription';
    }

    public function execute( Anomaly $anomaly, ?SecurityIncident $incident = null, array $config = [] ): array
    {
        $userId = $this->getUserIdFromAnomaly( $anomaly );

        if ( ! $userId ) {
            return $this->failure( 'No user to pause.' );
        }

        // ...

        return $this->success( "Subscription of user {$userId} paused." );
    }
}
```

`$config` is the action's entry in the playbook. Override `requiresApproval()` to return `true` when a person has to confirm the action first.

## Registering

```php
use ArtisanPackUI\SecurityAnalytics\Analytics\IncidentResponse\IncidentResponder;
use App\SecurityAnalytics\Actions\PauseSubscriptionAction;

$this->app->afterResolving( IncidentResponder::class, function ( IncidentResponder $responder ): void {
    $responder->registerAction( new PauseSubscriptionAction() );
} );
```

Then use `pause_subscription` in a [playbook](../usage/incident-response.md#playbooks). Make actions safe to run twice, and return a failure instead of throwing.
