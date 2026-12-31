---
title: Incident Response
---

# Incident Response

`IncidentResponder` opens a `SecurityIncident` for a serious anomaly and runs actions for it.

## What runs, and when

| Trigger | Incident | Your active playbooks | Built-in default actions |
|---|---|---|---|
| `AnomalyDetected` event (since 1.2.1) | yes | yes | no |
| `AnalyzeAnomalies` job | yes | yes | yes |
| `IncidentResponder::respond( $anomaly )` in your code | yes | yes | yes |

The built-in default actions notify the administrators, mark addresses and end sessions, depending on the severity. An anomaly gets one incident, however often it is handled. Switch all of it off with `SECURITY_INCIDENT_RESPONSE=false`.

## Shipped actions

Most actions store a mark in the cache. **The package does not enforce these marks.** Your app has to check them, for example in middleware. Their results carry `enforced => false`.

| Action | What it does | What your app checks |
|---|---|---|
| `block_ip` | Marks the address as blocked | `BlockIpAction::isBlocked( $ip )` |
| `block_user` | Marks the user as blocked. Needs approval | `BlockUserAction::isBlocked( $userId )` |
| `lock_account` | Marks the account as locked | `LockAccountAction::isLocked( $userId )` |
| `rate_limit_ip` | Stores a stricter limit for the address | `RateLimitIpAction::shouldAllowRequest( $ip )` |
| `require_2fa` | Marks the user as needing two-factor authentication | `RequireTwoFactorAction::isRequired( $userId )` |
| `force_password_reset` | Marks the user as needing a new password and mails a reset link | `ForcePasswordResetAction::isRequired( $userId )` |
| `enable_enhanced_logging` | Marks the user or address for more logging | `EnableEnhancedLoggingAction::isEnabledForUser()` / `isEnabledForIp()` |
| `revoke_sessions` | Ends all sessions of the user. Database session driver only | |
| `terminate_session` | Ends the user's sessions at the anomaly's address. Database session driver only | |
| `notify_admin` | Mails the administrators, and posts to Slack when that is set up | |
| `log_event` | Writes to a log channel | |

A middleware that enforces `block_ip`:

```php
use ArtisanPackUI\SecurityAnalytics\Analytics\IncidentResponse\Actions\BlockIpAction;

public function handle( Request $request, Closure $next ): Response
{
    abort_if( BlockIpAction::isBlocked( (string) $request->ip() ), 403 );

    return $next( $request );
}
```

> **Warning:** Set up trusted proxies first. Behind an unconfigured proxy every visitor has the proxy's address, and one mark would block everyone. Loopback addresses such as `127.0.0.1` and `::1` are never marked. Any other address can be, also a private one such as `10.0.0.5` and the server's own public address. `BlockIpAction::unblock( $ip )` removes a mark.

`terminate_session` takes `session_id` for one session, `terminate_all` for all sessions of the user, or `ip` for an address. When the anomaly names a user, `ip` ends only that user's sessions there. Without a user it ends the sessions of everyone at that address. It needs the `database` session driver.

## Playbooks

```php
use ArtisanPackUI\SecurityAnalytics\Models\ResponsePlaybook;

ResponsePlaybook::create( [
    'name'               => 'Critical sign-in anomalies',
    'trigger_conditions' => [ 'severity' => 'critical', 'category' => 'authentication' ],
    'actions'            => [
        [ 'action' => 'block_ip', 'duration_hours' => 4 ],
        [ 'action' => 'notify_admin' ],
    ],
    'is_active'          => true,
    'requires_approval'  => false,
    'cooldown_minutes'   => 15,
] );
```

`trigger_conditions` compares attributes of the anomaly. Playbooks live in the database only, not in the config file.

## Approvals

Actions that need approval wait for 24 hours:

```php
use ArtisanPackUI\SecurityAnalytics\Analytics\IncidentResponse\IncidentResponder;

$responder = app( IncidentResponder::class );

foreach ( $responder->getPendingApprovals() as $approvalId => $approval ) {
    // $approval['action'], ...
}

$responder->approve( $approvalId, $user->id );
$responder->reject( $approvalId, $user->id, 'Known office address' );
```

Approvals are kept in the cache, so clearing the cache drops them.

## Your own action

See [Custom actions](../advanced/custom-actions.md).
