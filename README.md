# ArtisanPack UI — Security Analytics

Security analytics for Laravel: structured security event logging, pluggable anomaly detection, threat intelligence aggregation, SIEM export (Datadog / Elasticsearch / Splunk / Syslog / Webhook), playbook-driven incident response automation, multi-channel alerting, reports, and a Livewire dashboard.

This package is part of the **ArtisanPack UI Security 2.0** split — the analytics, monitoring, and incident-response features previously bundled inside `artisanpack-ui/security` (1.x) live here in 2.0+.

## Features

- **Event logging** — `SecurityEventLogger` plus a `LogAuthenticationEvents` listener that captures Laravel auth events automatically (since 1.2.1) into a structured `security_events` table.
- **Anomaly detection** — 8 pluggable detectors (`BruteForce`, `CredentialStuffing`, `GeoVelocity`, `PrivilegeEscalation`, `AccessPattern`, `Behavioral`, `Statistical`, `RuleBased`) orchestrated by `AnomalyDetectionService` (the last three are registered by default) with per-user baselines via `BaselineManager`.
- **Threat intelligence** — 5 pluggable providers (`AbuseIPDB`, `GoogleSafeBrowsing`, `IpQualityScore`, `VirusTotal`, `CustomFeed`) aggregated by `ThreatIntelligenceService` (`AbuseIPDB` and `VirusTotal` can be enabled in the config, the others are registered in code).
- **SIEM export** — 5 pluggable exporters (`Datadog`, `Elasticsearch`, `Splunk`, `Syslog`, `Webhook`) backed by `SiemExportService` (`Elasticsearch`, `Splunk` and `Syslog` can be enabled in the config, the others are registered in code).
- **Incident response automation** — 11 pluggable actions coordinated by `IncidentResponder` and driven by `ResponsePlaybook` definitions. Ending sessions, notifying admins and logging take effect directly. Blocking, locking, rate limiting, requiring 2FA or a new password and enhanced logging store a mark that [your app has to check](docs/usage/incident-response.md#shipped-actions).
- **Alerting** — 8 channels (`Database`, `Email`, `OpsGenie`, `PagerDuty`, `Slack`, `Sms`, `Teams`, `Webhook`) (`Email`, `Slack` and `PagerDuty` configurable, the others registered in code) routed via `AlertManager` with `AlertRule` definitions and `AlertHistory` audit.
- **Reports** — 6 report types (`ExecutiveSummary`, `Incident`, `Compliance`, `Threat`, `Trend`, `UserActivity`) as HTML, CSV or JSON, generated on-demand or by `ScheduledReport` rows once you [schedule them](docs/usage/reports.md#scheduled-reports).
- **Dashboard** — bundled `SecurityDashboardController` (10 JSON endpoints) plus 4 Livewire components (`SecurityDashboard`, `SecurityEventList`, `SecurityStats`, `SuspiciousActivityList`) with shipped Blade views.
- **Eloquent models** (11), migrations (10), and factories (9) for the full schema.
- **Console commands** (11) for processing, pruning, exporting, generating reports, syncing threat feeds, and updating behavior baselines.
- **Background jobs** (5) for off-request analysis, SIEM export, scheduled reports, metric processing, and alert delivery.
- **Events** (3) — `SecurityEventOccurred`, `AnomalyDetected`, `SuspiciousActivityDetected` — subscribe to integrate with downstream systems.

## AI features

The package registers three AI-assisted surfaces via `artisanpack-ui/ai` when installed. Each is a plain Livewire component wired to an agent that extends `ArtisanPackUI\Ai\Agents\ArtisanPackAgent`, so it inherits the shared feature toggle, credential resolver, cache pipeline, and usage tracking.

| Feature key | Agent | Livewire component | Default model | Purpose |
|---|---|---|---|---|
| `security.threat_triage` | `ThreatTriageAgent` | `ThreatTriagePanel` | `claude-sonnet-4-6` | Plain-language severity and recommended actions for a single `SecurityEvent`. |
| `security.anomaly_summary` | `AnomalySummaryAgent` | `AnomalySummaryPanel` | `claude-haiku-4-5-20251001` | Periodic digest of unusual events over a configurable window (default 24h). |
| `security.incident_response` | `IncidentResponseAgent` | `IncidentResponsePanel` | `claude-opus-4-7` | Suggested next steps for an open `SecurityIncident`. Advisory only — never triggers actions. |

Features are discovered automatically from the service provider's `aiFeatures()` method by the `artisanpack-ui/ai` boot pass — no manual registration required. Each feature is togglable at runtime via the shared feature registry, and each Livewire panel renders a disabled state when the feature is off or when credentials cannot be resolved (no LLM calls happen in either case).

Render a panel inline anywhere you have an event or incident:

```blade
{{-- On the security-event detail surface --}}
<livewire:security-analytics.threat-triage-panel :event-id="$event->id" />

{{-- Somewhere on the dashboard --}}
<livewire:security-analytics.anomaly-summary-panel />

{{-- On the incident detail surface --}}
<livewire:security-analytics.incident-response-panel :incident-id="$incident->id" />
```

The three agents are also invocable directly from PHP:

```php
use ArtisanPackUI\SecurityAnalytics\AI\Agents\ThreatTriageAgent;

$triage = ThreatTriageAgent::for( $securityEvent )->run();
// [ 'severity' => 'high', 'summary' => '…', 'recommended_actions' => [ … ], 'related_events' => [ … ] ]
```

Override the shipped Blade views by shadowing them under `resources/views/vendor/security-analytics/livewire/{threat-triage-panel,anomaly-summary-panel,incident-response-panel}.blade.php`.

## Installation

```bash
composer require artisanpack-ui/security-analytics
php artisan migrate
```

(Optional) Publish the config:

```bash
php artisan vendor:publish --tag=security-analytics-config
```

## Quick start

Log a security event:

```php
use ArtisanPackUI\SecurityAnalytics\Contracts\SecurityEventLoggerInterface;

app( SecurityEventLoggerInterface::class )->authentication( 'magic_link_requested', [ 'user_id' => $user->id ] );
```

Laravel's own auth events are stored automatically. To opt out, set `logging.auto_log_auth_events` to `false` in `config/artisanpack/security-analytics.php`.

Let the right people see the dashboard at `/security/dashboard`:

```php
Gate::define( 'viewSecurityDashboard', fn ( $user ) => $user->is_admin );
Gate::define( 'view-security-dashboard', fn ( $user ) => $user->is_admin );
```

Detection, SIEM export, scheduled reports and pruning run only when you [schedule them](docs/usage/artisan-commands.md#scheduling).

## Dashboard Blade views

The dashboard views ship as plain HTML + Tailwind by design — the package does not depend on `artisanpack-ui/livewire-ui-components`. To customize them, shadow the package views by placing your own files at `resources/views/vendor/security-analytics/livewire/*.blade.php` — Laravel resolves overrides before package defaults.

## Documentation

- [Documentation home](docs/home.md)
- [Getting started](docs/getting-started.md)
- [Installation](docs/installation.md)
- [Usage](docs/usage.md)
- [Advanced](docs/advanced.md)
- [FAQ](docs/faq.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Changelog](CHANGELOG.md)

## Requirements

- PHP 8.3+
- Laravel 11 / 12 / 13
- `artisanpack-ui/ai` ^1.0.0-alpha.1 — foundation for the three AI features (see [AI features](#ai-features))
- `livewire/livewire` ^3.6 or ^4.0 (only required for the dashboard UI + AI panels; the rest of the package works without Livewire)

## Sibling packages

| Package | Scope |
|---|---|
| [`artisanpack-ui/security-full`](https://github.com/ArtisanPack-UI/security-full) | Meta-package — pulls in the full security suite (all six packages below) in a single require |
| [`artisanpack-ui/security`](https://github.com/ArtisanPack-UI/security) | Core: input sanitization, escaping, CSP, security headers |
| [`artisanpack-ui/security-auth`](https://github.com/ArtisanPack-UI/security-auth) | 2FA, password complexity, account lockout, sessions |
| [`artisanpack-ui/security-advanced-auth`](https://github.com/ArtisanPack-UI/security-advanced-auth) | WebAuthn, SSO, social login |
| [`artisanpack-ui/rbac`](https://github.com/ArtisanPack-UI/rbac) | Roles, permissions, Gate integration |
| [`artisanpack-ui/secure-uploads`](https://github.com/ArtisanPack-UI/secure-uploads) | File validation, malware scanning, signed-URL serving |
| [`artisanpack-ui/compliance`](https://github.com/ArtisanPack-UI/compliance) | GDPR / CCPA / LGPD compliance tools |

## License

MIT — see [LICENSE](LICENSE).

## Contributing

Please read the [contributing guidelines](CONTRIBUTING.md) before opening an issue or PR.
