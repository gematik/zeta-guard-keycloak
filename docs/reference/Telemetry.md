# Telemetry Reference

## Logs and Events

The security events below are emitted as OpenTelemetry log records only, through the OpenTelemetry Logs API. They do
not pass through Keycloak's logging, so they never appear in the console log (or any other log handler) and are not
visible to operations; they are exported via OTLP to the endpoint configured with `KC_TELEMETRY_ENDPOINT`, e.g. the
telemetry gateway. This requires telemetry logs to be enabled (see
[Environment variables](Environment_variables.md#security-events)); otherwise the events are discarded.

The instrumentation scope tells the security events apart from Keycloak's regular logs, which are exported to the same
endpoint:

| Instrumentation scope       | Events                                                |
|-----------------------------|-------------------------------------------------------|
| `zetaguard.securityEvents`  | all `zeta.authn.*` events                             |
| `zetaguard.attackDetection` | `zeta.attack_detected` ("Possible attack detected")   |

Every record is an OpenTelemetry event (OTLP field `event_name`). The event names follow OpenTelemetry's
[naming conventions](https://opentelemetry.io/docs/specs/semconv/general/naming/). The `zeta.authn.*` events also carry
their event type of the OWASP logging vocabulary in the body and in the attribute `event_type`, which is **deprecated**
and will be removed in a future release; use the event name instead.

| Event name                              | Event type (`event_type`)          |
|-----------------------------------------|------------------------------------|
| `zeta.authn.authorization_code_invalid` | `authn_authorization_code_invalid` |
| `zeta.authn.client_deleted`             | `authn_client_deleted`             |
| `zeta.authn.client_registered`          | `authn_client_registered`          |
| `zeta.authn.client_registration_failed` | `authn_client_registration_fail`   |
| `zeta.authn.email_changed`              | `authn_email_change`               |
| `zeta.authn.token_created`              | `authn_token_created`              |
| `zeta.attack_detected`                  | —                                  |

The level below is the record's severity (`severityText`), the properties are its attributes.

### Event `zeta.authn.authorization_code_invalid`

**Description:** invalid authorization code received during
SMC-B token exchange

**Level:** INFO

**Endpoints:** POST
/realms/zeta-guard/protocol/openid-connect/token

**Properties:**

| Key                  | Requirement Level | Value Type | Description                                                     | Example Values                     |
|----------------------|-------------------|------------|-----------------------------------------------------------------|------------------------------------|
| `zeta-client.reason` | mandatory         | string     | Reason why the authorization code was rejected.                 |                                    |
| `event_type`         | mandatory         | string     | **Deprecated**, use the event name instead. Security event type | `authn_authorization_code_invalid` |

### Event `zeta.authn.client_deleted`

**Description:** a client registration was deleted, by the user through the client management or by ZETA Guard: the
least-recently-used client of a user because the maximum number of clients per user (`SMCB_USER_MAX_CLIENTS`) was
exceeded by a new registration (A_25748-02), an expired client (A_28808), or a client still waiting for the one-time code
sent to the previous address when the identity's e-mail address was changed

**Level:** INFO

**Endpoints:** POST /realms/zeta-guard/protocol/openid-connect/token, DELETE /realms/zeta-guard/zeta/clients/{client_id},
POST /realms/zeta-guard/zeta/identity/email/verify; expired clients are deleted by the expiration job

**Properties:**

| Key                  | Requirement Level | Value Type | Description                                                     | Example Values                                                            |
|----------------------|-------------------|------------|-----------------------------------------------------------------|---------------------------------------------------------------------------|
| `auth.client_id`     | mandatory         | string     | Client id of the deleted client                                 |                                                                           |
| `zeta-client.reason` | mandatory         | string     | Reason why the client was deleted.                              | `max_clients_exceeded`, `expired`, `user_request`, `email_change_pending` |
| `event_type`         | mandatory         | string     | **Deprecated**, use the event name instead. Security event type | `authn_client_deleted`                                                    |

### Event `zeta.authn.client_registered`

**Description:** client registered successfully

**Level:** INFO

**Endpoints:** POST
/realms/zeta-guard/clients-registrations/openid-connect

**Properties:**

| Key              | Requirement Level | Value Type | Description                                                     | Example Values            |
|------------------|-------------------|------------|-----------------------------------------------------------------|---------------------------|
| `auth.client_id` | mandatory         | string     | Client id                                                       |                           |
| `event_type`     | mandatory         | string     | **Deprecated**, use the event name instead. Security event type | `authn_client_registered` |

### Event `zeta.authn.client_registration_failed`

**Description:** client registration failed

**Level:** INFO

**Endpoints:**

- POST
  /realms/zeta-guard/clients-registrations/openid-connect
- POST /realms/zeta-guard/protocol/openid-connect/token

**Properties:**

| Key                  | Requirement Level | Value Type | Description                                                     | Example Values                                                                          |
|----------------------|-------------------|------------|-----------------------------------------------------------------|-----------------------------------------------------------------------------------------|
| `auth.client_id`     | mandatory         | string     | Client id                                                       |                                                                                         |
| `zeta-client.reason` | mandatory         | string     | Reason why the client registration was rejected.                | `integrity_provider_unavailable`, `registration_expired`, `too_many_clients_registered` |
| `event_type`         | mandatory         | string     | **Deprecated**, use the event name instead. Security event type | `authn_client_registration_fail`                                                        |
| `user.roles`         | mandatory         | string     | User type (`Versicherter`, `Leistungserbringer`, `Unbekannt`)   | `Leistungserbringer`                                                                    |

### Event `zeta.authn.email_changed`

**Description:** the e-mail address bound to an identity was replaced.

**Level:** INFO

**Endpoints:** POST /realms/zeta-guard/zeta/identity/email/verify (the change takes effect once the code sent to the new address is confirmed)

**Properties:**

| Key              | Requirement Level | Value Type | Description                                                     | Example Values                         |
|------------------|-------------------|------------|-----------------------------------------------------------------|----------------------------------------|
| `auth.client_id` | mandatory         | string     | Client id that performed the change                             | `13c32c3e-57e6-42c2-82f1-d8346fcc7ed1` |
| `event_type`     | mandatory         | string     | **Deprecated**, use the event name instead. Security event type | `authn_email_change`                   |

### Event `zeta.authn.token_created`

**Description:** token exchange, usually after client
registration

**Level:** INFO

**Endpoints:** POST
/realms/zeta-guard/protocol/openid-connect/token

**Properties:**

| Key                                  | Requirement Level       | Value Type | Description                                                     | Example Values                |
|--------------------------------------|-------------------------|------------|-----------------------------------------------------------------|-------------------------------|
| `auth.client_id`                     | mandatory               | string     | Client id                                                       |                               |
| `client_registration.client.os.name` | conditionally mandatory | string     | Client operating system name                                    | `android`                     |
| `client_registration.datetime`       | mandatory               | int        | Timestamp of client registration                                | `1784561340`                  |
| `client_registration.result`         | mandatory               | string     | Result of attempted client registration                         | `PENDING`, `VALID`, `INVALID` |
| `event_type`                         | mandatory               | string     | **Deprecated**, use the event name instead. Security event type | `authn_token_created`         |

### Event `zeta.attack_detected`

**Description:** suspected attack detected

**Level:** WARN

**Endpoints:** any

Reported attack patterns:

- CAPEC-115 "Authentication Bypass": a check of the token exchange or the client registration failed
- CAPEC-125 "Flooding": a client exceeded its [client rate limit](Environment_variables.md#client-rate-limit) or an
  e-mail address its [e-mail rate limit](Environment_variables.md#e-mail-rate-limit) (reported as hash of the address);
  the request is answered with HTTP 429

**Properties:**

| Key                         |           | Value Type | Description                                                   | Example Values                                                          |
|-----------------------------|-----------|------------|---------------------------------------------------------------|-------------------------------------------------------------------------|
| `attackDetection.capecId`   | mandatory | int        | Attack Pattern ID                                             | `115`, `125`                                                            |
| `attackDetection.capecName` | mandatory | string     | Attack Pattern Name                                           | `"Authentication Bypass"`, `"Flooding"`                                 |
| `attackDetection.clientIP`  | mandatory | string     |                                                               | `127.0.0.1`                                                             |
| `attackDetection.detail`    | mandatory | string     |                                                               | `Expected audience not available in the token`                          |
| `attackDetection.origin`    | optional  | string     |                                                               | `org.keycloak.TokenVerifier$AudienceCheck.test(TokenVerifier.java:163)` |
| `user.roles`                | mandatory | string     | User type (`Versicherter`, `Leistungserbringer`, `Unbekannt`) | `Leistungserbringer`                                                    |

## Tracing

### Attack detection spans

#### Attributes

| Key                         |           | Value Type | Description                                                   | Example Values                                                          |
|-----------------------------|-----------|------------|---------------------------------------------------------------|-------------------------------------------------------------------------|
| `attackDetection.capecId`   | mandatory | int        | Attack Pattern ID                                             | `115`, `125`                                                            |
| `attackDetection.capecName` | mandatory | string     | Attack Pattern Name                                           | `"Authentication Bypass"`, `"Flooding"`                                 |
| `attackDetection.clientIP`  | mandatory | string     |                                                               | `127.0.0.1`                                                             |
| `attackDetection.detail`    | mandatory | string     |                                                               | `Expected audience not available in the token`                          |
| `attackDetection.origin`    | optional  | string     |                                                               | `org.keycloak.TokenVerifier$AudienceCheck.test(TokenVerifier.java:163)` |
| `user.roles`                | mandatory | string     | User type (`Versicherter`, `Leistungserbringer`, `Unbekannt`) | `Leistungserbringer`                                                    |

