# Data Dictionary - CyVerSec

This document describes all schema fields generated in the raw access log dataset and their corresponding data types, descriptions, and sample values.

| Column Name | Data Type | Description | Sample Value(s) |
| :--- | :--- | :--- | :--- |
| **event_id** | String (UUID) | Unique identifier for each individual log event. | `EVT-4F29D12E` |
| **session_id** | String | Grouping token representing a distinct logical authentication session. | `SESS-A2B3C4D5` |
| **entity_id** | String | Identity of the user, service account, or device performing the action. | `USR-042`, `SVC-002`, `EDG-121` |
| **entity_type** | Categorical | The classification of the entity: `user`, `service_account`, or `device`. | `user` |
| **role** | String | The functional title/role associated with the entity (e.g. from Active Directory). | `Software Engineer`, `Field Technician` |
| **department_or_group** | String | The operational division the entity belongs to. | `Engineering`, `Operations`, `Finance` |
| **timestamp** | DateTime | ISO timestamp indicating when the action occurred. | `2026-07-05T14:47:00` |
| **source_ip** | String | IPv4 address from which the connection originated. | `10.0.10.45` (Internal), `198.51.100.12` |
| **country** | String | Geographical country mapped from the source IP. | `India`, `United States`, `Germany` |
| **city** | String | Geographical city mapped from the source IP. | `Bengaluru`, `Phoenix`, `Frankfurt` |
| **latitude** | Float | GPS latitude of the location. | `12.9716` |
| **longitude** | Float | GPS longitude of the location. | `77.5946` |
| **resource_accessed** | String | Unique name of the resource targeted by the event. | `database-prod-customer-001` |
| **resource_type** | String | The category of the resource. | `database`, `source_control`, `industrial_control` |
| **resource_sensitivity**| Integer | Bounded criticality scale from 1 (lowest sensitivity) to 5 (critical assets).| `5` |
| **action** | String | Action verb performed. | `login`, `read`, `write`, `execute`, `logout` |
| **auth_method** | String | The mechanism used to authenticate. | `saml_sso`, `password_mfa`, `ssh_key`, `cert` |
| **auth_status** | String | The status of the attempt: `success` or `failure`. | `success`, `failure` |
| **failure_reason** | String | Reason explanation for auth failures, or `None` if success. | `invalid_credentials`, `mfa_timeout` |
| **session_duration_sec** | Float | Active time of the session (in seconds). | `3600.0` |
| **bytes_transferred** | Float | Total volume of data transferred during this event (in bytes). | `154320.0` |
| **command_sequence** | String | Semi-colon separated list of commands executed inside the session. | `get_status,fetch_metadata` |
| **device_id** | String | Unique client device identifier. | `DEV-USR-042-0` |
| **device_fingerprint** | String | Hash characterizing browser, client header, or hardware attributes. | `FP-5f3a1d9c` |
| **os_or_firmware** | String | Operating system or firmware version reporting from the client. | `Windows 11`, `FreeRTOS v10` |
| **mac_hash** | String | SHA-256 hash of the client MAC address. | `c3ab8b...` |
| **protocol** | String | The communication protocol used. | `HTTPS`, `SSH`, `MQTT`, `CoAP` |
| **prev_event_timestamp**| DateTime | Timestamp of the immediate prior event from the same entity. | `2026-07-05T14:12:30` |
| **split** | String | Partition split designation: `train`, `val`, or `test`. | `train` |
