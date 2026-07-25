# Attack Taxonomy - CyVerSec

This document defines the attack scenarios and behavioral anomalies modeled by the CyVerSec generation suite.

## Summary of Modeled Anomalies

| Category Name | Behavior / Scenario Description | Behavioral Deviations | Primary Indicators |
| :--- | :--- | :--- | :--- |
| **brute_force** | Aggressive authentication scanning targeting single account credentials. | Rapid successive requests, external IP ranges, generic browser fingerprint. | Elevated failures in a 60s window, success following repeated failures. |
| **impossible_travel**| Access attempts for a single account from geographically distant coordinates. | Mismatch of login locations within a physically impossible timeframe. | Geographic velocity exceeding plausible threshold (900 km/h). |
| **credential_stuffing**| Broad automated authentication scans hitting multiple user credentials. | Cross-account authentication storms originating from a single source IP. | Elevated distinct account attempts per IP in a 5-minute rolling window. |
| **credential_misuse** | Valid credentials used maliciously or under suspicious context. | Logins at off-hours, from foreign locations, using unobserved devices. | Off-hours flag, new device fingerprint, resource sensitivity 5. |
| **lateral_movement** | Intruder traversing resources to locate high-value targets. | Sequential access to multiple databases/OT HMIs outside normal profile. | Novel transition sequences, resource breadth in a 1-hour window. |
| **device_spoofing** | Attacker using a known identifier (Device ID) from a counterfeit device. | Fingerprint, OS version, MAC hash, and protocol mismatch on recognized device ID. | Fingerprint mismatch flag, OS mismatch flag, MAC mismatch flag. |
| **low_and_slow_exfiltr**| Gradual data extraction designed to evade threshold rules. | Repeated small data transfers occurring during off-hours over days. | Cumulative transfer volume over 24 hours, off-hours transfer flags. |
| **insider_drift** | Slow, non-malicious shifts in normal employee behavioral habits. | Gradual work-hours adjustment, slow resource count growth. Labeled ambiguous. | Low statistical deviations, quarantine flag, baseline update targets. |

---

## Injector Specifications

### 1. Brute Force
- **Scope**: Users and Service Accounts.
- **Parameters**: 6-12 consecutive failed login attempts on `active-directory-controller` (Sensitivity 5), separated by 2-6 seconds.
- **Trigger**: 50% chance of eventual login success on a target profile resource.

### 2. Impossible Travel
- **Scope**: Users.
- **Parameters**: Login event generated 15-45 minutes after the entity's prior event, but mapped to a distant city.
- **Trigger**: Distance exceeds 5000 km, leading to velocity > 7200 km/h (threshold is 900 km/h).

### 3. Credential Stuffing
- **Scope**: Users.
- **Parameters**: Originates from a single IP, targeting 5-8 separate user accounts within 10-15 seconds.
- **Trigger**: Elevated fan-out of failures on the AD controller.

### 4. Credential Misuse
- **Scope**: Users.
- **Parameters**: Successful login at 2:30 AM (off-hours) from a foreign location (Moscow) on a new device, targeting critical database records.
- **Trigger**: Off-hours access + new location + new device + sensitive resource.

### 5. Lateral Movement
- **Scope**: Users and Service Accounts.
- **Parameters**: Login session followed by rapid (10-30s) accesses across 5 sensitive resources (SCADA, payroll, AD controllers).
- **Trigger**: Rapid resource breadth growth and novel graph edges.

### 6. Device Spoofing
- **Scope**: Edge Devices.
- **Parameters**: Modbus/CoAP login using a valid device ID but with custom mismatched MAC hashes and firmware.
- **Trigger**: Fingerprint/OS mismatch flag.

### 7. Low-and-Slow Exfiltration
- **Scope**: Users and Service Accounts.
- **Parameters**: 5 events over 5 days (one event per day, precisely at 1:30 AM) transferring 8 MB each.
- **Trigger**: Rolling 24h bytes sum.

### 8. Insider Drift
- **Scope**: Users.
- **Parameters**: Labeled as `anomaly_type = "insider_drift"` and `label = False`. 5 consecutive days where the login hour drifts by 1 hour daily, and accesses a slightly more sensitive documentation repository.
- **Trigger**: Used to test quarantine release and false-positive recovery.
