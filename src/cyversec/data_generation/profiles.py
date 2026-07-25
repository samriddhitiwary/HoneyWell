import random
import numpy as np
from typing import Dict, Any, List

# Define static pools of realistic resources, IPs, and locations
DEPARTMENTS = ["Engineering", "HR", "Operations", "Finance", "IT", "Executive"]
ROLES = {
    "Engineering": ["Software Engineer", "QA Engineer", "DevOps Engineer", "Engineering Manager"],
    "HR": ["HR Generalist", "Recruiter", "HR Director"],
    "Operations": ["SCADA Operator", "Plant Manager", "Field Technician"],
    "Finance": ["Accountant", "Finance Analyst", "CFO"],
    "IT": ["System Administrator", "Security Analyst", "IT Specialist"],
    "Executive": ["CEO", "VP Engineering", "VP Sales"]
}

LOCATIONS = [
    {"country": "India", "city": "Bengaluru", "lat": 12.9716, "lon": 77.5946},
    {"country": "India", "city": "Chennai", "lat": 13.0827, "lon": 80.2707},
    {"country": "India", "city": "Mumbai", "lat": 19.0760, "lon": 72.8777},
    {"country": "United States", "city": "Houston", "lat": 29.7604, "lon": -95.3698},
    {"country": "United States", "city": "Phoenix", "lat": 33.4484, "lon": -112.0740},
    {"country": "United States", "city": "Atlanta", "lat": 33.7490, "lon": -84.3880},
    {"country": "Germany", "city": "Frankfurt", "lat": 50.1109, "lon": 8.6821},
    {"country": "Singapore", "city": "Singapore", "lat": 1.3521, "lon": 103.8198},
]

RESOURCES = [
    # (name, type, sensitivity 1-5)
    ("git-repo-main", "source_control", 4),
    ("database-prod-customer", "database", 5),
    ("database-dev", "database", 2),
    ("jira-board", "project_management", 1),
    ("confluence-wiki", "documentation", 1),
    ("ot-scada-hmi", "industrial_control", 5),
    ("ot-edge-gateway-01", "edge_device", 4),
    ("payroll-system", "finance", 5),
    ("hr-portal-backend", "web_application", 3),
    ("active-directory-controller", "directory_service", 5),
    ("aws-s3-backup-bucket", "cloud_storage", 4),
    ("jenkins-build-server", "ci_cd", 3),
]

AUTH_METHODS = ["password_mfa", "password", "ssh_key", "saml_sso", "cert"]
OS_FIRMWARE = {
    "user": ["Windows 11", "macOS Sonoma", "Ubuntu 22.04"],
    "service_account": ["RHEL 9", "Ubuntu 22.04", "Windows Server 2022"],
    "device": ["FreeRTOS v10", "Embedded Linux 5.15", "VxWorks 7"]
}

def generate_entity_profiles(
    num_users: int,
    num_service_accounts: int,
    num_devices: int,
    num_resources: int,
    seed: int = 42,
    namespace: str = "",
    resource_namespace: str = "",
    source_ip_prefixes: Dict[str, str] = None,
) -> Dict[str, Dict[str, Any]]:
    """Generate deterministic profiles with optional population-isolation namespaces."""
    random.seed(seed)
    np.random.seed(seed)

    ns = f"{namespace.upper()}-" if namespace else ""
    resource_ns = f"{resource_namespace.lower()}-" if resource_namespace else ""
    ip_prefixes = source_ip_prefixes or {
        "user": "10.0.10",
        "service_account": "10.0.10",
        "device": "192.168.1",
    }
    
    profiles = {}
    
    # 1. Generate Resource Pool
    resource_pool = []
    # Cover the enterprise resource taxonomy in every population while varying
    # identifiers and ordering. A pure random draw made unseen populations omit
    # whole normal resource classes, creating artificial distribution shift.
    resource_templates = list(RESOURCES)
    random.shuffle(resource_templates)
    for i in range(num_resources):
        base_res = resource_templates[i % len(resource_templates)]
        name = f"{resource_ns}{base_res[0]}-{i:03d}"
        resource_pool.append({
            "name": name,
            "type": base_res[1],
            "sensitivity": base_res[2]
        })

    # 2. Generate User Profiles
    for i in range(num_users):
        entity_id = f"{ns}USR-{i:03d}"
        dept = random.choice(DEPARTMENTS)
        role = random.choice(ROLES[dept])
        
        # User login hours usually follow normal business hours
        login_hour_mean = random.uniform(9.0, 14.0)
        login_hour_std = random.uniform(1.5, 3.0)
        
        # A normal event stream needs a stable geographic anchor. Randomly
        # alternating between two distant "usual" cities at adjacent event
        # times creates mislabeled impossible travel. Planned travel belongs in
        # an explicit, time-aware scenario rather than independent event draws.
        user_locs = random.sample(LOCATIONS, k=1)
        
        # Generate 1-2 trusted devices
        trusted_devices = []
        for d in range(random.choice([1, 2])):
            mac_hash = f"{random.getrandbits(256):064x}"
            dev_id = f"{ns}DEV-USR-{i:03d}-{d}"
            fingerprint = f"FP-{ns}{random.getrandbits(32):08x}"
            trusted_devices.append({
                "device_id": dev_id,
                "fingerprint": fingerprint,
                "os": random.choice(OS_FIRMWARE["user"]),
                "mac_hash": mac_hash
            })
            
        # Select subset of resource pool typical for their department
        sensitive_res_weight = 0.05 if dept in ["HR", "Finance"] else 0.15
        if dept == "IT":
            sensitive_res_weight = 0.40
            
        allowed_res = []
        for res in resource_pool:
            # IT admins access everything; other depts access specific sensitivity classes
            if dept == "IT" or res["sensitivity"] <= 3 or random.random() < sensitive_res_weight:
                allowed_res.append(res)
        
        if not allowed_res:
            allowed_res = [random.choice(resource_pool)]
            
        profiles[entity_id] = {
            "entity_id": entity_id,
            "entity_type": "user",
            "department": dept,
            "role": role,
            "login_hour_mean": login_hour_mean,
            "login_hour_std": login_hour_std,
            "allowed_locations": user_locs,
            "trusted_devices": trusted_devices,
            "allowed_auth_methods": ["saml_sso", "password_mfa"],
            "allowed_resources": allowed_res,
            "mean_bytes": float(np.random.exponential(100000.0)),
            "std_bytes": 30000.0,
            "mean_duration": float(np.random.exponential(3600.0)),
            "access_frequency_per_day": random.uniform(5.0, 20.0),
            "typical_actions": ["login", "read", "write", "logout"],
            "profile_maturity": "established",
            "profile_confidence": 0.95
            ,"source_ip_prefix": ip_prefixes["user"]
            ,"command_namespace": namespace.lower()
        }

    # 3. Generate Service Account Profiles
    for i in range(num_service_accounts):
        entity_id = f"{ns}SVC-{i:03d}"
        # Service accounts run 24h, uniform login hour distribution
        login_hour_mean = 12.0
        login_hour_std = 7.0  # High variance implies all hours
        
        # Access from fixed data center location (e.g. Frankfurt or US Phoenix)
        svc_loc = [random.choice(LOCATIONS)]
        
        # Select 1 device
        mac_hash = f"{random.getrandbits(256):064x}"
        dev_id = f"{ns}DEV-SVC-{i:03d}-0"
        fingerprint = f"FP-{ns}{random.getrandbits(32):08x}"
        trusted_device = {
            "device_id": dev_id,
            "fingerprint": fingerprint,
            "os": random.choice(OS_FIRMWARE["service_account"]),
            "mac_hash": mac_hash
        }
        
        # Accesses only 1-3 specific resources
        allowed_res = random.sample(resource_pool, k=random.choice([1, 2, 3]))
        
        profiles[entity_id] = {
            "entity_id": entity_id,
            "entity_type": "service_account",
            "department": "IT",
            "role": "Automation Pipeline",
            "login_hour_mean": login_hour_mean,
            "login_hour_std": login_hour_std,
            "allowed_locations": svc_loc,
            "trusted_devices": [trusted_device],
            "allowed_auth_methods": ["ssh_key", "cert"],
            "allowed_resources": allowed_res,
            "mean_bytes": float(np.random.exponential(1000000.0)),
            "std_bytes": 100000.0,
            "mean_duration": float(np.random.exponential(60.0)),  # Short, batch jobs
            "access_frequency_per_day": random.uniform(50.0, 200.0),
            "typical_actions": ["login", "read", "write", "execute"],
            "profile_maturity": "established",
            "profile_confidence": 0.98
            ,"source_ip_prefix": ip_prefixes["service_account"]
            ,"command_namespace": namespace.lower()
        }

    # 4. Generate Edge Device Profiles
    for i in range(num_devices):
        entity_id = f"{ns}EDG-{i:03d}"
        
        # Devices run 24h or have fixed periodic login intervals
        login_hour_mean = 12.0
        login_hour_std = 7.0
        
        # Device located at a specific factory/field site
        device_loc = [random.choice(LOCATIONS)]
        
        # 1 device representation
        mac_hash = f"{random.getrandbits(256):064x}"
        dev_id = f"{ns}DEV-EDG-{i:03d}-0"
        fingerprint = f"FP-{ns}{random.getrandbits(32):08x}"
        trusted_device = {
            "device_id": dev_id,
            "fingerprint": fingerprint,
            "os": random.choice(OS_FIRMWARE["device"]),
            "mac_hash": mac_hash
        }
        
        # Edge devices communicate with OT hosts (SCADA HMI, edge gateways)
        allowed_res = [res for res in resource_pool if res["type"] in ["industrial_control", "edge_device"]]
        if not allowed_res:
            allowed_res = random.sample(resource_pool, k=1)
            
        profiles[entity_id] = {
            "entity_id": entity_id,
            "entity_type": "device",
            "department": "Operations",
            "role": "Edge Sensor",
            "login_hour_mean": login_hour_mean,
            "login_hour_std": login_hour_std,
            "allowed_locations": device_loc,
            "trusted_devices": [trusted_device],
            "allowed_auth_methods": ["cert"],
            "allowed_resources": allowed_res,
            "mean_bytes": float(np.random.exponential(50000.0)),
            "std_bytes": 10000.0,
            "mean_duration": float(np.random.exponential(1800.0)),
            "access_frequency_per_day": random.uniform(10.0, 50.0),
            "typical_actions": ["read", "write"],
            "profile_maturity": "established",
            "profile_confidence": 0.99
            ,"source_ip_prefix": ip_prefixes["device"]
            ,"command_namespace": namespace.lower()
        }

    return profiles
