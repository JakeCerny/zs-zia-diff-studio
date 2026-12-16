import copy
import logging
import os
from typing import Any, Dict, List, Optional

import yaml

from app.core.auth import ZIASessionAdapter

logger = logging.getLogger("zia_diff_studio.extractor")


class ZIAExtractor:
    """
    Declarative ZIA Configuration Extractor driven by `config/zia_schema_registry.yaml`.
    Supports live extraction via `zscaler-sdk-python` (OneAPI / Legacy ZIA) with automatic
    REST fallback, plus a rich deterministic Demo Sandbox dataset for offline testing.
    """

    def __init__(self, registry_path: Optional[str] = None):
        self.registry_path = registry_path or os.getenv(
            "STUDIO_REGISTRY_PATH", "config/zia_schema_registry.yaml"
        )
        self.registry = self._load_registry()

    def _load_registry(self) -> Dict[str, Any]:
        with open(self.registry_path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f)

    def get_resources_metadata(self) -> Dict[str, Dict[str, Any]]:
        return self.registry.get("resources", {})

    def get_global_ignore_fields(self) -> List[str]:
        return self.registry.get("global_ignore_fields", [])

    def extract_all(
        self,
        adapter: ZIASessionAdapter,
        tenant_role: str = "TENANT_A",
        selected_resources: Optional[List[str]] = None,
    ) -> Dict[str, List[Dict[str, Any]]]:
        """
        Extracts all configured ZIA resources for a given tenant adapter.
        Always extracts Tier 0 Identity resources (departments, groups, users) and
        Tier 1/2 referenced objects so ID-to-Name normalization has a complete lookup table.
        """
        if adapter.use_mock_demo:
            logger.info("Using built-in Demo Sandbox dataset for %s", tenant_role)
            return self._get_demo_dataset(tenant_role)

        resources_meta = self.get_resources_metadata()
        extracted: Dict[str, List[Dict[str, Any]]] = {}

        for res_key, meta in resources_meta.items():
            if selected_resources and res_key not in selected_resources and not meta.get("read_only"):
                # Still extract foundational lookup objects if needed for normalization
                if meta.get("tier", 1) > 2:
                    continue

            items = self.extract_resource(adapter, res_key, meta)
            extracted[res_key] = items
            logger.info(
                "Extracted %d items for %s (%s)",
                len(items),
                res_key,
                adapter.tenant_name,
            )

        return extracted

    def extract_resource(
        self,
        adapter: ZIASessionAdapter,
        resource_key: str,
        meta: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Extracts a single ZIA resource type using the official SDK first, falling back to REST.
        Also fetches sub-locations when extracting `locations`.
        """
        if adapter.use_mock_demo:
            role = "TENANT_A" if "A" in adapter.config.get("tenant_slot", "TENANT_A") else "TENANT_B"
            return self._get_demo_dataset(role).get(resource_key, [])

        meta = meta or self.get_resources_metadata().get(resource_key, {})
        sdk_service_name = meta.get("sdk_service")
        list_method_name = meta.get("list_method")
        rest_endpoint = meta.get("rest_endpoint")

        items: List[Dict[str, Any]] = []

        # 1. Try zscaler-sdk-python service method first
        if adapter.zia_service and sdk_service_name and list_method_name:
            try:
                service_obj = getattr(adapter.zia_service, sdk_service_name, None)
                if service_obj and hasattr(service_obj, list_method_name):
                    method = getattr(service_obj, list_method_name)
                    sdk_result = method()
                    items = self._normalize_sdk_response(sdk_result)
                    if items is not None:
                        if resource_key == "locations":
                            items = self._enrich_sublocations(adapter, items)
                        return items
            except Exception as exc:
                logger.warning(
                    "SDK extraction for %s.%s fell back to REST (%s)",
                    sdk_service_name,
                    list_method_name,
                    exc,
                )

        # 2. Fallback to direct ZIA REST endpoint
        if rest_endpoint:
            try:
                items = adapter.rest_get(rest_endpoint)
                if resource_key == "locations":
                    items = self._enrich_sublocations(adapter, items)
                return items
            except Exception as exc:
                logger.error("REST extraction failed for %s (%s): %s", resource_key, rest_endpoint, exc)
                return []

        return items

    def _enrich_sublocations(
        self, adapter: ZIASessionAdapter, locations: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        Fetches ZIA sub-locations for each parent location and merges them into the locations list.
        """
        all_locations = list(locations)
        seen_ids = {loc.get("id") for loc in all_locations if loc.get("id") is not None}

        for parent in locations:
            parent_id = parent.get("id")
            if not parent_id:
                continue
            try:
                sublocs = adapter.rest_get(f"/locations/{parent_id}/sublocations")
                for sub in sublocs:
                    if isinstance(sub, dict) and sub.get("id") not in seen_ids:
                        sub.setdefault("parentId", parent_id)
                        all_locations.append(sub)
                        seen_ids.add(sub.get("id"))
            except Exception as exc:
                logger.debug("No sublocations or failed fetch for location %s: %s", parent_id, exc)

        return all_locations

    @staticmethod
    def _normalize_sdk_response(sdk_result: Any) -> Optional[List[Dict[str, Any]]]:
        """
        Unwraps zscaler-sdk-python tuple `(result_list, response, error)` or Box/dict objects
        into plain Python dictionaries.
        """
        if sdk_result is None:
            return None

        # Handle OneAPI SDK tuple return: (data, response, error)
        if isinstance(sdk_result, tuple):
            if len(sdk_result) == 3 and sdk_result[2] is not None:
                raise RuntimeError(f"Zscaler SDK Error: {sdk_result[2]}")
            sdk_result = sdk_result[0]

        if not isinstance(sdk_result, list):
            return None

        normalized: List[Dict[str, Any]] = []
        for item in sdk_result:
            if isinstance(item, dict):
                normalized.append(copy.deepcopy(item))
            elif hasattr(item, "to_dict"):
                normalized.append(item.to_dict())
            elif hasattr(item, "as_dict"):
                normalized.append(item.as_dict())
            elif hasattr(item, "__dict__"):
                normalized.append(
                    {k: v for k, v in item.__dict__.items() if not k.startswith("_")}
                )
        return normalized

    @staticmethod
    def _get_demo_dataset(tenant_role: str) -> Dict[str, List[Dict[str, Any]]]:
        """
        Deterministic, realistic ZIA dataset for Tenant A (Golden) and Tenant B (Target)
        demonstrating:
          - Differing internal IDs for identical objects (solved by ID-to-Name Normalizer)
          - Missing custom objects & rules in Tenant B
          - Modified predefined & custom objects/rules in Tenant B
          - Extra legacy objects/rules in Tenant B
          - Missing SCIM identity group warning in Tenant B for Pre-Flight Dry-Run testing
        """
        if tenant_role.upper() == "TENANT_A":
            return {
                "departments": [
                    {"id": 101, "name": "Engineering"},
                    {"id": 102, "name": "Finance"},
                    {"id": 103, "name": "Executive Leadership"},
                ],
                "groups": [
                    {"id": 201, "name": "Cloud-DevOps-Admins"},
                    {"id": 202, "name": "Corporate-All-Employees"},
                    {"id": 203, "name": "M&A-Deal-Team-SCIM"},
                ],
                "users": [
                    {
                        "id": 301,
                        "name": "Alice Security (alice@corp.com)",
                        "email": "alice@corp.com",
                        "department": {"id": 101, "name": "Engineering"},
                        "groups": [{"id": 201, "name": "Cloud-DevOps-Admins"}],
                    }
                ],
                "locations": [
                    {
                        "id": 1001,
                        "name": "US-East-HQ-NewYork",
                        "country": "UNITED_STATES",
                        "tz": "UNITED_STATES_AMERICA_NEW_YORK",
                        "xffForwardEnabled": True,
                        "authRequired": True,
                        "ofwEnabled": True,
                        "ipsControl": True,
                        "LastModifiedTime": 1710000100,
                    },
                    {
                        "id": 1002,
                        "name": "EU-Central-Frankfurt-Branch",
                        "country": "GERMANY",
                        "tz": "GERMANY_EUROPE_BERLIN",
                        "xffForwardEnabled": True,
                        "authRequired": True,
                        "ofwEnabled": True,
                        "ipsControl": False,
                        "LastModifiedTime": 1710000200,
                    },
                ],
                "url_categories": [
                    {
                        "id": "CUSTOM_01",
                        "configuredName": "Sanctioned-GenAI-Portals",
                        "superCategory": "USER_DEFINED",
                        "customCategory": True,
                        "urls": [
                            "chat.openai.com",
                            "claude.ai",
                            "gemini.google.com",
                        ],
                        "dbCategorizedUrls": [],
                        "description": "Approved enterprise AI assistants",
                    },
                    {
                        "id": "CUSTOM_02",
                        "configuredName": "Partner-Extranet-Allowlist",
                        "superCategory": "USER_DEFINED",
                        "customCategory": True,
                        "urls": ["portal.partner-acme.com", "api.partner-acme.com"],
                        "dbCategorizedUrls": [],
                        "description": "Strategic supply chain partner portals",
                    },
                    {
                        "id": "CORPORATE_MARKETING",
                        "configuredName": "CORPORATE_MARKETING",
                        "superCategory": "BUSINESS_AND_ECONOMY",
                        "customCategory": False,
                        "urls": ["promo.internal-brand.com"],
                        "dbCategorizedUrls": [],
                    },
                ],
                "dlp_dictionaries": [
                    {
                        "id": 4001,
                        "name": "Project-Titan-SourceCode-Markers",
                        "custom": True,
                        "customPhraseMatchType": "MATCH_ALL_CUSTOM_PHRASE_PATTERN_DICTIONARY",
                        "dictionaryType": "PATTERNS_AND_PHRASES",
                        "phrases": [
                            {"action": "PHRASE_COUNT_TYPE_UNIQUE", "phrase": "CONFIDENTIAL-TITAN-ARCH"},
                            {"action": "PHRASE_COUNT_TYPE_UNIQUE", "phrase": "INTERNAL-ONLY-ZIA-KEY"},
                        ],
                        "patterns": [],
                        "description": "Detects proprietary Project Titan headers",
                    },
                    {
                        "id": 64,
                        "name": "CREDIT_CARDS_DICTIONARY",
                        "custom": False,
                        "confidenceScoreThreshold": "HIGH",
                        "proximity": 50,
                    },
                ],
                "dlp_engines": [
                    {
                        "id": 5001,
                        "name": "Strict-IP-And-PCI-Engine",
                        "customDlpEngine": True,
                        "engineExpression": "((D4001.S > 1) OR (D64.S > 5))",
                        "description": "Triggers on Project Titan IP or bulk PCI data",
                    }
                ],
                "ip_source_groups": [
                    {
                        "id": 6001,
                        "name": "Prod-DataCenter-Subnets",
                        "ipAddresses": ["10.100.0.0/16", "10.200.10.0/24"],
                        "description": "Core production workload subnets",
                    }
                ],
                "ip_destination_groups": [
                    {
                        "id": 6101,
                        "name": "External-SIEM-Collectors",
                        "type": "DSTN_IP",
                        "addresses": ["198.51.100.25", "198.51.100.26"],
                        "description": "Approved syslog & telemetry endpoints",
                    }
                ],
                "network_services": [
                    {
                        "id": 6201,
                        "name": "Custom-SIEM-TLS-6514",
                        "type": "CUSTOM",
                        "srcTcpPorts": [],
                        "destTcpPorts": [{"start": 6514, "end": 6514}],
                        "description": "Syslog over TLS",
                    }
                ],
                "network_app_groups": [
                    {
                        "id": 6301,
                        "name": "Approved-Enterprise-Git-Tools",
                        "networkApplications": ["GITHUB", "GITLAB"],
                        "description": "Source code management suite",
                    }
                ],
                "network_service_groups": [
                    {
                        "id": 6401,
                        "name": "Telemetry-Export-Service-Group",
                        "services": [{"id": 6201, "name": "Custom-SIEM-TLS-6514"}],
                        "description": "Aggregated telemetry ports",
                    }
                ],
                "url_filtering_rules": [
                    {
                        "id": 7001,
                        "name": "01-Allow-DevOps-Sanctioned-GenAI",
                        "order": 1,
                        "rank": 7,
                        "state": "ENABLED",
                        "action": "CAUTION",
                        "protocols": ["HTTPS_RULE", "HTTP_RULE"],
                        "locations": [{"id": 1001, "name": "US-East-HQ-NewYork"}],
                        "groups": [{"id": 201, "name": "Cloud-DevOps-Admins"}],
                        "departments": [{"id": 101, "name": "Engineering"}],
                        "urlCategories": ["Sanctioned-GenAI-Portals"],
                    },
                    {
                        "id": 7002,
                        "name": "02-Allow-Partner-Extranet-M&A",
                        "order": 2,
                        "rank": 7,
                        "state": "ENABLED",
                        "action": "ALLOW",
                        "protocols": ["HTTPS_RULE"],
                        "locations": [
                            {"id": 1001, "name": "US-East-HQ-NewYork"},
                            {"id": 1002, "name": "EU-Central-Frankfurt-Branch"},
                        ],
                        "groups": [{"id": 203, "name": "M&A-Deal-Team-SCIM"}],
                        "departments": [{"id": 103, "name": "Executive Leadership"}],
                        "urlCategories": ["Partner-Extranet-Allowlist"],
                    },
                ],
                "firewall_rules": [
                    {
                        "id": 8001,
                        "name": "FW-01-Allow-Prod-DC-To-SIEM",
                        "order": 1,
                        "rank": 7,
                        "state": "ENABLED",
                        "action": "ALLOW",
                        "locations": [{"id": 1001, "name": "US-East-HQ-NewYork"}],
                        "srcIpGroups": [{"id": 6001, "name": "Prod-DataCenter-Subnets"}],
                        "destIpGroups": [{"id": 6101, "name": "External-SIEM-Collectors"}],
                        "nwServices": [{"id": 6201, "name": "Custom-SIEM-TLS-6514"}],
                        "nwServiceGroups": [{"id": 6401, "name": "Telemetry-Export-Service-Group"}],
                    }
                ],
                "dlp_web_rules": [
                    {
                        "id": 9001,
                        "name": "DLP-01-Block-SourceCode-And-PCI-Leak",
                        "order": 1,
                        "rank": 7,
                        "state": "ENABLED",
                        "action": "BLOCK",
                        "protocols": ["HTTPS_RULE", "HTTP_RULE", "FTP_RULE"],
                        "locations": [{"id": 1001, "name": "US-East-HQ-NewYork"}],
                        "groups": [{"id": 202, "name": "Corporate-All-Employees"}],
                        "dlpEngines": [{"id": 5001, "name": "Strict-IP-And-PCI-Engine"}],
                    }
                ],
                "ssl_inspection_rules": [
                    {
                        "id": 9501,
                        "name": "SSL-01-Inspect-Sanctioned-GenAI",
                        "order": 1,
                        "rank": 7,
                        "state": "ENABLED",
                        "action": {"type": "DECRYPT"},
                        "locations": [{"id": 1001, "name": "US-East-HQ-NewYork"}],
                        "groups": [{"id": 201, "name": "Cloud-DevOps-Admins"}],
                        "urlCategories": ["Sanctioned-GenAI-Portals"],
                    }
                ],
            }

        # TENANT_B (Target Tenant with realistic drift, different internal IDs, missing items, and extra legacy items)
        return {
            "departments": [
                {"id": 9101, "name": "Engineering"},
                {"id": 9102, "name": "Finance"},
                {"id": 9103, "name": "Executive Leadership"},
            ],
            "groups": [
                {"id": 9201, "name": "Cloud-DevOps-Admins"},
                {"id": 9202, "name": "Corporate-All-Employees"},
                # Note: "M&A-Deal-Team-SCIM" is intentionally absent in Tenant B to showcase Pre-Flight Identity check
            ],
            "users": [
                {
                    "id": 9301,
                    "name": "Alice Security (alice@corp.com)",
                    "email": "alice@corp.com",
                    "department": {"id": 9101, "name": "Engineering"},
                    "groups": [{"id": 9201, "name": "Cloud-DevOps-Admins"}],
                }
            ],
            "locations": [
                {
                    "id": 8801,
                    "name": "US-East-HQ-NewYork",
                    "country": "UNITED_STATES",
                    "tz": "UNITED_STATES_AMERICA_NEW_YORK",
                    "xffForwardEnabled": True,
                    "authRequired": True,
                    "ofwEnabled": False,  # MODIFIED: Firewall disabled in Target!
                    "ipsControl": False,  # MODIFIED: IPS disabled in Target!
                    "LastModifiedTime": 1705000999,
                },
                # "EU-Central-Frankfurt-Branch" is MISSING_IN_TARGET
            ],
            "url_categories": [
                {
                    "id": "CUSTOM_09",  # Different internal ID in Tenant B!
                    "configuredName": "Sanctioned-GenAI-Portals",
                    "superCategory": "USER_DEFINED",
                    "customCategory": True,
                    "urls": [
                        "chat.openai.com",
                        # Missing claude.ai and gemini.google.com -> MODIFIED
                    ],
                    "dbCategorizedUrls": [],
                    "description": "Approved enterprise AI assistants",
                },
                {
                    "id": "CORPORATE_MARKETING",
                    "configuredName": "CORPORATE_MARKETING",
                    "superCategory": "BUSINESS_AND_ECONOMY",
                    "customCategory": False,
                    "urls": [],  # Predefined category missing custom URL override -> MODIFIED (PUT only)
                    "dbCategorizedUrls": [],
                },
                {
                    "id": "CUSTOM_99",
                    "configuredName": "Legacy-Deprecated-Temp-Bypass",
                    "superCategory": "USER_DEFINED",
                    "customCategory": True,
                    "urls": ["old-test-server.example.com"],
                    "dbCategorizedUrls": [],
                    "description": "Temporary bypass from 2023 migration (Should be removed)",
                },
            ],
            "dlp_dictionaries": [
                {
                    "id": 64,
                    "name": "CREDIT_CARDS_DICTIONARY",
                    "custom": False,
                    "confidenceScoreThreshold": "MEDIUM",  # MODIFIED predefined threshold
                    "proximity": 50,
                }
                # "Project-Titan-SourceCode-Markers" is MISSING_IN_TARGET
            ],
            "dlp_engines": [
                # "Strict-IP-And-PCI-Engine" is MISSING_IN_TARGET
            ],
            "ip_source_groups": [
                {
                    "id": 8601,  # Different internal ID, identical content -> UNCHANGED after normalization!
                    "name": "Prod-DataCenter-Subnets",
                    "ipAddresses": ["10.100.0.0/16", "10.200.10.0/24"],
                    "description": "Core production workload subnets",
                }
            ],
            "ip_destination_groups": [
                {
                    "id": 8611,
                    "name": "External-SIEM-Collectors",
                    "type": "DSTN_IP",
                    "addresses": ["198.51.100.25"],  # MODIFIED: Missing secondary collector .26
                    "description": "Approved syslog & telemetry endpoints",
                }
            ],
            "network_services": [
                {
                    "id": 8621,  # Identical content, different ID -> UNCHANGED
                    "name": "Custom-SIEM-TLS-6514",
                    "type": "CUSTOM",
                    "srcTcpPorts": [],
                    "destTcpPorts": [{"start": 6514, "end": 6514}],
                    "description": "Syslog over TLS",
                }
            ],
            "network_app_groups": [
                {
                    "id": 8631,
                    "name": "Approved-Enterprise-Git-Tools",
                    "networkApplications": ["GITHUB", "GITLAB"],
                    "description": "Source code management suite",
                }
            ],
            "network_service_groups": [
                {
                    "id": 8641,
                    "name": "Telemetry-Export-Service-Group",
                    "services": [{"id": 8621, "name": "Custom-SIEM-TLS-6514"}],  # Normalized to same name -> UNCHANGED!
                    "description": "Aggregated telemetry ports",
                }
            ],
            "url_filtering_rules": [
                {
                    "id": 8701,
                    "name": "01-Allow-DevOps-Sanctioned-GenAI",
                    "order": 1,
                    "rank": 7,
                    "state": "ENABLED",
                    "action": "ALLOW",  # MODIFIED: Source is CAUTION, Target is ALLOW
                    "protocols": ["HTTPS_RULE", "HTTP_RULE"],
                    "locations": [{"id": 8801, "name": "US-East-HQ-NewYork"}],
                    "groups": [{"id": 9201, "name": "Cloud-DevOps-Admins"}],
                    "departments": [{"id": 9101, "name": "Engineering"}],
                    "urlCategories": ["Sanctioned-GenAI-Portals"],
                },
                {
                    "id": 8799,
                    "name": "99-Legacy-Contractor-Full-Allow",
                    "order": 2,
                    "rank": 7,
                    "state": "ENABLED",
                    "action": "ALLOW",
                    "protocols": ["ANY_RULE"],
                    "locations": [{"id": 8801, "name": "US-East-HQ-NewYork"}],
                    "groups": [],
                    "departments": [],
                    "urlCategories": ["ANY"],
                },
            ],
            "firewall_rules": [
                {
                    "id": 8801,
                    "name": "FW-01-Allow-Prod-DC-To-SIEM",
                    "order": 1,
                    "rank": 7,
                    "state": "ENABLED",
                    "action": "ALLOW",
                    "locations": [{"id": 8801, "name": "US-East-HQ-NewYork"}],
                    "srcIpGroups": [{"id": 8601, "name": "Prod-DataCenter-Subnets"}],
                    "destIpGroups": [{"id": 8611, "name": "External-SIEM-Collectors"}],
                    "nwServices": [{"id": 8621, "name": "Custom-SIEM-TLS-6514"}],
                    "nwServiceGroups": [{"id": 8641, "name": "Telemetry-Export-Service-Group"}],
                }
            ],
            "dlp_web_rules": [],
            "ssl_inspection_rules": [],
        }
