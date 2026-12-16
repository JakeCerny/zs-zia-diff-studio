import copy
import re
from typing import Any, Dict, List, Optional, Tuple


class ZIANormalizer:
    """
    Normalizes raw ZIA configuration payloads prior to diffing:
      1. Builds per-tenant ID-to-Name and Name-to-ID lookup tables across all resources.
      2. Strips ephemeral tenant-specific metadata (`id`, `lastModifiedTime`, `lastModifiedBy`, etc.).
      3. Recursively converts foreign-key ID references (including DLP Engine `D<id>` expressions,
         URL category IDs, Location `parentId`, and `[{"id": 123, "name": "X"}]` lists) into
         sorted canonical names so cross-tenant comparisons are 100% deterministic.
    """

    def __init__(self, registry: Dict[str, Any]):
        self.registry = registry
        self.global_ignore = set(registry.get("global_ignore_fields", []))
        # Also ignore camelCase/PascalCase variations returned by some ZIA endpoints
        self.global_ignore.update({"LastModifiedTime", "LastModifiedBy"})
        self.resources_meta: Dict[str, Dict[str, Any]] = registry.get("resources", {})

    def build_lookup_tables(
        self, raw_tenant_data: Dict[str, List[Dict[str, Any]]]
    ) -> Tuple[Dict[str, Dict[Any, str]], Dict[str, Dict[str, Any]]]:
        """
        Builds two bidirectional lookup maps for a tenant:
          - id_to_name[resource_key][id] = canonical_name
          - name_to_id[resource_key][canonical_name] = id
        """
        id_to_name: Dict[str, Dict[Any, str]] = {}
        name_to_id: Dict[str, Dict[str, Any]] = {}

        for res_key, items in raw_tenant_data.items():
            meta = self.resources_meta.get(res_key, {})
            id_map: Dict[Any, str] = {}
            name_map: Dict[str, Any] = {}
            for item in items:
                obj_id = item.get("id")
                canonical_name = self.get_canonical_name(item, meta)
                if obj_id is not None and canonical_name:
                    id_map[obj_id] = canonical_name
                    id_map[str(obj_id)] = canonical_name
                    name_map[canonical_name] = obj_id
            id_to_name[res_key] = id_map
            name_to_id[res_key] = name_map

        return id_to_name, name_to_id

    @staticmethod
    def get_canonical_name(item: Dict[str, Any], meta: Dict[str, Any]) -> str:
        """
        Determines the canonical unique name of a ZIA object using `match_key` and `fallback_match_key`.
        """
        match_key = meta.get("match_key", "name")
        val = item.get(match_key)
        if val:
            return str(val).strip()

        fallback_key = meta.get("fallback_match_key")
        if fallback_key and item.get(fallback_key):
            return str(item.get(fallback_key)).strip()

        for candidate in ("name", "configuredName", "email", "id"):
            if item.get(candidate):
                return str(item.get(candidate)).strip()
        return "UNKNOWN_OBJECT"

    @staticmethod
    def is_predefined_object(item: Dict[str, Any], meta: Dict[str, Any]) -> bool:
        """
        Detects whether a ZIA object (e.g., URL Category or DLP Dictionary) is predefined
        and therefore restricted to PUT updates only (never POST or DELETE).
        """
        flag_field = meta.get("predefined_flag_field")
        if not flag_field:
            return bool(item.get("predefined", False) or item.get("defaultRule", False))

        expected_val = meta.get("predefined_when_value")
        actual_val = item.get(flag_field)
        if actual_val is None:
            return False
        return actual_val == expected_val

    def normalize_object(
        self,
        resource_key: str,
        raw_obj: Dict[str, Any],
        id_to_name: Dict[str, Dict[Any, str]],
    ) -> Dict[str, Any]:
        """
        Returns a clean, metadata-stripped, reference-normalized dictionary ready for diffing.
        """
        meta = self.resources_meta.get(resource_key, {})
        resource_ignore = set(meta.get("ignore_fields", []))
        ignore_all = self.global_ignore.union(resource_ignore)
        ref_fields = meta.get("reference_fields", {})

        normalized: Dict[str, Any] = {}

        for key, value in raw_obj.items():
            if key in ignore_all:
                continue
            if value is None or value == [] or value == {}:
                # Omit empty collections/nulls so default omissions don't cause false diffs
                continue

            if key in ref_fields:
                ref_spec = ref_fields[key]
                normalized_val = self._normalize_reference_field(value, ref_spec, id_to_name)
                if normalized_val not in (None, [], {}):
                    normalized[key] = normalized_val
            else:
                normalized[key] = self._normalize_generic_value(value)

        return normalized

    def _normalize_reference_field(
        self,
        value: Any,
        ref_spec: Dict[str, Any],
        id_to_name: Dict[str, Dict[Any, str]],
    ) -> Any:
        target_res = ref_spec.get("target_resource", "")
        ref_format = ref_spec.get("format", "id_name_dict_list")
        target_lookup = id_to_name.get(target_res, {})

        # Case 1: List of {"id": 123, "name": "Engineering"} dicts
        if ref_format == "id_name_dict_list" and isinstance(value, list):
            resolved_names: List[str] = []
            for elem in value:
                if isinstance(elem, dict):
                    obj_id = elem.get("id")
                    name = (
                        target_lookup.get(obj_id)
                        or target_lookup.get(str(obj_id))
                        or elem.get("name")
                        or elem.get("configuredName")
                        or str(obj_id)
                    )
                    resolved_names.append(str(name))
                else:
                    resolved_names.append(str(target_lookup.get(elem, elem)))
            return sorted(resolved_names)

        # Case 2: Single {"id": 123, "name": "Engineering"} dict
        if ref_format == "id_name_dict" and isinstance(value, dict):
            obj_id = value.get("id")
            return (
                target_lookup.get(obj_id)
                or target_lookup.get(str(obj_id))
                or value.get("name")
                or str(obj_id)
            )

        # Case 3: Scalar ID (e.g., parentId on a Sub-location)
        if ref_format == "scalar_id":
            return target_lookup.get(value) or target_lookup.get(str(value)) or str(value)

        # Case 4: List of strings or IDs (e.g., urlCategories on URL Filtering Rules)
        if ref_format == "string_or_id_list" and isinstance(value, list):
            resolved = []
            for item in value:
                if isinstance(item, dict):
                    obj_id = item.get("id")
                    resolved.append(
                        target_lookup.get(obj_id)
                        or item.get("configuredName")
                        or item.get("name")
                        or str(obj_id)
                    )
                else:
                    resolved.append(str(target_lookup.get(item, item)))
            return sorted(resolved)

        # Case 5: DLP Engine boolean expression e.g. "((D4001.S > 1) OR (D64.S > 5))"
        if ref_format == "dlp_engine_expression" and isinstance(value, str):
            def _replace_dict_token(match: re.Match) -> str:
                dict_id = match.group(1)
                dict_name = target_lookup.get(dict_id) or target_lookup.get(int(dict_id)) or f"D{dict_id}"
                return f"DICT[{dict_name}]"

            return re.sub(r"\bD(\d+)\b", _replace_dict_token, value)

        # Case 6: Scope entities inside URL Categories
        if ref_format == "scope_entities" and isinstance(value, list):
            cleaned_scopes = []
            for scope in value:
                if not isinstance(scope, dict):
                    continue
                s_copy = copy.deepcopy(scope)
                for entity_key in ("scopeEntities", "ScopeEntities"):
                    if entity_key in s_copy and isinstance(s_copy[entity_key], list):
                        s_copy[entity_key] = sorted(
                            [
                                target_lookup.get(e.get("id")) or e.get("name", str(e.get("id")))
                                for e in s_copy[entity_key]
                                if isinstance(e, dict)
                            ]
                        )
                cleaned_scopes.append(s_copy)
            return cleaned_scopes

        return self._normalize_generic_value(value)

    def _normalize_generic_value(self, value: Any) -> Any:
        """
        Recursively strips nested `id` fields inside sub-structures (such as port ranges or phrases)
        and sorts string lists for deterministic comparison.
        """
        if isinstance(value, list):
            cleaned_list = [self._normalize_generic_value(v) for v in value]
            if all(isinstance(x, str) for x in cleaned_list):
                return sorted(cleaned_list)
            return cleaned_list

        if isinstance(value, dict):
            cleaned_dict = {}
            for k, v in value.items():
                if k in self.global_ignore or v in (None, [], {}):
                    continue
                cleaned_dict[k] = self._normalize_generic_value(v)
            return cleaned_dict

        return value
