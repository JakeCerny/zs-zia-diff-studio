import copy
import logging
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from app.core.auth import ZIASessionAdapter
from app.core.normalizer import ZIANormalizer

logger = logging.getLogger("zia_diff_studio.remediator")


class ZIARemediator:
    """
    Deterministic Topological Remediation Engine for Zscaler Internet Access (ZIA).
    Responsibilities:
      1. Dry-Run Pre-Flight Check (validates SCIM Identity & Tier 1/2 object dependencies).
      2. Topological Execution (Tier 1 Objects -> Tier 2 Composite/Engines -> Tier 3 Rules -> Delete Extra -> Tier 4 Activate).
      3. Dynamic Foreign-Key Name-to-ID Remapping into Tenant B's runtime ID space.
      4. Top-Down Rule Order & Admin Rank (0-7) Preservation (Order 1 ascending so ZIA shifts lower rules down).
      5. Predefined Object Safeguards (forces PUT on predefined URL Categories / DLP Dictionaries; blocks DELETE).
    """

    def __init__(self, registry: Dict[str, Any]):
        self.registry = registry
        self.resources_meta: Dict[str, Dict[str, Any]] = registry.get("resources", {})
        self.normalizer = ZIANormalizer(registry)
        self.global_strip_on_create = {
            "id",
            "lastModifiedTime",
            "LastModifiedTime",
            "lastModifiedBy",
            "LastModifiedBy",
            "createdBy",
            "creationTime",
            "isNameL10nTag",
            "nameL10nTag",
        }

    # ==========================================================================
    # 1. DRY-RUN PRE-FLIGHT DEPENDENCY VALIDATOR
    # ==========================================================================

    def run_preflight_check(
        self,
        comparison_result: Dict[str, Any],
        selected_diff_ids: List[str],
        missing_identity_policy: str = "omit_reference",
    ) -> Dict[str, Any]:
        """
        Analyzes the selected diff items before making any API calls to Tenant B.
        Parameters:
          - comparison_result: Output from ZIADiffEngine.compare_tenants()
          - selected_diff_ids: List of diff_ids checked by the admin in the Web UI
          - missing_identity_policy: "omit_reference" (strip missing SCIM group/user from rule and proceed)
                                     or "skip_rule" (skip creating/updating rules with missing SCIM refs)
        """
        items_by_id = {item["diff_id"]: item for item in comparison_result.get("items", [])}
        selected_set = set(selected_diff_ids)

        lookup_tables = comparison_result.get("lookup_tables", {})
        a_id_to_name = lookup_tables.get("a_id_to_name", {})
        b_name_to_id = copy.deepcopy(lookup_tables.get("b_name_to_id", {}))

        # Track which objects will exist in Tenant B if all selected Tier 1/2 ADD items succeed
        planned_b_names: Dict[str, set] = {
            res_key: set(name_map.keys()) for res_key, name_map in b_name_to_id.items()
        }
        for diff_id in selected_set:
            item = items_by_id.get(diff_id)
            if not item:
                continue
            if item["status"] in ("MISSING_IN_TARGET", "MODIFIED"):
                planned_b_names.setdefault(item["resource_key"], set()).add(item["object_name"])

        execution_plan: List[Dict[str, Any]] = []
        identity_warnings: List[Dict[str, Any]] = []
        missing_object_dependencies: List[Dict[str, Any]] = []
        predefined_safeguards_triggered: List[Dict[str, Any]] = []

        # Sort selected items in exact execution order:
        # Phase A: ADD / UPDATE sorted by (tier ASC, source_order ASC, object_name ASC)
        # Phase B: DELETE (EXTRA_IN_TARGET) sorted in reverse topological order (tier DESC, target_order DESC)
        upsert_items = []
        delete_items = []

        for diff_id in selected_diff_ids:
            item = items_by_id.get(diff_id)
            if not item or item["status"] == "UNCHANGED":
                continue
            if item["status"] == "EXTRA_IN_TARGET":
                delete_items.append(item)
            else:
                upsert_items.append(item)

        upsert_items.sort(
            key=lambda x: (
                x.get("tier", 1),
                x.get("source_order") if x.get("source_order") is not None else 9999,
                x.get("object_name", ""),
            )
        )
        delete_items.sort(
            key=lambda x: (
                -x.get("tier", 1),
                -(x.get("target_order") if x.get("target_order") is not None else 0),
                x.get("object_name", ""),
            )
        )

        # Validate Upserts
        for item in upsert_items:
            res_key = item["resource_key"]
            meta = self.resources_meta.get(res_key, {})
            raw_source = item.get("raw_source") or {}
            is_predefined = item.get("is_predefined", False)

            # Check predefined object safeguard
            operation = "POST (Create)" if item["status"] == "MISSING_IN_TARGET" else "PUT (Update)"
            if is_predefined and item["status"] == "MISSING_IN_TARGET":
                operation = "PUT (Predefined Update Safeguard)"
                predefined_safeguards_triggered.append(
                    {
                        "diff_id": item["diff_id"],
                        "object_name": item["object_name"],
                        "resource_label": item["resource_label"],
                        "reason": "Predefined ZIA object cannot be created via POST; converted to PUT.",
                    }
                )

            # Inspect foreign-key references
            ref_fields = meta.get("reference_fields", {})
            item_id_warnings = []
            item_dep_warnings = []

            for field_name, ref_spec in ref_fields.items():
                target_res = ref_spec.get("target_resource", "")
                is_identity = ref_spec.get("is_identity", False)
                referenced_names = self._extract_referenced_names(
                    raw_source.get(field_name),
                    ref_spec,
                    a_id_to_name.get(target_res, {}),
                )
                for ref_name in referenced_names:
                    if ref_name in ("ANY", "NONE", "ANY_RULE"):
                        continue
                    exists_or_planned = ref_name in planned_b_names.get(target_res, set())
                    if not exists_or_planned:
                        if is_identity:
                            msg = (
                                f"Rule/Object '{item['object_name']}' references SCIM {target_res[:-1].title()} "
                                f"'{ref_name}' which is missing in Tenant B."
                            )
                            item_id_warnings.append(msg)
                            identity_warnings.append(
                                {
                                    "diff_id": item["diff_id"],
                                    "object_name": item["object_name"],
                                    "field": field_name,
                                    "missing_identity_name": ref_name,
                                    "target_resource": target_res,
                                    "resolution": (
                                        f"Will omit '{ref_name}' from '{field_name}'"
                                        if missing_identity_policy == "omit_reference"
                                        else "Will SKIP this rule during execution"
                                    ),
                                }
                            )
                        else:
                            candidate_diff_id = f"{target_res}::{ref_name}"
                            item_dep_warnings.append(
                                f"Depends on {target_res} '{ref_name}' (Not currently in Tenant B or selected)"
                            )
                            missing_object_dependencies.append(
                                {
                                    "diff_id": item["diff_id"],
                                    "object_name": item["object_name"],
                                    "missing_dependency_resource": target_res,
                                    "missing_dependency_name": ref_name,
                                    "suggested_diff_id": candidate_diff_id
                                    if candidate_diff_id in items_by_id
                                    else None,
                                }
                            )

            will_skip = bool(item_id_warnings and missing_identity_policy == "skip_rule")
            execution_plan.append(
                {
                    "step": len(execution_plan) + 1,
                    "phase": f"Tier {item['tier']} - {item['category']}",
                    "diff_id": item["diff_id"],
                    "resource_key": res_key,
                    "resource_label": item["resource_label"],
                    "object_name": item["object_name"],
                    "operation": "SKIP (Missing Identity)" if will_skip else operation,
                    "order": item.get("source_order"),
                    "rank": item.get("source_rank"),
                    "warnings": item_id_warnings + item_dep_warnings,
                }
            )

        # Validate Deletions
        for item in delete_items:
            is_predefined = item.get("is_predefined", False)
            if is_predefined:
                predefined_safeguards_triggered.append(
                    {
                        "diff_id": item["diff_id"],
                        "object_name": item["object_name"],
                        "resource_label": item["resource_label"],
                        "reason": "Predefined ZIA object cannot be deleted; operation blocked by safeguard.",
                    }
                )
                operation = "BLOCKED (Predefined Safeguard)"
            else:
                operation = "DELETE (Remove Extra)"

            execution_plan.append(
                {
                    "step": len(execution_plan) + 1,
                    "phase": f"Cleanup (Tier {item['tier']} Reverse)",
                    "diff_id": item["diff_id"],
                    "resource_key": item["resource_key"],
                    "resource_label": item["resource_label"],
                    "object_name": item["object_name"],
                    "operation": operation,
                    "order": item.get("target_order"),
                    "rank": None,
                    "warnings": [],
                }
            )

        # Final Step: Tier 4 Configuration Activation
        if execution_plan:
            execution_plan.append(
                {
                    "step": len(execution_plan) + 1,
                    "phase": "Tier 4 - Finalize",
                    "diff_id": "SYSTEM::ACTIVATE",
                    "resource_key": "activation",
                    "resource_label": "ZIA Configuration Activation",
                    "object_name": "/status/activate",
                    "operation": "POST (Activate Pending Changes)",
                    "order": None,
                    "rank": None,
                    "warnings": [],
                }
            )

        return {
            "ready_to_execute": len(missing_object_dependencies) == 0,
            "total_steps": len(execution_plan),
            "missing_identity_policy": missing_identity_policy,
            "identity_warnings": identity_warnings,
            "missing_object_dependencies": missing_object_dependencies,
            "predefined_safeguards": predefined_safeguards_triggered,
            "execution_plan": execution_plan,
        }

    # ==========================================================================
    # 2. LIVE TOPOLOGICAL REMEDIATION EXECUTOR
    # ==========================================================================

    def execute_remediation(
        self,
        target_adapter: ZIASessionAdapter,
        comparison_result: Dict[str, Any],
        selected_diff_ids: List[str],
        missing_identity_policy: str = "omit_reference",
        auto_activate: bool = True,
        demo_state_store: Optional[Dict[str, List[Dict[str, Any]]]] = None,
    ) -> Dict[str, Any]:
        """
        Executes the selected remediations against Tenant B in strict topological order:
          1. Tier 1 Objects (Locations, URL Categories, DLP Dictionaries, FW Groups/Services)
          2. Tier 2 Composite Objects (DLP Engines, Network Service Groups)
          3. Tier 3 Policy Rules (Order 1 ascending + Admin Rank 0-7 preserved)
          4. Cleanup Extra Objects (Tier 3 -> Tier 2 -> Tier 1)
          5. Tier 4 ZIA Activation (/status/activate)
        """
        items_by_id = {item["diff_id"]: item for item in comparison_result.get("items", [])}
        lookup_tables = comparison_result.get("lookup_tables", {})
        a_id_to_name = copy.deepcopy(lookup_tables.get("a_id_to_name", {}))
        b_name_to_id = copy.deepcopy(lookup_tables.get("b_name_to_id", {}))

        upsert_items = []
        delete_items = []

        for diff_id in selected_diff_ids:
            item = items_by_id.get(diff_id)
            if not item or item["status"] == "UNCHANGED":
                continue
            if item["status"] == "EXTRA_IN_TARGET":
                delete_items.append(item)
            else:
                upsert_items.append(item)

        # Sort upserts: Tier ASC, then Source Rule Order ASC (1, 2, 3...) for top-down rule shifting
        upsert_items.sort(
            key=lambda x: (
                x.get("tier", 1),
                x.get("source_order") if x.get("source_order") is not None else 9999,
                x.get("object_name", ""),
            )
        )
        # Sort deletes: Reverse Tier DESC (Delete Rules before Objects)
        delete_items.sort(
            key=lambda x: (
                -x.get("tier", 1),
                -(x.get("target_order") if x.get("target_order") is not None else 0),
                x.get("object_name", ""),
            )
        )

        audit_log: List[Dict[str, Any]] = []
        counts = {"succeeded": 0, "skipped": 0, "failed": 0}

        # Execute Upserts (Tiers 1 -> 2 -> 3)
        for item in upsert_items:
            res_key = item["resource_key"]
            meta = self.resources_meta.get(res_key, {})
            obj_name = item["object_name"]
            raw_source = copy.deepcopy(item.get("raw_source") or {})
            raw_target = copy.deepcopy(item.get("raw_target") or {})
            is_predefined = item.get("is_predefined", False)

            try:
                # Remap foreign-key references from Tenant A IDs -> canonical names -> Tenant B IDs
                remapped_payload, skip_due_to_identity, remap_notes = self._build_target_payload(
                    res_key=res_key,
                    raw_source=raw_source,
                    raw_target=raw_target,
                    meta=meta,
                    a_id_to_name=a_id_to_name,
                    b_name_to_id=b_name_to_id,
                    missing_identity_policy=missing_identity_policy,
                )

                if skip_due_to_identity:
                    counts["skipped"] += 1
                    audit_log.append(
                        {
                            "tier": f"Tier {item['tier']}",
                            "resource": item["resource_label"],
                            "object_name": obj_name,
                            "action": "SKIPPED",
                            "status": "SKIPPED",
                            "details": "; ".join(remap_notes),
                        }
                    )
                    continue

                # Determine whether to POST (Create) or PUT (Update)
                # Predefined objects are ALWAYS updated via PUT, never POSTed
                target_id = item.get("target_id") or b_name_to_id.get(res_key, {}).get(obj_name)
                if is_predefined and not target_id:
                    target_id = raw_source.get("id")

                if item["status"] == "MISSING_IN_TARGET" and not is_predefined and not target_id:
                    created_obj = self._api_create_object(
                        target_adapter,
                        res_key,
                        meta,
                        remapped_payload,
                        demo_state_store,
                    )
                    new_id = created_obj.get("id")
                    if new_id is not None:
                        b_name_to_id.setdefault(res_key, {})[obj_name] = new_id
                    counts["succeeded"] += 1
                    audit_log.append(
                        {
                            "tier": f"Tier {item['tier']}",
                            "resource": item["resource_label"],
                            "object_name": obj_name,
                            "action": "CREATED (POST)",
                            "status": "SUCCESS",
                            "details": (
                                f"Assigned Target ID={new_id}"
                                + (f" | Order={remapped_payload.get('order')}, Rank={remapped_payload.get('rank')}" if meta.get("ordered") else "")
                                + (f" | Notes: {'; '.join(remap_notes)}" if remap_notes else "")
                            ),
                        }
                    )
                else:
                    remapped_payload["id"] = target_id
                    updated_obj = self._api_update_object(
                        target_adapter,
                        res_key,
                        meta,
                        target_id,
                        remapped_payload,
                        demo_state_store,
                    )
                    resolved_id = updated_obj.get("id", target_id)
                    if resolved_id is not None:
                        b_name_to_id.setdefault(res_key, {})[obj_name] = resolved_id
                    counts["succeeded"] += 1
                    audit_log.append(
                        {
                            "tier": f"Tier {item['tier']}",
                            "resource": item["resource_label"],
                            "object_name": obj_name,
                            "action": "UPDATED (PUT Predefined)" if is_predefined else "UPDATED (PUT)",
                            "status": "SUCCESS",
                            "details": (
                                f"Updated Target ID={resolved_id}"
                                + (f" | Order={remapped_payload.get('order')}, Rank={remapped_payload.get('rank')}" if meta.get("ordered") else "")
                                + (f" | Notes: {'; '.join(remap_notes)}" if remap_notes else "")
                            ),
                        }
                    )

            except Exception as exc:
                logger.exception("Remediation failed for %s (%s)", obj_name, res_key)
                counts["failed"] += 1
                audit_log.append(
                    {
                        "tier": f"Tier {item['tier']}",
                        "resource": item["resource_label"],
                        "object_name": obj_name,
                        "action": item["recommended_action"],
                        "status": "FAILED",
                        "details": str(exc),
                    }
                )

        # Execute Deletions (Reverse Topological Order: Tier 3 -> Tier 2 -> Tier 1)
        for item in delete_items:
            res_key = item["resource_key"]
            meta = self.resources_meta.get(res_key, {})
            obj_name = item["object_name"]
            target_id = item.get("target_id")

            if item.get("is_predefined", False):
                counts["skipped"] += 1
                audit_log.append(
                    {
                        "tier": f"Tier {item['tier']}",
                        "resource": item["resource_label"],
                        "object_name": obj_name,
                        "action": "BLOCKED (Predefined Safeguard)",
                        "status": "SKIPPED",
                        "details": "Predefined ZIA object cannot be deleted.",
                    }
                )
                continue

            try:
                self._api_delete_object(
                    target_adapter,
                    res_key,
                    meta,
                    target_id,
                    obj_name,
                    demo_state_store,
                )
                counts["succeeded"] += 1
                audit_log.append(
                    {
                        "tier": f"Tier {item['tier']} (Cleanup)",
                        "resource": item["resource_label"],
                        "object_name": obj_name,
                        "action": "DELETED (DELETE)",
                        "status": "SUCCESS",
                        "details": f"Removed Target ID={target_id} from Tenant B",
                    }
                )
            except Exception as exc:
                counts["failed"] += 1
                audit_log.append(
                    {
                        "tier": f"Tier {item['tier']} (Cleanup)",
                        "resource": item["resource_label"],
                        "object_name": obj_name,
                        "action": "DELETE",
                        "status": "FAILED",
                        "details": str(exc),
                    }
                )

        # Tier 4: Explicit Configuration Activation (/status/activate)
        activation_status = None
        if auto_activate and counts["succeeded"] > 0:
            try:
                act_res = target_adapter.activate_configuration()
                activation_status = act_res
                audit_log.append(
                    {
                        "tier": "Tier 4 (Activation)",
                        "resource": "ZIA Configuration Activation",
                        "object_name": "/status/activate",
                        "action": "ACTIVATE",
                        "status": "SUCCESS",
                        "details": f"ZIA changes activated: {act_res}",
                    }
                )
            except Exception as exc:
                audit_log.append(
                    {
                        "tier": "Tier 4 (Activation)",
                        "resource": "ZIA Configuration Activation",
                        "object_name": "/status/activate",
                        "action": "ACTIVATE",
                        "status": "FAILED",
                        "details": f"Activation error: {exc}",
                    }
                )

        return {
            "completed_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
            "summary": counts,
            "activation": activation_status,
            "audit_log": audit_log,
        }

    # ==========================================================================
    # 3. DYNAMIC FOREIGN-KEY NAME-TO-ID TRANSLATOR & RULE RANK/ORDER PRESERVER
    # ==========================================================================

    def _build_target_payload(
        self,
        res_key: str,
        raw_source: Dict[str, Any],
        raw_target: Dict[str, Any],
        meta: Dict[str, Any],
        a_id_to_name: Dict[str, Dict[Any, str]],
        b_name_to_id: Dict[str, Dict[str, Any]],
        missing_identity_policy: str,
    ) -> Tuple[Dict[str, Any], bool, List[str]]:
        """
        Constructs the exact payload for Tenant B:
          - Strips Tenant A ephemeral metadata (`id`, `lastModifiedTime`, etc.).
          - Translates all referenced object names into Tenant B's live IDs.
          - Preserves exact Rule `order` and `rank` (defaulting `rank` to 7 if omitted on ordered rules).
        """
        payload: Dict[str, Any] = {}
        notes: List[str] = []
        resource_ignore = set(meta.get("ignore_fields", []))
        ref_fields = meta.get("reference_fields", {})

        for k, v in raw_source.items():
            if k in self.global_strip_on_create or k in resource_ignore:
                continue
            payload[k] = copy.deepcopy(v)

        # Ensure ordered policy rules explicitly preserve `order` and `rank` (Admin Rank 0-7)
        if meta.get("ordered", False):
            payload["order"] = raw_source.get("order", 1)
            payload["rank"] = raw_source.get("rank", 7)

        # Translate foreign-key references into Tenant B IDs
        for field_name, ref_spec in ref_fields.items():
            if field_name not in payload or payload[field_name] in (None, [], {}):
                continue

            target_res = ref_spec.get("target_resource", "")
            ref_format = ref_spec.get("format", "id_name_dict_list")
            is_identity = ref_spec.get("is_identity", False)

            a_lookup = a_id_to_name.get(target_res, {})
            b_lookup = b_name_to_id.get(target_res, {})

            if ref_format == "id_name_dict_list" and isinstance(payload[field_name], list):
                remapped_list = []
                for entry in payload[field_name]:
                    obj_id_a = entry.get("id") if isinstance(entry, dict) else entry
                    canonical_name = (
                        a_lookup.get(obj_id_a)
                        or a_lookup.get(str(obj_id_a))
                        or (entry.get("name") if isinstance(entry, dict) else str(entry))
                    )
                    target_b_id = b_lookup.get(canonical_name)
                    if target_b_id is not None:
                        remapped_list.append({"id": target_b_id, "name": canonical_name})
                    elif is_identity:
                        if missing_identity_policy == "skip_rule":
                            notes.append(
                                f"Skipped because SCIM {target_res[:-1]} '{canonical_name}' is missing in Tenant B"
                            )
                            return payload, True, notes
                        notes.append(f"Omitted missing SCIM {target_res[:-1]} '{canonical_name}'")
                    else:
                        raise ValueError(
                            f"Unresolved dependency: {target_res} '{canonical_name}' does not exist in Tenant B yet."
                        )

                if remapped_list:
                    payload[field_name] = remapped_list
                else:
                    payload.pop(field_name, None)

            elif ref_format == "scalar_id":
                val = payload[field_name]
                canonical_name = a_lookup.get(val) or a_lookup.get(str(val)) or str(val)
                target_b_id = b_lookup.get(canonical_name)
                if target_b_id is not None:
                    payload[field_name] = target_b_id
                else:
                    raise ValueError(
                        f"Unresolved parent dependency: {target_res} '{canonical_name}' not found in Tenant B."
                    )

            elif ref_format == "string_or_id_list" and isinstance(payload[field_name], list):
                remapped_cats = []
                for item in payload[field_name]:
                    raw_val = item.get("id") if isinstance(item, dict) else item
                    canonical_name = (
                        a_lookup.get(raw_val)
                        or a_lookup.get(str(raw_val))
                        or (item.get("configuredName") if isinstance(item, dict) else str(raw_val))
                    )
                    # URL Filtering & SSL rules in ZIA reference URL Category IDs (e.g. "CUSTOM_09" or "CORPORATE_MARKETING")
                    target_b_id = b_lookup.get(canonical_name, canonical_name)
                    remapped_cats.append(target_b_id)
                payload[field_name] = remapped_cats

            elif ref_format == "dlp_engine_expression" and isinstance(payload[field_name], str):
                expr = payload[field_name]

                def _remap_dlp_dict_id(match: re.Match) -> str:
                    a_dict_id = match.group(1)
                    dict_name = (
                        a_lookup.get(a_dict_id)
                        or a_lookup.get(int(a_dict_id))
                    )
                    if not dict_name:
                        return match.group(0)
                    b_dict_id = b_lookup.get(dict_name)
                    if b_dict_id is None:
                        raise ValueError(
                            f"DLP Engine references DLP Dictionary '{dict_name}' (D{a_dict_id}) which is missing in Tenant B."
                        )
                    return f"D{b_dict_id}"

                payload[field_name] = re.sub(r"\bD(\d+)\b", _remap_dlp_dict_id, expr)

        return payload, False, notes

    @staticmethod
    def _extract_referenced_names(
        raw_field_value: Any,
        ref_spec: Dict[str, Any],
        a_target_id_to_name: Dict[Any, str],
    ) -> List[str]:
        if not raw_field_value:
            return []
        ref_format = ref_spec.get("format", "id_name_dict_list")

        if ref_format == "id_name_dict_list" and isinstance(raw_field_value, list):
            names = []
            for entry in raw_field_value:
                if isinstance(entry, dict):
                    obj_id = entry.get("id")
                    name = (
                        a_target_id_to_name.get(obj_id)
                        or a_target_id_to_name.get(str(obj_id))
                        or entry.get("name")
                        or entry.get("configuredName")
                    )
                    if name:
                        names.append(str(name))
            return names

        if ref_format == "string_or_id_list" and isinstance(raw_field_value, list):
            names = []
            for entry in raw_field_value:
                raw_id = entry.get("id") if isinstance(entry, dict) else entry
                name = (
                    a_target_id_to_name.get(raw_id)
                    or a_target_id_to_name.get(str(raw_id))
                    or str(raw_id)
                )
                names.append(str(name))
            return names

        if ref_format == "dlp_engine_expression" and isinstance(raw_field_value, str):
            names = []
            for match in re.finditer(r"\bD(\d+)\b", raw_field_value):
                d_id = match.group(1)
                d_name = a_target_id_to_name.get(d_id) or a_target_id_to_name.get(int(d_id))
                if d_name:
                    names.append(str(d_name))
            return names

        return []

    # ==========================================================================
    # 4. SDK + REST EXECUTION & DEMO SANDBOX STATE MUTATION
    # ==========================================================================

    def _api_create_object(
        self,
        adapter: ZIASessionAdapter,
        res_key: str,
        meta: Dict[str, Any],
        payload: Dict[str, Any],
        demo_state_store: Optional[Dict[str, List[Dict[str, Any]]]],
    ) -> Dict[str, Any]:
        if adapter.use_mock_demo:
            return self._mutate_demo_create(res_key, meta, payload, demo_state_store)

        rest_endpoint = meta.get("rest_endpoint", "")
        return adapter.rest_post(rest_endpoint, payload)

    def _api_update_object(
        self,
        adapter: ZIASessionAdapter,
        res_key: str,
        meta: Dict[str, Any],
        target_id: Any,
        payload: Dict[str, Any],
        demo_state_store: Optional[Dict[str, List[Dict[str, Any]]]],
    ) -> Dict[str, Any]:
        if adapter.use_mock_demo:
            return self._mutate_demo_update(res_key, meta, target_id, payload, demo_state_store)

        rest_endpoint = meta.get("rest_endpoint", "")
        return adapter.rest_put(f"{rest_endpoint}/{target_id}", payload)

    def _api_delete_object(
        self,
        adapter: ZIASessionAdapter,
        res_key: str,
        meta: Dict[str, Any],
        target_id: Any,
        obj_name: str,
        demo_state_store: Optional[Dict[str, List[Dict[str, Any]]]],
    ) -> bool:
        if adapter.use_mock_demo:
            return self._mutate_demo_delete(res_key, meta, target_id, obj_name, demo_state_store)

        rest_endpoint = meta.get("rest_endpoint", "")
        return adapter.rest_delete(f"{rest_endpoint}/{target_id}")

    # ==========================================================================
    # 5. DETERMINISTIC DEMO SANDBOX MUTATORS (FOR OFFLINE END-TO-END TESTING)
    # ==========================================================================

    def _mutate_demo_create(
        self,
        res_key: str,
        meta: Dict[str, Any],
        payload: Dict[str, Any],
        demo_state_store: Optional[Dict[str, List[Dict[str, Any]]]],
    ) -> Dict[str, Any]:
        new_obj = copy.deepcopy(payload)
        if res_key == "url_categories":
            new_obj["id"] = f"CUSTOM_{int(time.time() * 1000) % 900 + 100}"
        else:
            new_obj["id"] = int(time.time() * 1000) % 90000 + 10000

        if demo_state_store is not None:
            items = demo_state_store.setdefault(res_key, [])
            # If ordered policy rule, shift down existing rules with order >= new_obj['order']
            if meta.get("ordered", False) and "order" in new_obj:
                insert_order = int(new_obj["order"])
                for existing in items:
                    if int(existing.get("order", 999)) >= insert_order:
                        existing["order"] = int(existing.get("order", 1)) + 1
            items.append(new_obj)
            if meta.get("ordered", False):
                items.sort(key=lambda r: int(r.get("order", 999)))

        return new_obj

    def _mutate_demo_update(
        self,
        res_key: str,
        meta: Dict[str, Any],
        target_id: Any,
        payload: Dict[str, Any],
        demo_state_store: Optional[Dict[str, List[Dict[str, Any]]]],
    ) -> Dict[str, Any]:
        updated = copy.deepcopy(payload)
        updated["id"] = target_id
        if demo_state_store is not None:
            items = demo_state_store.setdefault(res_key, [])
            match_key = meta.get("match_key", "name")
            replaced = False
            for idx, existing in enumerate(items):
                if existing.get("id") == target_id or existing.get(match_key) == updated.get(match_key):
                    items[idx] = updated
                    replaced = True
                    break
            if not replaced:
                items.append(updated)
            if meta.get("ordered", False):
                items.sort(key=lambda r: int(r.get("order", 999)))
        return updated

    def _mutate_demo_delete(
        self,
        res_key: str,
        meta: Dict[str, Any],
        target_id: Any,
        obj_name: str,
        demo_state_store: Optional[Dict[str, List[Dict[str, Any]]]],
    ) -> bool:
        if demo_state_store is not None:
            items = demo_state_store.get(res_key, [])
            match_key = meta.get("match_key", "name")
            demo_state_store[res_key] = [
                existing
                for existing in items
                if existing.get("id") != target_id and existing.get(match_key) != obj_name
            ]
        return True
