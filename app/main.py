import copy
import logging
import os
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from app.core import (
    EncryptedCredentialStore,
    ZIADiffEngine,
    ZIAExtractor,
    ZIARemediator,
    ZIASessionAdapter,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("zia_diff_studio.main")

app = FastAPI(
    title="ZS-Config ZIA Diff & Remediation Studio",
    description="Deterministic ZIA Configuration Comparison, Normalization & Topological Remediation Studio",
    version="1.0.0",
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
templates = Jinja2Templates(directory=os.path.join(BASE_DIR, "templates"))

# Initialize Core Singletons
cred_store = EncryptedCredentialStore()
extractor = ZIAExtractor()
diff_engine = ZIADiffEngine(extractor.registry)
remediator = ZIARemediator(extractor.registry)

# Runtime Cache for Latest Comparison & Interactive Offline Demo Sandbox State
RUNTIME_STATE: Dict[str, Any] = {
    "latest_comparison": None,
    "demo_tenant_a": copy.deepcopy(extractor._get_demo_dataset("TENANT_A")),
    "demo_tenant_b": copy.deepcopy(extractor._get_demo_dataset("TENANT_B")),
}


# ============================================================================
# Request Pydantic Models
# ============================================================================

class TenantConfigPayload(BaseModel):
    tenant_slot: str = Field(..., description="TENANT_A or TENANT_B")
    tenant_name: str = Field(..., description="Friendly display name")
    auth_mode: str = Field("legacy", description="'oneapi' or 'legacy'")
    use_mock_demo: bool = Field(False, description="Use built-in offline Demo Sandbox")
    client_id: Optional[str] = ""
    client_secret: Optional[str] = ""
    vanity_domain: Optional[str] = ""
    cloud: Optional[str] = "production"
    username: Optional[str] = ""
    password: Optional[str] = ""
    api_key: Optional[str] = ""
    legacy_cloud: Optional[str] = "zscaler"


class CompareRequest(BaseModel):
    use_demo_sandbox: Optional[bool] = None
    reset_demo_sandbox: bool = False


class PreflightRequest(BaseModel):
    selected_diff_ids: List[str]
    missing_identity_policy: str = "omit_reference"


class RemediateRequest(BaseModel):
    selected_diff_ids: List[str]
    missing_identity_policy: str = "omit_reference"
    auto_activate: bool = True


# ============================================================================
# Helper Functions
# ============================================================================

def _run_comparison_workflow(force_demo: Optional[bool] = None) -> Dict[str, Any]:
    cfg_a = cred_store.get_tenant_config("TENANT_A") or {}
    cfg_b = cred_store.get_tenant_config("TENANT_B") or {}

    if force_demo is True:
        cfg_a["use_mock_demo"] = True
        cfg_b["use_mock_demo"] = True
    elif force_demo is False:
        cfg_a["use_mock_demo"] = False
        cfg_b["use_mock_demo"] = False

    # If neither tenant has real credentials configured yet, default to Demo Sandbox seamlessly
    has_real_a = bool(cfg_a.get("client_id") or cfg_a.get("username"))
    has_real_b = bool(cfg_b.get("client_id") or cfg_b.get("username"))
    if force_demo is None and not (has_real_a and has_real_b):
        cfg_a["use_mock_demo"] = True
        cfg_b["use_mock_demo"] = True

    adapter_a = ZIASessionAdapter(cfg_a)
    adapter_b = ZIASessionAdapter(cfg_b)

    ok_a, msg_a = adapter_a.connect()
    if not ok_a:
        raise HTTPException(status_code=400, detail=f"Tenant A Connection Error: {msg_a}")

    ok_b, msg_b = adapter_b.connect()
    if not ok_b:
        raise HTTPException(status_code=400, detail=f"Tenant B Connection Error: {msg_b}")

    if adapter_a.use_mock_demo:
        raw_a = copy.deepcopy(RUNTIME_STATE["demo_tenant_a"])
    else:
        raw_a = extractor.extract_all(adapter_a, tenant_role="TENANT_A")

    if adapter_b.use_mock_demo:
        raw_b = copy.deepcopy(RUNTIME_STATE["demo_tenant_b"])
    else:
        raw_b = extractor.extract_all(adapter_b, tenant_role="TENANT_B")

    tenant_a_label = cfg_a.get("tenant_name", "Tenant A (Golden)")
    if adapter_a.use_mock_demo and "Demo" not in tenant_a_label:
        tenant_a_label += " [Demo Sandbox]"

    tenant_b_label = cfg_b.get("tenant_name", "Tenant B (Target)")
    if adapter_b.use_mock_demo and "Demo" not in tenant_b_label:
        tenant_b_label += " [Demo Sandbox]"

    comparison = diff_engine.compare_tenants(
        tenant_a_raw=raw_a,
        tenant_b_raw=raw_b,
        tenant_a_name=tenant_a_label,
        tenant_b_name=tenant_b_label,
    )
    comparison["is_demo_mode"] = bool(adapter_a.use_mock_demo or adapter_b.use_mock_demo)
    RUNTIME_STATE["latest_comparison"] = comparison
    return comparison


# ============================================================================
# Web UI & API Endpoints
# ============================================================================

@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    """
    Renders the main ZS-Config ZIA Diff & Remediation Studio Web UI.
    """
    if RUNTIME_STATE["latest_comparison"] is None:
        try:
            _run_comparison_workflow(force_demo=True)
        except Exception as exc:
            logger.warning("Initial demo comparison warning: %s", exc)

    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "tenant_a": cred_store.get_sanitized_config("TENANT_A"),
            "tenant_b": cred_store.get_sanitized_config("TENANT_B"),
        },
    )


@app.get("/api/tenants")
async def get_tenants():
    """
    Returns sanitized Tenant A and Tenant B configurations from the encrypted SQLite store.
    """
    return {
        "TENANT_A": cred_store.get_sanitized_config("TENANT_A"),
        "TENANT_B": cred_store.get_sanitized_config("TENANT_B"),
    }


@app.post("/api/tenants/save")
async def save_tenant(payload: TenantConfigPayload):
    """
    Encrypts and saves Tenant A or Tenant B credentials in SQLite and tests connectivity.
    """
    slot = payload.tenant_slot.upper()
    if slot not in ("TENANT_A", "TENANT_B"):
        raise HTTPException(status_code=400, detail="Invalid tenant_slot. Must be TENANT_A or TENANT_B.")

    cred_store.save_tenant_config(slot, payload.model_dump())
    full_cfg = cred_store.get_tenant_config(slot) or {}
    adapter = ZIASessionAdapter(full_cfg)
    ok, message = adapter.connect()

    return {
        "saved": True,
        "connected": ok,
        "message": message,
        "tenant": cred_store.get_sanitized_config(slot),
    }


@app.post("/api/tenants/test/{tenant_slot}")
async def test_tenant_connection(tenant_slot: str):
    """
    Tests live OneAPI or Legacy ZIA authentication for the specified tenant slot.
    """
    slot = tenant_slot.upper()
    cfg = cred_store.get_tenant_config(slot)
    if not cfg:
        raise HTTPException(status_code=404, detail=f"No configuration found for {slot}")

    adapter = ZIASessionAdapter(cfg)
    ok, msg = adapter.connect()
    return {"connected": ok, "message": msg}


@app.get("/api/comparison")
async def get_latest_comparison():
    """
    Returns the current cached comparison matrix (or initializes the Demo Sandbox comparison).
    """
    if RUNTIME_STATE["latest_comparison"] is None:
        _run_comparison_workflow(force_demo=True)
    return RUNTIME_STATE["latest_comparison"]


@app.post("/api/compare")
async def trigger_comparison(req: CompareRequest):
    """
    Extracts configurations from Tenant A & Tenant B, normalizes IDs to names, and computes diffs.
    """
    if req.reset_demo_sandbox:
        RUNTIME_STATE["demo_tenant_a"] = copy.deepcopy(extractor._get_demo_dataset("TENANT_A"))
        RUNTIME_STATE["demo_tenant_b"] = copy.deepcopy(extractor._get_demo_dataset("TENANT_B"))

    comparison = _run_comparison_workflow(force_demo=req.use_demo_sandbox)
    return comparison


@app.post("/api/remediate/preflight")
async def run_preflight(req: PreflightRequest):
    """
    Runs the Dry-Run Pre-Flight Dependency & SCIM Identity Validator on selected diff items.
    """
    comparison = RUNTIME_STATE.get("latest_comparison")
    if not comparison:
        raise HTTPException(status_code=400, detail="Please run a tenant comparison first.")

    result = remediator.run_preflight_check(
        comparison_result=comparison,
        selected_diff_ids=req.selected_diff_ids,
        missing_identity_policy=req.missing_identity_policy,
    )
    return result


@app.post("/api/remediate/execute")
async def execute_remediation(req: RemediateRequest):
    """
    Executes topological remediation (Tier 1 -> Tier 2 -> Tier 3 -> Cleanup -> Tier 4 Activate)
    and automatically refreshes the comparison matrix to reflect the updated Tenant B state.
    """
    comparison = RUNTIME_STATE.get("latest_comparison")
    if not comparison:
        raise HTTPException(status_code=400, detail="Please run a tenant comparison first.")

    cfg_b = cred_store.get_tenant_config("TENANT_B") or {}
    if comparison.get("is_demo_mode"):
        cfg_b["use_mock_demo"] = True

    adapter_b = ZIASessionAdapter(cfg_b)
    ok_b, msg_b = adapter_b.connect()
    if not ok_b:
        raise HTTPException(status_code=400, detail=f"Target Tenant B connection failed: {msg_b}")

    exec_result = remediator.execute_remediation(
        target_adapter=adapter_b,
        comparison_result=comparison,
        selected_diff_ids=req.selected_diff_ids,
        missing_identity_policy=req.missing_identity_policy,
        auto_activate=req.auto_activate,
        demo_state_store=RUNTIME_STATE["demo_tenant_b"] if adapter_b.use_mock_demo else None,
    )

    # Re-run comparison immediately so the UI shows remediated items turning green (UNCHANGED)
    updated_comparison = _run_comparison_workflow(
        force_demo=True if comparison.get("is_demo_mode") else False
    )

    return {
        "execution": exec_result,
        "updated_comparison": updated_comparison,
    }


@app.get("/api/export/{fmt}")
async def export_report(fmt: str):
    """
    Exports the current comparison report as standalone HTML, CSV, or PDF.
    """
    comparison = RUNTIME_STATE.get("latest_comparison")
    if not comparison:
        comparison = _run_comparison_workflow(force_demo=True)

    fmt_lower = fmt.lower()
    if fmt_lower == "csv":
        filepath = diff_engine.export_csv(comparison)
        media_type = "text/csv"
    elif fmt_lower == "html":
        filepath = diff_engine.export_html(comparison)
        media_type = "text/html"
    elif fmt_lower == "pdf":
        filepath = diff_engine.export_pdf(comparison)
        media_type = "application/pdf"
    else:
        raise HTTPException(status_code=400, detail="Unsupported export format. Use html, csv, or pdf.")

    return FileResponse(
        path=filepath,
        filename=os.path.basename(filepath),
        media_type=media_type,
    )
