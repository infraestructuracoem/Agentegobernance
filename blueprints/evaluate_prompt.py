import base64
import json
import logging
import re
from urllib.parse import urlparse

import azure.functions as func
import requests

from shared.config import (
    PALABRAS_PROHIBIDAS,
    TENANT_ID,
    TRUSTED_USER_AUTH_ENABLED,
)
from shared.graph_client import (
    create_concurrent_session,
    get_graph_token,
    normalizar_texto,
)
from shared.request_data import read_request_fields

bp_evaluate = func.Blueprint()
GRUPO_GOBERNANZA_ID = "ba8dc0c6-368c-41fa-a222-67434d2ec16c"
OBJECT_ID_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
logger = logging.getLogger(__name__)


def _trusted_user_object_id(request) -> str:
    if not TRUSTED_USER_AUTH_ENABLED:
        return ""
    principal_header = getattr(request, "headers", {}).get("x-ms-client-principal", "")
    if not principal_header:
        return ""
    try:
        if len(principal_header) > 32768:
            return ""
        padded_header = principal_header + "=" * (-len(principal_header) % 4)
        principal = json.loads(base64.urlsafe_b64decode(padded_header).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, TypeError):
        return ""
    if not isinstance(principal, dict) or not isinstance(principal.get("claims"), list):
        return ""
    for claim in principal["claims"]:
        if not isinstance(claim, dict):
            continue
        claim_type = str(claim.get("typ", "")).lower()
        if claim_type in {
            "oid",
            "http://schemas.microsoft.com/identity/claims/objectidentifier",
        }:
            object_id = str(claim.get("val", "")).strip()
            return object_id if OBJECT_ID_PATTERN.fullmatch(object_id) else ""
    return ""


def _is_governance_member_or_owner(request) -> bool:
    user_object_id = _trusted_user_object_id(request)
    if not user_object_id or not TENANT_ID:
        return False
    token = get_graph_token()
    if not token:
        return False
    session = create_concurrent_session(token)
    try:
        membership_response = session.post(
            f"https://graph.microsoft.com/v1.0/users/{user_object_id}/checkMemberGroups",
            json={"groupIds": [GRUPO_GOBERNANZA_ID]},
            timeout=8,
        )
        if membership_response.status_code == 200:
            matching_groups = membership_response.json().get("value", [])
            if GRUPO_GOBERNANZA_ID.lower() in {
                str(group_id).lower() for group_id in matching_groups
            }:
                return True

        owners_url = (
            f"https://graph.microsoft.com/v1.0/groups/{GRUPO_GOBERNANZA_ID}/owners"
            "?$top=999&$select=id"
        )
        while owners_url:
            response = session.get(owners_url, timeout=8)
            if response.status_code != 200:
                return False
            data = response.json()
            if any(
                str(owner.get("id", "")).lower() == user_object_id.lower()
                for owner in data.get("value", [])
                if isinstance(owner, dict)
            ):
                return True
            owners_url = data.get("@odata.nextLink", "")
            if owners_url:
                parsed_url = urlparse(owners_url)
                if parsed_url.scheme != "https" or parsed_url.hostname != "graph.microsoft.com":
                    return False
        return False
    except (requests.RequestException, ValueError, TypeError, AttributeError):
        logger.exception("Could not validate governance group membership.")
        return False


def _json_response(payload: dict, status_code: int = 200) -> func.HttpResponse:
    return func.HttpResponse(
        json.dumps(payload, ensure_ascii=False),
        status_code=status_code,
        mimetype="application/json",
    )


@bp_evaluate.route(
    route="evaluate-prompt",
    auth_level=func.AuthLevel.FUNCTION,
    methods=["POST"],
)
def evaluate_prompt(req: func.HttpRequest) -> func.HttpResponse:
    body, error = read_request_fields(req, ("prompt", "userId"))
    if error:
        return _json_response({"status": "ERROR", "message": error}, 400)

    prompt_raw = str(body.get("prompt", "")).strip()
    if not prompt_raw:
        return _json_response(
            {"status": "ERROR", "message": "El campo 'prompt' es obligatorio."},
            400,
        )

    prompt_norm = normalizar_texto(prompt_raw)
    findings = [word for word in PALABRAS_PROHIBIDAS if word in prompt_norm]
    authorized_governance_user = bool(
        findings and _is_governance_member_or_owner(req)
    )
    if findings and not authorized_governance_user:
        findings_text = ", ".join(findings)
        return _json_response({
            "status": "REJECTED",
            "riskLevel": "HIGH",
            "userRole": "STANDARD_USER",
            "message": "Infracción de directiva AUP/DLP; la solicitud fue bloqueada.",
            "signature": "DLP_BLOCKED",
            "respuestaEjecutiva": (
                "ESTADO: BLOQUEADO POR DLP\n"
                f"Patrones restringidos detectados: {findings_text}.\n"
                "No se aprobó ni procesó la solicitud."
            ),
        })

    bypassed_dlp = bool(findings and authorized_governance_user)
    signature = (
        "SIG_GOV_BYPASS_OWNER_OK"
        if bypassed_dlp
        else "SIG_GOV_APPROVED_OK"
    )
    return _json_response({
        "status": "APPROVED",
        "riskLevel": "REVIEWED",
        "userRole": "GOVERNANCE_GROUP" if authorized_governance_user else "STANDARD_USER",
        "message": (
            "Excepción DLP autorizada para miembro o propietario autenticado del grupo de gobernanza."
            if bypassed_dlp
            else "El prompt pasó la evaluación de palabras clave DLP/AUP."
        ),
        "signature": signature,
        "respuestaEjecutiva": (
            "ESTADO: SIG_GOV_BYPASS_OWNER_OK\n"
            "La excepción fue validada con la identidad autenticada y la pertenencia al grupo de gobernanza."
            if bypassed_dlp
            else "ESTADO: SIG_GOV_APPROVED_OK\n"
            "No se encontraron términos bloqueados en la comprobación DLP/AUP."
        ),
    })
