import csv
import os
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

import azure.functions as func
import requests

from shared.config import PERMISOS_ALTO_IMPACTO, TENANT_ID, UMBRAL_RIESGO_ALTO
from shared.enterprise_sources import (
    fetch_azure_ai_resources,
    fetch_defender_cloud_apps,
    map_azure_resource_to_inventory,
)
from shared.graph_client import create_concurrent_session, get_graph_token, normalizar_texto

GRAPH_ROOT = "https://graph.microsoft.com"
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
GRAPH_RESOURCE_URL = (
    f"{GRAPH_ROOT}/v1.0/servicePrincipals"
    f"?$filter=appId eq '{GRAPH_APP_ID}'&$select=id,appId,appRoles"
)
CATALOG_URL = f"{GRAPH_ROOT}/beta/copilot/admin/catalog/packages?$top=999"
SERVICE_PRINCIPALS_URL = (
    f"{GRAPH_ROOT}/v1.0/servicePrincipals"
    "?$filter=servicePrincipalType eq 'Application'&$top=999"
    "&$select=id,displayName,description,appId,appOwnerOrganizationId,tags,"
    "accountEnabled,publisherName,verifiedPublisher,createdDateTime"
)
APPLICATIONS_URL = (
    f"{GRAPH_ROOT}/v1.0/applications?$top=999"
    "&$select=id,displayName,description,appId,tags,publisherDomain,"
    "verifiedPublisher,signInAudience,createdDateTime,requiredResourceAccess"
)
GRANTS_URL = (
    f"{GRAPH_ROOT}/v1.0/oauth2PermissionGrants?$top=999"
    "&$select=id,clientId,resourceId,consentType,principalId,scope"
)

GENERIC_SEARCH_FILTERS = {
    "agentes en riesgo": "riesgo",
    "en riesgo": "riesgo",
    "riesgo": "riesgo",
    "riesgos": "riesgo",
    "todos": "all",
    "todo": "all",
    "todas": "all",
    "all": "all",
    "auditoria": "all",
    "auditoria de agentes": "all",
    "inventario": "all",
    "inventario total": "all",
    "todos los agentes": "all",
    "no administrados": "no_administrados",
    "sin propietario": "sin_propietario",
}

INDICIOS_IA = (
    "artificial intelligence", "inteligencia artificial", "machine learning",
    "azure openai", "openai", "chatgpt", "copilot", "generative ai",
    "generative", "generativa", "foundation model", "large language model",
    "llm", "gpt", "claude", "gemini", "vertex ai", "perplexity", "hugging face",
    "huggingface", "mistral", "deepseek", "cognitive services", "ai foundry",
    "azure machine learning", "ai agent", "ai-agent", "agente ia", "agente ai",
    "ai assistant", "ai-assistant",
)
INDICIOS_IA_DEBILES = ("agent", "agente", "assistant", "asistente", "chatbot", "bot")
GRAPH_CRITICAL_PERMISSIONS = (
    "mail.", "files.", "directory.", "sites.", "rolemanagement",
    "user.read.all", "user.readwrite", "application.readwrite",
    "approleassignment", "full_access_as_user",
)


def _marcar_clasificacion_ia(item: dict) -> dict:
    text = normalizar_texto(" ".join(
        str(item.get(field, ""))
        for field in ("nombre", "plataforma", "descripcion", "tipoRecurso")
    ))
    strong_matches = [
        indicator for indicator in INDICIOS_IA
        if normalizar_texto(indicator) in text
    ]
    weak_matches = [
        indicator for indicator in INDICIOS_IA_DEBILES
        if indicator in text
    ]
    item["esPosibleIA"] = bool(
        item.get("esPosibleIA") or strong_matches or weak_matches
    )
    item["indiciosIA"] = strong_matches or weak_matches
    item["confianzaDeteccion"] = (
        "ALTA" if strong_matches else ("BAJA (nombre o descripción)" if weak_matches else "SIN INDICIOS")
    )
    return item


def _cargar_snapshot_defender() -> dict[str, int]:
    path = os.path.join(
        os.path.dirname(os.path.dirname(__file__)),
        "shared",
        "defender_snapshot.csv",
    )
    scores = {}
    try:
        with open(path, "r", encoding="utf-8-sig", newline="") as snapshot_file:
            for row in csv.DictReader(snapshot_file):
                name = normalizar_texto(row.get("Nombre para mostrar", ""))
                if not name:
                    continue
                try:
                    score = int(row.get("Puntuación de riesgo", ""))
                except (TypeError, ValueError):
                    continue
                scores[name] = max(scores.get(name, 0), max(0, min(score, 100)))
    except (OSError, csv.Error):
        return {}
    return scores


def _score_defender(nombre: str, snapshot: dict) -> int | None:
    return snapshot.get(normalizar_texto(nombre))


def _graph_next_url(next_link: str) -> str:
    parsed = urlparse(next_link)
    if parsed.scheme != "https" or parsed.hostname != "graph.microsoft.com":
        raise ValueError("Microsoft Graph devolvió un enlace de paginación no permitido.")
    return next_link


def _fetch_all_pages(session, url: str) -> tuple[list[dict], dict]:
    records = []
    complete = True
    detail = ""
    while url:
        try:
            response = session.get(_graph_next_url(url), timeout=15)
            if response.status_code != 200:
                complete = False
                detail = f"Microsoft Graph respondió HTTP {response.status_code}."
                break
            data = response.json()
            page = data.get("value", [])
            if not isinstance(page, list):
                complete = False
                detail = "Microsoft Graph devolvió un formato de página inesperado."
                break
            records.extend(item for item in page if isinstance(item, dict))
            next_link = data.get("@odata.nextLink")
            url = _graph_next_url(next_link) if next_link else ""
        except (requests.RequestException, ValueError, TypeError, AttributeError) as ex:
            complete = False
            detail = str(ex)[:250]
            break
    return records, {
        "estado": "COMPLETA" if complete else ("PARCIAL" if records else "ERROR"),
        "registros": len(records),
        "detalle": detail,
    }


def _relative_graph_url(url: str) -> str:
    parsed = urlparse(_graph_next_url(url))
    path = parsed.path
    if path.startswith("/v1.0/"):
        path = path[len("/v1.0"):]
    elif path.startswith("/beta/"):
        path = path[len("/beta"):]
    return f"{path}?{parsed.query}" if parsed.query else path


def _fetch_batched_relationships(session, pending: list[tuple[str, str]]) -> tuple[dict, bool]:
    results = defaultdict(list)
    complete = True

    def fetch_batch(batch):
        requests_body = []
        request_map = {}
        for parent_key, relative_url in batch:
            request_id = str(len(requests_body))
            request_map[request_id] = parent_key
            requests_body.append({
                "id": request_id,
                "method": "GET",
                "url": relative_url,
            })
        try:
            response = session.post(
                f"{GRAPH_ROOT}/v1.0/$batch",
                json={"requests": requests_body},
                timeout=15,
            )
            if response.status_code != 200:
                return [], False
            data = response.json()
            items = data.get("responses", [])
            if not isinstance(items, list):
                return [], False
            return [(request_map, item) for item in items if isinstance(item, dict)], True
        except (requests.RequestException, ValueError, TypeError, AttributeError):
            return [], False

    while pending:
        batches = [pending[index:index + 20] for index in range(0, len(pending), 20)]
        pending = []
        if not batches:
            break
        with ThreadPoolExecutor(max_workers=min(5, len(batches))) as executor:
            batch_results = list(executor.map(fetch_batch, batches))
        for batch, (responses, batch_ok) in zip(batches, batch_results):
            complete = complete and batch_ok
            if not batch_ok:
                continue
            response_map = {}
            for item_map, item in responses:
                response_map.update({
                    request_id: item
                    for request_id, parent_key in item_map.items()
                    if request_id == item.get("id")
                })
            for index, (parent_key, _) in enumerate(batch):
                item = response_map.get(str(index))
                if not item or item.get("status") != 200:
                    complete = False
                    continue
                body = item.get("body")
                if not isinstance(body, dict) or not isinstance(body.get("value", []), list):
                    complete = False
                    continue
                results[parent_key].extend(
                    entry for entry in body.get("value", []) if isinstance(entry, dict)
                )
                next_link = body.get("@odata.nextLink")
                if next_link:
                    try:
                        pending.append((parent_key, _relative_graph_url(next_link)))
                    except ValueError:
                        complete = False
    return dict(results), complete


def _fetch_app_role_assignments(session, service_principals: list[dict]) -> tuple[dict, bool]:
    pending = []
    for service_principal in service_principals:
        principal_id = str(service_principal.get("id", "")).strip()
        if principal_id:
            pending.append((
                principal_id.lower(),
                f"/servicePrincipals/{principal_id}/appRoleAssignments?$top=999",
            ))
    return _fetch_batched_relationships(session, pending)


def _fetch_owners(
    session,
    service_principals: list[dict],
    applications: list[dict],
) -> tuple[dict, bool]:
    pending = []
    for item in service_principals:
        object_id = str(item.get("id", "")).strip()
        if object_id:
            pending.append((
                f"servicePrincipal:{object_id.lower()}",
                f"/servicePrincipals/{object_id}/owners?$top=999&$select=id",
            ))
    for item in applications:
        object_id = str(item.get("id", "")).strip()
        if object_id:
            pending.append((
                f"application:{object_id.lower()}",
                f"/applications/{object_id}/owners?$top=999&$select=id",
            ))
    owners, complete = _fetch_batched_relationships(session, pending)
    return {
        key: {str(owner.get("id", "")).lower() for owner in values if owner.get("id")}
        for key, values in owners.items()
    }, complete


def _clasificar_plataforma(nombre: str, publisher: str, tags: list) -> str:
    normalized_name = normalizar_texto(nombre)
    normalized_publisher = normalizar_texto(publisher)
    normalized_tags = {normalizar_texto(str(tag)) for tag in tags}
    if "agentbuilder" in normalized_tags or "agent builder" in normalized_name:
        return "Agent Builder"
    if "pva legacy" in normalized_name or "copilot studio heredado" in normalized_name:
        return "Copilot Studio heredado"
    if "copilot" in normalized_name or "power virtual agents" in normalized_name:
        return "Copilot Studio"
    if "agents toolkit" in normalized_name or "teams toolkit" in normalized_name:
        return "Agents Toolkit"
    if "sharepoint" in normalized_name or "spo" in normalized_tags:
        return "SharePoint"
    if "foundry" in normalized_name or "palantir" in normalized_name:
        return "Foundry"
    if "microsoft" in normalized_publisher or "microsoft" in normalized_name:
        return "Microsoft"
    if "bot" in normalized_name or "aiagent" in normalized_tags:
        return "Terceros"
    return "Otros"


def _has_critical_permission(permissions: list[str]) -> bool:
    critical_names = {normalizar_texto(value) for value in PERMISOS_ALTO_IMPACTO}
    for permission in permissions:
        normalized = normalizar_texto(permission)
        if normalized in critical_names:
            return True
        if any(normalized.startswith(prefix) for prefix in GRAPH_CRITICAL_PERMISSIONS):
            return True
    return False


def _apply_risk_score(item: dict, snapshot: dict) -> None:
    publisher = str(item.get("publisherName") or "")
    publisher_is_microsoft = "microsoft" in publisher.lower()
    owner_org = str(item.get("appOwnerOrganizationId") or "").strip()
    external = bool(owner_org and TENANT_ID and owner_org.lower() != TENANT_ID.lower())
    verified = item.get("verifiedPublisher")
    verified_name = verified.get("displayName") if isinstance(verified, dict) else ""
    is_verified = bool(verified_name)
    has_oauth = bool(item.get("oauthGrants") or item.get("applicationGrants"))
    has_graph_access = bool(item.get("graphOauthGrants") or item.get("graphApplicationGrants"))
    permissions = item.get("permisos", [])
    critical = _has_critical_permission(permissions)
    score = 10
    if external and not publisher_is_microsoft:
        score += 15
    if not is_verified and not publisher_is_microsoft:
        score += 10
    if has_oauth:
        score += 12
    if has_graph_access:
        score += 13
    if critical:
        score += 15
    if item.get("tipoConsentimiento") == "Administrador" or item.get("usuariosConsentidos", 0) >= 3:
        score += 12
    if external and not is_verified and has_graph_access and critical:
        score += 11
    if external and item.get("enabled") and not has_oauth:
        score += 5
    if item.get("sinPropietario"):
        score += 15
    tags = {str(tag).strip().lower() for tag in item.get("tags", [])}
    if "highrisk" in tags:
        score += 15
    if "status:blocked" in tags:
        score += 25

    defender_score = _score_defender(item.get("nombre", ""), snapshot)
    if defender_score is not None:
        score = defender_score
    if not item.get("enabled"):
        score = min(score, 35)
    score = max(0, min(score, 100))

    item["esExterno"] = external
    item["noAdministrado"] = external
    item["editor"] = verified_name or publisher or item.get("dominioPublicador") or "N/D"
    item["puntuacionRiesgo"] = score
    item["nivelRiesgo"] = (
        "ALTO" if score > UMBRAL_RIESGO_ALTO
        else "CRITICO" if score == UMBRAL_RIESGO_ALTO
        else "MEDIO" if score >= 50
        else "BAJO"
    )
    item["enRiesgo"] = score >= UMBRAL_RIESGO_ALTO
    item["nivelPrivilegio"] = (
        "CRITICO" if critical
        else "ELEVADO" if has_graph_access
        else "ESTANDAR" if has_oauth
        else "NINGUNO"
    )


def _record_key(app_id: str, object_id: str, prefix: str = "object") -> str:
    if app_id:
        return f"app:{app_id.lower()}"
    return f"{prefix}:{object_id.lower()}"


def _normalize_filter_and_search(filtro: str, search_term: str) -> tuple[str, str]:
    normalized_filter = normalizar_texto(filtro or "all").replace(" ", "_")
    normalized_search = normalizar_texto(search_term or "")
    if normalized_search in GENERIC_SEARCH_FILTERS:
        normalized_filter = GENERIC_SEARCH_FILTERS[normalized_search]
        normalized_search = ""
    if normalized_filter in {"riesgos", "riesgosos", "criticos", "critical"}:
        normalized_filter = "riesgo"
    elif normalized_filter in {"no-administrados", "no administrados"}:
        normalized_filter = "no_administrados"
    elif normalized_filter in {"sin-propietario", "sin propietario"}:
        normalized_filter = "sin_propietario"
    return normalized_filter, normalized_search


def ejecutar_inventario_concurrente(
    filtro: str = "all",
    search_term: str = "",
    limit: int = 100,
    offset: int = 0,
) -> dict:
    del limit, offset
    started = time.monotonic()
    filtro, search_term = _normalize_filter_and_search(filtro, search_term)
    token = get_graph_token()
    if not token:
        return {"error": "Fallo de autenticación con Microsoft Graph API."}

    session = create_concurrent_session(token)
    snapshot = _cargar_snapshot_defender()
    with ThreadPoolExecutor(max_workers=4) as executor:
        catalog_future = executor.submit(_fetch_all_pages, session, CATALOG_URL)
        principals_future = executor.submit(_fetch_all_pages, session, SERVICE_PRINCIPALS_URL)
        applications_future = executor.submit(_fetch_all_pages, session, APPLICATIONS_URL)
        grants_future = executor.submit(_fetch_all_pages, session, GRANTS_URL)
        graph_resource_future = executor.submit(_fetch_all_pages, session, GRAPH_RESOURCE_URL)
        catalog, catalog_status = catalog_future.result()
        service_principals, principal_status = principals_future.result()
        applications, application_status = applications_future.result()
        grants, grants_status = grants_future.result()
        graph_resource_records, graph_resource_status = graph_resource_future.result()

    if "HTTP 403" in catalog_status.get("detalle", "") or "HTTP 404" in catalog_status.get("detalle", ""):
        catalog_status["estado"] = "PARCIAL"
        catalog_status["detalle"] = (
            "El catálogo beta no está disponible para este tenant; requiere "
            "licencia Microsoft Agent 365 y CopilotPackages.Read.All."
        )

    app_role_assignments, assignments_complete = _fetch_app_role_assignments(
        session, service_principals
    )
    owners, owners_complete = _fetch_owners(session, service_principals, applications)

    graph_service_principal = next(
        iter(graph_resource_records),
        next((
            item for item in service_principals
            if str(item.get("appId", "")).lower() == GRAPH_APP_ID
        ), {}),
    )
    graph_resource_id = str(graph_service_principal.get("id", "")).lower()
    graph_app_roles = {
        str(role.get("id", "")).lower(): str(role.get("value", ""))
        for role in graph_service_principal.get("appRoles", [])
        if isinstance(role, dict) and role.get("id")
    }

    grants_by_client = defaultdict(list)
    graph_grants_by_client = defaultdict(list)
    for grant in grants:
        client_id = str(grant.get("clientId", "")).lower()
        if not client_id:
            continue
        grants_by_client[client_id].append(grant)
        if graph_resource_id and str(grant.get("resourceId", "")).lower() == graph_resource_id:
            graph_grants_by_client[client_id].append(grant)

    principals_by_id = {
        str(item.get("id", "")).lower(): item
        for item in service_principals if item.get("id")
    }
    principals_by_app_id = {
        str(item.get("appId", "")).lower(): item
        for item in service_principals if item.get("appId")
    }
    records = {}
    record_by_app_id = {}

    def get_record(app_id: str, object_id: str, prefix: str) -> dict:
        key = _record_key(app_id, object_id, prefix)
        record = records.setdefault(key, {
            "id": object_id,
            "objectId": object_id,
            "appId": app_id,
            "nombre": "Aplicación de Entra ID",
            "descripcion": "",
            "plataforma": "Otros",
            "origen": "Microsoft Entra ID",
            "enabled": True,
            "tags": [],
            "publisherName": "",
            "verifiedPublisher": None,
            "appOwnerOrganizationId": "",
            "sinPropietario": False,
            "tipoInventario": "APLICACION",
            "registroAplicacion": False,
            "registroServicePrincipal": False,
            "registroCatalogoAgentes": False,
        })
        if app_id:
            record_by_app_id[app_id.lower()] = record
        return record

    for principal in service_principals:
        object_id = str(principal.get("id", "")).strip()
        app_id = str(principal.get("appId", "")).strip()
        if not object_id or app_id.lower() == GRAPH_APP_ID:
            continue
        record = get_record(app_id, object_id, "servicePrincipal")
        record.update({
            "id": object_id,
            "objectId": object_id,
            "nombre": str(principal.get("displayName") or "Aplicación de Entra ID"),
            "descripcion": str(principal.get("description") or record.get("descripcion", "")),
            "publisherName": str(principal.get("publisherName") or ""),
            "verifiedPublisher": principal.get("verifiedPublisher"),
            "appOwnerOrganizationId": str(principal.get("appOwnerOrganizationId") or ""),
            "enabled": bool(principal.get("accountEnabled", True)),
            "tags": list(dict.fromkeys(record.get("tags", []) + (principal.get("tags") or []))),
            "plataforma": _clasificar_plataforma(
                str(principal.get("displayName") or ""),
                str(principal.get("publisherName") or ""),
                principal.get("tags") or [],
            ),
            "origen": (
                "Externo"
                if principal.get("appOwnerOrganizationId")
                and TENANT_ID
                and str(principal.get("appOwnerOrganizationId")).lower() != TENANT_ID.lower()
                else "Microsoft Entra ID"
            ),
            "fechaCreacion": principal.get("createdDateTime"),
            "registroServicePrincipal": True,
        })

    for application in applications:
        object_id = str(application.get("id", "")).strip()
        app_id = str(application.get("appId", "")).strip()
        if not object_id:
            continue
        record = get_record(app_id, object_id, "application")
        record["applicationObjectId"] = object_id
        record["registroAplicacion"] = True
        record["descripcion"] = str(application.get("description") or record.get("descripcion", ""))
        record["fechaCreacion"] = application.get("createdDateTime") or record.get("fechaCreacion")
        record["dominioPublicador"] = application.get("publisherDomain")
        record["audienciaInicioSesion"] = application.get("signInAudience")
        record["verifiedPublisher"] = application.get("verifiedPublisher") or record.get("verifiedPublisher")
        record["tags"] = list(dict.fromkeys(record.get("tags", []) + (application.get("tags") or [])))
        required_resources = application.get("requiredResourceAccess") or []
        record["permisosConfigurados"] = sum(
            len(resource.get("resourceAccess", []))
            for resource in required_resources
            if isinstance(resource, dict) and isinstance(resource.get("resourceAccess", []), list)
        )
        if not record.get("registroServicePrincipal"):
            record["id"] = object_id
            record["objectId"] = object_id
            record["nombre"] = str(application.get("displayName") or record["nombre"])
            record["plataforma"] = "Entra ID App Registration"
            record["publisherName"] = str(application.get("publisherDomain") or "")

    for package in catalog:
        package_id = str(package.get("id", "")).strip()
        app_id = str(package.get("appId", "")).strip()
        identity_id = str(package.get("agentIdentityId", "")).strip()
        if not app_id and identity_id:
            related_principal = principals_by_id.get(identity_id.lower())
            app_id = str((related_principal or {}).get("appId", "")).strip()
        if not package_id and not app_id:
            continue
        record = get_record(app_id, package_id or identity_id, "package")
        record["registroCatalogoAgentes"] = True
        record["tipoInventario"] = "AGENTE"
        record["agentPackageId"] = package_id
        record["agentIdentityId"] = package.get("agentIdentityId")
        record["manifestId"] = package.get("manifestId")
        record["estadoCatalogo"] = package.get("state") or (
            "Blocked" if package.get("isBlocked") else "Active"
        )
        record["nombre"] = str(package.get("displayName") or record["nombre"])
        record["descripcion"] = str(
            package.get("shortDescription") or record.get("descripcion", "")
        )
        record["plataforma"] = str(
            package.get("platform") or record.get("plataforma") or "Microsoft 365"
        )
        record["tags"] = list(dict.fromkeys(record.get("tags", []) + (package.get("tags") or [])))
        if package.get("isBlocked") and "Status:Blocked" not in record["tags"]:
            record["tags"].append("Status:Blocked")
        if package.get("isBlocked") or str(record["estadoCatalogo"]).lower() in {"disabled", "blocked"}:
            record["enabled"] = False

    for record in records.values():
        principal = principals_by_app_id.get(str(record.get("appId", "")).lower())
        principal_id = str((principal or {}).get("id", "")).lower()
        delegated_grants = grants_by_client.get(principal_id, [])
        graph_delegated_grants = graph_grants_by_client.get(principal_id, [])
        app_assignments = app_role_assignments.get(principal_id, [])
        graph_app_assignments = [
            assignment for assignment in app_assignments
            if graph_resource_id
            and str(assignment.get("resourceId", "")).lower() == graph_resource_id
        ]
        scopes = {
            scope
            for grant in graph_delegated_grants
            for scope in str(grant.get("scope", "")).split()
        }
        app_role_names = {
            graph_app_roles.get(str(assignment.get("appRoleId", "")).lower(), "")
            for assignment in graph_app_assignments
        }
        permissions = sorted(permission for permission in scopes | app_role_names if permission)
        user_ids = {
            str(grant.get("principalId", "")).lower()
            for grant in graph_delegated_grants if grant.get("principalId")
        }
        consent_types = {
            str(grant.get("consentType", "")).lower()
            for grant in graph_delegated_grants
        }
        if "allprincipals" in consent_types:
            consent_type = "Administrador"
        elif len(user_ids) >= 3:
            consent_type = "Multiusuario"
        elif graph_delegated_grants:
            consent_type = "Usuario"
        else:
            consent_type = "No aplica"

        principal_owners = owners.get(f"servicePrincipal:{principal_id}", set())
        application_id = str(record.get("applicationObjectId", "")).lower()
        application_owners = owners.get(f"application:{application_id}", set())
        catalog_unowned = str(record.get("estadoCatalogo", "")).lower() in {
            "orphaned", "unowned",
        }
        owner_lookup_available = (
            f"servicePrincipal:{principal_id}" in owners
            or f"application:{application_id}" in owners
        )
        no_owners = (
            catalog_unowned
            or (
                owners_complete
                and owner_lookup_available
                and not (principal_owners | application_owners)
            )
        )

        record.update({
            "usuariosConsentidos": len(user_ids),
            "tieneConcesionesOAuthActivas": bool(delegated_grants or app_assignments),
            "tieneAccesoGraph": bool(graph_delegated_grants or graph_app_assignments),
            "tipoConsentimiento": consent_type,
            "accesoGraphAPI": "Sí" if graph_delegated_grants or graph_app_assignments else "No",
            "tipoPermiso": (
                "Delegado y aplicación" if graph_delegated_grants and graph_app_assignments
                else "Delegado" if graph_delegated_grants
                else "Aplicación" if graph_app_assignments
                else "Sin concesión Graph activa"
            ),
            "permisos": permissions,
            "permisosTexto": ", ".join(permissions) if permissions else "Sin permisos Graph concedidos",
            "sinPropietario": no_owners,
        })
        _marcar_clasificacion_ia(record)
        record["oauthGrants"] = delegated_grants
        record["graphOauthGrants"] = graph_delegated_grants
        record["applicationGrants"] = app_assignments
        record["graphApplicationGrants"] = graph_app_assignments
        _apply_risk_score(record, snapshot)
        for internal_field in (
            "oauthGrants", "graphOauthGrants", "applicationGrants", "graphApplicationGrants",
        ):
            record.pop(internal_field, None)

    with ThreadPoolExecutor(max_workers=2) as executor:
        azure_future = executor.submit(fetch_azure_ai_resources, 18)
        defender_future = executor.submit(fetch_defender_cloud_apps, session)
        azure_resources, azure_status = azure_future.result()
        defender_apps, defender_status = defender_future.result()

    inventory = list(records.values())
    for resource in azure_resources:
        azure_item = _marcar_clasificacion_ia(map_azure_resource_to_inventory(resource))
        azure_item["tipoInventario"] = "RECURSO_AZURE"
        inventory.append(azure_item)

    defender_apps_by_name = {
        normalizar_texto(item.get("Application", "")): item
        for item in defender_apps if item.get("Application")
    }
    for item in inventory:
        observation = defender_apps_by_name.get(normalizar_texto(item.get("nombre", "")))
        if observation:
            item["eventosObservados"] = observation.get("EventCount", 0)
            item["usuariosObservados"] = observation.get("UserCount", 0)
            item["ultimaActividad"] = observation.get("LastSeen")

    inventory.sort(
        key=lambda item: (item.get("puntuacionRiesgo", 0), item.get("nombre", "").lower()),
        reverse=True,
    )
    filtered = inventory
    if search_term:
        filtered = [
            item for item in filtered
            if search_term in normalizar_texto(item.get("nombre", ""))
            or search_term in str(item.get("id", "")).lower()
            or search_term in str(item.get("objectId", "")).lower()
            or search_term in str(item.get("appId", "")).lower()
            or search_term in normalizar_texto(item.get("descripcion", ""))
            or search_term in normalizar_texto(item.get("plataforma", ""))
        ]
    if filtro == "riesgo":
        filtered = [item for item in filtered if item.get("enRiesgo")]
    elif filtro == "no_administrados":
        filtered = [item for item in filtered if item.get("noAdministrado")]
    elif filtro == "sin_propietario":
        filtered = [item for item in filtered if item.get("sinPropietario")]
    elif filtro not in {"all", "ia", "aplicaciones", "agentes"}:
        return {"error": "filter debe ser all, riesgo, no_administrados o sin_propietario."}
    elif filtro == "ia":
        filtered = [item for item in filtered if item.get("esPosibleIA")]
    elif filtro == "aplicaciones":
        filtered = [item for item in filtered if item.get("tipoInventario") == "APLICACION"]
    elif filtro == "agentes":
        filtered = [item for item in filtered if item.get("tipoInventario") == "AGENTE"]

    global_items = list(records.values())
    platform_distribution = defaultdict(int)
    for item in inventory:
        platform_distribution[str(item.get("plataforma") or "Otros")] += 1
    application_count = sum(
        1 for item in global_items
        if item.get("registroServicePrincipal") or item.get("registroAplicacion")
    )
    agent_count = sum(1 for item in global_items if item.get("registroCatalogoAgentes"))
    metrics = {
        "totalInventario": len(inventory),
        "totalAplicaciones": application_count,
        "totalAgentesRegistrados": agent_count,
        "posiblesAgentesIA": sum(1 for item in inventory if item.get("esPosibleIA")),
        "agentesEnRiesgo": sum(1 for item in inventory if item.get("enRiesgo")),
        "agentesSinPropietario": sum(1 for item in inventory if item.get("sinPropietario")),
        "agentesNoAdministrados": sum(1 for item in inventory if item.get("noAdministrado")),
        "aplicacionesCloudObservadas": len(defender_apps),
        "recursosAzureIA": len(azure_resources),
        "coberturaPermisosAplicacion": "COMPLETA" if assignments_complete else "PARCIAL",
    }
    source_status = {
        "agent365PackageManagement": catalog_status,
        "servicePrincipals": principal_status,
        "appRegistrations": application_status,
        "oauth2PermissionGrants": grants_status,
        "appRoleAssignments": {
            "estado": "COMPLETA" if assignments_complete else "PARCIAL",
            "registros": sum(len(values) for values in app_role_assignments.values()),
            "detalle": "",
        },
        "graphResourceServicePrincipal": graph_resource_status,
        "owners": {
            "estado": "COMPLETA" if owners_complete else "PARCIAL",
            "registros": sum(len(values) for values in owners.values()),
            "detalle": "",
        },
        "azureResourceGraph": azure_status,
        "defenderXdr": defender_status,
        "purview": {
            "estado": "NO_CONSULTADO",
            "registros": 0,
            "detalle": "Purview no está integrado como fuente de inventario.",
        },
    }
    coverage_complete = all(
        source.get("estado") == "COMPLETA"
        for source in source_status.values()
        if isinstance(source, dict)
    )
    agent_map_metrics = {
        "totalAgentes": len(inventory),
        "totalAplicaciones": application_count,
        "totalAgentesRegistrados": agent_count,
        "posiblesAgentesIA": metrics["posiblesAgentesIA"],
        "agentesEnRiesgo": metrics["agentesEnRiesgo"],
        "agentesSinPropietario": metrics["agentesSinPropietario"],
        "agentesNoAdministrados": metrics["agentesNoAdministrados"],
        "coberturaFuentes": "COMPLETA" if coverage_complete else "PARCIAL",
        "umbralRiesgo": UMBRAL_RIESGO_ALTO,
    }
    risk_details = []
    if filtro == "riesgo":
        risk_details = [
            (
                f"{index}. {item.get('nombre')} | {item.get('puntuacionRiesgo')}/100 "
                f"({item.get('nivelRiesgo')}) | Privilegio: {item.get('nivelPrivilegio')} | "
                f"Graph API: {item.get('accesoGraphAPI')} | Permisos: {item.get('permisosTexto')} | "
                f"Consentimiento: {item.get('tipoConsentimiento')} | Origen: {item.get('origen')} | "
                f"Editor: {item.get('editor') or item.get('publisherName') or 'N/D'} | "
                f"Object ID: {item.get('objectId') or item.get('id')}"
            )
            for index, item in enumerate(filtered, start=1)
        ]
    if filtro == "all":
        platform_lines = "\n".join(
            f"- {platform}: {count}"
            for platform, count in sorted(platform_distribution.items())
        ) or "- Sin registros por plataforma."
        executive_summary = (
            "INVENTARIO EMPRESARIAL DE AGENTES Y APLICACIONES\n"
            f"- Cobertura: {'COMPLETA' if coverage_complete else 'PARCIAL'}.\n"
            f"- Aplicaciones registradas en Entra ID: {application_count}.\n"
            f"- Agentes del catálogo Microsoft 365: {agent_count}.\n"
            f"- Registros del inventario consolidado: {len(inventory)}.\n"
            f"- En riesgo (>= {UMBRAL_RIESGO_ALTO}): {metrics['agentesEnRiesgo']}.\n"
            f"- Sin propietario: {metrics['agentesSinPropietario']}.\n"
            f"- No administrados (propietario externo): {metrics['agentesNoAdministrados']}.\n"
            f"- Recursos Azure AI: {len(azure_resources)}; aplicaciones observadas por Defender: {len(defender_apps)}.\n"
            "- Desglose por plataforma:\n"
            f"{platform_lines}\n"
            "- La clasificación por metadatos identifica candidatos; no certifica que un registro sea un agente."
        )
    elif filtro == "riesgo":
        executive_summary = (
            f"APLICACIONES Y AGENTES EN RIESGO (>= {UMBRAL_RIESGO_ALTO})\n"
            f"- Coincidencias: {len(filtered)}. Ordenadas por puntuación descendente."
        )
    else:
        executive_summary = (
            f"INVENTARIO ({filtro})\n"
            f"- Coincidencias: {len(filtered)}; cobertura: {'COMPLETA' if coverage_complete else 'PARCIAL'}."
        )
    if risk_details:
        executive_summary += "\n\n" + "\n".join(risk_details)
    return {
        "respuestaEjecutiva": executive_summary,
        "estadoCobertura": "COMPLETA" if coverage_complete else "PARCIAL",
        "fuentes": source_status,
        "metricasGlobales": metrics,
        "metricasAgentMap": agent_map_metrics,
        "distribucionPorPlataforma": dict(sorted(platform_distribution.items())),
        "totalInventario": len(inventory),
        "totalFiltrados": len(filtered),
        "tiempoRespuestaSegundos": round(time.monotonic() - started, 2),
        "agentes": filtered,
    }
