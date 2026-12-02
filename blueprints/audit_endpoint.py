import asyncio
import json
import logging
import re
import time
from collections import defaultdict
from urllib.parse import urlencode, urlparse

import azure.functions as func
import httpx

from blueprints.get_full_audit import (
    GRAPH_APP_ID,
    _apply_risk_score,
    _cargar_snapshot_defender,
    _marcar_clasificacion_ia,
)
from shared.config import (
    AZURE_MANAGEMENT_GROUP_IDS,
    AZURE_SUBSCRIPTION_IDS,
    CLIENT_ID,
    CLIENT_SECRET,
    DEFENDER_HUNTING_LOOKBACK_DAYS,
    TENANT_ID,
    UMBRAL_RIESGO_ALTO,
)
from shared.enterprise_sources import (
    RESOURCE_GRAPH_API_VERSION,
    RESOURCE_GRAPH_QUERY,
    map_azure_resource_to_inventory,
)
from shared.graph_client import normalizar_texto
from shared.request_data import read_request_fields

bp_audit = func.Blueprint()
SUPPORTED_FILTERS = {
    "all",
    "riesgo",
    "sin_propietario",
    "agentes_ia",
    "no_administrados",
}
FRASES_GENERICAS_IGNORAR = {
    "agentes en riesgo": "riesgo",
    "en riesgo": "riesgo",
    "riesgo": "riesgo",
    "sin propietario": "sin_propietario",
    "agentes sin propietario": "sin_propietario",
    "no administrados": "no_administrados",
    "todos los agentes": "agentes_ia",
    "agentes ia": "agentes_ia",
    "auditoria": "all",
    "auditoria de agentes": "all",
    "inventario": "all",
    "inventario total": "all",
    "todos": "all",
    "all": "all",
}
GRAPH_ROOT = "https://graph.microsoft.com"
GRAPH_APP_IDENTITY_URL = (
    f"{GRAPH_ROOT}/v1.0/servicePrincipals"
    f"?$filter=appId eq '{GRAPH_APP_ID}'&$select=id,appId,appRoles"
)
DIRECT_AGENT_SELECT = (
    "id,appId,displayName,servicePrincipalType,accountEnabled,"
    "createdDateTime,notes,tags"
)
SERVICE_PRINCIPALS_URL = (
    f"{GRAPH_ROOT}/v1.0/servicePrincipals"
    "?$filter=servicePrincipalType eq 'Application'&$top=999"
    "&$select=id,appId,displayName,description,servicePrincipalType,"
    "appOwnerOrganizationId,accountEnabled,publisherName,verifiedPublisher,"
    "tags,createdDateTime"
)
APPLICATIONS_URL = (
    f"{GRAPH_ROOT}/v1.0/applications?$top=999"
    "&$select=id,appId,displayName,createdDateTime,publisherDomain,tags,"
    "verifiedPublisher,description,signInAudience"
)
CATALOG_URL = f"{GRAPH_ROOT}/beta/copilot/admin/catalog/packages?$top=999"
AGENT_IDENTITY_SELECT = (
    "id,appId,displayName,servicePrincipalType,accountEnabled,"
    "createdDateTime,notes,tags"
)
AGENT_IDENTITIES_URL = (
    f"{GRAPH_ROOT}/beta/servicePrincipals/microsoft.graph.agentIdentity"
    f"?$top=999&$select={AGENT_IDENTITY_SELECT}"
)
AGENT_IDENTITIES_FILTER_URL = (
    f"{GRAPH_ROOT}/beta/servicePrincipals?"
    "$filter=servicePrincipalType%20eq%20%27AgentIdentity%27"
    f"&$count=true&$top=999&$select={AGENT_IDENTITY_SELECT}"
)
GRANTS_URL = (
    f"{GRAPH_ROOT}/v1.0/oauth2PermissionGrants?$top=999"
    "&$select=id,clientId,resourceId,consentType,principalId,scope"
)
RESOURCE_GRAPH_URL = (
    "https://management.azure.com/providers/Microsoft.ResourceGraph/resources"
    f"?api-version={RESOURCE_GRAPH_API_VERSION}"
)
CACHE_TTL_SECONDS = 600
MAX_CONCURRENT_REQUESTS = 10
DEFAULT_RESULT_LIMIT = 100
MAX_RESULT_LIMIT = 500
REQUEST_TIMEOUT = httpx.Timeout(8.0, connect=3.0)
UUID_PATTERN = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
SEARCH_STOP_WORDS = {
    "a", "al", "and", "con", "de", "del", "el", "en", "for", "la",
    "las", "los", "of", "para", "por", "the", "un", "una", "y",
    "agent", "agents", "agente", "agentes", "microsoft",
}
logger = logging.getLogger(__name__)

_TOKEN_CACHE: dict[str, dict[str, float | str]] = {}
_TOKEN_CACHE_LOCK = asyncio.Lock()
_UNIFIED_AUDIT_CACHE: dict[str, object] = {
    "expires_at": 0.0,
    "inventory": None,
    "sources": {},
}
_UNIFIED_AUDIT_CACHE_LOCK = asyncio.Lock()


async def _get_access_token(scope: str) -> str:
    now = time.monotonic()
    cached = _TOKEN_CACHE.get(scope, {})
    if cached.get("access_token") and now < float(cached.get("expires_at", 0)) - 120:
        return str(cached["access_token"])
    if not TENANT_ID or not CLIENT_ID or not CLIENT_SECRET:
        return ""

    async with _TOKEN_CACHE_LOCK:
        now = time.monotonic()
        cached = _TOKEN_CACHE.get(scope, {})
        if cached.get("access_token") and now < float(cached.get("expires_at", 0)) - 120:
            return str(cached["access_token"])

        token_url = (
            f"https://login.microsoftonline.com/{TENANT_ID}"
            "/oauth2/v2.0/token"
        )
        payload = {
            "grant_type": "client_credentials",
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
            "scope": scope,
        }
        try:
            async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT) as client:
                response = await client.post(token_url, data=payload)
            if response.status_code != 200:
                logger.warning(
                    "Microsoft identity platform returned HTTP %s for token scope.",
                    response.status_code,
                )
                return ""
            data = response.json()
            token = str(data.get("access_token", ""))
            if not token:
                return ""
            expires_in = max(60, int(data.get("expires_in", 3599)))
            _TOKEN_CACHE[scope] = {
                "access_token": token,
                "expires_at": now + expires_in,
            }
            return token
        except (httpx.HTTPError, ValueError, TypeError, AttributeError) as ex:
            logger.warning("Could not acquire an OAuth token: %s", ex)
            return ""


def _safe_graph_url(url: str) -> str:
    parsed = urlparse(str(url))
    if parsed.scheme != "https" or parsed.hostname != "graph.microsoft.com":
        raise ValueError("Microsoft Graph devolvió un enlace de paginación no permitido.")
    if parsed.port not in (None, 443):
        raise ValueError("Microsoft Graph devolvió un puerto de paginación no permitido.")
    return url


def _batch_relative_url(url: str) -> str:
    parsed = urlparse(_safe_graph_url(url))
    path = parsed.path
    if path.startswith("/v1.0/"):
        path = path[len("/v1.0"):]
    elif path.startswith("/beta/"):
        path = path[len("/beta"):]
    if not path.startswith("/"):
        raise ValueError("Microsoft Graph devolvió una ruta de lote inválida.")
    return f"{path}?{parsed.query}" if parsed.query else path


async def _request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    semaphore: asyncio.Semaphore,
    **kwargs,
) -> httpx.Response:
    for attempt in range(3):
        async with semaphore:
            response = await getattr(client, method)(
                url,
                timeout=REQUEST_TIMEOUT,
                **kwargs,
            )
        if response.status_code != 429 and response.status_code not in {502, 503, 504}:
            return response
        if attempt == 2:
            return response
        retry_after = response.headers.get("Retry-After", "")
        try:
            delay = min(max(float(retry_after), 0.1), 2.0)
        except ValueError:
            delay = 0.2 * (2 ** attempt)
        await asyncio.sleep(delay)
    raise RuntimeError("Se agotaron los intentos de Microsoft Graph.")


def _source_status(
    state: str,
    count: int = 0,
    detail: str = "",
) -> dict[str, object]:
    return {"estado": state, "registros": count, "detalle": detail}


async def _fetch_all_pages(
    client: httpx.AsyncClient,
    initial_url: str,
    semaphore: asyncio.Semaphore,
    optional: bool = False,
    fallback_url: str = "",
) -> tuple[list[dict], dict[str, object]]:
    records: list[dict] = []
    current_url = initial_url
    seen_urls: set[str] = set()
    detail = ""
    complete = True
    first_request = True
    while current_url:
        try:
            safe_url = _safe_graph_url(current_url)
            if safe_url in seen_urls:
                complete = False
                detail = "Microsoft Graph repitió un enlace de paginación."
                break
            seen_urls.add(safe_url)
            response = await _request(client, "get", safe_url, semaphore)
            if response.status_code != 200:
                if (
                    first_request
                    and fallback_url
                    and response.status_code in {400, 404}
                ):
                    current_url = fallback_url
                    fallback_url = ""
                    first_request = False
                    detail = "Se usó la consulta alternativa de AgentIdentity."
                    continue
                complete = False
                if optional and response.status_code in {403, 404}:
                    detail = (
                        f"El endpoint opcional no está disponible (HTTP "
                        f"{response.status_code})."
                    )
                else:
                    detail = f"Microsoft Graph respondió HTTP {response.status_code}."
                break
            first_request = False
            data = response.json()
            values = data.get("value", [])
            if not isinstance(values, list):
                complete = False
                detail = "Microsoft Graph devolvió una página con formato inesperado."
                break
            records.extend(value for value in values if isinstance(value, dict))
            next_link = data.get("@odata.nextLink")
            current_url = _safe_graph_url(next_link) if next_link else ""
        except (httpx.HTTPError, ValueError, TypeError, AttributeError) as ex:
            complete = False
            detail = str(ex)[:250]
            break

    state = "COMPLETA" if complete else (
        "PARCIAL" if records or optional else "ERROR"
    )
    return records, _source_status(state, len(records), detail)


async def fetch_agent_identities(
    client: httpx.AsyncClient,
    semaphore: asyncio.Semaphore,
) -> tuple[list[dict], dict[str, object]]:
    return await _fetch_all_pages(
        client,
        AGENT_IDENTITIES_URL,
        semaphore,
        optional=True,
        fallback_url=AGENT_IDENTITIES_FILTER_URL,
    )


async def _fetch_batched_relationships(
    client: httpx.AsyncClient,
    queries: list[tuple[str, str]],
    semaphore: asyncio.Semaphore,
) -> tuple[dict[str, list[dict]], dict[str, str]]:
    values_by_key: dict[str, list[dict]] = defaultdict(list)
    status_by_key = {key: "PENDIENTE" for key, _ in queries}
    pending = list(queries)
    seen_queries: set[tuple[str, str]] = set()

    while pending:
        unique_pending = []
        for key, url in pending:
            query_id = (key, url)
            if query_id not in seen_queries:
                seen_queries.add(query_id)
                unique_pending.append((key, url))
            else:
                status_by_key[key] = "PARCIAL"
        pending = []
        batches = [
            unique_pending[index:index + 20]
            for index in range(0, len(unique_pending), 20)
        ]

        async def submit_batch(batch: list[tuple[str, str]]):
            requests_body = [
                {
                    "id": str(index),
                    "method": "GET",
                    "url": url,
                }
                for index, (_, url) in enumerate(batch)
            ]
            response = await _request(
                client,
                "post",
                f"{GRAPH_ROOT}/v1.0/$batch",
                semaphore,
                json={"requests": requests_body},
            )
            if response.status_code != 200:
                return batch, None, response.status_code
            try:
                data = response.json()
            except ValueError:
                return batch, None, 502
            return batch, data.get("responses"), 200

        batch_results = await asyncio.gather(
            *(submit_batch(batch) for batch in batches),
            return_exceptions=True,
        )
        for batch, batch_result in zip(batches, batch_results):
            if isinstance(batch_result, asyncio.CancelledError):
                raise batch_result
            if isinstance(batch_result, Exception):
                for key, _ in batch:
                    status_by_key[key] = "PARCIAL"
                logger.warning("Graph batch failed: %s", batch_result)
                continue
            _, responses, batch_status = batch_result
            if batch_status != 200 or not isinstance(responses, list):
                for key, _ in batch:
                    status_by_key[key] = "PARCIAL"
                continue

            expected = {str(index): key for index, (key, _) in enumerate(batch)}
            received: set[str] = set()
            for response in responses:
                if not isinstance(response, dict):
                    continue
                response_id = str(response.get("id", ""))
                key = expected.get(response_id)
                if key is None:
                    continue
                received.add(response_id)
                if response.get("status") != 200:
                    status_by_key[key] = "PARCIAL"
                    continue
                body = response.get("body")
                page_values = body.get("value", []) if isinstance(body, dict) else None
                if not isinstance(page_values, list):
                    status_by_key[key] = "PARCIAL"
                    continue
                values_by_key[key].extend(
                    value for value in page_values if isinstance(value, dict)
                )
                if status_by_key[key] == "PENDIENTE":
                    status_by_key[key] = "COMPLETA"
                next_link = body.get("@odata.nextLink")
                if next_link:
                    try:
                        pending.append((key, _batch_relative_url(next_link)))
                    except ValueError:
                        status_by_key[key] = "PARCIAL"
            for request_id, key in expected.items():
                if request_id not in received:
                    status_by_key[key] = "PARCIAL"

    return dict(values_by_key), status_by_key


def _clean_tags(value: object) -> list[str]:
    if isinstance(value, list):
        return [str(tag) for tag in value if tag]
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    return []


def _record_name(item: dict) -> str:
    return str(
        item.get("displayName")
        or item.get("name")
        or item.get("title")
        or item.get("agentName")
        or ""
    ).strip()


def _extract_agent_identity_metadata(notes: str) -> tuple[str, str]:
    environment_match = re.search(
        r"Power Platform Environment:\s*['\"]?("
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
        notes,
        re.IGNORECASE,
    )
    bot_match = re.search(
        r"Bot Id:\s*['\"]?("
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
        notes,
        re.IGNORECASE,
    )
    return (
        environment_match.group(1) if environment_match else "",
        bot_match.group(1) if bot_match else "",
    )


def _merge_records(
    sources: dict[str, list[dict]],
) -> list[dict]:
    records: list[dict] = []
    by_app_id: dict[str, dict] = {}
    by_object_id: dict[str, dict] = {}
    by_name: dict[str, dict] = {}

    for source_name, raw_records in sources.items():
        for raw in raw_records:
            if not isinstance(raw, dict):
                continue
            app_id = str(
                raw.get("appId")
                or raw.get("applicationId")
                or raw.get("clientAppId")
                or ""
            ).strip()
            if app_id.lower() == GRAPH_APP_ID:
                continue
            name = _record_name(raw)
            normalized_name = normalizar_texto(name)
            raw_id = str(raw.get("id") or raw.get("objectId") or "").strip()
            if source_name == "catalog":
                object_id = str(raw.get("objectId") or "").strip()
            else:
                object_id = raw_id

            record = (
                by_app_id.get(app_id.lower()) if app_id else None
            ) or (
                by_object_id.get(object_id.lower()) if object_id else None
            )
            if record is None and normalized_name and source_name in {"catalog", "agentIdentities"}:
                record = by_name.get(normalized_name)
            if record is None:
                record = {
                    "nombre": name or "Aplicación sin nombre",
                    "objectId": object_id,
                    "appId": app_id,
                    "creadoEl": "",
                    "publisherName": "",
                    "verifiedPublisher": None,
                    "appOwnerOrganizationId": "",
                    "accountEnabled": None,
                    "servicePrincipalType": "",
                    "descripcion": "",
                    "environmentId": "",
                    "botId": "",
                    "tags": [],
                    "_searchNotes": "",
                    "_inlineOwnerIds": set(),
                    "_inlineOwnersKnown": False,
                    "sourceIds": set(),
                    "_sources": set(),
                    "_servicePrincipalIds": set(),
                    "_applicationObjectIds": set(),
                    "_catalog": False,
                    "_agentIdentity": False,
                    "_explicitState": "",
                    "_explicitPlatform": "",
                    "_isBlocked": False,
                }
                records.append(record)

            record["_sources"].add(source_name)
            if name and (
                not record["nombre"]
                or record["nombre"] == "Aplicación sin nombre"
                or source_name in {"catalog", "agentIdentities"}
            ):
                record["nombre"] = name
            if app_id:
                record["appId"] = record.get("appId") or app_id
                by_app_id[app_id.lower()] = record
            if object_id:
                by_object_id[object_id.lower()] = record
                record["sourceIds"].add(object_id)
            if normalized_name:
                by_name.setdefault(normalized_name, record)

            created = raw.get("createdDateTime") or raw.get("createdAt")
            if created and not record["creadoEl"]:
                record["creadoEl"] = created
            description = (
                raw.get("description")
                or raw.get("shortDescription")
                or raw.get("summary")
            )
            if description and not record["descripcion"]:
                record["descripcion"] = str(description)
            notes = str(raw.get("notes") or "").strip()
            if notes:
                record["_searchNotes"] = notes
                environment_id, bot_id = _extract_agent_identity_metadata(notes)
                if environment_id:
                    record["environmentId"] = environment_id
                if bot_id:
                    record["botId"] = bot_id
            record["tags"] = list(dict.fromkeys(
                record["tags"] + _clean_tags(raw.get("tags"))
            ))
            if isinstance(raw.get("owners"), list):
                record["_inlineOwnersKnown"] = True
                record["_inlineOwnerIds"].update(
                    str(owner.get("id", "")).lower()
                    for owner in raw["owners"]
                    if isinstance(owner, dict) and owner.get("id")
                )
            if raw.get("ownerId"):
                record["_inlineOwnersKnown"] = True
                record["_inlineOwnerIds"].add(str(raw["ownerId"]).lower())
            if isinstance(raw.get("owner"), dict) and raw["owner"].get("id"):
                record["_inlineOwnersKnown"] = True
                record["_inlineOwnerIds"].add(str(raw["owner"]["id"]).lower())
            if raw.get("publisherName"):
                record["publisherName"] = str(raw["publisherName"])
            elif raw.get("publisherDomain") and not record["publisherName"]:
                record["publisherName"] = str(raw["publisherDomain"])
            verified = raw.get("verifiedPublisher")
            if verified:
                record["verifiedPublisher"] = verified
            if raw.get("appOwnerOrganizationId"):
                record["appOwnerOrganizationId"] = str(raw["appOwnerOrganizationId"])
            if "accountEnabled" in raw and raw.get("accountEnabled") is not None:
                record["accountEnabled"] = bool(raw.get("accountEnabled"))
            if raw.get("servicePrincipalType"):
                record["servicePrincipalType"] = str(raw["servicePrincipalType"])
            if raw.get("platform"):
                record["_explicitPlatform"] = str(raw["platform"])
            state = raw.get("state") or raw.get("status") or raw.get("availability")
            if state:
                record["_explicitState"] = str(state)
            record["_isBlocked"] = bool(record["_isBlocked"] or raw.get("isBlocked"))

            if source_name == "servicePrincipals":
                record["servicePrincipalObjectId"] = object_id
                if raw.get("appOwnerOrganizationId"):
                    record["appOwnerOrganizationId"] = str(raw["appOwnerOrganizationId"])
            elif source_name == "applications":
                record["applicationObjectId"] = object_id
                if raw.get("publisherDomain") and not record["publisherName"]:
                    record["publisherName"] = str(raw["publisherDomain"])
            elif source_name == "agentIdentities":
                record["_agentIdentity"] = True
                record["agentIdentityId"] = raw_id or None
                record["servicePrincipalObjectId"] = str(
                    raw.get("servicePrincipalId")
                    or record.get("servicePrincipalObjectId")
                    or ""
                )
            elif source_name == "catalog":
                record["_catalog"] = True
                record["agentPackageId"] = raw_id or None
                record["agentIdentityId"] = (
                    raw.get("agentIdentityId") or record.get("agentIdentityId")
                )

    return records


def _platform_for_record(record: dict) -> tuple[str, bool, str]:
    name = normalizar_texto(record.get("nombre", ""))
    tags = normalizar_texto(" ".join(record.get("tags", [])))
    service_type = normalizar_texto(record.get("servicePrincipalType", ""))
    explicit = normalizar_texto(record.get("_explicitPlatform", ""))
    text = " ".join((name, tags, service_type, explicit))
    from_agent_identity = bool(record.get("_agentIdentity")) or "agentidentity" in service_type
    from_catalog = bool(record.get("_catalog"))

    if "power virtual agent" in text or " pva " in f" {text} ":
        platform = "Power Virtual Agents"
    elif "copilot studio" in text:
        platform = "Copilot Studio"
    elif "foundry" in text or "aifoundry" in text:
        platform = "Azure AI Foundry"
    elif "dynamics 365" in text or "d365" in text or "seller guidance" in text:
        platform = "Dynamics 365 Agent"
    elif from_catalog or "copilot code" in text or "github copilot" in text or "copilot" in text:
        platform = "Aplicación Copilot"
    else:
        platform = "Entra App / SaaS"

    classified = _marcar_clasificacion_ia({
        "nombre": record.get("nombre", ""),
        "plataforma": platform,
        "descripcion": record.get("descripcion", ""),
        "tipoRecurso": record.get("servicePrincipalType", ""),
    })
    is_agent = bool(
        from_agent_identity
        or from_catalog
        or platform in {
            "Copilot Studio",
            "Power Virtual Agents",
            "Azure AI Foundry",
            "Dynamics 365 Agent",
        }
        or classified.get("esPosibleIA")
    )
    if platform == "Copilot Studio" or platform == "Power Virtual Agents":
        used_by_ai = "Copilot Studio Agent"
    elif platform == "Azure AI Foundry":
        used_by_ai = "AI Foundry Agent"
    else:
        used_by_ai = "N/D"
    return platform, is_agent, used_by_ai


def _state_for_record(record: dict) -> tuple[str, bool]:
    normalized_state = normalizar_texto(record.get("_explicitState", ""))
    is_disabled = (
        record.get("_isBlocked")
        or record.get("accountEnabled") is False
        or any(word in normalized_state for word in ("disabled", "blocked", "deshabilitado"))
    )
    if is_disabled:
        return "Deshabilitado", False
    if any(word in normalized_state for word in ("draft", "borrador")):
        return "Borrador", True
    if any(word in normalized_state for word in ("available", "disponible", "published")):
        return "Disponible", True
    if record.get("_catalog"):
        return "Disponible", True
    if record.get("applicationObjectId") and not record.get("servicePrincipalObjectId"):
        return "Borrador", True
    return "Habilitado", True


def _build_relationship_queries(
    records: list[dict],
) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    application_role_queries = []
    owner_queries = []
    for record in records:
        principal_id = str(record.get("servicePrincipalObjectId") or "").strip()
        if principal_id:
            application_role_queries.append((
                principal_id.lower(),
                f"/servicePrincipals/{principal_id}/appRoleAssignments?$top=999",
            ))
        if not record.get("esAgenteIA"):
            continue
        if principal_id:
            owner_queries.append((
                f"servicePrincipal:{principal_id.lower()}",
                f"/servicePrincipals/{principal_id}/owners?$top=999"
                "&$select=id,displayName,userPrincipalName",
            ))
        application_id = str(record.get("applicationObjectId") or "").strip()
        if application_id:
            owner_queries.append((
                f"application:{application_id.lower()}",
                f"/applications/{application_id}/owners?$top=999"
                "&$select=id,displayName,userPrincipalName",
            ))
    return application_role_queries, owner_queries


async def _fetch_defender_observations(
    client: httpx.AsyncClient,
    semaphore: asyncio.Semaphore,
) -> tuple[list[dict], dict[str, object]]:
    query = (
        "CloudAppEvents "
        f"| where Timestamp > ago({DEFENDER_HUNTING_LOOKBACK_DAYS}d) "
        "| where isnotempty(Application) "
        "| summarize EventCount=count(), LastSeen=max(Timestamp), "
        "UserCount=dcount(AccountObjectId) by Application "
        "| order by EventCount desc "
        "| take 5000"
    )
    try:
        response = await _request(
            client,
            "post",
            f"{GRAPH_ROOT}/v1.0/security/runHuntingQuery",
            semaphore,
            json={"Query": query, "Timespan": f"P{DEFENDER_HUNTING_LOOKBACK_DAYS}D"},
        )
        if response.status_code != 200:
            return [], _source_status(
                "ERROR",
                detail=f"Defender Advanced Hunting respondió HTTP {response.status_code}.",
            )
        results = response.json().get("results", [])
        if not isinstance(results, list):
            return [], _source_status(
                "ERROR",
                detail="Defender Advanced Hunting devolvió una respuesta inesperada.",
            )
        return results, _source_status(
            "COMPLETA",
            len(results),
            f"Actividad observada durante los últimos {DEFENDER_HUNTING_LOOKBACK_DAYS} días.",
        )
    except (httpx.HTTPError, ValueError, TypeError, AttributeError) as ex:
        return [], _source_status("ERROR", detail=str(ex)[:250])


async def _fetch_azure_resources(
    client: httpx.AsyncClient,
    semaphore: asyncio.Semaphore,
) -> tuple[list[dict], dict[str, object]]:
    if not AZURE_SUBSCRIPTION_IDS and not AZURE_MANAGEMENT_GROUP_IDS:
        return [], _source_status(
            "NO_CONFIGURADO",
            detail="Configura AZURE_SUBSCRIPTION_IDS o AZURE_MANAGEMENT_GROUP_IDS.",
        )
    token = await _get_access_token("https://management.azure.com/.default")
    if not token:
        return [], _source_status(
            "ERROR",
            detail="No se pudo obtener un token de Azure Resource Manager.",
        )

    scope: dict[str, object] = {}
    if AZURE_SUBSCRIPTION_IDS:
        scope["subscriptions"] = list(AZURE_SUBSCRIPTION_IDS)
    else:
        scope["managementGroups"] = list(AZURE_MANAGEMENT_GROUP_IDS)
    options: dict[str, object] = {"$top": 1000, "resultFormat": "objectArray"}
    results: list[dict] = []
    url = RESOURCE_GRAPH_URL
    complete = True
    detail = ""
    seen_tokens: set[str] = set()
    try:
        while url:
            payload = {
                "query": RESOURCE_GRAPH_QUERY,
                **scope,
                "options": options,
            }
            response = await _request(
                client,
                "post",
                url,
                semaphore,
                json=payload,
                headers={"Authorization": f"Bearer {token}"},
            )
            if response.status_code != 200:
                complete = False
                detail = f"Azure Resource Graph respondió HTTP {response.status_code}."
                break
            data = response.json()
            page = data.get("data", [])
            if not isinstance(page, list):
                complete = False
                detail = "Azure Resource Graph devolvió datos con formato inesperado."
                break
            results.extend(item for item in page if isinstance(item, dict))
            skip_token = data.get("$skipToken")
            if skip_token:
                if str(skip_token) in seen_tokens:
                    complete = False
                    detail = "Azure Resource Graph repitió el token de paginación."
                    break
                seen_tokens.add(str(skip_token))
                options = {
                    "$top": 1000,
                    "resultFormat": "objectArray",
                    "$skipToken": skip_token,
                }
            else:
                url = ""
                if data.get("resultTruncated"):
                    complete = False
                    detail = "Azure Resource Graph truncó resultados sin un token de continuación."
    except (httpx.HTTPError, ValueError, TypeError, AttributeError) as ex:
        complete = False
        detail = str(ex)[:250]

    state = "COMPLETA" if complete else ("PARCIAL" if results else "ERROR")
    return results, _source_status(state, len(results), detail)


def _safe_source_result(result, name: str) -> tuple[list[dict], dict[str, object]]:
    if isinstance(result, asyncio.CancelledError):
        raise result
    if isinstance(result, Exception):
        logger.warning("Audit source %s failed: %s", name, result)
        return [], _source_status("ERROR", detail=str(result)[:250])
    return result


async def _collect_unified_inventory() -> dict[str, object]:
    graph_token = await _get_access_token("https://graph.microsoft.com/.default")
    if not graph_token:
        raise RuntimeError("No se pudo autenticar con Microsoft Graph.")

    headers = {
        "Authorization": f"Bearer {graph_token}",
        "ConsistencyLevel": "eventual",
    }
    semaphore = asyncio.Semaphore(MAX_CONCURRENT_REQUESTS)
    async with httpx.AsyncClient(
        headers=headers,
        timeout=REQUEST_TIMEOUT,
        follow_redirects=False,
    ) as client:
        source_names = (
            "servicePrincipals",
            "catalog",
            "agentIdentities",
            "applications",
            "oauth2PermissionGrants",
            "graphResource",
        )
        source_tasks = (
            _fetch_all_pages(client, SERVICE_PRINCIPALS_URL, semaphore),
            _fetch_all_pages(client, CATALOG_URL, semaphore, optional=True),
            fetch_agent_identities(client, semaphore),
            _fetch_all_pages(client, APPLICATIONS_URL, semaphore),
            _fetch_all_pages(client, GRANTS_URL, semaphore),
            _fetch_all_pages(client, GRAPH_APP_IDENTITY_URL, semaphore),
        )
        initial_results = await asyncio.gather(
            *source_tasks,
            _fetch_defender_observations(client, semaphore),
            _fetch_azure_resources(client, semaphore),
            return_exceptions=True,
        )
        sources_raw = {}
        source_status = {}
        for name, result in zip(source_names, initial_results[:len(source_names)]):
            values, status = _safe_source_result(result, name)
            sources_raw[name] = values
            source_status[name] = status
        defender_apps, defender_status = _safe_source_result(
            initial_results[-2], "defenderXdr"
        )
        azure_resources, azure_status = _safe_source_result(
            initial_results[-1], "azureResourceGraph"
        )

        graph_resource = next(iter(sources_raw["graphResource"]), {})
        if not graph_resource:
            graph_resource = next(
                (
                    item for item in sources_raw["servicePrincipals"]
                    if str(item.get("appId", "")).lower() == GRAPH_APP_ID
                ),
                {},
            )
        graph_resource_id = str(graph_resource.get("id", "")).lower()
        graph_app_roles = {
            str(role.get("id", "")).lower(): str(role.get("value", ""))
            for role in graph_resource.get("appRoles", [])
            if isinstance(role, dict) and role.get("id")
        }

        records = _merge_records({
            "servicePrincipals": sources_raw["servicePrincipals"],
            "applications": sources_raw["applications"],
            "agentIdentities": sources_raw["agentIdentities"],
            "catalog": sources_raw["catalog"],
        })
        for record in records:
            platform, is_agent, used_by_ai = _platform_for_record(record)
            record["plataforma"] = platform
            record["esAgenteIA"] = is_agent
            record["usadoPorAgentesIA"] = used_by_ai

        role_queries, owner_queries = _build_relationship_queries(records)
        relationship_queries = role_queries + owner_queries
        relationship_values, relationship_status = await _fetch_batched_relationships(
            client,
            relationship_queries,
            semaphore,
        )
        roles_by_principal = {
            key: relationship_values.get(key, [])
            for key, _ in role_queries
        }
        roles_complete = bool(role_queries) and all(
            relationship_status.get(key) == "COMPLETA"
            for key, _ in role_queries
        )
        owners_by_key = {
            key: relationship_values.get(key, [])
            for key, _ in owner_queries
        }
        owners_complete = bool(owner_queries) and all(
            relationship_status.get(key) == "COMPLETA"
            for key, _ in owner_queries
        )

        grants_by_client: dict[str, list[dict]] = defaultdict(list)
        graph_grants_by_client: dict[str, list[dict]] = defaultdict(list)
        for grant in sources_raw["oauth2PermissionGrants"]:
            client_id = str(grant.get("clientId", "")).lower()
            if not client_id:
                continue
            grants_by_client[client_id].append(grant)
            if (
                graph_resource_id
                and str(grant.get("resourceId", "")).lower() == graph_resource_id
            ):
                graph_grants_by_client[client_id].append(grant)

        snapshot = _cargar_snapshot_defender()
        for record in records:
            principal_id = str(
                record.get("servicePrincipalObjectId")
                or record.get("objectId")
                or ""
            ).lower()
            delegated = grants_by_client.get(principal_id, [])
            graph_delegated = graph_grants_by_client.get(principal_id, [])
            application_grants = roles_by_principal.get(principal_id, [])
            graph_application_grants = [
                assignment for assignment in application_grants
                if graph_resource_id
                and str(assignment.get("resourceId", "")).lower() == graph_resource_id
            ]
            delegated_scopes = {
                scope
                for grant in delegated
                for scope in str(grant.get("scope", "")).split()
            }
            application_permissions = {
                graph_app_roles.get(
                    str(assignment.get("appRoleId", "")).lower(),
                    f"AppRole:{assignment.get('appRoleId', '')}",
                )
                for assignment in application_grants
                if assignment.get("appRoleId")
            }
            permissions = sorted(
                permission for permission in delegated_scopes | application_permissions
                if permission
            )
            consent_types = {
                str(grant.get("consentType", "")).lower()
                for grant in delegated
            }
            user_ids = {
                str(grant.get("principalId", "")).lower()
                for grant in delegated if grant.get("principalId")
            }
            if "allprincipals" in consent_types or application_grants:
                consent = "Administrador"
            elif delegated:
                consent = f"Usuario ({max(len(user_ids), 1)})"
            else:
                consent = "Ninguno"

            principal_owners = owners_by_key.get(
                f"servicePrincipal:{principal_id}", []
            )
            application_id = str(record.get("applicationObjectId") or "").lower()
            application_owners = owners_by_key.get(
                f"application:{application_id}", []
            )
            owner_values = principal_owners + application_owners
            inline_owner = record.get("ownerId") or record.get("owner")
            owner_query_keys = []
            if principal_id:
                owner_query_keys.append(f"servicePrincipal:{principal_id}")
            if application_id:
                owner_query_keys.append(f"application:{application_id}")
            owners_verified = bool(owner_query_keys) and all(
                relationship_status.get(key) == "COMPLETA"
                for key in owner_query_keys
            )
            inline_owner_ids = record.get("_inlineOwnerIds", set())
            owners_verified = owners_verified or bool(record.get("_inlineOwnersKnown"))
            owner_values.extend({"id": owner_id} for owner_id in inline_owner_ids)
            if inline_owner:
                owners_verified = True
                owner_values.append({"id": str(inline_owner)})
            owner_ids = {
                str(owner.get("id", "")).lower()
                for owner in owner_values
                if isinstance(owner, dict) and owner.get("id")
            }
            owners_by_id = {
                str(owner.get("id", "")).lower(): {
                    "id": str(owner.get("id", "")),
                    "displayName": str(owner.get("displayName") or ""),
                    "userPrincipalName": str(owner.get("userPrincipalName") or ""),
                }
                for owner in owner_values
                if isinstance(owner, dict) and owner.get("id")
            }
            sin_propietario = bool(
                record.get("esAgenteIA")
                and owners_verified
                and not owner_ids
            )
            record["sinPropietario"] = sin_propietario
            record["propietariosVerificados"] = owners_verified
            record["propietarios"] = sorted(
                owners_by_id.values(),
                key=lambda owner: (
                    normalizar_texto(owner["displayName"]),
                    owner["id"].lower(),
                ),
            )
            record["permisosDelegados"] = sorted(delegated_scopes)
            record["permisosAplicacion"] = sorted(application_permissions)
            record["usuariosConsentidos"] = len(user_ids)
            record["tipoConsentimiento"] = consent
            record["accesoGraphApi"] = (
                "Sí" if graph_delegated or graph_application_grants else "No"
            )
            record["accesoGraphAPI"] = record["accesoGraphApi"]
            record["tipoPermiso"] = (
                "Mixto" if delegated and application_grants
                else "Delegado" if delegated
                else "Aplicación" if application_grants
                else "Ninguno"
            )
            record["permisos"] = permissions
            record["publisherName"] = record.get("publisherName") or ""
            record["appOwnerOrganizationId"] = record.get("appOwnerOrganizationId") or ""
            record["verifiedPublisher"] = record.get("verifiedPublisher")
            if record.get("_isBlocked") and "Status:Blocked" not in record["tags"]:
                record["tags"].append("Status:Blocked")
            record["enabled"] = bool(record.get("accountEnabled", True))
            state, enabled = _state_for_record(record)
            record["estado"] = state
            record["enabled"] = enabled
            record["oauthGrants"] = delegated
            record["graphOauthGrants"] = graph_delegated
            record["applicationGrants"] = application_grants
            record["graphApplicationGrants"] = graph_application_grants
            _apply_risk_score(record, snapshot)
            record["origen"] = "Externo" if record.get("esExterno") else "Interno"
            record["noAdministrado"] = bool(
                record.get("esExterno")
                or (
                    not (
                        isinstance(record.get("verifiedPublisher"), dict)
                        and record["verifiedPublisher"].get("displayName")
                    )
                    and (delegated or application_grants)
                )
            )
            record["id"] = record.get("objectId") or record.get("agentPackageId") or ""

        inventory = []
        for record in records:
            safe_record = {
                key: value
                for key, value in record.items()
                if key not in {
                    "_sources",
                    "_servicePrincipalIds",
                    "_applicationObjectIds",
                    "_catalog",
                    "_agentIdentity",
                    "_explicitState",
                    "_explicitPlatform",
                    "_isBlocked",
                    "_inlineOwnerIds",
                    "_inlineOwnersKnown",
                    "oauthGrants",
                    "graphOauthGrants",
                    "applicationGrants",
                    "graphApplicationGrants",
                }
            }
            safe_record["sourceIds"] = sorted(record.get("sourceIds", set()))
            safe_record["fuentesInventario"] = sorted(record.get("_sources", set()))
            inventory.append(safe_record)

        for resource in azure_resources:
            azure_record = map_azure_resource_to_inventory(resource)
            platform, is_agent, used_by_ai = _platform_for_record({
                "nombre": azure_record.get("nombre", ""),
                "descripcion": "",
                "tags": [],
                "servicePrincipalType": "",
                "_sources": {"azureResourceGraph"},
                "_catalog": False,
                "_agentIdentity": False,
                "_explicitPlatform": azure_record.get("plataforma", ""),
            })
            azure_record.update({
                "objectId": azure_record.get("id", ""),
                "creadoEl": "",
                "estado": "Habilitado",
                "plataforma": platform,
                "esAgenteIA": is_agent,
                "sinPropietario": False,
                "propietariosVerificados": False,
                "accesoGraphApi": "No",
                "tipoPermiso": "Ninguno",
                "tipoConsentimiento": "Ninguno",
                "usadoPorAgentesIA": used_by_ai,
                "origen": "Interno",
                "permisos": [],
                "noAdministrado": False,
                "fuentesInventario": ["azureResourceGraph"],
                "sourceIds": [str(azure_record.get("id", ""))],
            })
            inventory.append(azure_record)

        defender_by_name = {
            normalizar_texto(item.get("Application", "")): item
            for item in defender_apps
            if item.get("Application")
        }
        for item in inventory:
            observation = defender_by_name.get(normalizar_texto(item.get("nombre", "")))
            if observation:
                item["eventosObservados"] = observation.get("EventCount", 0)
                item["usuariosObservados"] = observation.get("UserCount", 0)
                item["ultimaActividad"] = observation.get("LastSeen")

        inventory.sort(
            key=lambda item: (
                int(item.get("puntuacionRiesgo", 0)),
                normalizar_texto(item.get("nombre", "")),
            ),
            reverse=True,
        )
        source_status["azureResourceGraph"] = azure_status
        source_status["defenderXdr"] = defender_status
        source_status["appRoleAssignments"] = _source_status(
            "COMPLETA" if roles_complete else "PARCIAL",
            sum(len(values) for values in roles_by_principal.values()),
            "" if roles_complete else "Una o más consultas de permisos de aplicación fallaron.",
        )
        source_status["owners"] = _source_status(
            "COMPLETA" if owners_complete else "PARCIAL",
            sum(len(values) for values in owners_by_key.values()),
            "" if owners_complete else "Una o más consultas de propietarios fallaron.",
        )
        source_status["purview"] = _source_status(
            "NO_CONSULTADO",
            detail="Purview Data Map no está integrado como fuente de inventario.",
        )
        source_status = {
            "servicePrincipals": source_status["servicePrincipals"],
            "agent365PackageManagement": source_status["catalog"],
            "agentIdentities": source_status["agentIdentities"],
            "appRegistrations": source_status["applications"],
            "oauth2PermissionGrants": source_status["oauth2PermissionGrants"],
            "graphResourceServicePrincipal": source_status["graphResource"],
            **{
                name: source_status[name]
                for name in ("azureResourceGraph", "defenderXdr", "appRoleAssignments", "owners", "purview")
            },
        }

    return {
        "inventory": inventory,
        "sources": source_status,
        "elapsed": 0,
    }


async def fetch_single_agent_by_id(identifier: str) -> dict | None:
    if not UUID_PATTERN.fullmatch(str(identifier or "").strip()):
        return None
    requested_id = identifier.lower()
    token = await _get_access_token("https://graph.microsoft.com/.default")
    if not token:
        return None

    headers = {
        "Authorization": f"Bearer {token}",
        "ConsistencyLevel": "eventual",
    }
    semaphore = asyncio.Semaphore(MAX_CONCURRENT_REQUESTS)
    owner_params = urlencode({
        "$select": "id,displayName,userPrincipalName",
        "$top": "999",
    })
    role_params = urlencode({"$top": "999"})
    app_filter_params = urlencode({
        "$filter": f"appId eq '{requested_id}'",
        "$top": "2",
        "$select": DIRECT_AGENT_SELECT,
    })
    app_filter_url = (
        f"{GRAPH_ROOT}/beta/servicePrincipals?{app_filter_params}"
    )
    graph_url = GRAPH_APP_IDENTITY_URL

    async with httpx.AsyncClient(
        headers=headers,
        timeout=REQUEST_TIMEOUT,
        follow_redirects=False,
    ) as client:
        async def fetch_principal() -> tuple[dict | None, dict[str, object]]:
            direct_url = (
                f"{GRAPH_ROOT}/beta/servicePrincipals/{requested_id}"
                f"?$select={DIRECT_AGENT_SELECT}"
            )
            response = await _request(client, "get", direct_url, semaphore)
            if response.status_code == 200:
                body = response.json()
                if isinstance(body, dict) and body.get("id"):
                    return body, _source_status("COMPLETA", 1)
            elif response.status_code == 404:
                candidates, status = await _fetch_all_pages(
                    client,
                    app_filter_url,
                    semaphore,
                    optional=True,
                )
                principal = next(
                    (
                        item for item in candidates
                        if str(item.get("appId", "")).lower() == requested_id
                    ),
                    candidates[0] if candidates else None,
                )
                return principal, status

            return None, _source_status(
                "PARCIAL",
                detail=f"Lookup de Service Principal respondió HTTP {response.status_code}.",
            )

        async def fetch_relationships(principal_id: str):
            owners_url = (
                f"{GRAPH_ROOT}/v1.0/servicePrincipals/{principal_id}/owners?"
                f"{owner_params}"
            )
            roles_url = (
                f"{GRAPH_ROOT}/v1.0/servicePrincipals/{principal_id}/appRoleAssignments?"
                f"{role_params}"
            )
            grants_url = (
                f"{GRAPH_ROOT}/v1.0/oauth2PermissionGrants?"
                + urlencode({
                    "$filter": f"clientId eq '{principal_id}'",
                    "$top": "999",
                    "$select": "id,clientId,resourceId,consentType,principalId,scope",
                })
            )
            return await asyncio.gather(
                _fetch_all_pages(client, owners_url, semaphore, optional=True),
                _fetch_all_pages(client, roles_url, semaphore, optional=True),
                _fetch_all_pages(client, grants_url, semaphore, optional=True),
                return_exceptions=True,
            )

        initial_results = await asyncio.gather(
            fetch_principal(),
            fetch_relationships(requested_id),
            _fetch_all_pages(client, graph_url, semaphore, optional=True),
            return_exceptions=True,
        )
        for result in initial_results:
            if isinstance(result, asyncio.CancelledError):
                raise result
        principal_result = initial_results[0]
        if isinstance(principal_result, Exception):
            logger.warning("Direct AgentIdentity lookup failed: %s", principal_result)
            return None
        principal, principal_status = principal_result
        if not principal:
            return None

        principal_id = str(principal.get("id") or "").lower()
        if not principal_id:
            return None
        relationships = initial_results[1]
        if isinstance(relationships, Exception):
            relationships = []
        if principal_id != requested_id:
            relationships = await fetch_relationships(principal_id)
        if isinstance(relationships, list):
            for result in relationships:
                if isinstance(result, asyncio.CancelledError):
                    raise result

        def unpack_result(result) -> tuple[list[dict], dict[str, object]]:
            if (
                isinstance(result, tuple)
                and len(result) == 2
                and isinstance(result[0], list)
                and isinstance(result[1], dict)
            ):
                return result
            return [], _source_status(
                "PARCIAL",
                detail="No se pudo completar una consulta de relaciones del agente.",
            )

        owner_records, owner_status = unpack_result(
            relationships[0] if len(relationships) > 0 else None
        )
        application_grants, role_status = unpack_result(
            relationships[1] if len(relationships) > 1 else None
        )
        delegated_grants, delegated_status = unpack_result(
            relationships[2] if len(relationships) > 2 else None
        )
        graph_result = initial_results[2]
        graph_records, _ = unpack_result(
            graph_result if not isinstance(graph_result, Exception) else None
        )
        graph_resource = next(iter(graph_records), {})
        graph_resource_id = str(graph_resource.get("id") or "").lower()
        graph_roles = {
            str(role.get("id", "")).lower(): str(role.get("value", ""))
            for role in graph_resource.get("appRoles", [])
            if isinstance(role, dict) and role.get("id")
        }

    graph_delegated = [
        grant for grant in delegated_grants
        if graph_resource_id
        and str(grant.get("resourceId", "")).lower() == graph_resource_id
    ]
    graph_application_grants = [
        grant for grant in application_grants
        if graph_resource_id
        and str(grant.get("resourceId", "")).lower() == graph_resource_id
    ]
    delegated_permissions = sorted({
        scope
        for grant in delegated_grants
        for scope in str(grant.get("scope", "")).split()
    })
    application_permissions = sorted({
        graph_roles.get(
            str(grant.get("appRoleId", "")).lower(),
            f"AppRole:{grant.get('appRoleId', '')}",
        )
        for grant in application_grants
        if grant.get("appRoleId")
    })
    owner_details = [
        {
            "id": str(owner.get("id", "")),
            "displayName": str(owner.get("displayName") or ""),
            "userPrincipalName": str(owner.get("userPrincipalName") or ""),
        }
        for owner in owner_records
        if owner.get("id")
    ]
    consent_types = {
        str(grant.get("consentType", "")).lower()
        for grant in delegated_grants
    }
    user_ids = {
        str(grant.get("principalId", "")).lower()
        for grant in delegated_grants
        if grant.get("principalId")
    }
    if "allprincipals" in consent_types or application_grants:
        consent = "Administrador"
    elif delegated_grants:
        consent = f"Usuario ({max(len(user_ids), 1)})"
    else:
        consent = "Ninguno"

    notes = str(principal.get("notes") or "")
    environment_id, bot_id = _extract_agent_identity_metadata(notes)
    platform, is_agent, used_by_ai = _platform_for_record({
        "nombre": _record_name(principal),
        "tags": _clean_tags(principal.get("tags")),
        "servicePrincipalType": principal.get("servicePrincipalType", ""),
        "_explicitPlatform": "",
        "_agentIdentity": str(
            principal.get("servicePrincipalType", "")
        ).lower() == "agentidentity",
        "_catalog": False,
    })
    enabled = principal.get("accountEnabled") is not False
    owners_verified = owner_status.get("estado") == "COMPLETA"
    item = {
        "nombre": _record_name(principal) or "Agente sin nombre",
        "objectId": str(principal.get("id") or ""),
        "appId": str(principal.get("appId") or ""),
        "id": str(principal.get("id") or ""),
        "creadoEl": principal.get("createdDateTime") or "",
        "plataforma": platform,
        "esAgenteIA": is_agent,
        "usadoPorAgentesIA": used_by_ai,
        "servicePrincipalType": principal.get("servicePrincipalType", ""),
        "servicePrincipalObjectId": principal_id,
        "accountEnabled": enabled,
        "enabled": enabled,
        "estado": "Habilitado" if enabled else "Deshabilitado",
        "environmentId": environment_id,
        "botId": bot_id,
        "_searchNotes": notes,
        "tags": _clean_tags(principal.get("tags")),
        "propietarios": owner_details,
        "propietariosVerificados": owners_verified,
        "sinPropietario": owners_verified and not owner_details,
        "permisosDelegados": delegated_permissions,
        "permisosAplicacion": application_permissions,
        "permisos": sorted(set(delegated_permissions + application_permissions)),
        "oauthGrants": delegated_grants,
        "graphOauthGrants": graph_delegated,
        "applicationGrants": application_grants,
        "graphApplicationGrants": graph_application_grants,
        "tipoConsentimiento": consent,
        "usuariosConsentidos": len(user_ids),
        "tipoPermiso": (
            "Mixto" if delegated_grants and application_grants
            else "Delegado" if delegated_grants
            else "Aplicación" if application_grants
            else "Ninguno"
        ),
        "accesoGraphApi": (
            "Sí" if graph_delegated or graph_application_grants else "No"
        ),
        "editor": "N/D",
        "publisherName": "",
        "verifiedPublisher": None,
        "appOwnerOrganizationId": "",
        "origen": "Interno",
        "fuentesInventario": ["servicePrincipals", "directAgentLookup"],
        "sourceIds": [str(principal.get("id") or "")],
    }
    _marcar_clasificacion_ia(item)
    _apply_risk_score(item, _cargar_snapshot_defender())
    item["estado"] = (
        "Deshabilitado" if not item["enabled"] else "Habilitado"
    )
    item["id"] = item["objectId"]
    item["sinPropietario"] = owners_verified and not owner_details
    item["propietariosVerificados"] = owners_verified
    if principal_status.get("estado") != "COMPLETA":
        item["lookupEstado"] = principal_status.get("estado", "PARCIAL")
    if role_status.get("estado") != "COMPLETA":
        item["lookupPermisosEstado"] = role_status.get("estado", "PARCIAL")
    if delegated_status.get("estado") != "COMPLETA":
        item["lookupConcesionesEstado"] = delegated_status.get("estado", "PARCIAL")
    return item


def _peek_cached_inventory() -> dict[str, object] | None:
    cached_inventory = _UNIFIED_AUDIT_CACHE.get("inventory")
    if (
        cached_inventory is None
        or time.monotonic() >= float(_UNIFIED_AUDIT_CACHE.get("expires_at", 0))
    ):
        return None
    return {
        "inventory": cached_inventory,
        "sources": _UNIFIED_AUDIT_CACHE.get("sources", {}),
        "elapsed": _UNIFIED_AUDIT_CACHE.get("elapsed", 0),
        "cacheHit": True,
    }


async def _get_cached_inventory(
    force_refresh: bool,
) -> tuple[dict[str, object] | None, str | None]:
    now = time.monotonic()
    cached_inventory = _UNIFIED_AUDIT_CACHE.get("inventory")
    if (
        not force_refresh
        and cached_inventory is not None
        and now < float(_UNIFIED_AUDIT_CACHE.get("expires_at", 0))
    ):
        return {
            "inventory": cached_inventory,
            "sources": _UNIFIED_AUDIT_CACHE.get("sources", {}),
            "elapsed": _UNIFIED_AUDIT_CACHE.get("elapsed", 0),
            "cacheHit": True,
        }, None

    async with _UNIFIED_AUDIT_CACHE_LOCK:
        now = time.monotonic()
        cached_inventory = _UNIFIED_AUDIT_CACHE.get("inventory")
        if (
            not force_refresh
            and cached_inventory is not None
            and now < float(_UNIFIED_AUDIT_CACHE.get("expires_at", 0))
        ):
            return {
                "inventory": cached_inventory,
                "sources": _UNIFIED_AUDIT_CACHE.get("sources", {}),
                "elapsed": _UNIFIED_AUDIT_CACHE.get("elapsed", 0),
                "cacheHit": True,
            }, None
        started = time.monotonic()
        try:
            data = await _collect_unified_inventory()
        except RuntimeError as ex:
            return None, str(ex)
        except Exception as ex:
            logger.exception("Unified asynchronous audit failed.")
            return None, "No se pudo completar la auditoría. Consulte los registros de la Function App."

        data["elapsed"] = round(time.monotonic() - started, 2)
        data["cacheHit"] = False
        _UNIFIED_AUDIT_CACHE.update({
            "expires_at": time.monotonic() + CACHE_TTL_SECONDS,
            "inventory": data["inventory"],
            "sources": data["sources"],
            "elapsed": data["elapsed"],
        })
        return data, None


def _normalize_filter_and_search(
    filter_value: str,
    search_value: str,
) -> tuple[str, str]:
    normalized_filter_phrase = normalizar_texto(filter_value or "all")
    filter_name = FRASES_GENERICAS_IGNORAR.get(
        normalized_filter_phrase,
        normalized_filter_phrase.replace(" ", "_"),
    )
    search_text = normalizar_texto(search_value or "")
    filter_name = FRASES_GENERICAS_IGNORAR.get(filter_name, filter_name)
    if search_text in FRASES_GENERICAS_IGNORAR:
        filter_name = FRASES_GENERICAS_IGNORAR[search_text]
        search_text = ""
    aliases = {
        "riesgos": "riesgo",
        "riesgosos": "riesgo",
        "sin_propietarios": "sin_propietario",
        "agentes": "agentes_ia",
        "ia": "agentes_ia",
    }
    return aliases.get(filter_name, filter_name), search_text


def _extract_uuid(search_term: str) -> str:
    match = UUID_PATTERN.search(str(search_term or ""))
    return match.group(0).lower() if match else ""


def _matches_uuid(item: dict, identifier: str) -> bool:
    return any(
        str(item.get(field) or "").strip().lower() == identifier
        for field in ("objectId", "appId", "botId", "environmentId")
    )


def _search_tokens(search_term: str) -> list[str]:
    text_without_uuid = UUID_PATTERN.sub(" ", str(search_term or ""))
    words = re.findall(r"[a-z0-9]+", normalizar_texto(text_without_uuid))
    return list(dict.fromkeys(
        word for word in words
        if word not in SEARCH_STOP_WORDS and len(word) > 1
    ))


def _search_score(item: dict, search_term: str) -> int:
    tokens = _search_tokens(search_term)
    if not tokens:
        return 0
    fields = (
        ("nombre", 4),
        ("_searchNotes", 1),
        ("plataforma", 2),
        ("objectId", 4),
        ("appId", 4),
        ("botId", 4),
        ("environmentId", 4),
        ("editor", 1),
    )
    normalized_fields = [
        (normalizar_texto(item.get(field, "")), weight)
        for field, weight in fields
    ]
    matched_tokens = 0
    score = 0
    for token in tokens:
        weight = max(
            (
                field_weight
                for field_value, field_weight in normalized_fields
                if token in field_value
            ),
            default=0,
        )
        if weight:
            matched_tokens += 1
            score += weight
    minimum_matches = max(1, (len(tokens) + 1) // 2)
    return score if matched_tokens >= minimum_matches else 0


def _matches_search(item: dict, search_term: str) -> bool:
    if not search_term:
        return True
    identifier = _extract_uuid(search_term)
    if identifier and _matches_uuid(item, identifier):
        return True
    return _search_score(item, search_term) > 0


def _build_response(
    data: dict[str, object],
    filter_name: str,
    search_term: str,
    limit: int,
    direct_record: dict | None = None,
) -> dict[str, object]:
    inventory = data["inventory"]
    sources = data["sources"]
    search_inventory = list(inventory)
    if direct_record and not any(
        _matches_uuid(item, _extract_uuid(search_term))
        for item in search_inventory
    ):
        search_inventory.append(direct_record)
    identifier = _extract_uuid(search_term)
    if identifier:
        filtered = [
            item for item in search_inventory
            if _matches_uuid(item, identifier)
        ]
        if not filtered:
            textual_search = UUID_PATTERN.sub(" ", search_term)
            filtered = [
                item for item in search_inventory
                if _matches_search(item, textual_search)
            ]
    else:
        filtered = [
            item for item in search_inventory
            if _matches_search(item, search_term)
        ] if search_term else search_inventory
    if filter_name == "riesgo":
        filtered = [
            item for item in filtered
            if int(item.get("puntuacionRiesgo", 0)) >= UMBRAL_RIESGO_ALTO
        ]
    elif filter_name == "sin_propietario":
        filtered = [
            item for item in filtered
            if item.get("esAgenteIA") and item.get("sinPropietario")
        ]
    elif filter_name == "agentes_ia":
        filtered = [item for item in filtered if item.get("esAgenteIA")]
    elif filter_name == "no_administrados":
        filtered = [item for item in filtered if item.get("noAdministrado")]

    filtered.sort(
        key=lambda item: (
            _search_score(item, search_term) if search_term else 0,
            int(item.get("puntuacionRiesgo", 0)),
            normalizar_texto(item.get("nombre", "")),
        ),
        reverse=True,
    )
    platform_counts: dict[str, int] = defaultdict(int)
    for item in inventory:
        platform_counts[str(item.get("plataforma") or "Otros")] += 1

    service_principal_items = [
        item for item in inventory
        if "servicePrincipals" in item.get("fuentesInventario", [])
    ]
    agent_identity_count = sum(
        1 for item in inventory
        if item.get("esAgenteIA")
        and (
            "servicePrincipals" in item.get("fuentesInventario", [])
            or "agentIdentities" in item.get("fuentesInventario", [])
        )
    )
    agent365_count = sum(
        1 for item in inventory
        if "catalog" in item.get("fuentesInventario", [])
    )
    agent_items = [item for item in inventory if item.get("esAgenteIA")]
    risk_count = sum(
        1 for item in inventory
        if int(item.get("puntuacionRiesgo", 0)) >= UMBRAL_RIESGO_ALTO
    )
    metricas = {
        "totalInventarioUnificado": len(inventory),
        "identidadesAgentesEntra": agent_identity_count,
        "aplicacionesOAuthDefender": len(service_principal_items),
        "agentesAgent365": agent365_count,
        "agentesSinPropietario": sum(
            1 for item in agent_items if item.get("sinPropietario")
        ),
        "agentesSinPropietarioVerificados": sum(
            1 for item in agent_items
            if item.get("sinPropietario") and item.get("propietariosVerificados")
        ),
        "agentesEnRiesgo": sum(
            1 for item in agent_items
            if int(item.get("puntuacionRiesgo", 0)) >= UMBRAL_RIESGO_ALTO
        ),
        "elementosEnRiesgo": risk_count,
        "umbralRiesgo": UMBRAL_RIESGO_ALTO,
        "coberturaFuentes": (
            "COMPLETA"
            if all(source.get("estado") == "COMPLETA" for source in sources.values())
            else "PARCIAL"
        ),
    }
    metricas_globales = {
        "totalInventario": len(inventory),
        "totalAplicaciones": metricas["aplicacionesOAuthDefender"],
        "totalAgentesRegistrados": agent365_count,
        "posiblesAgentesIA": len(agent_items),
        "agentesEnRiesgo": metricas["agentesEnRiesgo"],
        "agentesSinPropietario": metricas["agentesSinPropietario"],
        "agentesNoAdministrados": sum(
            1 for item in inventory if item.get("noAdministrado")
        ),
        "recursosAzureIA": sources.get("azureResourceGraph", {}).get("registros", 0),
        "aplicacionesCloudObservadas": sources.get("defenderXdr", {}).get("registros", 0),
        "coberturaPermisosAplicacion": sources.get(
            "appRoleAssignments", {}
        ).get("estado", "PARCIAL"),
    }
    executive_summary = (
        f"Inventario unificado: {len(inventory)} registros; "
        f"{agent_identity_count} identidades de agente Entra; "
        f"{len(service_principal_items)} aplicaciones OAuth/Service Principals; "
        f"{agent365_count} paquetes del catálogo; "
        f"{metricas['agentesSinPropietario']} agentes sin propietario verificado; "
        f"{metricas['agentesEnRiesgo']} agentes con riesgo >= {UMBRAL_RIESGO_ALTO}. "
        f"Cobertura: {metricas['coberturaFuentes']}."
    )
    if search_term and not filtered:
        executive_summary = (
            "No se encontró una coincidencia en las fuentes disponibles para "
            f"'{search_term}'. Cobertura: {metricas['coberturaFuentes']}."
        )
    elif filter_name == "riesgo":
        executive_summary = (
            f"Elementos con puntuación de riesgo >= {UMBRAL_RIESGO_ALTO}: "
            f"{len(filtered)}. Resultados ordenados por riesgo descendente."
        )
    elif filter_name != "all":
        executive_summary = (
            f"Filtro {filter_name}: {len(filtered)} resultados. "
            f"Cobertura: {metricas['coberturaFuentes']}."
        )
    top_records = [
        {key: value for key, value in item.items() if key != "_searchNotes"}
        for item in filtered[:limit]
    ]
    compatibility_agent_metrics = {
        "totalAgentes": len(inventory),
        "totalAplicaciones": metricas["aplicacionesOAuthDefender"],
        "totalAgentesRegistrados": agent365_count,
        "posiblesAgentesIA": len(agent_items),
        "agentesEnRiesgo": metricas["agentesEnRiesgo"],
        "agentesSinPropietario": metricas["agentesSinPropietario"],
        "agentesNoAdministrados": metricas_globales["agentesNoAdministrados"],
        "coberturaFuentes": metricas["coberturaFuentes"],
        "umbralRiesgo": UMBRAL_RIESGO_ALTO,
    }
    return {
        "status": "SUCCESS",
        "respuestaEjecutiva": executive_summary,
        "estadoCobertura": metricas["coberturaFuentes"],
        "fuentes": sources,
        "metricas": metricas,
        "distribucionPlataforma": dict(sorted(platform_counts.items())),
        "totalEncontrados": len(filtered),
        "agentes": top_records,
        "metricasGlobales": metricas_globales,
        "metricasAgentMap": compatibility_agent_metrics,
        "distribucionPorPlataforma": dict(sorted(platform_counts.items())),
        "totalInventario": len(inventory),
        "totalFiltrados": len(filtered),
        "tiempoRespuestaSegundos": data.get("elapsed", 0),
        "cacheTtlSegundos": CACHE_TTL_SECONDS,
        "cacheHit": data.get("cacheHit", False),
    }


def _format_governance_card(item: dict) -> str:
    owners = item.get("propietarios", [])
    if owners:
        owner_labels = [
            " — ".join(
                value for value in (
                    str(owner.get("displayName") or "").strip(),
                    str(owner.get("userPrincipalName") or "").strip(),
                )
                if value
            ) or str(owner.get("id") or "")
            for owner in owners
        ]
        owner_summary = "; ".join(owner_labels)
    elif item.get("propietariosVerificados"):
        owner_summary = "SIN PROPIETARIO"
    else:
        owner_summary = "No verificado (no se pudo confirmar la propiedad)"

    delegated = item.get("permisosDelegados", [])
    application = item.get("permisosAplicacion", [])
    if not delegated:
        delegated = ["Ninguno"]
    if not application:
        application = ["Ninguno"]
    state = (
        "Deshabilitado"
        if item.get("estado") == "Deshabilitado" or item.get("enabled") is False
        else "Activo / Habilitado"
    )
    created = item.get("creadoEl") or "N/D"
    return "\n".join((
        "Ficha Técnica de Gobernanza",
        f"Nombre registrado en Entra ID: {item.get('nombre') or 'N/D'}",
        f"Plataforma: {item.get('plataforma') or 'N/D'}",
        f"Object ID: {item.get('objectId') or 'N/D'}",
        f"Application ID: {item.get('appId') or 'N/D'}",
        f"Power Platform Environment ID: {item.get('environmentId') or 'N/D'}",
        f"Bot ID: {item.get('botId') or 'N/D'}",
        f"Estado: {state}",
        f"Fecha de creación: {created}",
        f"Propietarios / Patrocinadores: {owner_summary}",
        f"Puntuación de riesgo: {item.get('puntuacionRiesgo', 0)}/100 "
        f"({item.get('nivelRiesgo', 'N/D')})",
        f"Permisos delegados: {', '.join(delegated)}",
        f"Permisos de aplicación: {', '.join(application)}",
        f"Acceso a Graph API: {item.get('accesoGraphApi', 'No')}",
        f"Nivel de privilegio: {item.get('nivelPrivilegio', 'N/D')}",
    ))


@bp_audit.route(
    route="get-full-audit",
    auth_level=func.AuthLevel.FUNCTION,
    methods=["GET", "POST"],
)
async def get_full_audit(req: func.HttpRequest) -> func.HttpResponse:
    fields, error = read_request_fields(
        req,
        ("filter", "search", "limit", "forceRefresh"),
    )
    if error:
        return _json_response({"status": "ERROR", "message": error}, 400)

    filter_name, search_term = _normalize_filter_and_search(
        str(fields.get("filter") or "all"),
        str(fields.get("search") or ""),
    )
    if filter_name not in SUPPORTED_FILTERS:
        return _json_response({
            "status": "ERROR",
            "message": (
                "filter debe ser all, riesgo, sin_propietario, "
                "agentes_ia o no_administrados."
            ),
        }, 400)
    try:
        limit = int(fields.get("limit", DEFAULT_RESULT_LIMIT))
    except (TypeError, ValueError):
        return _json_response(
            {"status": "ERROR", "message": "'limit' debe ser un entero."},
            400,
        )
    if not 1 <= limit <= MAX_RESULT_LIMIT:
        return _json_response({
            "status": "ERROR",
            "message": f"'limit' debe estar entre 1 y {MAX_RESULT_LIMIT}.",
        }, 400)

    raw_force_refresh = fields.get("forceRefresh", False)
    force_refresh = (
        raw_force_refresh is True
        or str(raw_force_refresh).strip().lower() in {"true", "1", "yes", "si"}
    )
    identifier = _extract_uuid(search_term)
    request_started = time.monotonic()
    data = None
    error = None
    direct_record = None
    cached_data = None if force_refresh else _peek_cached_inventory()
    if identifier:
        cache_has_exact_match = bool(
            cached_data
            and any(
                _matches_uuid(item, identifier)
                for item in cached_data.get("inventory", [])
            )
        )
        if cache_has_exact_match:
            data = cached_data
        else:
            direct_record = await fetch_single_agent_by_id(identifier)
            if force_refresh:
                data, error = await _get_cached_inventory(True)
            else:
                data = cached_data
                if data is None and direct_record is None:
                    data, error = await _get_cached_inventory(False)
    else:
        data, error = await _get_cached_inventory(force_refresh)

    if data is None and direct_record:
        data = {
            "inventory": [direct_record],
            "sources": {
                "servicePrincipals": _source_status(
                    "PARCIAL",
                    1,
                    "Ficha obtenida mediante lookup puntual; el inventario general no estuvo disponible.",
                ),
                "agentIdentities": _source_status(
                    "PARCIAL",
                    1,
                    "Ficha obtenida mediante lookup puntual; la colección completa no se verificó.",
                ),
            },
            "elapsed": 0,
            "cacheHit": False,
        }

    if data is None:
        return _json_response({
            "status": "ERROR",
            "message": error or "No se pudo obtener el inventario.",
            "estadoCobertura": "PARCIAL",
            "metricas": {},
            "distribucionPlataforma": {},
            "totalEncontrados": 0,
            "agentes": [],
        }, 502)
    payload = _build_response(
        data,
        filter_name,
        search_term,
        limit,
        direct_record=direct_record,
    )
    if (
        payload["totalEncontrados"] <= 5
        and len(payload["agentes"]) == payload["totalEncontrados"]
        and payload["agentes"]
        and search_term
    ):
        cards = [
            _format_governance_card(item)
            for item in payload["agentes"]
        ]
        payload["respuestaEjecutiva"] = "\n\n".join(cards)
        if len(payload["agentes"]) == 1:
            payload["fichaTecnica"] = payload["agentes"][0]
    if direct_record:
        payload["lookupDirecto"] = True
    payload["tiempoRespuestaSegundos"] = round(
        time.monotonic() - request_started,
        3,
    )
    return _json_response(payload)


def _json_response(
    payload: dict,
    status_code: int = 200,
) -> func.HttpResponse:
    return func.HttpResponse(
        json.dumps(payload, ensure_ascii=False),
        status_code=status_code,
        mimetype="application/json",
    )
