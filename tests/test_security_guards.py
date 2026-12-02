import asyncio
import base64
import hashlib
import hmac
import json
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx

from blueprints.evaluate_prompt import evaluate_prompt
from blueprints.get_full_audit import (
    _apply_risk_score,
    _fetch_all_pages,
    _fetch_app_role_assignments,
    _marcar_clasificacion_ia,
    _normalize_filter_and_search,
    _score_defender,
    ejecutar_inventario_concurrente,
)
from blueprints import create_agent as create_agent_module
from blueprints import audit_endpoint
from blueprints import get_full_audit as audit_module
from shared import enterprise_sources
from shared import agent_approval, config, notifier
from shared.request_data import read_request_fields


def _approval_token(action, target_id, details, secret, issued_at=None, expires_at=None, approved_by="approver@coem.co"):
    now = int(time.time())
    payload = {
        "action": action,
        "targetId": target_id,
        "detailsSha256": hashlib.sha256(details.encode("utf-8")).hexdigest(),
        "approvedBy": approved_by,
        "approvalId": "approval-123",
        "issuedAt": now if issued_at is None else issued_at,
        "expiresAt": now + 300 if expires_at is None else expires_at,
    }
    encoded_payload = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ).decode("ascii").rstrip("=")
    signature = hmac.new(secret.encode("utf-8"), encoded_payload.encode("ascii"), hashlib.sha256).digest()
    encoded_signature = base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")
    return f"{encoded_payload}.{encoded_signature}"


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.secret = "test-secret-with-at-least-32-bytes"
        self.config = (
            patch.object(agent_approval, "AGENT_APPROVAL_HMAC_SECRET", self.secret),
            patch.object(agent_approval, "AGENT_APPROVER_EMAILS", frozenset({"approver@coem.co"})),
        )
        for item in self.config:
            item.start()
            self.addCleanup(item.stop)

    def test_accepts_valid_scoped_approval(self):
        token = _approval_token("deploy-agent", "object-1", "agent objective", self.secret)
        result = agent_approval.validar_aprobacion_operacion(
            token, "deploy-agent", "object-1", "agent objective"
        )
        self.assertEqual((True, 200), result[:2])

    def test_rejects_wrong_target_or_details(self):
        token = _approval_token("deploy-agent", "object-1", "agent objective", self.secret)
        result = agent_approval.validar_aprobacion_operacion(
            token, "deploy-agent", "object-2", "agent objective"
        )
        self.assertEqual(403, result[1])

    def test_rejects_expired_or_unapproved_tokens(self):
        now = int(time.time())
        expired = _approval_token(
            "deploy-agent", "object-1", "objective", self.secret,
            issued_at=now - 600, expires_at=now - 1,
        )
        unapproved = _approval_token(
            "deploy-agent", "object-1", "objective", self.secret,
            approved_by="outside@example.net",
        )
        for token in (expired, unapproved):
            with self.subTest(token=token[:12]):
                result = agent_approval.validar_aprobacion_operacion(
                    token, "deploy-agent", "object-1", "objective"
                )
                self.assertEqual(403, result[1])

    def test_fails_closed_without_approval_configuration(self):
        with patch.object(agent_approval, "AGENT_APPROVAL_HMAC_SECRET", ""):
            result = agent_approval.validar_aprobacion_operacion("", "deploy-agent", "id", "details")
        self.assertEqual(503, result[1])


class NotificationRecipientTests(unittest.TestCase):
    def test_only_allows_configured_domains(self):
        with patch.object(notifier, "ALLOWED_NOTIFICATION_DOMAINS", ("coem.co",)):
            self.assertTrue(notifier._validar_destinatario("user@coem.co"))
            self.assertFalse(notifier._validar_destinatario("user@example.net"))
            self.assertFalse(notifier._validar_destinatario("user@sub.coem.co"))
            self.assertFalse(notifier._validar_destinatario("user@coem.co\r\nBcc: other@example.net"))


class AgentDeploymentGateTests(unittest.TestCase):
    class Request:
        params = {}
        method = "POST"

        def get_json(self):
            return {
                "solicitud": "Asistente interno",
                "agentObjectId": "12345678-1234-1234-1234-123456789012",
            }

    def test_denies_deployment_before_graph_when_approval_is_missing(self):
        with patch.object(
            create_agent_module,
            "validar_aprobacion_operacion",
            return_value=(False, 503, "Approval unavailable"),
        ), patch.object(create_agent_module, "get_graph_token") as get_graph_token:
            response = create_agent_module.create_agent(self.Request())

        self.assertEqual(503, response.status_code)
        get_graph_token.assert_not_called()


class PromptReviewTests(unittest.TestCase):
    class Request:
        params = {}
        method = "POST"
        headers = {}

        def __init__(self, body):
            self.body = body

        def get_json(self):
            return self.body

    def test_keyword_clear_prompt_returns_policy_signature(self):
        response = evaluate_prompt(self.Request({"prompt": "Ayúdame a redactar una agenda."}))
        payload = json.loads(response.get_body())
        self.assertEqual("APPROVED", payload["status"])
        self.assertEqual("SIG_GOV_APPROVED_OK", payload["signature"])

    def test_matching_blocked_term_is_rejected(self):
        response = evaluate_prompt(self.Request({"prompt": "Necesito la contraseña."}))
        payload = json.loads(response.get_body())
        self.assertEqual("REJECTED", payload["status"])
        self.assertEqual("DLP_BLOCKED", payload["signature"])

    def test_client_supplied_user_id_cannot_bypass_dlp(self):
        request = self.Request({
            "prompt": "Necesito la contraseña.",
            "userId": "governance-owner@coem.co",
        })
        with patch.object(config, "TRUSTED_USER_AUTH_ENABLED", True), patch(
            "blueprints.evaluate_prompt.get_graph_token"
        ) as graph_token:
            response = evaluate_prompt(request)
        self.assertEqual("REJECTED", json.loads(response.get_body())["status"])
        graph_token.assert_not_called()

    def test_authenticated_governance_member_can_use_explicit_dlp_exception(self):
        request = self.Request({"prompt": "Necesito la contraseña."})
        with patch(
            "blueprints.evaluate_prompt._is_governance_member_or_owner",
            return_value=True,
        ):
            payload = json.loads(evaluate_prompt(request).get_body())
        self.assertEqual("SIG_GOV_BYPASS_OWNER_OK", payload["signature"])


class DefenderSnapshotMatchingTests(unittest.TestCase):
    def test_matches_normalized_exact_names_only(self):
        snapshot = {"cafe agent": 82}
        self.assertEqual(82, _score_defender("Café Agent", snapshot))
        self.assertIsNone(_score_defender("agent", snapshot))


class ApplicationPermissionAuditTests(unittest.TestCase):
    class Response:
        status_code = 200

        def __init__(self, body):
            self.body = body

        def json(self):
            return self.body

    class Session:
        def __init__(self, bodies):
            self.bodies = iter(bodies)
            self.urls = []

        def post(self, url, json, timeout):
            self.urls.append(url)
            return ApplicationPermissionAuditTests.Response(next(self.bodies))

    def test_reads_application_assignments_in_graph_batch(self):
        session = self.Session([{
            "responses": [{
                "id": "0",
                "status": 200,
                "body": {"value": [{"id": "assignment-1"}]},
            }]
        }])
        assignments, complete = _fetch_app_role_assignments(
            session, [{"id": "principal-1"}]
        )
        self.assertTrue(complete)
        self.assertEqual("assignment-1", assignments["principal-1"][0]["id"])
        self.assertEqual("https://graph.microsoft.com/v1.0/$batch", session.urls[0])

    def test_marks_failed_graph_batches_as_incomplete(self):
        session = self.Session([{
            "responses": [{"id": "0", "status": 403, "body": {}}]
        }])
        assignments, complete = _fetch_app_role_assignments(
            session, [{"id": "principal-1"}]
        )
        self.assertFalse(complete)
        self.assertNotIn("principal-1", assignments)

    def test_follows_graph_batch_pagination(self):
        session = self.Session([
            {
                "responses": [{
                    "id": "0",
                    "status": 200,
                    "body": {
                        "value": [{"id": "assignment-1"}],
                        "@odata.nextLink": (
                            "https://graph.microsoft.com/v1.0/servicePrincipals/"
                            "principal-1/appRoleAssignments?$skiptoken=next"
                        ),
                    },
                }]
            },
            {
                "responses": [{
                    "id": "0",
                    "status": 200,
                    "body": {"value": [{"id": "assignment-2"}]},
                }]
            },
        ])
        assignments, complete = _fetch_app_role_assignments(
            session, [{"id": "principal-1"}]
        )
        self.assertTrue(complete)
        self.assertEqual(["assignment-1", "assignment-2"], [
            item["id"] for item in assignments["principal-1"]
        ])
        self.assertEqual(2, len(session.urls))

    def test_inventory_enriches_catalog_packages_with_both_permission_types(self):
        class GraphSession:
            def __init__(self):
                self.urls = []

            def get(self, url, params=None, timeout=None):
                self.urls.append(url)
                if "/beta/copilot/admin/catalog/packages" in url:
                    return ApplicationPermissionAuditTests.Response({
                        "value": [{
                            "id": "package-1",
                            "appId": "app-1",
                            "displayName": "Test Agent",
                            "state": "Active",
                            "shortDescription": "Internal AI assistant",
                            "platform": "Copilot Studio",
                            "publisher": "Contoso",
                            "elementTypes": ["CustomEngineAgent"],
                            "agentIdentityId": "agent-identity-1",
                            "isBlocked": False,
                        }]
                    })
                if "servicePrincipals?$filter=appId" in url:
                    return ApplicationPermissionAuditTests.Response({
                        "value": [{
                            "id": "graph-sp",
                            "appId": audit_module.GRAPH_APP_ID,
                            "appRoles": [{"id": "role-mail-read", "value": "Mail.Read.All"}],
                        }]
                    })
                if "/servicePrincipals?" in url:
                    return ApplicationPermissionAuditTests.Response({
                        "value": [{
                            "id": "sp-1",
                            "appId": "app-1",
                            "displayName": "Test Agent",
                            "accountEnabled": True,
                            "publisherName": "Contoso",
                            "verifiedPublisher": {"displayName": "Contoso"},
                            "tags": [],
                        }, {
                            "id": "graph-sp",
                            "appId": audit_module.GRAPH_APP_ID,
                            "displayName": "Microsoft Graph",
                            "accountEnabled": True,
                            "publisherName": "Microsoft",
                            "verifiedPublisher": {"displayName": "Microsoft"},
                            "tags": [],
                        }]
                    })
                if "/applications?" in url:
                    return ApplicationPermissionAuditTests.Response({
                        "value": [{
                            "id": "application-1",
                            "appId": "app-1",
                            "displayName": "Test Agent",
                            "description": "Internal AI assistant",
                            "requiredResourceAccess": [],
                        }]
                    })
                if "oauth2PermissionGrants" in url:
                    return ApplicationPermissionAuditTests.Response({
                        "value": [{
                            "id": "delegated-1",
                            "clientId": "sp-1",
                            "resourceId": "graph-sp",
                            "scope": "Mail.Read",
                            "consentType": "AllPrincipals",
                            "principalId": None,
                        }]
                    })
                raise AssertionError(f"Unexpected Graph URL: {url}")

            def post(self, url, json, timeout):
                responses = []
                for request in json["requests"]:
                    if "/owners?" in request["url"]:
                        values = [{"id": "owner-1"}]
                    elif "appRoleAssignments" in request["url"]:
                        values = [{
                            "id": "app-role-1",
                            "resourceId": "graph-sp",
                            "appRoleId": "role-mail-read",
                        }]
                    else:
                        raise AssertionError(f"Unexpected batch URL: {request['url']}")
                    responses.append({
                        "id": request["id"],
                        "status": 200,
                        "body": {"value": values},
                    })
                return ApplicationPermissionAuditTests.Response({"responses": responses})

        graph_session = GraphSession()
        with patch.object(audit_module, "get_graph_token", return_value="token"), patch.object(
            audit_module, "create_concurrent_session", return_value=graph_session
        ), patch.object(
            audit_module,
            "fetch_azure_ai_resources",
            return_value=([], {"estado": "COMPLETA", "registros": 0, "detalle": ""}),
        ), patch.object(
            audit_module,
            "fetch_defender_cloud_apps",
            return_value=([], {"estado": "COMPLETA", "registros": 0, "detalle": ""}),
        ):
            result = ejecutar_inventario_concurrente()

        self.assertNotIn("error", result)
        self.assertEqual(1, len(result["agentes"]))
        self.assertTrue(any(
            "/beta/copilot/admin/catalog/packages?$top=999" in url
            for url in graph_session.urls
        ))
        self.assertEqual("Delegado y aplicación", result["agentes"][0]["tipoPermiso"])
        self.assertEqual("Sí", result["agentes"][0]["accesoGraphAPI"])
        self.assertIn("Mail.Read.All", result["agentes"][0]["permisos"])
        self.assertTrue(result["agentes"][0]["registroAplicacion"])
        self.assertEqual("AGENTE", result["agentes"][0]["tipoInventario"])
        self.assertEqual("agent-identity-1", result["agentes"][0]["agentIdentityId"])
        self.assertEqual("Copilot Studio", result["agentes"][0]["plataforma"])
        self.assertEqual("ALTA", result["agentes"][0]["confianzaDeteccion"])
        self.assertEqual("COMPLETA", result["fuentes"]["appRoleAssignments"]["estado"])

    def test_inventory_remains_available_when_agent365_catalog_is_unlicensed(self):
        class GraphSession:
            def get(self, url, params=None, timeout=None):
                if "/beta/copilot/admin/catalog/packages" in url:
                    response = ApplicationPermissionAuditTests.Response({"error": "forbidden"})
                    response.status_code = 403
                    return response
                return ApplicationPermissionAuditTests.Response({"value": []})

            def post(self, url, json, timeout):
                return ApplicationPermissionAuditTests.Response({"responses": []})

        with patch.object(audit_module, "get_graph_token", return_value="token"), patch.object(
            audit_module, "create_concurrent_session", return_value=GraphSession()
        ), patch.object(
            audit_module,
            "fetch_azure_ai_resources",
            return_value=([], {"estado": "COMPLETA", "registros": 0, "detalle": ""}),
        ), patch.object(
            audit_module,
            "fetch_defender_cloud_apps",
            return_value=([], {"estado": "COMPLETA", "registros": 0, "detalle": ""}),
        ):
            result = ejecutar_inventario_concurrente()

        self.assertNotIn("error", result)
        self.assertEqual("PARCIAL", result["estadoCobertura"])
        self.assertEqual("PARCIAL", result["fuentes"]["agent365PackageManagement"]["estado"])
        self.assertIn("CopilotPackages.Read.All",
                      result["fuentes"]["agent365PackageManagement"]["detalle"])

    def test_graph_pages_are_not_truncated_at_a_fixed_page_count(self):
        class ManyPages:
            def __init__(self):
                self.page = 0

            def get(self, url, timeout):
                self.page += 1
                body = {"value": [{"id": str(self.page)}]}
                if self.page < 60:
                    body["@odata.nextLink"] = (
                        "https://graph.microsoft.com/v1.0/servicePrincipals"
                        f"?$skip={self.page}"
                    )
                return ApplicationPermissionAuditTests.Response(body)

        pages, status = _fetch_all_pages(
            ManyPages(),
            "https://graph.microsoft.com/v1.0/servicePrincipals?$top=999",
        )
        self.assertEqual(60, len(pages))
        self.assertEqual("COMPLETA", status["estado"])

    def test_defender_risk_weights_and_disabled_score_cap(self):
        item = {
            "nombre": "RocketReach",
            "publisherName": "External Vendor",
            "verifiedPublisher": None,
            "appOwnerOrganizationId": "external-tenant",
            "enabled": True,
            "oauthGrants": [{"scope": "Mail.Read"}],
            "graphOauthGrants": [{"scope": "Mail.Read"}],
            "applicationGrants": [],
            "graphApplicationGrants": [],
            "permisos": ["Mail.Read"],
            "tipoConsentimiento": "Administrador",
            "usuariosConsentidos": 0,
            "sinPropietario": False,
            "tags": [],
        }
        with patch.object(audit_module, "TENANT_ID", "coem-tenant"):
            _apply_risk_score(item, {})
            self.assertEqual(98, item["puntuacionRiesgo"])
            self.assertEqual("ALTO", item["nivelRiesgo"])

            item["enabled"] = False
            _apply_risk_score(item, {"rocketreach": 98})
            self.assertEqual(35, item["puntuacionRiesgo"])
            self.assertFalse(item["enRiesgo"])

    def test_non_graph_oauth_grants_do_not_add_graph_risk_weight(self):
        item = {
            "nombre": "Internal App",
            "publisherName": "Microsoft",
            "verifiedPublisher": {"displayName": "Microsoft"},
            "appOwnerOrganizationId": "coem-tenant",
            "enabled": True,
            "oauthGrants": [{"scope": "Mail.Read"}],
            "graphOauthGrants": [],
            "applicationGrants": [],
            "graphApplicationGrants": [],
            "permisos": [],
            "tipoConsentimiento": "Usuario",
            "usuariosConsentidos": 1,
            "sinPropietario": False,
            "tags": [],
        }
        with patch.object(audit_module, "TENANT_ID", "coem-tenant"):
            _apply_risk_score(item, {})

        self.assertEqual(22, item["puntuacionRiesgo"])
        self.assertEqual("ESTANDAR", item["nivelPrivilegio"])

    def test_generic_search_terms_redirect_to_requested_filter(self):
        self.assertEqual(
            ("riesgo", ""),
            _normalize_filter_and_search("all", "agentes en riesgo"),
        )
        self.assertEqual(
            ("sin_propietario", ""),
            _normalize_filter_and_search("all", "sin propietario"),
        )

    def test_ai_classifier_marks_low_confidence_agent_names(self):
        classified = _marcar_clasificacion_ia({
            "nombre": "Travel Agent",
            "plataforma": "Entra ID App Registration",
            "descripcion": "",
            "tipoRecurso": "",
        })
        self.assertTrue(classified["esPosibleIA"])
        self.assertEqual("BAJA (nombre o descripción)", classified["confianzaDeteccion"])


class EnterpriseSourceTests(unittest.TestCase):
    class Response:
        def __init__(self, status_code, body):
            self.status_code = status_code
            self.body = body

        def json(self):
            return self.body

    class AzureSession:
        def __init__(self):
            self.requests = []

        def post(self, url, json, timeout):
            self.requests.append(json)
            if len(self.requests) == 1:
                return EnterpriseSourceTests.Response(200, {
                    "data": [{"id": "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/ai1",
                              "name": "ai1", "type": "microsoft.cognitiveservices/accounts",
                              "subscriptionId": "s1", "resourceGroup": "rg", "location": "eastus"}],
                    "$skipToken": "next-page",
                })
            return EnterpriseSourceTests.Response(200, {"data": [], "resultTruncated": False})

    def test_azure_resource_graph_follows_skip_token(self):
        session = self.AzureSession()
        with patch.object(enterprise_sources, "AZURE_SUBSCRIPTION_IDS", ("s1",)), patch.object(
            enterprise_sources, "AZURE_MANAGEMENT_GROUP_IDS", ()
        ), patch.object(
            enterprise_sources, "get_scoped_token", return_value="token"
        ), patch.object(enterprise_sources, "create_concurrent_session", return_value=session):
            resources, status = enterprise_sources.fetch_azure_ai_resources()

        self.assertEqual(1, len(resources))
        self.assertEqual("COMPLETA", status["estado"])
        self.assertEqual("next-page", session.requests[1]["options"]["$skipToken"])
        self.assertEqual("Azure AI Services / Azure OpenAI",
                         enterprise_sources.map_azure_resource_to_inventory(resources[0])["plataforma"])

    def test_marks_truncated_resource_graph_results_incomplete(self):
        class TruncatedSession:
            def post(self, url, json, timeout):
                return EnterpriseSourceTests.Response(200, {
                    "data": [],
                    "resultTruncated": True,
                })

        with patch.object(enterprise_sources, "AZURE_SUBSCRIPTION_IDS", ("s1",)), patch.object(
            enterprise_sources, "AZURE_MANAGEMENT_GROUP_IDS", ()
        ), patch.object(
            enterprise_sources, "get_scoped_token", return_value="token"
        ), patch.object(
            enterprise_sources, "create_concurrent_session", return_value=TruncatedSession()
        ):
            _, status = enterprise_sources.fetch_azure_ai_resources()

        self.assertEqual("ERROR", status["estado"])
        self.assertIn("truncó resultados", status["detalle"])

    def test_defender_cloud_app_search_uses_graph_hunting_query(self):
        class DefenderSession:
            def post(self, url, json, timeout):
                self.url = url
                self.query = json["Query"]
                return EnterpriseSourceTests.Response(200, {
                    "results": [{
                        "Application": "Example AI Assistant",
                        "EventCount": 17,
                        "UserCount": 4,
                        "LastSeen": "2026-11-25T10:00:00Z",
                    }]
                })

        session = DefenderSession()
        results, status = enterprise_sources.fetch_defender_cloud_apps(session)
        item = enterprise_sources.map_defender_app_to_inventory(results[0])
        self.assertEqual("https://graph.microsoft.com/v1.0/security/runHuntingQuery", session.url)
        self.assertIn("CloudAppEvents", session.query)
        self.assertEqual("COMPLETA", status["estado"])
        self.assertEqual(17, item["eventosObservados"])


class AuditEndpointTests(unittest.IsolatedAsyncioTestCase):
    class Request:
        method = "GET"
        params = {
            "filter": "all",
            "search": "agentes en riesgo",
            "limit": "25",
            "forceRefresh": "true",
        }

    async def test_returns_filtered_count_and_limited_records(self):
        response_data = {
            "inventory": [
                {
                    "nombre": f"AI assistant {index}",
                    "objectId": f"object-{index}",
                    "appId": f"app-{index}",
                    "plataforma": "Copilot Studio",
                    "editor": "N/D",
                    "puntuacionRiesgo": 80,
                    "esAgenteIA": True,
                    "sinPropietario": False,
                    "propietariosVerificados": True,
                    "noAdministrado": False,
                    "fuentesInventario": ["servicePrincipals"],
                }
                for index in range(80)
            ],
            "sources": {
                "servicePrincipals": {"estado": "COMPLETA", "registros": 80},
                "azureResourceGraph": {"estado": "COMPLETA", "registros": 0},
                "defenderXdr": {"estado": "COMPLETA", "registros": 0},
                "appRoleAssignments": {"estado": "COMPLETA", "registros": 0},
            },
            "elapsed": 0.1,
            "cacheHit": False,
        }
        with patch.object(
            audit_endpoint,
            "_get_cached_inventory",
            new=AsyncMock(return_value=(response_data, None)),
        ) as get_inventory:
            response = await audit_endpoint.get_full_audit(self.Request())

        get_inventory.assert_awaited_once_with(True)
        self.assertEqual(200, response.status_code)
        payload = json.loads(response.get_body())
        self.assertEqual(80, payload["totalEncontrados"])
        self.assertEqual(25, len(payload["agentes"]))
        self.assertEqual("COMPLETA", payload["metricas"]["coberturaFuentes"])

    async def test_cached_inventory_is_reused_until_expiry(self):
        original_cache = dict(audit_endpoint._UNIFIED_AUDIT_CACHE)
        self.addCleanup(audit_endpoint._UNIFIED_AUDIT_CACHE.update, original_cache)
        audit_endpoint._UNIFIED_AUDIT_CACHE.update({
            "expires_at": 0.0,
            "inventory": None,
            "sources": {},
        })
        audit_data = {
            "inventory": [],
            "sources": {},
            "elapsed": 0.05,
        }
        with patch.object(
            audit_endpoint,
            "_collect_unified_inventory",
            new=AsyncMock(return_value=audit_data),
        ) as collect:
            first, first_error = await audit_endpoint._get_cached_inventory(False)
            second, second_error = await audit_endpoint._get_cached_inventory(False)

        self.assertIsNone(first_error)
        self.assertIsNone(second_error)
        self.assertFalse(first["cacheHit"])
        self.assertTrue(second["cacheHit"])
        collect.assert_awaited_once()


class AsyncGraphRequestTests(unittest.IsolatedAsyncioTestCase):
    async def test_access_token_is_cached_per_scope(self):
        requests_seen = []

        def handler(request):
            requests_seen.append(request)
            return httpx.Response(200, json={
                "access_token": "async-test-token",
                "expires_in": 3600,
            })

        original_cache = dict(audit_endpoint._TOKEN_CACHE)

        def restore_token_cache():
            audit_endpoint._TOKEN_CACHE.clear()
            audit_endpoint._TOKEN_CACHE.update(original_cache)

        self.addCleanup(restore_token_cache)
        audit_endpoint._TOKEN_CACHE.clear()
        async_client = httpx.AsyncClient
        with patch.object(audit_endpoint, "TENANT_ID", "tenant-1"), patch.object(
            audit_endpoint, "CLIENT_ID", "client-1"
        ), patch.object(
            audit_endpoint, "CLIENT_SECRET", "test-secret"
        ), patch.object(
            audit_endpoint.httpx,
            "AsyncClient",
            side_effect=lambda *args, **kwargs: async_client(
                *args,
                transport=httpx.MockTransport(handler),
                **kwargs,
            ),
        ):
            first = await audit_endpoint._get_access_token(
                "https://graph.microsoft.com/.default"
            )
            second = await audit_endpoint._get_access_token(
                "https://graph.microsoft.com/.default"
            )

        self.assertEqual("async-test-token", first)
        self.assertEqual(first, second)
        self.assertEqual(1, len(requests_seen))

    async def test_fetch_all_pages_follows_graph_next_link(self):
        requested_urls = []

        def handler(request):
            requested_urls.append(str(request.url))
            if request.url.params.get("$skip") == "2":
                return httpx.Response(200, json={"value": [{"id": "second"}]})
            return httpx.Response(200, json={
                "value": [{"id": "first"}],
                "@odata.nextLink": (
                    "https://graph.microsoft.com/v1.0/servicePrincipals?$skip=2"
                ),
            })

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            records, status = await audit_endpoint._fetch_all_pages(
                client,
                "https://graph.microsoft.com/v1.0/servicePrincipals?$top=999",
                asyncio.Semaphore(2),
            )

        self.assertEqual(["first", "second"], [record["id"] for record in records])
        self.assertEqual("COMPLETA", status["estado"])
        self.assertEqual(2, len(requested_urls))

    async def test_relationship_batch_collects_owners(self):
        def handler(request):
            request_body = json.loads(request.content)
            return httpx.Response(200, json={
                "responses": [{
                    "id": item["id"],
                    "status": 200,
                    "body": {"value": [{"id": "owner-1"}]},
                } for item in request_body["requests"]],
            })

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            values, statuses = await audit_endpoint._fetch_batched_relationships(
                client,
                [("servicePrincipal:sp-1", "/servicePrincipals/sp-1/owners?$top=999")],
                asyncio.Semaphore(2),
            )

        self.assertEqual("owner-1", values["servicePrincipal:sp-1"][0]["id"])
        self.assertEqual("COMPLETA", statuses["servicePrincipal:sp-1"])

    async def test_collect_unifies_graph_catalog_and_oauth_sources(self):
        graph_app_id = audit_endpoint.GRAPH_APP_ID
        graph_role_id = "graph-role-1"
        graph_sp = {
            "id": "graph-sp",
            "appId": graph_app_id,
            "appRoles": [{"id": graph_role_id, "value": "User.Read.All"}],
        }
        principal = {
            "id": "sp-1",
            "appId": "agent-app",
            "displayName": "COEM Copilot Studio Agent",
            "servicePrincipalType": "Application",
            "appOwnerOrganizationId": "tenant-1",
            "accountEnabled": True,
            "publisherName": "Microsoft",
            "verifiedPublisher": {"displayName": "Microsoft"},
            "tags": [],
        }
        app_registration = {
            "id": "app-object-1",
            "appId": "agent-app",
            "displayName": "COEM Copilot Studio Agent",
            "tags": [],
        }

        def handler(request):
            path = request.url.path
            query_filter = request.url.params.get("$filter", "")
            if path == "/v1.0/servicePrincipals" and graph_app_id in query_filter:
                body = {"value": [graph_sp]}
            elif path == "/v1.0/servicePrincipals":
                body = {"value": [principal, graph_sp]}
            elif path == "/v1.0/applications":
                body = {"value": [app_registration]}
            elif path == "/beta/copilot/admin/catalog/packages":
                body = {"value": [{
                    "id": "package-1",
                    "appId": "agent-app",
                    "displayName": "COEM Copilot Studio Agent",
                    "platform": "Copilot Studio",
                    "state": "Available",
                }]}
            elif path == "/beta/agentIdentities":
                return httpx.Response(403, json={"error": "forbidden"})
            elif path == "/v1.0/oauth2PermissionGrants":
                body = {"value": [{
                    "id": "grant-1",
                    "clientId": "sp-1",
                    "resourceId": "graph-sp",
                    "consentType": "Principal",
                    "principalId": "user-1",
                    "scope": "User.Read.All",
                }, {
                    "id": "grant-2",
                    "clientId": "sp-1",
                    "resourceId": "other-resource",
                    "consentType": "Principal",
                    "principalId": "user-2",
                    "scope": "Files.ReadWrite.All",
                }]}
            elif path == "/v1.0/security/runHuntingQuery":
                body = {"results": []}
            elif path == "/v1.0/$batch":
                requests_body = json.loads(request.content)["requests"]
                responses = []
                for batch_request in requests_body:
                    value = []
                    if "appRoleAssignments" in batch_request["url"]:
                        value = [{
                            "id": "assignment-1",
                            "resourceId": "graph-sp",
                            "appRoleId": graph_role_id,
                        }]
                    responses.append({
                        "id": batch_request["id"],
                        "status": 200,
                        "body": {"value": value},
                    })
                body = {"responses": responses}
            else:
                raise AssertionError(f"Unexpected URL: {request.url}")
            return httpx.Response(200, json=body)

        async_client = httpx.AsyncClient
        with patch.object(audit_endpoint, "_get_access_token", new=AsyncMock(return_value="token")), patch.object(
            audit_endpoint,
            "AZURE_SUBSCRIPTION_IDS",
            (),
        ), patch.object(
            audit_endpoint,
            "AZURE_MANAGEMENT_GROUP_IDS",
            (),
        ), patch.object(
            audit_endpoint,
            "_cargar_snapshot_defender",
            return_value={},
        ), patch.object(
            audit_module,
            "TENANT_ID",
            "tenant-1",
        ), patch.object(
            audit_endpoint.httpx,
            "AsyncClient",
            side_effect=lambda *args, **kwargs: async_client(
                *args,
                transport=httpx.MockTransport(handler),
                **kwargs,
            ),
        ):
            result = await audit_endpoint._collect_unified_inventory()

        self.assertEqual(1, len(result["inventory"]))
        item = result["inventory"][0]
        self.assertEqual("Copilot Studio", item["plataforma"])
        self.assertTrue(item["esAgenteIA"])
        self.assertEqual("Sí", item["accesoGraphApi"])
        self.assertEqual("Mixto", item["tipoPermiso"])
        self.assertEqual("Administrador", item["tipoConsentimiento"])
        self.assertIn("Files.ReadWrite.All", item["permisos"])
        self.assertTrue(item["sinPropietario"])
        self.assertEqual(
            {"servicePrincipals", "applications", "catalog"},
            set(item["fuentesInventario"]),
        )


class FunctionSurfaceTests(unittest.TestCase):
    root = Path(__file__).resolve().parents[1]

    def test_swagger_contains_only_four_flat_operations(self):
        swagger_path = self.root / "copilot_studio" / "swagger_conector.json"
        with swagger_path.open(encoding="utf-8") as swagger_file:
            swagger = json.load(swagger_file)

        expected_operations = {
            "EvaluatePrompt",
            "CreateAgent",
            "ExecuteRemediation",
            "GetFullAudit",
        }
        paths = swagger["paths"]
        operation_ids = {
            operation["operationId"]
            for path_item in paths.values()
            for operation in path_item.values()
            if isinstance(operation, dict) and "operationId" in operation
        }
        self.assertEqual(expected_operations, operation_ids)

        parameter_names = {
            parameter["name"]
            for path_item in paths.values()
            for operation in path_item.values()
            if isinstance(operation, dict)
            for parameter in operation.get("parameters", [])
        }
        self.assertTrue({
            "prompt", "userId", "solicitud", "agentObjectId", "botId",
            "searchQuery", "tipoAccion", "filter", "search", "limit",
        }.issubset(parameter_names))
        self.assertTrue(all(
            parameter.get("in") != "body"
            for path_item in paths.values()
            for operation in path_item.values()
            if isinstance(operation, dict)
            for parameter in operation.get("parameters", [])
        ))
        audit_operation = paths["/get-full-audit"]["get"]
        audit_parameters = {
            parameter["name"]: parameter
            for parameter in audit_operation["parameters"]
        }
        self.assertIn("forceRefresh", audit_parameters)
        self.assertIn("agentes_ia", audit_parameters["filter"]["enum"])

    def test_function_app_registers_exactly_four_http_routes(self):
        import function_app

        routes = []
        for registered_function in function_app.app.get_functions():
            bindings = [
                json.loads(binding)
                for binding in registered_function.get_raw_bindings()
            ]
            routes.extend(
                binding["route"]
                for binding in bindings
                if binding.get("type") == "httpTrigger"
            )

        self.assertEqual({
            "evaluate-prompt",
            "create-agent",
            "execute-remediation",
            "get-full-audit",
        }, set(routes))


class FlatRequestBindingTests(unittest.TestCase):
    def test_get_request_reads_flat_query_parameters(self):
        class Request:
            method = "GET"
            params = {"filter": "riesgo", "search": "assistant"}

        fields, error = read_request_fields(Request(), ("filter", "search", "limit"))

        self.assertIsNone(error)
        self.assertEqual({"filter": "riesgo", "search": "assistant"}, fields)


if __name__ == "__main__":
    unittest.main()
